"""Run only in the disposable E2E guest under its configured audit principal.

This is an independent syscall/held-descriptor oracle, not tracer enrichment.
It emits fixture identities, operation labels and child PIDs to stdout.
"""
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
kind = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else "matrix"
mount_mask = 0x4000 if kind == "unique" else 0x1000
AT_FDCWD = -100
root = Path(tempfile.mkdtemp(prefix="bh-fs-matrix-", dir="/tmp"))


def emit(op, **values):
    print(json.dumps({"op": op, "pid": os.getpid(), **values}), flush=True)


def identity(fd):
    st = os.fstat(fd)
    output = (ctypes.c_uint64 * 32)()
    rc = libc.syscall(332, fd, ctypes.c_char_p(b""), 0x1000,
                      0x7ff | mount_mask, ctypes.byref(output))
    assert rc == 0, ctypes.get_errno()
    assert output[0] & mount_mask
    assert output[4] == st.st_ino
    return dict(dev_major=os.major(st.st_dev), dev_minor=os.minor(st.st_dev),
                ino=st.st_ino, mnt_id=output[18])


def opened(path, **options):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY, **options)


def call(number, *args):
    ctypes.set_errno(0)
    result = libc.syscall(number, *args)
    return result, ctypes.get_errno()


if mode == "short":
    os.chdir("/tmp")
    cwd = identity(opened("."))
    children = []
    for _ in range(1000):
        process = subprocess.Popen(["/bin/true"])
        children.append(process.pid)
        assert process.wait() == 0
    emit("short", cwd=cwd, children=children)
    sys.exit(0)

if mode == "race":
    directories = [root / "race-a", root / "race-b"]
    for directory in directories:
        directory.mkdir()
    known = [identity(opened(directory)) for directory in directories]
    stop = threading.Event()
    os.chdir(directories[0])

    def change():
        while not stop.is_set():
            for directory in directories:
                os.chdir(directory)

    worker = threading.Thread(target=change)
    worker.start()
    try:
        for _ in range(1000):
            os.close(os.open(".", os.O_RDONLY | os.O_DIRECTORY))
    finally:
        stop.set()
        worker.join()
    # Same TGID, independently unshared fs_structs: a thread-group cwd cache
    # would be incorrect even when every acquisition itself is complete.
    ready, go = threading.Event(), threading.Event()
    errors = []

    def independent():
        try:
            assert libc.unshare(0x200) == 0, ctypes.get_errno()
            os.chdir(directories[1])
            ready.set()
            assert go.wait(5)
            for _ in range(100):
                os.close(opened("."))
        except BaseException as error:
            errors.append(repr(error))
        finally:
            ready.set()

    worker = threading.Thread(target=independent)
    worker.start()
    assert ready.wait(5) and not errors, errors
    os.chdir(directories[0])
    phase_start = time.monotonic_ns()
    go.set()
    for _ in range(100):
        os.close(opened("."))
    worker.join(5)
    assert not worker.is_alive() and not errors, errors
    emit("race", known=known, independent_since_ns=phase_start,
         main_tid=threading.get_native_id(), worker_tid=worker.native_id)
    sys.exit(0)

if mode in {"buffers", "fd_race"}:
    a, b = root / "race-a", root / "race-b"
    a.mkdir()
    b.mkdir()
    if mode == "fd_race":
        assert libc.unshare(0x20000) == 0
        assert libc.mount(None, b"/", None, (1 << 14) | (1 << 18), None) == 0
        assert libc.mount(b"tmpfs", str(b).encode(), b"tmpfs", 0, None) == 0
    sources = [opened(a), opened(b)]
    known = [identity(fd) for fd in sources]
    slot = os.dup(sources[0])
    (root / "buffer-file").write_text("fixture\n")
    os.chdir(root)
    buffer = (ctypes.c_uint64 * 32)()
    stop = threading.Event()

    def mutate():
        while not stop.is_set():
            if mode == "buffers":
                for i in range(32):
                    buffer[i] = 0
                for i in range(32):
                    buffer[i] = 0x1111111111111111
            else:
                for source in sources:
                    os.close(slot)
                    os.dup2(source, slot)
                stop.wait(0.0002)

    worker = threading.Thread(target=mutate)
    worker.start()
    try:
        for _ in range(250):
            if mode == "buffers":
                rc, _ = call(332, AT_FDCWD, ctypes.c_char_p(b"buffer-file"), 0,
                             0x7ff | mount_mask, ctypes.byref(buffer))
                assert rc == 0
            else:
                rc, error = call(332, slot, ctypes.c_char_p(b""), 0x1000,
                                 0x7ff | mount_mask, ctypes.byref(buffer))
                assert rc == 0 or error == 9
    finally:
        stop.set()
        worker.join()
    emit(mode, known=known, slot=slot)
    sys.exit(0)

# Literal T1 operation, with held cwd/file oracles rather than pathname claims.
os.chdir("/etc")
etc = identity(opened("."))
hostname = identity(os.open("hostname", os.O_RDONLY))
cat = subprocess.Popen(["/bin/cat", "hostname"], stdout=subprocess.DEVNULL)
assert cat.wait() == 0
emit("etc", cwd=etc, target=hostname, child=cat.pid)

physical = root / "physical"
physical.mkdir()
alias = root / "alias"
alias.symlink_to(physical, target_is_directory=True)
os.chdir(alias)
cwd = identity(opened("."))
root_identity = identity(opened("/"))
fd = os.open("rel-file", os.O_CREAT | os.O_RDWR, 0o600)
emit("relative", cwd=cwd, root=root_identity, target=identity(fd))
os.close(fd)
other = root / "other"
other.mkdir()
other_fd = opened(other)
other_identity = identity(other_fd)
fd = os.open("dirfd-file", os.O_CREAT | os.O_RDWR, 0o600, dir_fd=other_fd)
os.close(fd)
fd = os.open("dirfd-file", os.O_RDONLY, dir_fd=other_fd)
emit("dirfd", cwd=cwd, base=other_identity, target=identity(fd))
os.close(fd)
os.symlink(str(other), "jump")
complex_path = "jump/../other/dirfd-file"
os.close(os.open(complex_path, os.O_RDONLY))
emit("symlink_dotdot", path=complex_path, cwd=cwd)
rc, error = call(257, -1, ctypes.c_char_p(b"bad-relative"), 0, 0)
assert rc == -1 and error == 9
absolute = str(other / "dirfd-file").encode()
rc, error = call(257, -1, ctypes.c_char_p(absolute), 0, 0)
assert rc >= 0
os.close(rc)
emit("invalid_fd", absolute=absolute.decode(), root=root_identity)
os.fchdir(other_fd)
emit("fchdir", cwd=other_identity, fd=other_fd)
rc, error = call(81, -1)
assert rc == -1 and error == 9
try:
    os.chdir("/definitely-missing-bh-fixture")
    raise AssertionError("missing chdir succeeded")
except FileNotFoundError:
    pass
os.symlink("dirfd-file", "symlink-check")
buffer = (ctypes.c_uint64 * 32)()
for mask in [0, 0x100, 0x7ff | 0x1000, 0x7ff | 0x4000, mount_mask]:
    rc, _ = call(332, AT_FDCWD, ctypes.c_char_p(b"dirfd-file"), 0,
                 mask, ctypes.byref(buffer))
    assert rc == 0
for i in range(32):
    buffer[i] = 0xaaaaaaaaaaaaaaaa
rc, error = call(332, AT_FDCWD, ctypes.c_char_p(b"missing-stat-buffer"), 0,
                 0x7ff | mount_mask, ctypes.byref(buffer))
assert rc == -1 and error == 2
rc, error = call(332, AT_FDCWD, ctypes.c_void_p(1), 0,
                 0x7ff | mount_mask, ctypes.byref(buffer))
assert rc == -1 and error == 14
rc, error = call(332, AT_FDCWD, ctypes.c_char_p(b"x" * 5000), 0,
                 0x7ff | mount_mask, ctypes.byref(buffer))
assert rc == -1 and error == 36
for access_mode in [0, 1, 2, 4, 6]:
    rc, error = call(439, AT_FDCWD, ctypes.c_char_p(b"dirfd-file"), access_mode, 0x200)
    assert rc == 0 or (access_mode == 1 and error == 13)
    call(21, ctypes.c_char_p(b"dirfd-file"), access_mode)
    call(269, other_fd, ctypes.c_char_p(b"dirfd-file"), access_mode)
link = ctypes.create_string_buffer(256)
assert call(89, ctypes.c_char_p(b"symlink-check"), ctypes.byref(link), 256)[0] == 10
assert call(267, other_fd, ctypes.c_char_p(b"symlink-check"), ctypes.byref(link), 256)[0] == 10
assert call(89, ctypes.c_char_p(b"missing-readlink"), ctypes.byref(link), 256)[0] == -1
emit("stat_cases", target=identity(os.open("dirfd-file", os.O_RDONLY)), cwd=other_identity)
assert os.access("dirfd-file", os.R_OK)
os.stat("dirfd-file")
utilities = []
for argv in [["stat", "dirfd-file"],
             ["bash", "-c", 'test -e dirfd-file && test -r dirfd-file && ! test -x dirfd-file'],
             ["readlink", "symlink-check"]]:
    process = subprocess.Popen(argv, stdout=subprocess.DEVNULL)
    assert process.wait() == 0
    utilities.append(dict(command=argv[0], pid=process.pid))
emit("utilities", children=utilities)

# A name recreated after deletion is not the still-held cwd.
deleted = root / "deleted-cwd"
deleted.mkdir()
os.chdir(deleted)
held = identity(opened("."))
os.rmdir(deleted)
os.mkdir(deleted)
replacement = identity(opened(deleted))
assert held != replacement
os.close(opened("."))
process = subprocess.Popen(["/bin/true"])
assert process.wait() == 0
emit("deleted", held=held, replacement=replacement, child=process.pid)
os.chdir("/")

# Clone mount view, retaining an fd into the old view. No host mounts change.
foreign_fd = opened(other)
foreign = identity(foreign_fd)
old_namespace = os.stat("/proc/self/ns/mnt").st_ino
assert libc.unshare(0x20000) == 0, ctypes.get_errno()
assert libc.mount(None, b"/", None, (1 << 14) | (1 << 18), None) == 0, ctypes.get_errno()
new_root = identity(opened("/"))
new_namespace = os.stat("/proc/self/ns/mnt").st_ino
bound_path = root / "bind-target"
bound_path.mkdir()
assert libc.mount(str(other).encode(), str(bound_path).encode(), None, 4096, None) == 0
bound = identity(opened(bound_path))
os.close(os.open("dirfd-file", os.O_RDONLY, dir_fd=foreign_fd))
mountpoint = root / "covered-cwd"
mountpoint.mkdir()
os.chdir(mountpoint)
covered = identity(opened("."))
assert libc.mount(b"tmpfs", str(mountpoint).encode(), b"tmpfs", 0, None) == 0, ctypes.get_errno()
relative_fd = opened(".")
absolute_fd = opened(mountpoint)
old = identity(relative_fd)
new = identity(absolute_fd)
assert old == covered and old != new
os.close(relative_fd)
os.close(absolute_fd)
emit("mount", foreign=foreign, root=new_root, covered=old, mounted=new, path=str(mountpoint),
     bound=bound, bound_path=str(bound_path), old_namespace=old_namespace, new_namespace=new_namespace)
os.chdir("/")

# Execute a static fixture after chroot; use its held root as the oracle.
chroot = root / "chroot"
chroot.mkdir()
shutil.copyfile("/opt/bloodhound/usdt-fixtures/fs-context-probe", chroot / "probe")
os.chmod(chroot / "probe", 0o755)
(chroot / "file").write_text("fixture\n")
(chroot / "link").symlink_to("file")
expected_root = identity(opened(chroot))
child = os.fork()
if child == 0:
    os.chroot(chroot)
    os.chdir("/")
    os.execl("/probe", "/probe", "/", "file", "link")
_, status = os.waitpid(child, 0)
assert status == 0
emit("chroot", child=child, root=expected_root)
