"""Production filesystem acceptance; numeric oracles come from held guest fds."""
import base64
import hashlib
import json
from pathlib import Path
import shlex

import jsonschema
import pytest
from referencing import Registry, Resource

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "fs-context"
STAT_FAMILY = {"statx", "newfstatat", "access", "faccessat", "faccessat2", "readlink", "readlinkat"}
ANCHORS = {"cwd", "root", "root_at_entry", "base", "base1", "base2", "target"}


def name(event):
    return event.get("event", {}).get("name")


def validators():
    pin = json.loads((FIXTURES / "spec-pin.json").read_text())
    schemas = {}
    for filename, checksum in pin["sha256"].items():
        raw = (FIXTURES / filename).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == checksum
        schemas[filename] = json.loads(raw)
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values())
    return tuple(jsonschema.Draft202012Validator(schemas[filename], registry=registry)
                 for filename in ["fs-anchor.schema.json", "fs-operation-result.schema.json"])


def anchor_objects(args):
    return [args, args.get("fs_at_entry", {}), args.get("fs_at_exit", {})]


def validate_events(events):
    anchor_schema, result_schema = validators()
    for event in events:
        args = event.get("args") or {}
        assert "cwd" not in event.get("proc", {})
        if "exit_timestamp_ns" in args:
            assert args["exit_timestamp_ns"] >= event["header"]["timestamp"]
        for obj in anchor_objects(args):
            for key in ANCHORS & obj.keys():
                anchor_schema.validate(obj[key])
        if name(event) in STAT_FAMILY:
            result_schema.validate(args)
            if event["return_code"] < 0:
                assert args["target"] == {"status": "unavailable"}
                assert args["target_source"] == "none"
                assert "result_mask" not in args


def check_anchor(anchor, expected):
    assert anchor["status"] == "complete", anchor
    assert {key: anchor[key] for key in expected} == expected


def ready(trace, wait_until):
    wait_until(lambda: any(name(e) == "bloodhound_ready" for e in trace.events()),
               "filesystem producer readiness", timeout=45)
    return next(e for e in trace.events() if name(e) == "bloodhound_ready")


def run_fixture(ssh_cmd, kind, mode="matrix"):
    source = base64.b64encode((FIXTURES / "matrix.py").read_bytes()).decode()
    install_source = ('import base64;open("/tmp/bh-fs-matrix.py","wb").write('
                      f'base64.b64decode("{source}"))')
    command = (f"python3 -c {shlex.quote(install_source)} && "
               "echo 1000 > /proc/self/loginuid && "
               f"exec python3 /tmp/bh-fs-matrix.py {kind} {mode}")
    result = ssh_cmd(command, user="root")
    assert result.returncode == 0, result.stdout + result.stderr
    return [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]


def finish(trace):
    trace.signal("TERM")
    assert trace.wait(timeout=20) == 0, trace.stderr()
    events = trace.events()
    assert name(events[-1]) == "heartbeat"
    validate_events(events)
    return events


def one(events, syscall, path=None, **args):
    matches = [e for e in events if name(e) == syscall
               and (path is None or e.get("args", {}).get("filename") == path)
               and all(e.get("args", {}).get(k) == v for k, v in args.items())]
    assert matches, (syscall, path, args)
    return matches[-1]


def test_filesystem_production_matrix(foreground_bloodhound, ssh_cmd, wait_until):
    with foreground_bloodhound("--enable-fs-context") as trace:
        metadata = ready(trace, wait_until)["args"]
        assert metadata["attached"]["context.fs_anchor"] is True
        kind = metadata["fs_anchor"]["mount_id_kind"]
        rows = run_fixture(ssh_cmd, kind)
        events = finish(trace)
    expected = {row["op"]: row for row in rows if "op" in row}
    own = [e for e in events if e["header"]["pid"] == expected["relative"]["pid"]]
    cat_events = [e for e in events if e["header"]["pid"] == expected["etc"]["child"]]
    check_anchor(one(cat_events, "execve")["args"]["fs_at_entry"]["cwd"], expected["etc"]["cwd"])
    cat_open = one(cat_events, "openat", "hostname")["args"]
    check_anchor(cat_open["base"], expected["etc"]["cwd"])
    assert cat_open["file_identity_status"] == "complete"
    for component in ["dev_major", "dev_minor", "ino"]:
        assert cat_open[component] == expected["etc"]["target"][component]
    relative = one(own, "openat", "rel-file")
    check_anchor(relative["args"]["base"], expected["relative"]["cwd"])
    check_anchor(relative["args"]["root_at_entry"], expected["relative"]["root"])
    descriptor = one(own, "openat", "dirfd-file")
    check_anchor(descriptor["args"]["base"], expected["mount"]["foreign"])
    assert descriptor["args"]["base"]["mnt_id"] != expected["mount"]["root"]["mnt_id"]
    assert relative["header"]["ns"]["mnt"]["inode"] == expected["mount"]["old_namespace"]
    assert descriptor["header"]["ns"]["mnt"]["inode"] == expected["mount"]["new_namespace"]
    assert expected["mount"]["bound"]["ino"] == expected["mount"]["foreign"]["ino"]
    assert expected["mount"]["bound"]["mnt_id"] != expected["mount"]["foreign"]["mnt_id"]
    bound_target = next(e["args"]["target"] for e in own if name(e) == "statx"
                        and e["args"].get("target", {}).get("mnt_id") == expected["mount"]["bound"]["mnt_id"])
    check_anchor(bound_target, expected["mount"]["bound"])
    check_anchor(one(own, "openat", expected["symlink_dotdot"]["path"])["args"]["base"],
                 expected["symlink_dotdot"]["cwd"])
    for utility in expected["utilities"]["children"]:
        actual = {name(e) for e in events if e["header"]["pid"] == utility["pid"]} & STAT_FAMILY
        assert actual, utility
    absolute = one(own, "openat", expected["invalid_fd"]["absolute"], dirfd=-1)
    check_anchor(absolute["args"]["base"], expected["invalid_fd"]["root"])
    assert one(own, "openat", "bad-relative")["args"]["base"] == {"status": "unavailable"}
    change = one(own, "fchdir", fd=expected["fchdir"]["fd"])
    check_anchor(change["args"]["fs_at_exit"]["cwd"], expected["fchdir"]["cwd"])
    failed = one(own, "fchdir", fd=-1)
    check_anchor(failed["args"]["fs_at_exit"]["cwd"], expected["fchdir"]["cwd"])
    failed = one(own, "chdir", "/definitely-missing-bh-fixture")
    check_anchor(failed["args"]["fs_at_exit"]["cwd"], expected["fchdir"]["cwd"])
    deleted_exec = next(e for e in events if name(e) == "execve"
                        and e["header"]["pid"] == expected["deleted"]["child"])
    check_anchor(deleted_exec["args"]["fs_at_entry"]["cwd"], expected["deleted"]["held"])
    mounted = one(own, "openat", expected["mount"]["path"])
    check_anchor(mounted["args"]["base"], expected["mount"]["root"])
    assert mounted["args"]["file_identity_status"] == "complete"
    for component in ["dev_major", "dev_minor", "ino"]:
        assert mounted["args"][component] == expected["mount"]["mounted"][component]
    check_anchor(one(own, "openat", ".")["args"]["base"], expected["mount"]["covered"])
    chroot_exec = next(e for e in events if name(e) == "execve"
                       and e["header"]["pid"] == expected["chroot"]["child"])
    check_anchor(chroot_exec["args"]["fs_at_entry"]["root"], expected["chroot"]["root"])
    chroot_call = next(e for e in events if name(e) == "chroot"
                       and e["header"]["pid"] == expected["chroot"]["child"])
    check_anchor(chroot_call["args"]["root_at_entry"], expected["mount"]["root"])
    # Canonical §2.2 deliberately gives chroot entry facts, not cwd history.
    assert "fs_at_exit" not in chroot_call["args"]
    statx = [e for e in own if name(e) == "statx"
             and e.get("args", {}).get("filename") == "dirfd-file"]
    assert {e["args"]["request_mask"] for e in statx} >= {0, 0x100, 0x17ff, 0x47ff}
    for event in statx:
        args = event["args"]
        target = args["target"]
        assert args["target_source"] == "syscall_result_buffer"
        requested, returned = args["request_mask"], args["result_mask"]
        assert ("ino" in target) == bool(requested & returned & 0x100)
        mask = 0x4000 if kind == "unique" else 0x1000
        assert ("mnt_id" in target) == bool(requested & returned & mask)
        for field in ["dev_major", "dev_minor", "ino", "mnt_id"]:
            if field in target:
                assert target[field] == expected["stat_cases"]["target"][field]
    assert one(own, "statx", "missing-stat-buffer")["args"]["target"] == {"status": "unavailable"}
    unreadable = next(e for e in own if name(e) == "statx"
                      and e.get("args", {}).get("path_status") == "read_error")
    assert unreadable["args"]["base"] == {"status": "unknown"}
    assert any(e.get("args", {}).get("path_status") == "truncated" for e in own)
    for syscall in ["access", "faccessat", "faccessat2"]:
        observed = [e for e in own if name(e) == syscall and e["args"].get("filename") == "dirfd-file"]
        assert {e["args"]["mode"] for e in observed} == {0, 1, 2, 4, 6}
        for event in observed:
            args = event["args"]
            assert args["target_source"] == "none"
            assert args["flags"] == (["AT_EACCESS"] if syscall == "faccessat2" else [])
            if syscall == "faccessat2":
                assert args["flags_raw"] == 0x200
            assert args["target"]["status"] == ("unavailable" if event["return_code"] < 0 else "unsupported")
    for syscall in ["readlink", "readlinkat"]:
        event = one(own, syscall, "symlink-check")
        assert event["args"]["target"] == {"status": "unsupported"}
        assert event["args"]["target_source"] == "none"
    native = [e for e in events if name(e) == "newfstatat"]
    assert native
    for event in native:
        if event["return_code"] == 0:
            target = event["args"]["target"]
            assert target["status"] == "partial"
            assert target["missing_components"] == {"mnt_id": "unsupported"}


def test_short_lived_exec_and_shared_fs_race(foreground_bloodhound, ssh_cmd, wait_until):
    # Keep all 1,000 observations: the default 4 MiB buffer genuinely overflows
    # on this burst. T13 measures default-buffer losses separately, not here.
    with foreground_bloodhound("--enable-fs-context", "--ring-buffer-size", "67108864") as trace:
        kind = ready(trace, wait_until)["args"]["fs_anchor"]["mount_id_kind"]
        short = run_fixture(ssh_cmd, kind, "short")[-1]
        children = set(short["children"])
        wait_until(lambda: sum(name(e) == "execve" and e["header"]["pid"] in children
                               for e in trace.events()) == 1000,
                   "all 1000 short-lived exec observations", timeout=45)
        race = run_fixture(ssh_cmd, kind, "race")[-1]
        wait_until(lambda: sum(name(e) == "openat" and e["header"]["pid"] == race["pid"]
                               and e.get("args", {}).get("filename") == "."
                               for e in trace.events()) >= 1000,
                   "all 1000 raced cwd observations", timeout=45)
        events = finish(trace)
    assert events[-1]["args"]["drop_count_total"] == 0
    children = set(short["children"])
    execs = [e for e in events if name(e) == "execve" and e["header"]["pid"] in children]
    assert len(execs) == 1000
    for event in execs:
        check_anchor(event["args"]["fs_at_entry"]["cwd"], short["cwd"])
    observed = [e for e in events if name(e) == "openat"
                and e["header"]["pid"] == race["pid"] and e.get("args", {}).get("filename") == "."]
    assert len(observed) >= 1000
    for event in observed:
        base = event["args"]["base"]
        if base["status"] == "complete":
            assert {key: base[key] for key in race["known"][0]} in race["known"]
        elif base["status"] == "changed":
            assert base == {"status": "changed"}
            assert event["args"]["root_at_entry"] == {"status": "changed"}
        else:
            assert base["status"] in {"unavailable", "partial"}
    independent = [e for e in observed if e["header"]["timestamp"] >= race["independent_since_ns"]]
    for tid, expected in [(race["main_tid"], race["known"][0]), (race["worker_tid"], race["known"][1])]:
        samples = [e for e in independent if e["header"]["tid"] == tid]
        assert len(samples) == 100
        for event in samples:
            check_anchor(event["args"]["base"], expected)


def test_buffer_mutation_and_dirfd_close_reuse(foreground_bloodhound, ssh_cmd, wait_until):
    with foreground_bloodhound("--enable-fs-context", "--ring-buffer-size", "67108864") as trace:
        kind = ready(trace, wait_until)["args"]["fs_anchor"]["mount_id_kind"]
        buffers = run_fixture(ssh_cmd, kind, "buffers")[-1]
        descriptors = run_fixture(ssh_cmd, kind, "fd_race")[-1]
        wait_until(lambda: sum(name(e) == "statx" and e["header"]["pid"] == descriptors["pid"]
                               and e.get("args", {}).get("dirfd") == descriptors["slot"]
                               for e in trace.events()) == 250,
                   "250 descriptor close/reuse observations", timeout=45)
        events = finish(trace)
    assert events[-1]["args"]["drop_count_total"] == 0
    selected = [e for e in events if name(e) == "statx" and e["header"]["pid"] == buffers["pid"]
                and e["args"].get("filename") == "buffer-file"]
    assert len(selected) == 250
    for event in selected:
        args = event["args"]
        assert args["target_source"] == "syscall_result_buffer"
        usable = args["request_mask"] & args["result_mask"]
        assert ("ino" in args["target"]) == bool(usable & 0x100)
        assert ("mnt_id" in args["target"]) == bool(usable & (0x4000 if kind == "unique" else 0x1000))
        assert ("dev_major" in args["target"]) == (usable & 0x7ff == 0x7ff)
    selected = [e for e in events if name(e) == "statx" and e["header"]["pid"] == descriptors["pid"]
                and e["args"].get("dirfd") == descriptors["slot"]]
    assert len(selected) == 250
    for event in selected:
        for key in ["base", "target"]:
            anchor = event["args"][key]
            if anchor["status"] == "complete":
                assert {k: anchor[k] for k in descriptors["known"][0]} in descriptors["known"]
            else:
                assert anchor["status"] in {"unavailable", "partial", "changed"}
        assert event["args"]["target_source"] == ("none" if event["return_code"] < 0 else "syscall_result_buffer")


@pytest.mark.parametrize("selection", [(), ("--disable-fs-context",)])
def test_disabled_fs_context_keeps_legacy_events(foreground_bloodhound, ssh_cmd, wait_until, selection):
    with foreground_bloodhound(*selection) as trace:
        metadata = ready(trace, wait_until)["args"]
        assert "context.fs_anchor" not in metadata["attached"]
        for syscall in ["chroot", "statx", "newfstatat", "access", "faccessat",
                        "faccessat2", "readlink", "readlinkat"]:
            assert "tier2." + syscall not in metadata["attached"]
        assert "fs_anchor" not in metadata
        result = ssh_cmd("echo 1000 > /proc/self/loginuid; exec /bin/cat /etc/hostname", user="root")
        assert result.returncode == 0, result.stderr
        events = finish(trace)
    assert any(name(e) == "openat" for e in events)
    assert all("fs_at_entry" not in (e.get("args") or {}) and "base" not in (e.get("args") or {}) for e in events)


def test_missing_btf_prerequisite_reports_false(request, foreground_bloodhound, ssh_cmd, wait_until):
    if not request.config.getoption("--fs-context-fault-build"):
        pytest.skip("requires explicitly built test-fs-context-faults guest binary")
    with foreground_bloodhound("--enable-fs-context", environment={"BLOODHOUND_TEST_FS_BTF_MISSING": "1"}) as trace:
        metadata = ready(trace, wait_until)["args"]
        assert metadata["attached"]["context.fs_anchor"] is False
        assert "fs_anchor" not in metadata
        result = ssh_cmd("echo 1000 > /proc/self/loginuid; exec /bin/cat /etc/hostname", user="root")
        assert result.returncode == 0, result.stderr
        events = finish(trace)
    contexts = [obj for e in events for obj in anchor_objects(e.get("args") or {})
                if ANCHORS & obj.keys()]
    assert contexts
    for obj in contexts:
        for key in ANCHORS & obj.keys():
            assert obj[key]["status"] not in {"complete", "partial"}
