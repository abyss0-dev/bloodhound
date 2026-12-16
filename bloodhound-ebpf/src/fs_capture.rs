//! Filesystem observations at syscall hooks. No pathname rendering or late lookup.
use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    helpers::{bpf_get_current_task, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_user},
    macros::map,
    maps::{HashMap, PerCpuArray},
    programs::TracePointContext,
};
use bloodhound_common::{fs_context::{self as fs, Anchor, Memory, Offsets, ReadFailure}, fs_wire::{self as wire, Record}, EventHeader, EventKind as E, *};

#[no_mangle]
pub static mut FS_OFFSETS: Offsets = Offsets { fs: [0; 15], fd: [0; 8], unique_mount_id: 0, mount_id_kind: 0, supported: 0 };
// Keep this immutable so Aya freezes its .rodata map and the verifier can
// prune disabled capture. S2 measured 3,954 versus 778 instructions in the
// affected programs (e2e/fixtures/fs-context/STARTUP.md:130-135). Volatile reads
// below preserve the enabled path until the loader patches the constant.
#[no_mangle]
pub static FS_ENABLED: u32 = 0;

#[map]
pub static FS_ENTRY: HashMap<u64, Record> = HashMap::with_max_entries(SYSCALL_ENTRY_MAP_SIZE, BPF_F_NO_PREALLOC);
#[map]
static FS_TEMP: PerCpuArray<Record> = PerCpuArray::with_max_entries(1, 0);
#[repr(C)]
struct Buffer { bytes: [u8; 2 * MAX_PATH_SIZE + 512] }
#[map]
static FS_OUTPUT: PerCpuArray<Buffer> = PerCpuArray::with_max_entries(1, 0);

struct Kernel;
impl Memory for Kernel {
    #[inline(always)]
    fn u32(&self, address: u64) -> Result<u32, ReadFailure> {
        unsafe { bpf_probe_read_kernel(address as *const u32).map_err(|_| ReadFailure) }
    }
    #[inline(always)]
    fn u64(&self, address: u64) -> Result<u64, ReadFailure> {
        unsafe { bpf_probe_read_kernel(address as *const u64).map_err(|_| ReadFailure) }
    }
}

#[inline(always)]
unsafe fn enabled() -> bool { core::ptr::read_volatile(&raw const FS_ENABLED) != 0 }

#[inline(always)]
unsafe fn base(prefix: i16, fd: i32, cwd: Anchor, root: Anchor, offsets: &Offsets, task: u64) -> Anchor {
    match prefix {
        -1 => Anchor::absent(fs::UNKNOWN),
        47 => root,
        _ if fd == -100 => cwd,
        _ => fs::dirfd(&Kernel, offsets, task, fd),
    }
}

#[inline(always)]
pub fn prefix(first: u8, length: u16, status: u8) -> i16 {
    if status == CaptureStatus::ReadError as u8 { -1 }
    else if length == 0 { if status == CaptureStatus::Complete as u8 { 0 } else { -1 } }
    else { first as i16 }
}

/// Correlation is by task pointer plus exact entry timestamp/kind. The pointer
/// survives exec de_thread; timestamp matching prevents stale pointer reuse.
#[inline(always)]
pub unsafe fn enter(ctx: &TracePointContext, kind: u8, header: &EventHeader, first: i16, second: i16) -> Result<(), i64> {
    match enter_raw(ctx, kind, header, first, second) {
        0 => Ok(()),
        error => Err(error),
    }
}

// Result<(), i64> adds a hidden return pointer to the LLVM ABI. Returning a
// scalar at the non-inlined boundary keeps us within BPF's five registers.
// Capture failures use -1 and map failures use negative helper error codes;
// zero therefore unambiguously means success.
#[inline(never)]
unsafe fn enter_raw(ctx: &TracePointContext, kind: u8, header: &EventHeader, first: i16, second: i16) -> i64 {
    match enter_body(ctx, kind, header, first, second) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

#[inline(always)]
unsafe fn enter_body(ctx: &TracePointContext, kind: u8, header: &EventHeader, first: i16, second: i16) -> Result<(), i64> {
    // Reading kind back from map-backed headers hides the call site's constant
    // from the verifier, forcing every program through every filesystem arm.
    if !enabled() || !wire::covered(kind) { return Ok(()); }
    let record = &mut *FS_TEMP.get_ptr_mut(0).ok_or(-1i64)?;
    core::ptr::write_bytes(record as *mut Record as *mut u8, 0, wire::SIZE);
    record.kind = kind;
    record.entry_ns = header.timestamp_ns;
    record.magic = wire::MAGIC;
    record.version = wire::VERSION;
    for i in 0..6 {
        if i < wire::argc(kind) {
            record.args[i] = ctx.read_at(16 + i * 8).map_err(|_| -1i64)?;
        }
    }
    let task = bpf_get_current_task();
    // Startup seals these globals before any program is attached. Borrow the
    // map-backed offsets rather than copying 104 bytes onto the BPF stack.
    let offsets = &*(&raw const FS_OFFSETS);
    let (cwd, root) = fs::cwd_root(&Kernel, offsets, task);
    record.anchors[0] = root;
    record.anchors[1] = Anchor::absent(fs::UNKNOWN);
    record.anchors[2] = Anchor::absent(fs::UNKNOWN);
    record.anchors[3] = Anchor::absent(fs::UNKNOWN);
    let a = &record.args;
    match E::from_u8(kind) {
        Some(E::Execve) => record.anchors[1] = cwd,
        Some(E::Execveat) => {
            record.anchors[1] = cwd;
            record.anchors[2] = base(first, a[0] as i32, cwd, root, &offsets, task);
        }
        Some(E::Fchdir) => {},
        Some(E::Rename | E::Link) => {
            record.anchors[1] = base(first, -100, cwd, root, &offsets, task);
            record.anchors[2] = base(second, -100, cwd, root, &offsets, task);
        }
        Some(E::Renameat2 | E::Linkat) => {
            record.anchors[1] = base(first, a[0] as i32, cwd, root, &offsets, task);
            record.anchors[2] = base(second, a[2] as i32, cwd, root, &offsets, task);
        }
        // Symlink contents and mount source strings are not path operands.
        Some(E::Symlink | E::Mount) => record.anchors[2] = base(second, -100, cwd, root, &offsets, task),
        Some(E::Symlinkat) => record.anchors[2] = base(second, a[1] as i32, cwd, root, &offsets, task),
        Some(E::Openat | E::Unlinkat | E::Mkdirat | E::Fchmodat | E::Fchownat |
            E::Statx | E::Newfstatat | E::Faccessat | E::Faccessat2 | E::Readlinkat) =>
            record.anchors[1] = base(first, a[0] as i32, cwd, root, &offsets, task),
        _ => record.anchors[1] = base(first, -100, cwd, root, &offsets, task),
    }
    FS_ENTRY.insert(&task, record, 0)
}

#[inline(always)]
unsafe fn stat_result(record: &mut Record, ret: i32, supported: bool, kind: u32) {
    record.anchors[2] = Anchor::absent(fs::UNAVAILABLE);
    record.target_source = wire::SOURCE_NONE;
    if ret < 0 { return; }
    if !supported {
        record.anchors[2] = Anchor::absent(fs::UNSUPPORTED);
        return;
    }
    if record.kind != E::Statx as u8 && record.kind != E::Newfstatat as u8 {
        record.anchors[2] = Anchor::absent(fs::UNSUPPORTED);
        return;
    }
    record.target_source = wire::SOURCE_BUFFER;
    let out = &mut record.anchors[2];
    if record.kind == E::Newfstatat as u8 {
        let ptr = record.args[2];
        out.missing_unsupported = 4;
        // Native x86_64 Linux struct stat (not a compat ABI).
        if let Ok(dev) = bpf_probe_read_user(ptr as *const u64) {
            out.dev = (((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)) as u32;
            out.dev_minor = ((dev & 0xff) | ((dev >> 12) & 0xffffff00)) as u32;
            out.valid |= 1;
        }
        if let Ok(ino) = bpf_probe_read_user((ptr + 8) as *const u64) { out.ino = ino; out.valid |= 2; }
    } else {
        let ptr = record.args[4];
        let Ok(mask) = bpf_probe_read_user(ptr as *const u32) else { return; };
        record.result_mask = mask;
        record.result_mask_valid = 1;
        let usable = record.args[3] as u32 & mask;
        out.missing_unsupported = 7;
        // Conservatively retain device components only with the entire basic
        // stats set requested and returned. They have no individual mask bit.
        if usable & 0x7ff == 0x7ff {
            out.missing_unsupported &= !1;
            if let (Ok(major), Ok(minor)) = (
                bpf_probe_read_user((ptr + 136) as *const u32),
                bpf_probe_read_user((ptr + 140) as *const u32)) {
                out.dev = major; out.dev_minor = minor; out.valid |= 1;
            }
        }
        if usable & 0x100 != 0 {
            out.missing_unsupported &= !2;
            if let Ok(ino) = bpf_probe_read_user((ptr + 32) as *const u64) { out.ino = ino; out.valid |= 2; }
        }
        let mount_mask = if kind == fs::UNIQUE { 0x4000 } else { 0x1000 };
        if usable & mount_mask != 0 {
            out.missing_unsupported &= !4;
            if let Ok(mount) = bpf_probe_read_user((ptr + 144) as *const u64) { out.mount = mount; out.valid |= 4; }
        }
    }
    *out = out.finish();
}

#[inline(always)]
unsafe fn failure(kind: u8) {
    if kind == E::Execve as u8 || kind == E::Execveat as u8 {
        crate::maps::exec_failure(EXEC_EXIT_CAPTURE_FAILED);
    } else if kind == E::Openat as u8 {
        crate::maps::openat_failure(OPENAT_EXIT_CAPTURE_FAILED);
    } else {
        crate::maps::syscall_failure(SYSCALL_EXIT_CAPTURE_FAILED);
    }
}

#[inline(always)]
pub unsafe fn cleanup(task: u64) {
    if let Some(record) = FS_ENTRY.get(&task) {
        let kind = record.kind;
        if FS_ENTRY.remove(&task).is_err() {
            if kind == E::Execve as u8 || kind == E::Execveat as u8 {
                crate::maps::exec_failure(EXEC_ENTRY_CLEANUP_FAILED);
            } else if kind == E::Openat as u8 {
                crate::maps::openat_failure(OPENAT_ENTRY_CLEANUP_FAILED);
            } else {
                crate::maps::syscall_failure(SYSCALL_ENTRY_CLEANUP_FAILED);
            }
        }
    }
}

/// Present field failures stay on the trailer. Failure to assemble a whole
/// event is collection loss; a failed ring output is counted only as ring loss.
#[inline(never)]
pub unsafe fn emit(data: &[u8]) -> bool {
    if !enabled() || data.len() < EventHeader::SIZE || !wire::covered(data[0]) {
        return crate::helpers::emit_event(data);
    }
    let kind = data[0];
    let timestamp = core::ptr::read_unaligned(data.as_ptr().add(8) as *const u64);
    let task = bpf_get_current_task();
    let Some(ptr) = FS_ENTRY.get_ptr_mut(&task) else { failure(kind); return false; };
    let record = &mut *ptr;
    if record.kind != kind || record.entry_ns != timestamp { failure(kind); return false; }
    record.exit_ns = bpf_ktime_get_ns();
    if kind == E::Chdir as u8 || kind == E::Fchdir as u8 {
        let offsets = &*(&raw const FS_OFFSETS);
        let (cwd, root) = fs::cwd_root(&Kernel, offsets, task);
        record.anchors[2] = cwd;
        record.anchors[3] = root;
    }
    if wire::is_stat(kind) {
        if data.len() < EventHeader::SIZE + PathPayload::SIZE { failure(kind); return false; }
        let ret = core::ptr::read_unaligned(data.as_ptr().add(EventHeader::SIZE + 4) as *const i32);
        let offsets = &*(&raw const FS_OFFSETS);
        stat_result(record, ret, offsets.supported != 0, offsets.mount_id_kind);
    }
    let Some(buffer) = FS_OUTPUT.get_ptr_mut(0) else { failure(kind); return false; };
    let out = &mut (*buffer).bytes;
    let length = data.len();
    if length > out.len() - wire::SIZE { failure(kind); return false; }
    if !crate::helpers::bpf_memcpy(out.as_mut_ptr(), data.as_ptr(), length as u32)
        || !crate::helpers::bpf_memcpy(out.as_mut_ptr().add(length), ptr as *const u8, wire::SIZE as u32) {
        failure(kind); return false;
    }
    out[1] |= wire::MARKER;
    let result = crate::helpers::emit_event(&out[..length + wire::SIZE]);
    // A stale entry cannot be reused because the next event must match time.
    // Cleanup failure is still surfaced using the owning existing scope.
    cleanup(task);
    result
}
