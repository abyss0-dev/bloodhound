use aya_ebpf::{
    helpers::{bpf_get_current_task, bpf_probe_read_user, bpf_probe_read_user_str_bytes},
    macros::tracepoint,
    programs::TracePointContext,
};
use bloodhound_common::*;

use crate::filter::{fill_task_info, should_trace};
use crate::helpers::read_user_str;
use crate::fs_capture::{self, emit as emit_event};
use crate::maps::{ASSEMBLY_BUF, EXECVE_ENTRY_MAP, EXECVE_TMP_BUF, SCRATCH_BUF};

// ── sys_enter_execve ─────────────────────────────────────────────────────────

#[tracepoint]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    match unsafe { try_sys_enter_execve(&ctx) } {
        Ok(_) => 0,
        Err(_) => {
            unsafe { crate::maps::exec_failure(EXEC_ENTRY_CAPTURE_FAILED) };
            0
        }
    }
}

unsafe fn try_sys_enter_execve(ctx: &TracePointContext) -> Result<u32, i64> {
    if !should_trace() {
        return Ok(0);
    }

    // Tracepoint args layout for sys_enter_execve:
    // offset 16: filename pointer (u64)
    // offset 24: argv pointer (u64)
    let filename_ptr: u64 = ctx.read_at(16).map_err(|_| -1i64)?;
    let argv_ptr: u64 = ctx.read_at(24).map_err(|_| -1i64)?;

    capture_exec(ctx, EventKind::Execve, filename_ptr, argv_ptr)
}

// ── sys_exit_execve ──────────────────────────────────────────────────────────

#[tracepoint]
pub fn sys_exit_execve(ctx: TracePointContext) -> u32 {
    match unsafe { try_sys_exit_execve(&ctx) } {
        Ok(_) => 0,
        Err(_) => {
            unsafe { crate::maps::exec_failure(EXEC_EXIT_CAPTURE_FAILED) };
            0
        }
    }
}

unsafe fn try_sys_exit_execve(ctx: &TracePointContext) -> Result<u32, i64> {
    // A non-leader exec takes over the leader PID in de_thread() before this
    // exit, so pid_tgid differs from entry. The task_struct address does not.
    let task_key = bpf_get_current_task() as u64;

    let entry = match EXECVE_ENTRY_MAP.get(&task_key) {
        Some(e) => e,
        None => return Ok(0),
    };

    // sys_exit tracepoint: offset 16 = return value (i64). On failure, still
    // release the pending entry; the caller reports the exit capture loss.
    let return_code: i64 = match ctx.read_at(16) {
        Ok(code) => code,
        Err(_) => {
            remove_entry(task_key);
            return Err(-1);
        }
    };

    let mut header = entry.header;
    let mut filename_len = (entry.filename_len as usize).min(MAX_PATH_SIZE - 1);
    let mut argv_len = (entry.argv_len as usize).min(MAX_ARGV_SIZE - 1);
    if let Some(asm) = ASSEMBLY_BUF.get_ptr_mut(0) {
        let buf = &mut (*asm).buf;
        let fixed = EventHeader::SIZE + ExecvePayload::SIZE;
        let ptr = buf.as_mut_ptr();
        if filename_len > 0 && !copy_checked(ptr.add(fixed), entry.filename_buf.as_ptr(), filename_len as u32) {
            filename_len = 0;
            header.capture.secondary = CaptureStatus::ReadError as u8;
        }
        let argv_offset = fixed + filename_len;
        if argv_len > 0 && !copy_checked(ptr.add(argv_offset), entry.argv_buf.as_ptr(), argv_len as u32) {
            argv_len = 0;
            header.capture.primary = CaptureStatus::ReadError as u8;
        }
        let payload = ExecvePayload {
            filename_len: filename_len as u16, argv_len: argv_len as u16,
            return_code: return_code as i32,
        };
        core::ptr::copy_nonoverlapping(
            &header as *const EventHeader as *const u8, ptr, EventHeader::SIZE,
        );
        core::ptr::copy_nonoverlapping(
            &payload as *const ExecvePayload as *const u8,
            ptr.add(EventHeader::SIZE), ExecvePayload::SIZE,
        );
        let total = fixed + filename_len + argv_len;
        if total <= buf.len() { emit_event(&buf[..total]); }
    }

    remove_entry(task_key);
    Ok(0)
}

#[inline(always)]
unsafe fn remove_entry(task_key: u64) {
    if EXECVE_ENTRY_MAP.remove(&task_key).is_err() {
        crate::maps::exec_failure(EXEC_ENTRY_CLEANUP_FAILED);
    }
}

// ── sys_enter_execveat ───────────────────────────────────────────────────────

#[tracepoint]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    match unsafe { try_sys_enter_execveat(&ctx) } {
        Ok(_) => 0,
        Err(_) => {
            unsafe { crate::maps::exec_failure(EXEC_ENTRY_CAPTURE_FAILED) };
            0
        }
    }
}

unsafe fn try_sys_enter_execveat(ctx: &TracePointContext) -> Result<u32, i64> {
    if !should_trace() {
        return Ok(0);
    }

    // execveat: offset 16=dirfd, offset 24=filename, offset 32=argv
    let filename_ptr: u64 = ctx.read_at(24).map_err(|_| -1i64)?;
    let argv_ptr: u64 = ctx.read_at(32).map_err(|_| -1i64)?;

    capture_exec(ctx, EventKind::Execveat, filename_ptr, argv_ptr)
}

#[tracepoint]
pub fn sys_exit_execveat(ctx: TracePointContext) -> u32 {
    // Reuse the same exit handler
    match unsafe { try_sys_exit_execve(&ctx) } {
        Ok(_) => 0,
        Err(_) => {
            unsafe { crate::maps::exec_failure(EXEC_EXIT_CAPTURE_FAILED) };
            0
        }
    }
}

// ── Shared execve/execveat capture (#33) ──────────────────────────────────

#[inline(always)]
unsafe fn copy_checked(dst: *mut u8, src: *const u8, len: u32) -> bool {
    aya_ebpf::helpers::gen::bpf_probe_read_kernel(
        dst as *mut core::ffi::c_void, len, src as *const core::ffi::c_void,
    ) == 0
}

#[inline(always)]
unsafe fn capture_exec(ctx: &TracePointContext, kind: EventKind, filename_ptr: u64, argv_ptr: u64) -> Result<u32, i64> {
    let entry = match EXECVE_TMP_BUF.get_ptr_mut(0) {
        Some(p) => &mut *p,
        None => {
            crate::maps::exec_failure(EXEC_ENTRY_CAPTURE_FAILED);
            return Ok(0);
        }
    };
    // This frame is close to the combined stack limit; build the header in
    // the per-CPU entry buffer instead of on the stack.
    fill_task_info(kind as u8, &mut entry.header);
    let (filename_len, filename_status) = read_filename(filename_ptr as *const u8);
    let (argv_len, argv_status) = read_argv(argv_ptr as *const *const u8);
    entry.header.capture = HeaderCapture {
        version: 1, primary: argv_status as u8, secondary: filename_status as u8,
    };
    entry.filename_len = filename_len;
    entry.argv_len = argv_len;
    if filename_len > 0 {
        let copied = match SCRATCH_BUF.get_ptr(0) {
            Some(p) => copy_checked(entry.filename_buf.as_mut_ptr(), (*p).buf.as_ptr(),
                                    filename_len.min((MAX_PATH_SIZE - 1) as u16) as u32),
            None => false,
        };
        if !copied { entry.filename_len = 0; entry.header.capture.secondary = CaptureStatus::ReadError as u8; }
    }
    if argv_len > 0 {
        let copied = match SCRATCH_BUF.get_ptr(1) {
            Some(p) => copy_checked(entry.argv_buf.as_mut_ptr(), (*p).buf.as_ptr(),
                                    argv_len.min((MAX_ARGV_SIZE - 1) as u16) as u32),
            None => false,
        };
        if !copied { entry.argv_len = 0; entry.header.capture.primary = CaptureStatus::ReadError as u8; }
    }
    fs_capture::enter(ctx, kind as u8, &entry.header,
        fs_capture::prefix(entry.filename_buf[0], entry.filename_len, entry.header.capture.secondary), -1)?;
    if EXECVE_ENTRY_MAP.insert(&(bpf_get_current_task() as u64), entry, 0).is_err() {
        crate::maps::exec_failure(EXEC_ENTRY_SAVE_FAILED);
    }
    Ok(0)
}

#[inline(always)]
unsafe fn read_filename(filename_ptr: *const u8) -> (u16, CaptureStatus) {
    let buf = match SCRATCH_BUF.get_ptr_mut(0) {
        Some(b) => &mut (*b).buf, None => return (0, CaptureStatus::ReadError),
    };
    read_user_str(filename_ptr, buf)
}

#[inline(always)]
// Only a witnessed argv NULL terminator certifies completion; hitting a bound never does.
unsafe fn read_argv(argv_ptr: *const *const u8) -> (u16, CaptureStatus) {
    use CaptureStatus::{Complete, ReadError, Truncated};
    if argv_ptr.is_null() { return (0, Complete); }
    let buf = match SCRATCH_BUF.get_ptr_mut(1) {
        Some(b) => &mut (*b).buf, None => return (0, ReadError),
    };
    let tmp = match SCRATCH_BUF.get_ptr_mut(3) {
        Some(b) => &mut (*b).buf, None => return (0, ReadError),
    };
    const MASK: usize = MAX_ARGV_SIZE - 1;
    const MAX_SINGLE_ARG: usize = 256;
    const OFFSET_LIMIT: usize = MAX_ARGV_SIZE - MAX_SINGLE_ARG - 1;
    const MAX_ARGS: usize = 20;
    let mut offset = 0usize;
    for i in 0..MAX_ARGS {
        let arg = match bpf_probe_read_user(argv_ptr.add(i)) {
            Ok(p) => p, Err(_) => return (offset as u16, ReadError),
        };
        if arg.is_null() { return (offset as u16, Complete); }
        let safe_offset = offset & MASK;
        if safe_offset > OFFSET_LIMIT { return (offset as u16, Truncated); }
        let arg_len = match bpf_probe_read_user_str_bytes(arg, tmp) {
            Ok(s) => s.len(), Err(_) => return (offset as u16, ReadError),
        };
        if !copy_checked(buf.as_mut_ptr().add(safe_offset), tmp.as_ptr(), MAX_SINGLE_ARG as u32) {
            return (offset as u16, ReadError);
        }
        if arg_len > MAX_SINGLE_ARG - 1 {
            buf[(safe_offset + MAX_SINGLE_ARG - 1) & MASK] = 0;
            return ((safe_offset + MAX_SINGLE_ARG) as u16, Truncated);
        }
        let len = arg_len & (MAX_SINGLE_ARG - 1);
        let separator = (safe_offset + len) & MASK;
        buf[separator] = 0;
        offset = separator + 1;
    }
    match bpf_probe_read_user(argv_ptr.add(MAX_ARGS)) {
        Ok(p) if p.is_null() => (offset as u16, Complete),
        Ok(_) => (offset as u16, Truncated),
        Err(_) => (offset as u16, ReadError),
    }
}
