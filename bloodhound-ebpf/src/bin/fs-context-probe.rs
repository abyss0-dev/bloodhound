//! Guest-only feasibility fixture. Never loaded by the production daemon.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_task, bpf_ktime_get_ns, bpf_probe_read_kernel,
    },
    macros::{map, tracepoint},
    maps::Array,
    programs::TracePointContext,
};
use bloodhound_common::fs_context::{self, Memory, Offsets, ReadFailure, Snapshot};

#[no_mangle]
pub static mut FS_OFFSETS: Offsets = Offsets {
    fs: [0; 15],
    fd: [0; 8],
    unique_mount_id: 0,
    mount_id_kind: 0,
    supported: 0,
};
#[no_mangle]
pub static mut TARGET_TID: u32 = 0;
#[no_mangle]
pub static mut TARGET_FD: i32 = -1;
#[no_mangle]
pub static mut TARGET_AUID: u32 = u32::MAX;
#[no_mangle]
pub static mut OFF_LOGINUID: u32 = 0;
#[no_mangle]
pub static mut FAULT_READS: u32 = 0;

#[map]
static SNAPSHOT: Array<Snapshot> = Array::with_max_entries(1, 0);
#[map]
static TIMING: Array<u64> = Array::with_max_entries(2, 0);

struct Kernel {
    address_mask: u64,
}
impl Memory for Kernel {
    #[inline(always)]
    fn u32(&self, address: u64) -> Result<u32, ReadFailure> {
        unsafe {
            bpf_probe_read_kernel((address & self.address_mask) as *const u32)
                .map_err(|_| ReadFailure)
        }
    }
    #[inline(always)]
    fn u64(&self, address: u64) -> Result<u64, ReadFailure> {
        unsafe {
            bpf_probe_read_kernel((address & self.address_mask) as *const u64)
                .map_err(|_| ReadFailure)
        }
    }
}

#[tracepoint]
pub fn fs_context_probe(ctx: TracePointContext) -> u32 {
    unsafe { capture(ctx) }
}

#[inline(always)]
unsafe fn capture(ctx: TracePointContext) -> u32 {
    // Observe only this fixture's explicitly configured thread and syscall.
    if bpf_get_current_pid_tgid() as u32 != core::ptr::read_volatile(&raw const TARGET_TID)
        || ctx.read_at::<i64>(8).unwrap_or(-1) != 39
    {
        return 0;
    }
    let task = bpf_get_current_task();
    let loginuid = core::ptr::read_volatile(&raw const OFF_LOGINUID);
    if (Kernel {
        address_mask: u64::MAX,
    })
    .u32(task + loginuid as u64)
    .ok()
        != Some(core::ptr::read_volatile(&raw const TARGET_AUID))
    {
        return 0;
    }
    let start = bpf_ktime_get_ns();
    let offsets = core::ptr::read_volatile(&raw const FS_OFFSETS);
    // FAULT_READS is 0 or 1. A null-address helper fault is injected only
    // after the principal filter; it must become an acquisition failure.
    let memory = Kernel {
        address_mask: u64::from(core::ptr::read_volatile(&raw const FAULT_READS)).wrapping_sub(1),
    };
    let (cwd, root) = fs_context::cwd_root(&memory, &offsets, task);
    let dirfd = fs_context::dirfd(
        &memory,
        &offsets,
        task,
        core::ptr::read_volatile(&raw const TARGET_FD),
    );
    if let Some(out) = SNAPSHOT.get_ptr_mut(0) {
        *out = Snapshot { cwd, root, dirfd };
    }
    if let Some(elapsed) = TIMING.get_ptr_mut(0) {
        *elapsed = bpf_ktime_get_ns() - start;
    }
    if let Some(count) = TIMING.get_ptr_mut(1) {
        *count += 1;
    }
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
