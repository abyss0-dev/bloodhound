//! Explicit disposable-QEMU-guest probe. Not a production collector or wire.
#[path = "../src/btf_offsets.rs"]
mod btf_offsets;

use anyhow::{bail, Context, Result};
use aya::{maps::Array, programs::TracePoint, EbpfLoader, VerifierLogLevel};
use bloodhound_common::fs_context::{
    Anchor, Offsets, Snapshot, COMPLETE, LEGACY, UNAVAILABLE, UNIQUE, UNSUPPORTED,
};
use std::{fs::File, os::fd::AsRawFd, os::unix::fs::MetadataExt};

// The common crate intentionally has no userspace Aya dependency. These local
// wrappers are POD because every byte of the explicitly padded layouts is set.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct MapOffsets(Offsets);
unsafe impl aya::Pod for MapOffsets {}
#[repr(transparent)]
#[derive(Clone, Copy)]
struct MapSnapshot(Snapshot);
unsafe impl aya::Pod for MapSnapshot {}

fn oracle(file: &File, anchor: Anchor, kind: u32) -> Result<()> {
    let metadata = file.metadata()?;
    assert_eq!(anchor.status, COMPLETE, "{anchor:?}");
    assert_eq!(anchor.valid, 7);
    assert_eq!(anchor.ino, metadata.ino());
    assert_eq!(anchor.dev, libc::major(metadata.dev()));
    assert_eq!(anchor.dev_minor, libc::minor(metadata.dev()));
    // Linux UAPI struct statx is 256 bytes; libc does not expose it on musl.
    // On this x86_64-only fixture stx_mask is at 0, stx_ino at 32, and
    // stx_mnt_id at 144. The independent C oracle uses the system UAPI struct.
    let mut sx = [0u64; 32];
    let mask = if kind == UNIQUE { 0x4000u32 } else { 0x1000u32 };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            0x100u32 | mask,
            sx.as_mut_ptr(),
        )
    };
    anyhow::ensure!(rc == 0, "statx oracle: {}", std::io::Error::last_os_error());
    anyhow::ensure!(
        sx[0] as u32 & mask != 0,
        "statx did not return requested mount-ID domain"
    );
    assert_eq!(anchor.ino, sx[4]);
    assert_eq!(anchor.mount, sx[18]);
    Ok(())
}

fn main() -> Result<()> {
    let vendor = std::fs::read_to_string("/sys/devices/virtual/dmi/id/sys_vendor")?;
    if std::env::var("BLOODHOUND_DISPOSABLE_GUEST").as_deref() != Ok("1")
        || !matches!(vendor.trim(), "QEMU" | "Bochs")
    {
        bail!("only run in an explicitly marked disposable QEMU guest");
    }
    let args: Vec<_> = std::env::args().collect();
    let legacy = args.iter().any(|arg| arg == "--legacy");
    let unsupported = args.iter().any(|arg| arg == "--unsupported");
    let bad_fd = args.iter().any(|arg| arg == "--bad-fd");
    let race = args.iter().any(|arg| arg == "--race");
    let read_error = args.iter().any(|arg| arg == "--read-error");
    let fault_reads = u32::from(read_error);
    let actual = btf_offsets::resolve()?;
    let fs = actual
        .filesystem
        .context("guest filesystem BTF prerequisites")?;
    let kind = if legacy || fs.unique_mount_id.is_none() {
        LEGACY
    } else {
        UNIQUE
    };
    let offsets = Offsets {
        fs: fs.offsets,
        fd: actual.fd_ident.context("guest dirfd BTF prerequisites")?,
        unique_mount_id: fs.unique_mount_id.unwrap_or(0),
        mount_id_kind: kind,
        supported: u32::from(!unsupported),
    };
    // Mutation fixtures exist only in this disposable guest. Both directories
    // remain linked throughout the race; this does not test reclaimed-object ABA.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut worker = None;
    let mut race_inodes = [0; 2];
    if race {
        for (i, name) in ["/tmp/bh-fs-probe-a", "/tmp/bh-fs-probe-b"]
            .iter()
            .enumerate()
        {
            std::fs::create_dir_all(name)?;
            race_inodes[i] = std::fs::metadata(name)?.ino();
        }
        std::env::set_current_dir("/tmp/bh-fs-probe-a")?;
    }
    let cwd = File::open(".")?;
    let root = File::open("/")?;
    let directory = File::open("/etc")?;
    let fd = if bad_fd { -1 } else { directory.as_raw_fd() };
    let tid = unsafe { libc::syscall(libc::SYS_gettid) as u32 };
    let auid: u32 = std::fs::read_to_string("/proc/self/loginuid")?
        .trim()
        .parse()?;
    let bytes = aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/bloodhound-ebpf/bpfel-unknown-none/release/fs-context-probe"
    ));
    let mut bpf = EbpfLoader::new()
        .verifier_log_level(VerifierLogLevel::DEBUG | VerifierLogLevel::STATS)
        .set_global("FS_OFFSETS", &MapOffsets(offsets), true)
        .set_global("TARGET_TID", &tid, true)
        .set_global("TARGET_FD", &fd, true)
        .set_global("TARGET_AUID", &auid, true)
        .set_global("OFF_LOGINUID", &actual.loginuid, true)
        .set_global("FAULT_READS", &fault_reads, true)
        .load(bytes)?;
    let program: &mut TracePoint = bpf
        .program_mut("fs_context_probe")
        .context("probe program")?
        .try_into()?;
    program.load()?;
    let info = program.info()?;
    println!(
        "verified_instructions={:?} translated_bytes={:?}",
        info.verified_instruction_count(),
        info.size_translated()
    );
    program.attach("syscalls", "sys_enter_getpid")?;
    let timing = Array::<_, u64>::try_from(bpf.take_map("TIMING").context("timing map")?)?;
    let snapshots =
        Array::<_, MapSnapshot>::try_from(bpf.take_map("SNAPSHOT").context("snapshot map")?)?;
    let mut elapsed = Vec::new();
    let mut changed = 0;
    if race {
        let stop = stop.clone();
        worker = Some(std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                std::env::set_current_dir("/tmp/bh-fs-probe-b").unwrap();
                std::env::set_current_dir("/tmp/bh-fs-probe-a").unwrap();
            }
        }));
    }
    for _ in 0..1000 {
        unsafe {
            libc::syscall(libc::SYS_getpid);
        }
        let sample = snapshots.get(&0, 0)?.0;
        if unsupported {
            assert_eq!(sample.cwd.status, UNSUPPORTED);
            assert_eq!(sample.root.status, UNSUPPORTED);
            assert_eq!(sample.dirfd.status, UNSUPPORTED);
        } else if read_error {
            for anchor in [sample.cwd, sample.root, sample.dirfd] {
                assert_eq!(anchor.status, UNAVAILABLE);
                assert_eq!(anchor.valid, 0);
                assert_eq!((anchor.dev, anchor.ino, anchor.mount), (0, 0, 0));
            }
        } else {
            if race && sample.cwd.status == bloodhound_common::fs_context::CHANGED {
                assert_eq!(sample.root.status, bloodhound_common::fs_context::CHANGED);
                assert_eq!(sample.cwd.valid, 0);
                assert_eq!(sample.root.valid, 0);
                changed += 1;
            } else {
                if race {
                    assert_eq!(sample.cwd.status, COMPLETE);
                    assert!(race_inodes.contains(&sample.cwd.ino));
                    assert_eq!(sample.cwd.dev, sample.root.dev);
                    assert_eq!(sample.cwd.mount, sample.root.mount);
                } else {
                    oracle(&cwd, sample.cwd, kind)?;
                }
                oracle(&root, sample.root, kind)?;
            }
            if bad_fd {
                assert_eq!(sample.dirfd.status, UNAVAILABLE);
                assert_eq!(sample.dirfd.valid, 0);
            } else {
                oracle(&directory, sample.dirfd, kind)?;
            }
        }
        elapsed.push(timing.get(&0, 0)?);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(worker) = worker {
        worker.join().unwrap();
    }
    println!("changed_samples={changed}");
    assert_eq!(
        timing.get(&1, 0)?,
        1000,
        "no missing or unexpected fixture invocations"
    );
    elapsed.sort_unstable();
    println!(
        "mount_id_kind={kind} samples={} duration_ns_min={} median={} p99={} max={}",
        elapsed.len(),
        elapsed[0],
        elapsed[500],
        elapsed[990],
        elapsed[999]
    );
    println!("snapshot={:?}", snapshots.get(&0, 0)?.0);
    Ok(())
}
