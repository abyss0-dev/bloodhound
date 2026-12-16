//! Internal acquisition model. These types are not BehaviorEvent wire layouts.
//! An anchor is a bounded observation, not a pinned resolved-object reference.

pub const COMPLETE: u8 = 1;
pub const PARTIAL: u8 = 2;
pub const UNAVAILABLE: u8 = 3;
pub const UNSUPPORTED: u8 = 4;
pub const CHANGED: u8 = 5;
pub const UNKNOWN: u8 = 6;
pub const LEGACY: u32 = 1;
pub const UNIQUE: u32 = 2;
const DEV: u8 = 1;
const INO: u8 = 2;
const MOUNT: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Anchor {
    pub dev: u32,
    pub dev_minor: u32,
    pub ino: u64,
    pub mount: u64,
    pub valid: u8,
    pub status: u8,
    pub missing_unsupported: u8,
    pub padding: [u8; 5],
}

impl Anchor {
    pub fn absent(status: u8) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    pub fn finish(mut self) -> Self {
        self.status = match self.valid {
            7 => COMPLETE,
            0 => UNAVAILABLE,
            _ => PARTIAL,
        };
        self
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Offsets {
    /// Indexed by `FS_FIELDS`; fd entries use the existing FD_CHAIN_FIELDS
    /// followed by FD_IDENTITY_FIELDS. No compile-time kernel offsets.
    pub fs: [u32; crate::FS_FIELDS.len()],
    pub fd: [u32; 8],
    pub unique_mount_id: u32,
    pub mount_id_kind: u32,
    pub supported: u32,
}

impl Offsets {
    fn enabled(&self) -> bool {
        self.supported != 0 && matches!(self.mount_id_kind, LEGACY | UNIQUE)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub cwd: Anchor,
    pub root: Anchor,
    pub dirfd: Anchor,
}

/// Only bounded kernel-memory reads are allowed. No lookup, userspace procfs
/// enrichment, or pathname reconstruction is part of this mechanism.
pub trait Memory {
    fn u32(&self, address: u64) -> Result<u32, ReadFailure>;
    fn u64(&self, address: u64) -> Result<u64, ReadFailure>;
}

#[derive(Clone, Copy, Debug)]
pub struct ReadFailure;

#[inline(always)]
fn pointer(memory: &impl Memory, address: u64) -> Result<u64, ReadFailure> {
    match memory.u64(address)? {
        0 => Err(ReadFailure),
        value => Ok(value),
    }
}

#[inline(always)]
fn path(memory: &impl Memory, offsets: &Offsets, address: u64) -> Anchor {
    let mut out = Anchor::default();
    if let Ok(dentry) = pointer(memory, address + offsets.fs[7] as u64) {
        if let Ok(inode) = pointer(memory, dentry + offsets.fs[8] as u64) {
            if let Ok(ino) = memory.u64(inode + offsets.fs[9] as u64) {
                out.ino = ino;
                out.valid |= INO;
            }
            if let Ok(sb) = pointer(memory, inode + offsets.fs[10] as u64) {
                if let Ok(dev) = memory.u32(sb + offsets.fs[11] as u64) {
                    out.dev = dev >> 20;
                    out.dev_minor = dev & ((1 << 20) - 1);
                    out.valid |= DEV;
                }
            }
        }
    }
    if let Ok(vfsmount) = pointer(memory, address + offsets.fs[6] as u64) {
        if let Some(mount) = vfsmount.checked_sub(offsets.fs[12] as u64) {
            let value = if offsets.mount_id_kind == UNIQUE {
                memory.u64(mount + offsets.unique_mount_id as u64)
            } else {
                memory.u32(mount + offsets.fs[13] as u64).map(u64::from)
            };
            if let Ok(value) = value {
                out.mount = value;
                out.valid |= MOUNT;
            }
        }
    }
    out.finish()
}

/// Read cwd and root under a single fs sequence check. A failed consistency
/// check discards both identities, rather than publishing mixed partial data.
#[inline(always)]
pub fn cwd_root(memory: &impl Memory, offsets: &Offsets, task: u64) -> (Anchor, Anchor) {
    if !offsets.enabled() {
        return (Anchor::absent(UNSUPPORTED), Anchor::absent(UNSUPPORTED));
    }
    let Ok(fs) = pointer(memory, task + offsets.fs[0] as u64) else {
        return (Anchor::absent(UNAVAILABLE), Anchor::absent(UNAVAILABLE));
    };
    let seq = fs + offsets.fs[1] as u64 + offsets.fs[2] as u64 + offsets.fs[3] as u64;
    let before = memory.u32(seq);
    let cwd = path(memory, offsets, fs + offsets.fs[4] as u64);
    let root = path(memory, offsets, fs + offsets.fs[5] as u64);
    match (before, memory.u32(seq)) {
        (Ok(before), Ok(after)) if before & 1 != 0 || before != after => {
            (Anchor::absent(CHANGED), Anchor::absent(CHANGED))
        }
        (Ok(_), Ok(_)) => (cwd, root),
        _ => (Anchor::absent(UNAVAILABLE), Anchor::absent(UNAVAILABLE)),
    }
}

#[inline(always)]
fn file_slot(
    memory: &impl Memory,
    offsets: &Offsets,
    task: u64,
    fd: u32,
) -> Result<u64, ReadFailure> {
    let files = pointer(memory, task + offsets.fd[0] as u64)?;
    let table = pointer(memory, files + offsets.fd[1] as u64)?;
    if fd >= memory.u32(table + offsets.fd[2] as u64)? {
        return Err(ReadFailure);
    }
    let array = pointer(memory, table + offsets.fd[3] as u64)?;
    Ok(array + u64::from(fd) * 8)
}

/// Observe the fd's path and recheck its table slot. This detects a changed
/// endpoint but does not pin the file, exclude ABA, or prove later resolution.
#[inline(always)]
pub fn dirfd(memory: &impl Memory, offsets: &Offsets, task: u64, fd: i32) -> Anchor {
    if !offsets.enabled() {
        return Anchor::absent(UNSUPPORTED);
    }
    if fd < 0 {
        return Anchor::absent(UNAVAILABLE);
    }
    let Ok(slot) = file_slot(memory, offsets, task, fd as u32) else {
        return Anchor::absent(UNAVAILABLE);
    };
    let Ok(file) = pointer(memory, slot) else {
        return Anchor::absent(UNAVAILABLE);
    };
    let out = path(memory, offsets, file + offsets.fs[14] as u64);
    match file_slot(memory, offsets, task, fd as u32).and_then(|slot| pointer(memory, slot)) {
        Ok(after) if after != file => Anchor::absent(CHANGED),
        Ok(_) => out,
        Err(_) => Anchor::absent(UNAVAILABLE),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::cell::Cell;
    use std::collections::BTreeMap;

    struct Fixture {
        bytes: BTreeMap<u64, u64>,
        fail: Option<u64>,
        change: Option<u64>,
        seen: Cell<u32>,
        reads: Cell<u32>,
    }

    impl Memory for Fixture {
        fn u32(&self, address: u64) -> Result<u32, ReadFailure> {
            self.u64(address).map(|value| value as u32)
        }
        fn u64(&self, address: u64) -> Result<u64, ReadFailure> {
            self.reads.set(self.reads.get() + 1);
            if self.fail == Some(address) {
                return Err(ReadFailure);
            }
            let value = *self.bytes.get(&address).ok_or(ReadFailure)?;
            if self.change == Some(address) {
                let seen = self.seen.get();
                self.seen.set(seen + 1);
                return Ok(value + u64::from(seen != 0) * 2);
            }
            Ok(value)
        }
    }

    fn fixture() -> (Fixture, Offsets) {
        let offsets = Offsets {
            fs: [0, 8, 0, 0, 40, 24, 0, 8, 48, 80, 56, 16, 32, 300, 152],
            fd: [8, 0, 8, 16, 0, 0, 0, 0],
            unique_mount_id: 304,
            mount_id_kind: UNIQUE,
            supported: 1,
        };
        let bytes = [
            (1000, 2000),
            (2008, 2),
            (2040, 6032),
            (2048, 3000),
            (2024, 6032),
            (2032, 3000),
            (3048, 4000),
            (4080, 123),
            (4056, 5000),
            (5016, 2049),
            (6300, 30),
            (6304, 4294967327),
            (1008, 7000),
            (7000, 8000),
            (8008, 16),
            (8016, 9000),
            (9024, 10000),
            (10152, 6032),
            (10160, 3000),
        ]
        .into_iter()
        .collect();
        (
            Fixture {
                bytes,
                fail: None,
                change: None,
                seen: Cell::new(0),
                reads: Cell::new(0),
            },
            offsets,
        )
    }

    #[test]
    fn complete_anchors_keep_mount_domains_separate() {
        let (memory, mut offsets) = fixture();
        let (cwd, root) = cwd_root(&memory, &offsets, 1000);
        assert_eq!(cwd, root);
        assert_eq!(cwd.status, COMPLETE);
        assert_eq!(cwd.mount, 4294967327);
        assert_eq!(cwd.ino, 123);
        assert_eq!(dirfd(&memory, &offsets, 1000, 3), cwd);
        offsets.mount_id_kind = LEGACY;
        assert_eq!(cwd_root(&memory, &offsets, 1000).0.mount, 30);
    }

    #[test]
    fn failed_reads_never_invent_complete_identity() {
        let (mut memory, offsets) = fixture();
        for address in [1000, 2008, 2040, 2048, 3048, 4080, 4056, 5016, 6304] {
            memory.fail = Some(address);
            let (cwd, _) = cwd_root(&memory, &offsets, 1000);
            assert_ne!(cwd.status, COMPLETE, "failed address {address}");
            assert_eq!(cwd.padding, [0; 5]);
        }
        memory.fail = Some(5016);
        let (cwd, _) = cwd_root(&memory, &offsets, 1000);
        assert_eq!(cwd.status, PARTIAL);
        assert_eq!(cwd.valid, INO | MOUNT);
        assert_eq!(cwd.dev, 0);
    }

    #[test]
    fn changed_or_odd_sequence_discards_both_anchors() {
        let (mut memory, offsets) = fixture();
        memory.change = Some(2008);
        assert_eq!(
            cwd_root(&memory, &offsets, 1000),
            (Anchor::absent(CHANGED), Anchor::absent(CHANGED))
        );
        memory.change = None;
        memory.bytes.insert(2008, 3);
        assert_eq!(cwd_root(&memory, &offsets, 1000).0, Anchor::absent(CHANGED));
    }

    #[test]
    fn descriptor_failures_and_replacement_are_explicit() {
        let (mut memory, offsets) = fixture();
        for fd in [-1, 16, i32::MAX] {
            assert_eq!(
                dirfd(&memory, &offsets, 1000, fd),
                Anchor::absent(UNAVAILABLE)
            );
        }
        for address in [1008, 7000, 8008, 8016, 9024] {
            memory.fail = Some(address);
            assert_eq!(
                dirfd(&memory, &offsets, 1000, 3),
                Anchor::absent(UNAVAILABLE)
            );
        }
        memory.fail = None;
        memory.change = Some(9024);
        assert_eq!(dirfd(&memory, &offsets, 1000, 3), Anchor::absent(CHANGED));
    }

    #[test]
    fn unsupported_configuration_performs_no_memory_reads() {
        let (mut memory, mut offsets) = fixture();
        memory.bytes.clear();
        for kind in [0, 42] {
            offsets.mount_id_kind = kind;
            assert_eq!(
                cwd_root(&memory, &offsets, 1000).0,
                Anchor::absent(UNSUPPORTED)
            );
            assert_eq!(
                dirfd(&memory, &offsets, 1000, 3),
                Anchor::absent(UNSUPPORTED)
            );
        }
        offsets.mount_id_kind = UNIQUE;
        offsets.supported = 0;
        assert_eq!(
            cwd_root(&memory, &offsets, 1000).1,
            Anchor::absent(UNSUPPORTED)
        );
    }

    #[test]
    fn complete_capture_has_a_fixed_read_budget() {
        let (memory, offsets) = fixture();
        cwd_root(&memory, &offsets, 1000);
        assert_eq!(memory.reads.get(), 17);
        memory.reads.set(0);
        dirfd(&memory, &offsets, 1000, 3);
        assert_eq!(memory.reads.get(), 17);
    }

    #[test]
    fn internal_map_values_have_no_implicit_padding() {
        assert_eq!(core::mem::size_of::<Anchor>(), 32);
        assert_eq!(core::mem::size_of::<Snapshot>(), 96);
        assert_eq!(core::mem::size_of::<Offsets>(), 104);
    }
}
