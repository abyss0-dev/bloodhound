//! Binary extension for filesystem-bearing records. The high bit of the
//! existing HeaderCapture.version marks this trailer; the low bits retain the
//! original capture version. Legacy records have no trailer and remain valid.
use crate::{fs_context::Anchor, EventKind};

pub const MARKER: u8 = 0x80;
pub const MAGIC: u32 = 0x46534331;
pub const VERSION: u8 = 1;
pub const SOURCE_NONE: u8 = 0;
pub const SOURCE_BUFFER: u8 = 1;

/// Slots: root at entry, base1 (cwd for exec), base2 (exit cwd for chdir,
/// target for stat), exit root. Unused slots are not serialized to JSON.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Record {
    pub anchors: [Anchor; 4],
    pub args: [u64; 6],
    pub entry_ns: u64,
    pub exit_ns: u64,
    pub magic: u32,
    pub result_mask: u32,
    pub kind: u8,
    pub version: u8,
    pub target_source: u8,
    pub result_mask_valid: u8,
    pub padding: [u8; 4],
}

pub const SIZE: usize = core::mem::size_of::<Record>();

#[inline(always)]
pub fn is_stat(kind: u8) -> bool {
    (EventKind::Statx as u8..=EventKind::Readlinkat as u8).contains(&kind)
}

#[inline(always)]
pub fn covered(kind: u8) -> bool {
    matches!(
        EventKind::from_u8(kind),
        Some(
            EventKind::Execve
                | EventKind::Execveat
                | EventKind::Openat
                | EventKind::Chdir
                | EventKind::Fchdir
                | EventKind::Unlink
                | EventKind::Unlinkat
                | EventKind::Rename
                | EventKind::Renameat2
                | EventKind::Mkdir
                | EventKind::Mkdirat
                | EventKind::Rmdir
                | EventKind::Symlink
                | EventKind::Symlinkat
                | EventKind::Link
                | EventKind::Linkat
                | EventKind::Chmod
                | EventKind::Fchmodat
                | EventKind::Chown
                | EventKind::Chroot
                | EventKind::Fchownat
                | EventKind::Truncate
                | EventKind::Mount
                | EventKind::Umount2
        )
    ) || is_stat(kind)
}

/// Number of actual arguments in the native tracepoint context, not always 6.
#[inline(always)]
pub fn argc(kind: u8) -> usize {
    use EventKind::*;
    match EventKind::from_u8(kind) {
        Some(Execve | Openat) => {
            if kind == Openat as u8 {
                4
            } else {
                3
            }
        }
        Some(Execveat | Renameat2 | Linkat | Mount | Statx | Fchownat) => 5,
        Some(Newfstatat | Faccessat2 | Readlinkat) => 4,
        Some(Unlinkat | Mkdirat | Symlinkat | Chown | Fchmodat | Faccessat | Readlink) => 3,
        Some(Rename | Symlink | Link | Mkdir | Chmod | Truncate | Umount2 | Access) => 2,
        Some(Chdir | Fchdir | Unlink | Rmdir | Chroot) => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_covered_kind_matches_native_x86_64_syscall_arity() {
        use EventKind::*;
        // Independent table of Linux SYSCALL_DEFINEn signatures. In particular,
        // fchownat's resolution flags are the fifth argument, after uid and gid.
        let signatures = [
            (Execve, 3), (Execveat, 5), (Openat, 4), (Chdir, 1), (Fchdir, 1),
            (Unlink, 1), (Unlinkat, 3), (Rename, 2), (Renameat2, 5), (Mkdir, 2),
            (Mkdirat, 3), (Rmdir, 1), (Symlink, 2), (Symlinkat, 3), (Link, 2),
            (Linkat, 5), (Chmod, 2), (Fchmodat, 3), (Chown, 3), (Chroot, 1),
            (Fchownat, 5), (Truncate, 2), (Mount, 5), (Umount2, 2), (Statx, 5),
            (Newfstatat, 4), (Access, 2), (Faccessat, 3), (Faccessat2, 4),
            (Readlink, 3), (Readlinkat, 4),
        ];
        for (kind, expected) in signatures {
            assert!(covered(kind as u8), "{kind:?}");
            assert_eq!(argc(kind as u8), expected, "{kind:?}");
        }
        for kind in 0..=u8::MAX {
            assert_eq!(covered(kind), signatures.iter().any(|(k, _)| *k as u8 == kind),
                "arity table must cover exactly the selected kinds: {kind}");
        }
    }

    #[test]
    fn trailer_has_no_implicit_padding_and_covers_native_stat_family() {
        assert_eq!(SIZE, 208);
        // Offline cost accounting for the native x86_64 capture classes.
        assert_eq!(crate::EventHeader::SIZE, 96);
        assert_eq!(crate::RawSyscallPayload::SIZE, 64);
        assert_eq!(crate::PathPayload::SIZE, 8);
        assert_eq!(crate::TwoPathPayload::SIZE, 8);
        assert_eq!(crate::ExecvePayload::SIZE, 8);
        assert_eq!(crate::OpenatPayload::SIZE, 40);
        for kind in [
            EventKind::Statx,
            EventKind::Newfstatat,
            EventKind::Access,
            EventKind::Faccessat,
            EventKind::Faccessat2,
            EventKind::Readlink,
            EventKind::Readlinkat,
        ] {
            assert!(covered(kind as u8));
            assert!((1..=6).contains(&argc(kind as u8)));
        }
        assert!(!covered(EventKind::RawSyscall as u8));
    }
}
