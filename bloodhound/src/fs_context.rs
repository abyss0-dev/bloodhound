//! Canonical filesystem-context normalization and startup prerequisites.
use anyhow::{bail, Context, Result};
use bloodhound_common::{
    fs_context::{self as fs, Anchor, Offsets},
    fs_wire::{self as wire, Record},
    EventHeader, EventKind as E,
};
use serde_json::{json, Value};
use std::{fs::File, os::fd::AsRawFd};

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct KernelOffsets(pub Offsets);
// Offsets is explicitly padded and contains integers only (common layout test).
unsafe impl aya::Pod for KernelOffsets {}

/// Verify the statx domain against this kernel, not just a BTF field name.
fn domain_supported(mask: u32) -> bool {
    let Ok(root) = File::open("/") else {
        return false;
    };
    let mut output = [0u64; 32];
    let result = unsafe {
        libc::syscall(
            libc::SYS_statx,
            root.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            mask,
            output.as_mut_ptr(),
        )
    };
    result == 0 && output[0] as u32 & mask != 0
}

pub fn kernel_offsets(actual: &crate::btf_offsets::TaskStructOffsets) -> KernelOffsets {
    let mut out = Offsets::default();
    if let (Some(paths), Some(fd)) = (actual.filesystem, actual.fd_ident) {
        let unique = paths.unique_mount_id.is_some() && domain_supported(0x4000);
        let kind = if unique {
            fs::UNIQUE
        } else if domain_supported(0x1000) {
            fs::LEGACY
        } else {
            0
        };
        out = Offsets {
            fs: paths.offsets,
            fd,
            unique_mount_id: paths.unique_mount_id.unwrap_or(0),
            mount_id_kind: kind,
            supported: u32::from(kind != 0),
        };
    }
    KernelOffsets(out)
}

pub fn domain_name(offsets: &KernelOffsets) -> Option<&'static str> {
    if offsets.0.supported == 0 {
        return None;
    }
    match offsets.0.mount_id_kind {
        fs::UNIQUE => Some("unique"),
        fs::LEGACY => Some("legacy"),
        _ => None,
    }
}

pub fn split<'a>(
    header: &mut EventHeader,
    payload: &'a [u8],
) -> Result<(&'a [u8], Option<Record>)> {
    if header.capture.version & wire::MARKER == 0 {
        return Ok((payload, None));
    }
    if !wire::covered(header.kind) {
        bail!("filesystem trailer on an unrelated collector");
    }
    let length = payload
        .len()
        .checked_sub(wire::SIZE)
        .context("filesystem trailer truncated")?;
    let record = unsafe { core::ptr::read_unaligned(payload[length..].as_ptr().cast::<Record>()) };
    if record.magic != wire::MAGIC
        || record.version != wire::VERSION
        || record.kind != header.kind
        || record.entry_ns != header.timestamp_ns
        || record.exit_ns < record.entry_ns
    {
        bail!("invalid filesystem trailer identity/version/time");
    }
    header.capture.version &= !wire::MARKER;
    Ok((&payload[..length], Some(record)))
}

pub fn anchor(value: Anchor) -> Value {
    let token = match value.status {
        fs::COMPLETE if value.valid == 7 => "complete",
        fs::PARTIAL if (1..7).contains(&value.valid) => "partial",
        fs::UNAVAILABLE if value.valid == 0 => "unavailable",
        fs::UNSUPPORTED if value.valid == 0 => "unsupported",
        fs::CHANGED if value.valid == 0 => "changed",
        _ => return json!({"status":"unknown"}),
    };
    if value.valid & !7 != 0 || value.missing_unsupported & value.valid != 0 {
        return json!({"status":"unknown"});
    }
    let mut result = json!({"status":token});
    let object = result.as_object_mut().unwrap();
    let mut missing = serde_json::Map::new();
    for (name, bit, number) in [
        ("dev_major", 1, value.dev as u64),
        ("dev_minor", 1, value.dev_minor as u64),
        ("ino", 2, value.ino),
        ("mnt_id", 4, value.mount),
    ] {
        if value.valid & bit != 0 {
            object.insert(name.into(), json!(number));
        } else if token == "partial" {
            missing.insert(
                name.into(),
                json!(if value.missing_unsupported & bit != 0 {
                    "unsupported"
                } else {
                    "unavailable"
                }),
            );
        }
    }
    if token == "partial" {
        object.insert("missing_components".into(), Value::Object(missing));
    }
    result
}

fn at_flags(raw: u64) -> Value {
    let flags: Vec<_> = [
        (0x100, "AT_SYMLINK_NOFOLLOW"),
        (0x200, "AT_REMOVEDIR_OR_EACCESS"),
        (0x400, "AT_SYMLINK_FOLLOW"),
        (0x800, "AT_NO_AUTOMOUNT"),
        (0x1000, "AT_EMPTY_PATH"),
        (0x2000, "AT_STATX_FORCE_SYNC"),
        (0x4000, "AT_STATX_DONT_SYNC"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (raw & bit != 0).then_some(name))
    .collect();
    json!(flags)
}

pub fn attach(args: &mut Option<Value>, record: &Record) {
    let args = args.get_or_insert_with(|| json!({}));
    let Some(out) = args.as_object_mut() else {
        return;
    };
    let kind = E::from_u8(record.kind);
    let a = record.args;
    match kind {
        Some(E::Execve | E::Execveat) => {
            let mut entry =
                json!({"root":anchor(record.anchors[0]), "cwd":anchor(record.anchors[1])});
            if kind == Some(E::Execveat) {
                entry["base"] = anchor(record.anchors[2]);
                out.insert("dirfd".into(), json!(a[0] as i32));
                out.insert("flags_raw".into(), json!(a[4]));
                out.insert("flags".into(), at_flags(a[4]));
            }
            out.insert("fs_at_entry".into(), entry);
            return;
        }
        Some(E::Fchdir) => {
            // FdPayload keeps its historical u32 layout; the context contract
            // retains the syscall's signed descriptor, including invalid -1.
            out.insert("fd".into(), json!(a[0] as i32));
        }
        Some(
            E::Rename | E::Renameat2 | E::Symlink | E::Symlinkat | E::Link | E::Linkat | E::Mount,
        ) => {
            out.insert("base1".into(), anchor(record.anchors[1]));
            out.insert("base2".into(), anchor(record.anchors[2]));
            out.insert("root_at_entry".into(), anchor(record.anchors[0]));
        }
        _ => {
            out.insert("base".into(), anchor(record.anchors[1]));
            out.insert("root_at_entry".into(), anchor(record.anchors[0]));
        }
    }
    if matches!(kind, Some(E::Chdir | E::Fchdir)) {
        out.insert(
            "fs_at_exit".into(),
            json!({"cwd":anchor(record.anchors[2]), "root":anchor(record.anchors[3])}),
        );
        out.insert("exit_timestamp_ns".into(), json!(record.exit_ns));
    }
    if wire::is_stat(record.kind) {
        out.insert("target".into(), anchor(record.anchors[2]));
        out.insert(
            "target_source".into(),
            json!(match record.target_source {
                wire::SOURCE_NONE => "none",
                wire::SOURCE_BUFFER => "syscall_result_buffer",
                _ => "unknown",
            }),
        );
        out.insert("exit_timestamp_ns".into(), json!(record.exit_ns));
        out.insert("flags".into(), json!([]));
    }
    if matches!(
        kind,
        Some(
            E::Openat
                | E::Unlinkat
                | E::Mkdirat
                | E::Fchmodat
                | E::Fchownat
                | E::Statx
                | E::Newfstatat
                | E::Faccessat
                | E::Faccessat2
                | E::Readlinkat
        )
    ) {
        out.insert("dirfd".into(), json!(a[0] as i32));
    }
    if matches!(kind, Some(E::Renameat2 | E::Linkat)) {
        out.insert("dirfd1".into(), json!(a[0] as i32));
        out.insert("dirfd2".into(), json!(a[2] as i32));
    }
    if kind == Some(E::Symlinkat) {
        out.insert("dirfd".into(), json!(a[1] as i32));
    }
    let flags = match kind {
        Some(E::Statx | E::Unlinkat) => Some(a[2]),
        Some(E::Newfstatat | E::Faccessat2) => Some(a[3]),
        Some(E::Fchownat | E::Linkat | E::Renameat2) => Some(a[4]),
        Some(E::Mount) => Some(a[3]),
        Some(E::Umount2) => Some(a[1]),
        _ => None,
    };
    if let Some(raw) = flags {
        out.insert("flags_raw".into(), json!(raw));
        let mut flags = at_flags(raw);
        // AT_EACCESS and AT_REMOVEDIR have the same numeric bit, but different APIs.
        if let Some(names) = flags.as_array_mut() {
            for name in names {
                if name == "AT_REMOVEDIR_OR_EACCESS" {
                    *name = json!(if kind == Some(E::Faccessat2) {
                        "AT_EACCESS"
                    } else {
                        "AT_REMOVEDIR"
                    });
                }
            }
        }
        // Rename/mount/unmount use unrelated domains. Retain the raw flags
        // rather than mislabelling their bits as AT_* flags.
        if matches!(kind, Some(E::Renameat2 | E::Mount | E::Umount2)) {
            flags = json!([]);
        }
        out.insert("flags".into(), flags);
    }
    match kind {
        Some(E::Access) => {
            out.insert("mode".into(), json!(a[1] as u32));
        }
        Some(E::Faccessat | E::Faccessat2 | E::Mkdirat | E::Fchmodat) => {
            out.insert("mode".into(), json!(a[2] as u32));
        }
        Some(E::Mkdir | E::Chmod) => {
            out.insert("mode".into(), json!(a[1] as u32));
        }
        Some(E::Readlink) => {
            out.insert("requested_size".into(), json!(a[2]));
        }
        Some(E::Readlinkat) => {
            out.insert("requested_size".into(), json!(a[3]));
        }
        Some(E::Statx) => {
            out.insert("request_mask".into(), json!(a[3] as u32));
            if record.result_mask_valid != 0 {
                out.insert("result_mask".into(), json!(record.result_mask));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_names_every_missing_component_and_change_discards_numbers() {
        let value = Anchor {
            dev: 8,
            dev_minor: 1,
            ino: 99,
            valid: 3,
            status: fs::PARTIAL,
            missing_unsupported: 4,
            ..Anchor::default()
        };
        assert_eq!(
            anchor(value),
            json!({"status":"partial", "dev_major":8,"dev_minor":1,"ino":99,
            "missing_components":{"mnt_id":"unsupported"}})
        );
        assert_eq!(
            anchor(Anchor::absent(fs::CHANGED)),
            json!({"status":"changed"})
        );
        assert_eq!(
            anchor(Anchor {
                status: fs::COMPLETE,
                ..value
            }),
            json!({"status":"unknown"})
        );
    }

    #[test]
    fn non_at_access_preserves_mode_but_never_fabricates_a_dirfd() {
        let record = Record {
            kind: E::Access as u8,
            args: [0, 4, 0, 0, 0, 0],
            ..Record::default()
        };
        let mut args = None;
        attach(&mut args, &record);
        let args = args.unwrap();
        assert_eq!(args["mode"], 4);
        assert!(args.get("dirfd").is_none());
        assert_eq!(args["flags"], json!([]));
        assert_eq!(args["target_source"], "none");
    }

    #[test]
    fn fchownat_retains_fifth_argument_resolution_flags() {
        for (flags, names) in [
            (0x100, json!(["AT_SYMLINK_NOFOLLOW"])),
            (0x1000, json!(["AT_EMPTY_PATH"])),
        ] {
            let mut args = None;
            attach(&mut args, &Record {
                kind: E::Fchownat as u8,
                args: [(-100i64) as u64, 0, 1000, u32::MAX as u64, flags, 0],
                ..Record::default()
            });
            let args = args.unwrap();
            assert_eq!(args["flags_raw"], flags);
            assert_eq!(args["flags"], names);
            assert_eq!(args["dirfd"], -100);
        }
    }

    #[test]
    fn native_faccessat_has_no_flags_argument_and_faccessat2_keeps_eaccess() {
        for (kind, expected) in [
            (E::Faccessat, json!([])),
            (E::Faccessat2, json!(["AT_EACCESS"])),
        ] {
            let mut args = None;
            attach(
                &mut args,
                &Record {
                    kind: kind as u8,
                    args: [(-100i64) as u64, 0, 1, 0x200, 0, 0],
                    ..Record::default()
                },
            );
            let args = args.unwrap();
            assert_eq!(args["mode"], 1);
            assert_eq!(args["flags"], expected);
            assert_eq!(args["dirfd"], -100);
        }
    }

    #[test]
    fn binary_extension_roundtrips_without_weakening_legacy_framing() {
        let mut header: EventHeader = unsafe { std::mem::zeroed() };
        header.kind = E::Statx as u8;
        header.capture = bloodhound_common::HeaderCapture {
            version: wire::MARKER | 1,
            primary: 1,
            secondary: 0,
        };
        header.timestamp_ns = 100;
        let record = Record {
            kind: header.kind,
            magic: wire::MAGIC,
            version: wire::VERSION,
            entry_ns: 100,
            exit_ns: 101,
            args: [(-100i64) as u64, 0, 0, 0x100, 0, 0],
            target_source: wire::SOURCE_BUFFER,
            result_mask: 0x100,
            result_mask_valid: 1,
            anchors: [Anchor::absent(fs::UNSUPPORTED); 4],
            ..Record::default()
        };
        let path = bloodhound_common::PathPayload {
            path_len: 1,
            _pad: [0; 2],
            return_code: 0,
        };
        let mut bytes = Vec::new();
        for (ptr, size) in [
            (
                (&header as *const EventHeader).cast::<u8>(),
                EventHeader::SIZE,
            ),
            (
                (&path as *const bloodhound_common::PathPayload).cast::<u8>(),
                bloodhound_common::PathPayload::SIZE,
            ),
        ] {
            bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr, size) });
        }
        bytes.push(b'x');
        let legacy = bytes.len();
        bytes.extend_from_slice(unsafe {
            std::slice::from_raw_parts((&record as *const Record).cast::<u8>(), wire::SIZE)
        });
        let event = crate::deserializer::deserialize(&bytes).unwrap();
        let args = event.args.unwrap();
        assert_eq!(args["filename"], "x");
        assert_eq!(args["path_capture_version"], 1);
        assert_eq!(args["request_mask"], 0x100);
        assert_eq!(args["result_mask"], 0x100);
        assert_eq!(args["target_source"], "syscall_result_buffer");
        assert_eq!(args["exit_timestamp_ns"], 101);
        // A marked truncated trailer or a stale/mismatched timestamp is invalid.
        assert!(crate::deserializer::deserialize(&bytes[..legacy]).is_err());
        bytes[legacy + 184] ^= 0xff; // exit_ns becomes invalid or a nonmatching shape
        bytes[legacy + 192] ^= 0xff; // magic, unconditionally invalid
        assert!(crate::deserializer::deserialize(&bytes).is_err());
        // Without the marker legacy payload-length validation still rejects
        // these trailing bytes rather than treating argument bytes as a trailer.
        bytes[1] = 1;
        assert!(crate::deserializer::deserialize(&bytes).is_err());
        bytes.truncate(legacy);
        assert!(crate::deserializer::deserialize(&bytes).is_ok());
    }

    #[test]
    fn fchdir_retains_a_negative_descriptor_without_changing_the_legacy_layout() {
        let record = Record {
            kind: E::Fchdir as u8,
            args: [u32::MAX as u64, 0, 0, 0, 0, 0],
            ..Record::default()
        };
        let mut args = Some(json!({"fd": u32::MAX}));
        attach(&mut args, &record);
        assert_eq!(args.unwrap()["fd"], -1);
    }

    #[test]
    fn missing_prerequisites_never_enable_context() {
        let actual = crate::btf_offsets::TaskStructOffsets {
            fd_ident: Some([0; 8]),
            tty: None,
            filesystem: Some(crate::btf_offsets::FilesystemOffsets {
                offsets: [0; 15],
                unique_mount_id: None,
            }),
            namespaces: crate::btf_offsets::NamespaceOffsets {
                offsets: [0; bloodhound_common::NS_OFFSETS_LEN],
                supported: 0,
            },
            loginuid: 0,
            sessionid: 0,
            tgid: 0,
            pid: 0,
            group_leader: 0,
            start_boottime: 0,
            signal: 0,
            exit_code: 0,
            comm: 0,
            signal_live: 0,
            signal_group_exit_code: 0,
        };
        let mut missing = actual;
        missing.filesystem = None;
        assert!(domain_name(&kernel_offsets(&missing)).is_none());
        missing = actual;
        missing.fd_ident = None;
        assert!(domain_name(&kernel_offsets(&missing)).is_none());
    }
}
