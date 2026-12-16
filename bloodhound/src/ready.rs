//! `META bloodhound_ready` (tracer contract §2.3) and the startup nsfs check
//! that makes header namespace inodes comparable with `stat` (§2.8.1).
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use serde_json::json;

use crate::deserializer::{BehaviorEvent, EventClass, EventHeaderJson, EventTypeJson, Layer};

const NSFS_MAGIC: i64 = 0x6e73_6673;
const NAMESPACE_FILE: &str = "/proc/self/ns/net";

/// Device number of nsfs, read from a namespace file this process opened
/// after verifying that the file lives on nsfs. `None` when the check fails.
pub fn nsfs_dev() -> Option<u64> {
    nsfs_dev_of(NAMESPACE_FILE)
}

fn nsfs_dev_of(path: &str) -> Option<u64> {
    let file = std::fs::File::open(path).ok()?;
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) } != 0 || fs.f_type as i64 != NSFS_MAGIC {
        return None;
    }
    file.metadata().ok().map(|metadata| metadata.dev())
}

/// Startup facts are collected before any emitting task is started.
#[derive(Default)]
pub struct StartupFacts {
    pub boot_id: String,
    pub auid: u32,
    pub daemon_pid: u32,
    pub heartbeat_interval_ms: u32,
}

pub fn boot_id() -> anyhow::Result<String> {
    use anyhow::Context;
    let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("reading kernel boot ID")?;
    let value = value.trim();
    anyhow::ensure!(
        value.len() == 36
            && value.bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            }),
        "invalid kernel boot ID"
    );
    Ok(value.to_owned())
}

pub fn ready_event(
    report: &crate::loader::AttachReport,
    ring_buffer_size: u32,
    nsfs_dev: Option<u64>,
    facts: &StartupFacts,
    timestamp: u64,
) -> BehaviorEvent {
    BehaviorEvent {
        header: EventHeaderJson::unattributed(timestamp),
        event: EventTypeJson {
            event_type: EventClass::Meta,
            name: "bloodhound_ready".into(),
            layer: Layer::Behavior,
        },
        args: Some({
            let mut args = json!({
                "probes_attached": report.probes,
                "attached": report.keys,
                "boot_id": facts.boot_id,
                "auid": facts.auid,
                "excluded": [facts.daemon_pid],
                "heartbeat_interval_ms": facts.heartbeat_interval_ms,
                "ring_buffer_size": ring_buffer_size,
                "nsfs_dev": nsfs_dev,
            });
            if let Some(kind) = report.fs_mount_id_kind {
                args["fs_anchor"] = json!({"mount_id_kind":kind});
            }
            args
        }),
        return_code: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_readiness_requires_selected_verified_prerequisites() {
        for selected in [false, true] {
            for domain in [None, Some("unique"), Some("legacy")] {
                let mut report = crate::loader::AttachReport::default();
                report.record_fs_context(selected, domain);
                let facts = StartupFacts { boot_id: "fixture".into(), auid: 1000,
                    daemon_pid: 42, heartbeat_interval_ms: 1000 };
                let event = ready_event(&report, 4096, None, &facts, 100);
                let args = event.args.unwrap();
                if selected {
                    assert_eq!(args["attached"]["context.fs_anchor"], domain.is_some());
                } else {
                    assert!(args["attached"].get("context.fs_anchor").is_none());
                }
                assert_eq!(args.get("fs_anchor").is_some(), selected && domain.is_some());
                if let (true, Some(domain)) = (selected, domain) {
                    assert_eq!(args["fs_anchor"]["mount_id_kind"], domain);
                }
            }
        }
    }

    #[test]
    fn namespace_file_dev_matches_stat() {
        let dev = nsfs_dev().expect("/proc/self/ns/net is on nsfs");
        assert_eq!(dev, std::fs::metadata(NAMESPACE_FILE).unwrap().dev());
    }

    #[test]
    fn non_nsfs_file_is_not_verified() {
        assert_eq!(nsfs_dev_of("/proc/self/stat"), None);
        assert_eq!(nsfs_dev_of("/nonexistent"), None);
    }

    #[test]
    fn ready_event_tty_availability_requires_resolution_and_attachment() {
        for tty_offsets in [None, Some([0, 8, 16])] {
            for attached in [false, true] {
                let mut report = crate::loader::AttachReport::default();
                report.keys.insert("lifecycle".into(), true);
                for key in ["tty.write", "tty.read", "tty.read_ret"] {
                    report.record_tty_attach(key, attached, tty_offsets.as_ref());
                }
                let json = serde_json::to_value(ready_event(
                    &report,
                    1,
                    None,
                    &StartupFacts::default(),
                    1_500_000_000,
                ))
                .unwrap();
                for key in ["tty.write", "tty.read", "tty.read_ret"] {
                    assert_eq!(
                        json["args"]["attached"][key],
                        tty_offsets.is_some() && attached,
                        "{key}: offsets={tty_offsets:?}, attached={attached}",
                    );
                }
                assert_eq!(json["args"]["attached"]["lifecycle"], true);
            }
        }
    }

    #[test]
    fn ready_event_carries_contract_fields_without_task_context() {
        let facts = StartupFacts {
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            auid: 1000,
            daemon_pid: 123,
            heartbeat_interval_ms: 1,
        };
        let mut report = crate::loader::AttachReport {
            probes: 42,
            ..Default::default()
        };
        report.keys.insert("lifecycle".into(), true);
        report.keys.insert("tier2.openat".into(), false);
        let json = serde_json::to_value(ready_event(&report, 4 << 20, None, &facts, 1_500_000_000)).unwrap();
        for (name, nsfs) in [("ready_unavailable_bytes", None), ("ready_verified_bytes", Some(4))] {
            insta::assert_snapshot!(name, serde_json::to_string(&ready_event(&report, 4 << 20, nsfs, &facts, 1_500_000_000)).unwrap());
        }
        assert_eq!(json["event"]["type"], "META");
        assert_eq!(json["event"]["name"], "bloodhound_ready");
        assert_eq!(
            json["args"],
            json!({"probes_attached": 42, "ring_buffer_size": 4 << 20, "nsfs_dev": null,
            "boot_id": facts.boot_id, "auid": 1000, "excluded": [123], "heartbeat_interval_ms": 1,
            "attached": {"lifecycle": true, "tier2.openat": false}})
        );
        assert!(json["header"].get("tid").is_none() && json["header"].get("ns").is_none());
        let json = serde_json::to_value(ready_event(&report, 1, Some(4), &facts, 1_500_000_000)).unwrap();
        assert_eq!(json["args"]["nsfs_dev"], 4);
    }
}
