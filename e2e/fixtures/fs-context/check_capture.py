"""Check the real native-C handoff capture without starting a VM.

Usage: python3 check_capture.py CAPTURE.ndjson ORACLE.ndjson
Requires jsonschema (already in the E2E requirements).
"""
import collections
import hashlib
import json
from pathlib import Path
import sys

import jsonschema
from referencing import Registry, Resource

HERE = Path(__file__).resolve().parent


def check(capture, oracle):
    pin = json.loads((HERE / "spec-pin.json").read_text())
    schemas = {}
    for name, digest in pin["sha256"].items():
        raw = (HERE / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        schemas[name] = json.loads(raw)
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s)) for s in schemas.values())
    anchor = jsonschema.Draft202012Validator(schemas["fs-anchor.schema.json"], registry=registry)
    result = jsonschema.Draft202012Validator(schemas["fs-operation-result.schema.json"], registry=registry)
    events = [json.loads(line) for line in Path(capture).read_text().splitlines()]
    rows = [json.loads(line) for line in Path(oracle).read_text().splitlines()]
    name = lambda event: event.get("event", {}).get("name")
    assert name(events[0]) == "bloodhound_ready"
    assert events[0]["args"]["attached"]["context.fs_anchor"] is True
    assert events[0]["args"]["fs_anchor"]["mount_id_kind"] == "unique"
    assert name(events[-1]) == "heartbeat"
    assert events[-1]["args"]["drop_count_total"] == 0
    anchor_count = 0
    for event in events:
        args = event.get("args") or {}
        assert "cwd" not in event.get("proc", {})
        objects = [args, args.get("fs_at_entry", {}), args.get("fs_at_exit", {})]
        for obj in objects:
            for key in {"base", "base1", "base2", "root_at_entry", "root", "cwd", "target"} & obj.keys():
                anchor.validate(obj[key])
                anchor_count += 1
        if "exit_timestamp_ns" in args:
            assert args["exit_timestamp_ns"] >= event["header"]["timestamp"]
        if name(event) in {"statx", "newfstatat", "access", "faccessat", "faccessat2", "readlink", "readlinkat"}:
            result.validate(args)
    selected = [event for event in events if name(event) == "statx"]
    assert len(selected) == 10
    for i in range(5):
        native, legacy, unique = rows[i * 3:i * 3 + 3]
        first, second = selected[i * 2:i * 2 + 2]
        assert first["args"]["request_mask"] == 0x17ff
        assert second["args"]["request_mask"] == 0x47ff
        assert first["args"]["result_mask"] == legacy["mask"]
        assert second["args"]["result_mask"] == unique["mask"]
        for event in [first, second]:
            assert event["return_code"] == 0
            assert event["args"]["target_source"] == "syscall_result_buffer"
            for component in ["dev_major", "dev_minor", "ino"]:
                assert event["args"]["target"][component] == native[component]
        assert first["args"]["target"]["status"] == "partial"
        assert first["args"]["target"]["missing_components"] == {"mnt_id": "unsupported"}
        assert "mnt_id" not in first["args"]["target"]
        assert second["args"]["target"]["status"] == "complete"
        assert second["args"]["target"]["mnt_id"] == unique["mnt_id_unique"]
        assert unique["mnt_id_unique"] != legacy["mnt_id"]
    for syscall in ["access", "faccessat", "faccessat2", "readlink", "readlinkat"]:
        selected = [e for e in events if name(e) == syscall]
        assert selected, syscall
        for event in selected:
            assert event["return_code"] >= 0
            assert event["args"]["target"] == {"status": "unsupported"}
            assert event["args"]["target_source"] == "none"
    print(json.dumps({"events": len(events), "anchors_validated": anchor_count,
                      "names": dict(collections.Counter(name(e) or "unnamed" for e in events)),
                      "drop_count_total": events[-1]["args"]["drop_count_total"]}, sort_keys=True))


if __name__ == "__main__":
    check(*sys.argv[1:])
