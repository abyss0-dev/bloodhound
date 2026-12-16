"""Replay the actual chdir/fchdir capture against the independent native oracle.

python3 check_cwd_capture.py CAPTURE.ndjson ORACLE.ndjson
"""
import json
from pathlib import Path
import sys

from check_capture import HERE, Registry, Resource, hashlib, jsonschema


def check(capture, oracle):
    pin = json.loads((HERE / "spec-pin.json").read_text())
    schemas = {}
    for filename, digest in pin["sha256"].items():
        raw = (HERE / filename).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        schemas[filename] = json.loads(raw)
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
    schema = jsonschema.Draft202012Validator(schemas["fs-anchor.schema.json"], registry=registry)
    events = [json.loads(line) for line in Path(capture).read_text().splitlines()]
    rows = [json.loads(line) for line in Path(oracle).read_text().splitlines()]
    name = lambda event: event["event"]["name"]
    assert name(events[0]) == "bloodhound_ready"
    assert events[0]["args"]["attached"]["context.fs_anchor"] is True
    assert events[0]["args"]["fs_anchor"] == {"mount_id_kind": "unique"}
    assert name(events[-1]) == "heartbeat"
    assert events[-1]["args"]["drop_count_total"] == 0
    selected = [e for e in events if name(e) in {"chdir", "fchdir"}]
    assert len(selected) == len(rows) == 4
    previous_exit = 0
    for event, row in zip(selected, rows):
        assert name(event) == row["syscall"]
        assert event["header"]["pid"] == row["pid"]
        # libc syscall() returns -1/errno; the tracepoint reports kernel -errno.
        expected_return = -row["errno"] if row["return_code"] == -1 else row["return_code"]
        assert event["return_code"] == expected_return
        assert previous_exit <= event["header"]["timestamp"] <= event["args"]["exit_timestamp_ns"]
        previous_exit = event["args"]["exit_timestamp_ns"]
        for key in ["cwd", "root"]:
            value = event["args"]["fs_at_exit"][key]
            schema.validate(value)
            assert value == {"status": "complete", **row[key]}
        if name(event) == "fchdir":
            if event["return_code"] == -9:
                assert event["args"]["fd"] == -1
            else:
                assert event["args"]["fd"] >= 0
    assert [e["return_code"] for e in selected] == [0, 0, -9, -2]
    assert selected[0]["args"]["fs_at_exit"]["cwd"] != selected[1]["args"]["fs_at_exit"]["cwd"]
    assert selected[1]["args"]["fs_at_exit"] == selected[2]["args"]["fs_at_exit"] == selected[3]["args"]["fs_at_exit"]
    execution = next(e for e in events if name(e) == "execve")
    assert execution["args"]["fs_at_entry"] == selected[1]["args"]["fs_at_exit"]
    print(json.dumps({"records": len(events), "cwd_changes": len(selected),
                      "signed_failed_fchdir_fd": selected[2]["args"]["fd"],
                      "drop_count_total": events[-1]["args"]["drop_count_total"]}, sort_keys=True))


if __name__ == "__main__":
    check(*sys.argv[1:])
