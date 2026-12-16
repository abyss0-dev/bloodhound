"""Disposable-guest-only T13 measurement. No host kernel settings are touched.

Run as root in QEMU: python3 measure.py /root/bh-fs-measure
Six separate daemon runs, three each disabled/enabled, 4 MiB ring buffer.
Guest caches are dropped after attachment before each literal `find /`.
The backing host's caches are NOT flushed. Captures remain in the guest.
"""
import collections
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

assert os.geteuid() == 0
assert Path("/sys/devices/virtual/dmi/id/sys_vendor").read_text().strip() in {"QEMU", "Bochs"}
output = Path(sys.argv[1])
output.mkdir()
metadata = dict(kernel=os.uname().release,
                btf_sha256=hashlib.sha256(Path("/sys/kernel/btf/vmlinux").read_bytes()).hexdigest(),
                binary_sha256=hashlib.sha256(Path("/opt/bloodhound/bloodhound").read_bytes()).hexdigest(),
                guest_cold=True, host_caches_flushed=False, ring_buffer_size=4194304)
trials = []


def principal():
    Path("/proc/self/loginuid").write_text("1000")


def wait_child(child):
    _, status, usage = os.wait4(child.pid, 0)
    child.returncode = os.waitstatus_to_exitcode(status)
    return dict(return_code=child.returncode, user_s=usage.ru_utime,
                system_s=usage.ru_stime, max_rss_kib=usage.ru_maxrss)


def summarize(path):
    counts, statuses, failures = collections.Counter(), collections.Counter(), collections.Counter()
    first, last, records = None, None, 0
    for line in path.open():
        event = json.loads(line)
        records += 1
        first = first or event
        last = event
        counts[event["event"]["name"]] += 1
        args = event.get("args") or {}
        if "failure_count_delta" in args:
            failures[event["event"]["name"] + ":" + args.get("reason_code", "unknown")] += args["failure_count_delta"]
        for group, obj in [("args", args), ("fs_at_entry", args.get("fs_at_entry", {})),
                           ("fs_at_exit", args.get("fs_at_exit", {}))]:
            for key in {"base", "base1", "base2", "root_at_entry", "cwd", "root", "target"} & obj.keys():
                statuses[group + "." + key + ":" + obj[key]["status"]] += 1
    assert first["event"]["name"] == "bloodhound_ready"
    assert last["event"]["name"] == "heartbeat"
    return dict(records=records, bytes=path.stat().st_size, readiness=first["args"],
                names=dict(counts), anchor_statuses=dict(statuses), collection_failures=dict(failures),
                final_heartbeat=last["args"])


# Alternate ordering to avoid measuring all enabled trials after all baselines.
for repetition in range(1, 4):
    for enabled in ([False, True] if repetition != 2 else [True, False]):
        label = ("enabled" if enabled else "disabled") + f"-{repetition}"
        capture = output / (label + ".ndjson")
        with capture.open("w") as stdout, (output / (label + ".stderr")).open("w") as stderr:
            args = ["/opt/bloodhound/bloodhound", "--uid", "1000"]
            args.append("--enable-fs-context" if enabled else "--disable-fs-context")
            daemon = subprocess.Popen(args, stdout=stdout, stderr=stderr)
            try:
                deadline = time.monotonic() + 45
                while True:
                    assert daemon.poll() is None, "daemon failed before readiness"
                    with capture.open() as observed:
                        first_line = observed.readline()
                    if first_line.endswith("\n"):
                        ready = json.loads(first_line)
                        assert ready["event"]["name"] == "bloodhound_ready"
                        attached = ready["args"]["attached"]
                        assert ("context.fs_anchor" in attached) == enabled
                        if enabled:
                            assert attached["context.fs_anchor"] is True
                            assert ready["args"]["fs_anchor"]["mount_id_kind"] in {"unique", "legacy"}
                        for name in ["chroot", "statx", "newfstatat", "access", "faccessat",
                                     "faccessat2", "readlink", "readlinkat"]:
                            assert ("tier2." + name in attached) == enabled
                            if enabled:
                                assert attached["tier2." + name] is True
                        break
                    assert time.monotonic() < deadline, "readiness timeout"
                    time.sleep(0.05)
                os.sync()
                Path("/proc/sys/vm/drop_caches").write_text("3")
                started = time.monotonic_ns()
                with (output / (label + ".find.stderr")).open("w") as find_errors:
                    child = subprocess.Popen(["find", "/"], stdout=subprocess.DEVNULL,
                                             stderr=find_errors, preexec_fn=principal)
                    find_usage = wait_child(child)
                elapsed = time.monotonic_ns() - started
                daemon.send_signal(signal.SIGTERM)
                tracer_usage = wait_child(daemon)
            finally:
                if daemon.returncode is None:
                    daemon.kill()
                    daemon.wait()
        trial = dict(label=label, enabled=enabled, repetition=repetition,
                     elapsed_ns=elapsed, find=find_usage, tracer=tracer_usage,
                     find_stderr=(output / (label + ".find.stderr")).read_text(), **summarize(capture))
        trials.append(trial)
        (output / "results.json").write_text(json.dumps(dict(metadata=metadata, trials=trials), indent=2) + "\n")
        print(json.dumps({key: trial[key] for key in ["label", "elapsed_ns", "find", "tracer", "records", "bytes", "final_heartbeat", "collection_failures"]}), flush=True)
