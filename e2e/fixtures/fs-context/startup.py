"""S2 startup attribution. Import and replay are offline; live mode is guest-only."""
import collections
import json
import math
import os
from pathlib import Path
import signal
import statistics
import subprocess
import time

import measure

CANDIDATE = '7aad75faa659a79ae4b43e33be773cb40da0cbd1'
ORDER = ('pinned', 'disabled', 'enabled', 'enabled', 'disabled', 'pinned') * 3


def plan():
    counts = collections.Counter()
    result = []
    for arm in ORDER:
        counts[arm] += 1
        result.append(dict(arm=arm, repetition=counts[arm]))
    return result


def proc_stat(text):
    # comm may contain spaces and parentheses; fields after its final ')' start at 3.
    fields = text[text.rindex(')') + 2:].split()
    return dict(user_ticks=int(fields[11]), system_ticks=int(fields[12]),
                start_ticks=int(fields[19]))


def snapshot(pid):
    before = time.monotonic_ns()
    stat = proc_stat(Path(f'/proc/{pid}/stat').read_text())
    status = Path(f'/proc/{pid}/status').read_text().splitlines()
    hwm = next(int(line.split()[1]) for line in status if line.startswith('VmHWM:'))
    return dict(**stat, vm_hwm_kib=hwm, before_ns=before, after_ns=time.monotonic_ns())


def clock_offset():
    before = time.monotonic_ns()
    boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    after = time.monotonic_ns()
    return dict(boot_minus_mono_ns=boot - (before + after) // 2,
                uncertainty_ns=after - before)


def validate_config(config):
    measure.require(config['candidate']['source_commit'] == CANDIDATE, 'wrong S2 candidate')
    for arm in ('pinned', 'candidate'):
        build = config[arm]['build']
        measure.require(build['method'] == 'clean-checkout-docker', 'Docker build required')
        measure.require(build['rust_toolchain'] == 'nightly-2026-07-29', 'wrong Rust pin')
        measure.require(build['bpf_linker'] == '0.10.2', 'wrong linker pin')
        for key in ('dockerfile_sha256', 'builder_image_id', 'base_image_digest'):
            value = build[key].removeprefix('sha256:')
            measure.require(len(value) == 64 and all(c in '0123456789abcdef' for c in value),
                            f'missing Docker provenance: {key}')
        measure.require(bool(build['docker_version']), 'missing Docker version')


def phases(trial, hz):
    ready, term, total = trial['ready_sample'], trial['term_sample'], trial['tracer']
    measure.require(trial['shutdown_complete'] and total['return_code'] == 0,
                    'incomplete shutdown')
    measure.check_readiness(trial['readiness'], trial['arm'])
    measure.require(ready['start_ticks'] == term['start_ticks'], 'PID changed')
    offsets = trial['clock_before'], trial['clock_after']
    measure.require(abs(offsets[0]['boot_minus_mono_ns'] - offsets[1]['boot_minus_mono_ns'])
                    <= max(1000000, offsets[0]['uncertainty_ns'] + offsets[1]['uncertainty_ns']),
                    'suspend/clock discontinuity during trial')
    # /proc starttime is boottime ticks; ready header is CLOCK_MONOTONIC ns.
    start_ns = ready['start_ticks'] * 1e9 / hz - offsets[0]['boot_minus_mono_ns']
    ready_ns = trial['ready_timestamp_ns']
    measure.require(start_ns <= ready_ns <= ready['after_ns'] <= term['before_ns']
                    <= term['after_ns'] <= trial['signal_before_ns']
                    <= trial['exit_observed_ns'], 'invalid phase time order')
    measure.require(term['before_ns'] - ready['after_ns'] >= 5e9, 'idle shorter than 5s')
    result = {}
    for key, usage in (('user', 'user_s'), ('system', 'system_s')):
        r, t = ready[key + '_ticks'] / hz, term[key + '_ticks'] / hz
        measure.require(0 <= r <= t and total[usage] + 1 / hz >= t, 'invalid CPU counters')
        result['startup_' + key + '_s'] = r
        result['idle_' + key + '_s'] = t - r
        # wait4 has finer precision than proc ticks. Keep the signed quantization residual.
        result['drain_' + key + '_s'] = total[usage] - t
    result.update(ready_ms=(ready_ns - start_ns) / 1e6,
                  ready_sample_lag_ms=(ready['after_ns'] - ready_ns) / 1e6,
                  drain_ms=(trial['exit_observed_ns'] - trial['signal_before_ns']) / 1e6,
                  vm_hwm_kib=total['max_rss_kib'])
    measure.require(all(math.isfinite(v) for v in result.values()), 'nonfinite metric')
    return result


def summary(data):
    validate_config(data['metadata']['config'])
    hz = data['metadata']['clk_tck']
    measure.require(isinstance(hz, int) and hz > 0, 'invalid clock tick rate')
    trials = data['trials']
    measure.require([dict(arm=t['arm'], repetition=t['repetition']) for t in trials] == plan(),
                    'incomplete, duplicated or reordered startup trials')
    rows = []
    groups = collections.defaultdict(list)
    for trial in trials:
        measure.require(trial['tracer_argv'] == measure.daemon_args(
            trial['arm'], data['metadata']['config']), 'wrong arm argv')
        metrics = phases(trial, hz)
        rows.append(dict(arm=trial['arm'], repetition=trial['repetition'], **metrics,
                         drop_count_total=trial['stream']['drop_count_total']))
        groups[trial['arm']].append(metrics)
    distributions = {arm: {key: dict(median=statistics.median(r[key] for r in values),
                                    minimum=min(r[key] for r in values),
                                    maximum=max(r[key] for r in values))
                           for key in values[0]} for arm, values in groups.items()}
    return dict(trials=rows, distributions=distributions,
                deadline_exceedances=[dict(arm=r['arm'], repetition=r['repetition'],
                                           ready=r['ready_ms'] > 6000, drain=r['drain_ms'] > 2000)
                                      for r in rows if r['ready_ms'] > 6000 or r['drain_ms'] > 2000],
                activation_authorized=False)


def ready_event(daemon, capture):
    deadline = time.monotonic() + 45
    while True:
        measure.require(daemon.poll() is None, 'daemon exited before ready')
        line = capture.read_text().splitlines(keepends=True)
        if line and line[0].endswith('\n'):
            event = json.loads(line[0])
            measure.require(event['event']['name'] == 'bloodhound_ready', 'missing readiness')
            return event
        measure.require(time.monotonic() < deadline, 'readiness timeout')
        time.sleep(.005)


def run_trial(output, trial, config, attribution=False):
    label = ('attribution-' if attribution else '') + f"{trial['arm']}-{trial['repetition']}"
    capture, errors = output / (label + '.ndjson'), output / (label + '.stderr')
    argv = measure.daemon_args(trial['arm'], config)
    trace = output / (label + '.strace')
    command = ['strace', '-f', '-C', '-T', '-yy', '-e', 'trace=bpf,perf_event_open,open,openat,read',
               '-o', str(trace), '--', *argv] if attribution else argv
    daemon = None
    try:
        with capture.open('w') as stdout, errors.open('w') as stderr:
            before = clock_offset()
            daemon = subprocess.Popen(command, stdout=stdout, stderr=stderr, start_new_session=True)
            event = ready_event(daemon, capture)
            measure.check_readiness(event['args'], trial['arm'])
            if attribution:
                children = Path(f'/proc/{daemon.pid}/task/{daemon.pid}/children').read_text().split()
                measure.require(len(children) == 1, 'strace must have exactly one direct child')
                pid = int(children[0])
                measure.require(Path(f'/proc/{pid}/exe').resolve() == Path(argv[0]).resolve(),
                                'strace child is not the measured binary')
            else:
                pid = daemon.pid
            ready = snapshot(pid)
            time.sleep(5)
            term = snapshot(pid)
            signal_before = time.monotonic_ns()
            os.kill(pid, signal.SIGTERM)
            usage = measure.wait_child(daemon, timeout=45)
            exited = time.monotonic_ns()
            after = clock_offset()
        stream = measure.summarize(capture)
        complete = 'Shutdown complete' in errors.read_text()
        measure.require(complete and usage['return_code'] == 0, 'shutdown failed')
        result = dict(**trial, tracer_argv=argv, readiness=event['args'],
                      ready_timestamp_ns=event['header']['timestamp'], ready_sample=ready,
                      term_sample=term, signal_before_ns=signal_before,
                      exit_observed_ns=exited, tracer=usage, shutdown_complete=complete,
                      clock_before=before, clock_after=after,
                      capture_sha256=measure.sha256(capture), stderr_sha256=measure.sha256(errors),
                      stream=stream)
        if attribution:
            result = dict(arm=trial['arm'], tracer_argv=argv,
                          strace_sha256=measure.sha256(trace), **trace_counts(trace.read_text()))
        return result
    finally:
        measure.stop(daemon)


def trace_counts(text):
    # -C preserves decoded calls AND the syscall summary; -c alone loses bpf commands.
    return dict(bpf_prog_load=text.count('bpf(BPF_PROG_LOAD,'),
                bpf_map_create=text.count('bpf(BPF_MAP_CREATE,'),
                btf_open_count=sum(('openat(' in line or 'open(' in line) and '/sys/kernel/btf/' in line
                                   for line in text.splitlines()),
                btf_read_count=sum('read(' in line and '/sys/kernel/btf/' in line
                                   for line in text.splitlines()),
                caveat='Counts include failed attempts. Retain decoded read(fd<...>) attribution '
                       'in raw strace; the syscall summary alone cannot identify BTF reads.')


def run(output, config):
    validate_config(config)
    metadata = measure.validate_guest(config)
    metadata.update(clk_tck=os.sysconf('SC_CLK_TCK'), startup_harness_sha256=measure.sha256(__file__),
                    poll_ms=5, exit_poll_ms=20, idle_s=5,
                    clock_contract='ready CLOCK_MONOTONIC; proc starttime CLOCK_BOOTTIME ticks')
    output.mkdir()
    measure.write_json(output / 'manifest.json', metadata)
    data = dict(metadata=metadata, trials=[])
    for trial in plan():
        data['trials'].append(run_trial(output, trial, config))
        measure.write_json(output / 'results.json', data)
    measure.write_json(output / 'summary.json', summary(data))
    attribution = []
    for arm in ('pinned', 'disabled', 'enabled'):
        attribution.append(run_trial(output, dict(arm=arm, repetition=1), config, attribution=True))
        measure.write_json(output / 'attribution.json', attribution)
