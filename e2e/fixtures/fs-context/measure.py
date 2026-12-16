"""Offline summaries and opt-in disposable-guest filesystem cost measurements.

Importing this module never starts a process or changes guest/host state.
See README.md for the manifest, cold-run replay and ladder invocation.
"""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import time

RUNGS = (1000, 4000, 16000, 64000)
COMMANDS = ('find', 'ls', 'exec')
# Three pairs: AB, BA, AB. This is the first six positions of ABBAABBA;
# a full number of ABBA blocks cannot give exactly three trials per arm.
ORDER = ('disabled', 'enabled', 'enabled', 'disabled', 'disabled', 'enabled')
PINNED_COMMIT = '9adb59ef57b1e95cf391c949075b0efee73d588c'
SPEC_COMMIT = 'bbe462eef1e3caa87e8fcac7992101dd088b810d'
IMAGE_SHA256 = 'ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2'
STAT_KEYS = tuple('tier2.' + name for name in
                  ('chroot', 'statx', 'newfstatat', 'access', 'faccessat', 'faccessat2', 'readlink', 'readlinkat'))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def read_events(path):
    with path.open() as stream:
        for line in stream:
            yield json.loads(line)


def summarize(path):
    counts, statuses, failures = collections.Counter(), collections.Counter(), collections.Counter()
    first, last, records, emitted = None, None, 0, 0
    for event in read_events(path):
        records += 1
        first = first or event
        last = event
        name = event['event']['name']
        counts[name] += 1
        args = event.get('args') or {}
        if name == 'heartbeat':
            emitted += args['events_emitted_delta']
        if 'failure_count_delta' in args:
            failures[name + ':' + args.get('reason_code', 'unknown')] += args['failure_count_delta']
        for group, obj in [('args', args), ('fs_at_entry', args.get('fs_at_entry', {})),
                           ('fs_at_exit', args.get('fs_at_exit', {}))]:
            for key in {'base', 'base1', 'base2', 'root_at_entry', 'cwd', 'root', 'target'} & obj.keys():
                statuses[group + '.' + key + ':' + obj[key]['status']] += 1
    require(first is not None and first['event']['name'] == 'bloodhound_ready', 'missing readiness')
    require(last['event']['name'] == 'heartbeat', 'missing final heartbeat')
    drops = last['args']['drop_count_total']
    return dict(records=records, bytes=path.stat().st_size, capture_sha256=sha256(path),
                readiness=first['args'], names=dict(counts), anchor_statuses=dict(statuses),
                collection_failures=dict(failures), final_heartbeat=last['args'],
                events_emitted=emitted, drop_count_total=drops, produced_total=emitted + drops,
                loss_percent=100 * drops / (emitted + drops) if emitted + drops else 0)


def cold_summary(data):
    """Historical aggregates retain record counts, not all heartbeat deltas."""
    rows = []
    for trial in data['trials']:
        drops = trial['final_heartbeat']['drop_count_total']
        total = trial['records'] + drops
        rows.append(dict(label=trial['label'], admitted=trial['records'], drops=drops,
                         produced_proxy=total, loss_percent=100 * drops / total,
                         wall_s=trial['elapsed_ns'] / 1e9,
                         command_cpu_s=trial['find']['user_s'] + trial['find']['system_s'],
                         tracer_cpu_s=trial['tracer']['user_s'] + trial['tracer']['system_s'],
                         bytes_per_record=trial['bytes'] / trial['records']))
    by_label = {row['label']: row for row in rows}
    return dict(trials=rows, paired_loss_percentage_points=[
        by_label[f'enabled-{rep}']['loss_percent'] - by_label[f'disabled-{rep}']['loss_percent']
        for rep in range(1, 4)],
        caveat='records + drops is a stream-volume proxy, not exact BPF attempts; '
               'stream counts include readiness/heartbeats and userspace-derived records.')


def workload(command, rung, tree):
    if command == 'find':
        return ['/usr/bin/find', str(tree)]
    if command == 'ls':
        return ['/usr/bin/ls', '-lR', str(tree)]
    require(command == 'exec', 'unknown command')
    return ['/bin/sh', '-c',
            'for i in $(seq "$1"); do (cd /tmp && /bin/true); done',
            'fs-cost-exec', str(rung // 16)]


def plan(command, rung, tree):
    repetitions = collections.Counter()
    trials = []
    for arm in ORDER:
        repetitions[arm] += 1
        trials.append(dict(command=command, rung=rung, arm=arm,
                           repetition=repetitions[arm], argv=workload(command, rung, tree)))
    return trials


def ladder_summary(trials):
    groups = collections.defaultdict(list)
    for trial in trials:
        require(trial['command'] in COMMANDS and trial['rung'] in RUNGS
                and trial['arm'] in {'disabled', 'enabled', 'pinned'}, 'unknown trial group')
        groups[trial['command'], trial['rung'], trial['arm']].append(trial)
    for command in COMMANDS:
        for rung in RUNGS:
            for arm in ('disabled', 'enabled'):
                require(sorted(t['repetition'] for t in groups[command, rung, arm]) == [1, 2, 3],
                        f'incomplete or duplicate trials: {command}/{rung}/{arm}')
    knees, regressions, ranges, pinned_rungs = {}, [], [], {}
    pinned_complete, pinned_matches = True, True
    for command in COMMANDS:
        knees[command] = {}
        for arm in ('disabled', 'enabled'):
            knees[command][arm] = next((n for n in RUNGS if any(
                t['drop_count_total'] for t in groups[command, n, arm])), None)
        found = [n for n in knees[command].values() if n is not None]
        # If no cliff is reached, the maximum rung is a reference, NOT a knee.
        pinned_rungs[command] = min(found) if found else RUNGS[-1]
        pinned = groups[command, pinned_rungs[command], 'pinned']
        complete = sorted(t['repetition'] for t in pinned) == [1, 2, 3]
        pinned_complete &= complete
        baseline = groups[command, pinned_rungs[command], 'disabled']
        pinned_matches &= complete and (all(t['drop_count_total'] == 0 for t in pinned)
                                       == all(t['drop_count_total'] == 0 for t in baseline))
        for rung in RUNGS:
            disabled, enabled = (groups[command, rung, arm] for arm in ('disabled', 'enabled'))
            if all(t['drop_count_total'] == 0 for t in disabled) and any(
                    t['drop_count_total'] for t in enabled):
                regressions.append(dict(command=command, rung=rung,
                                        enabled_drops=[t['drop_count_total'] for t in enabled]))
    for (command, rung, arm), values in sorted(groups.items()):
        totals = [t['produced_total'] for t in values]
        if totals:
            ranges.append(dict(command=command, rung=rung, arm=arm,
                               minimum=min(totals), maximum=max(totals), stable=len(set(totals)) == 1,
                               drops=[t['drop_count_total'] for t in values],
                               loss_percent=[100 * t['drop_count_total'] / t['produced_total']
                                             if t['produced_total'] else 0 for t in values]))
    return dict(knees=knees, pinned_rungs=pinned_rungs, pinned_complete=pinned_complete,
                pinned_zero_loss_matches_disabled=pinned_matches,
                a2_no_new_loss=not regressions, regressions=regressions,
                produced_totals_stable=all(r['stable'] for r in ranges), produced_ranges=ranges,
                collection_failures_present=any(any(t['collection_failures'].values()) for t in trials),
                activation_authorized=False)


def check_readiness(ready, arm):
    require(ready['auid'] == 1000 and ready['ring_buffer_size'] == 4194304,
            'principal or ring differs from measurement conditions')
    attached = ready['attached']
    if arm == 'enabled':
        require(attached.get('context.fs_anchor') is True, 'enabled context is not ready')
        require(all(attached.get(key) is True for key in STAT_KEYS), 'filesystem collector not ready')
        require(ready['fs_anchor']['mount_id_kind'] in {'unique', 'legacy'}, 'missing mount domain')
    else:
        require('context.fs_anchor' not in attached and 'fs_anchor' not in ready,
                'baseline declares context capability/domain')
        require(not any(key in attached for key in STAT_KEYS), 'baseline declares new collectors')


def principal():
    # Set audit identity while privileged, then irrevocably drop all Unix IDs.
    Path('/proc/self/loginuid').write_text('1000')
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
    require(os.geteuid() == 1000 and Path('/proc/self/loginuid').read_text().strip() == '1000',
            'failed to establish non-root audit principal')


def wait_child(child, timeout=120):
    # wait4 retains only this child's CPU usage, including its reaped descendants.
    deadline = time.monotonic() + timeout
    while True:
        pid, status, usage = os.wait4(child.pid, os.WNOHANG)
        if pid:
            child.returncode = os.waitstatus_to_exitcode(status)
            return dict(return_code=child.returncode, user_s=usage.ru_utime,
                        system_s=usage.ru_stime, max_rss_kib=usage.ru_maxrss)
        require(time.monotonic() < deadline, 'child timeout')
        time.sleep(0.02)


def stop(child):
    if child is not None and child.returncode is None:
        # Every spawned process owns a session; timeout must not leak grandchildren.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()


def wait_ready(daemon, capture):
    deadline = time.monotonic() + 45
    while True:
        require(daemon.poll() is None, 'daemon failed before readiness')
        with capture.open() as stream:
            line = stream.readline()
        if line.endswith('\n'):
            event = json.loads(line)
            require(event['event']['name'] == 'bloodhound_ready', 'first record is not readiness')
            return event['args']
        require(time.monotonic() < deadline, 'readiness timeout')
        time.sleep(0.05)


def daemon_args(arm, config):
    require(arm in {'enabled', 'disabled', 'pinned'}, 'unknown arm')
    binary = config['pinned' if arm == 'pinned' else 'candidate']['path']
    args = [binary, '--uid', '1000', '--ring-buffer-size', '4194304']
    if arm != 'pinned':
        args.append('--enable-fs-context' if arm == 'enabled' else '--disable-fs-context')
    return args


def run_trial(output, trial, config, guest_cold=False):
    label = f"{trial['command']}-{trial['rung']}-{trial['arm']}-{trial['repetition']}"
    capture = output / (label + '.ndjson')
    args = daemon_args(trial['arm'], config)
    daemon, child = None, None
    try:
        with capture.open('w') as stdout, (output / (label + '.stderr')).open('w') as stderr:
            daemon = subprocess.Popen(args, stdout=stdout, stderr=stderr, start_new_session=True)
            check_readiness(wait_ready(daemon, capture), trial['arm'])
            if guest_cold:
                os.sync()
                Path('/proc/sys/vm/drop_caches').write_text('3')
            started = time.monotonic_ns()
            with (output / (label + '.command.stderr')).open('w') as errors:
                child = subprocess.Popen(trial['argv'], stdout=subprocess.DEVNULL, stderr=errors,
                                         preexec_fn=root_principal if guest_cold else principal,
                                         start_new_session=True,
                                         cwd='/' if guest_cold else pwd.getpwuid(1000).pw_dir,
                                         env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                              'HOME': pwd.getpwuid(1000).pw_dir})
                command_usage = wait_child(child)
            elapsed = time.monotonic_ns() - started
            daemon.send_signal(signal.SIGTERM)
            tracer_usage = wait_child(daemon, timeout=45)
        require(command_usage['return_code'] == tracer_usage['return_code'] == 0,
                f'{label}: nonzero command/daemon return code')
        return dict(**trial, label=label, tracer_argv=args, elapsed_ns=elapsed,
                    command_usage=command_usage, tracer=tracer_usage,
                    command_stderr=(output / (label + '.command.stderr')).read_text(),
                    **summarize(capture))
    finally:
        stop(child)
        stop(daemon)


def root_principal():
    """Historical cold experiment deliberately used auid 1000 / euid 0."""
    Path('/proc/self/loginuid').write_text('1000')


def run_cold(output, binary):
    require(os.geteuid() == 0, 'cold measurement requires guest root')
    require(Path('/sys/devices/virtual/dmi/id/sys_vendor').read_text().strip() in {'QEMU', 'Bochs'},
            'not a QEMU guest')
    require(Path('/proc/self/loginuid').read_text().strip() != '1000', 'harness would contaminate capture')
    output.mkdir()
    config = dict(candidate=dict(path=str(binary.resolve())))
    metadata = dict(kernel=os.uname().release, btf_sha256=sha256('/sys/kernel/btf/vmlinux'),
                    binary_sha256=sha256(binary), guest_cold=True,
                    host_caches_flushed=False, ring_buffer_size=4194304)
    trials = []
    for trial in plan('find', 0, Path('/')):
        result = run_trial(output, trial, config, guest_cold=True)
        result.update(label=f"{trial['arm']}-{trial['repetition']}",
                      enabled=trial['arm'] == 'enabled', find=result['command_usage'])
        trials.append(result)
        write_json(output / 'results.json', dict(metadata=metadata, trials=trials))


def validate_guest(config):
    require(os.geteuid() == 0, 'measurement must run as root in the disposable guest')
    require(Path('/sys/devices/virtual/dmi/id/sys_vendor').read_text().strip() in {'QEMU', 'Bochs'},
            'not a QEMU guest')
    require(Path('/proc/self/loginuid').read_text().strip() != '1000', 'harness would contaminate capture')
    require(os.cpu_count() == 1, 'guest must have one vCPU')
    memory_kib = int(Path('/proc/meminfo').read_text().splitlines()[0].split()[1])
    require(900 * 1024 <= memory_kib <= 1024 * 1024, 'guest RAM is not consistent with -m 1024')
    require(config['qemu_resources'] == ['-smp', '1', '-m', '1024'], 'incorrect QEMU resources attestation')
    require(config['image_sha256'] == IMAGE_SHA256, 'image differs from verified input')
    require(config['spec_commit'] == SPEC_COMMIT, 'specification pin differs')
    require(config['pinned']['source_commit'] == PINNED_COMMIT, 'pinned release differs from Story pin')
    require(config['candidate']['source_commit'] != PINNED_COMMIT, 'candidate is the pinned baseline')
    for arm in ('candidate', 'pinned'):
        binary = config[arm]
        require(len(binary['source_commit']) == 40
                and all(c in '0123456789abcdef' for c in binary['source_commit']),
                f'{arm} source must be a full commit SHA')
        require(Path(binary['path']).is_absolute(), 'binary path must be absolute')
        require(sha256(binary['path']) == binary['sha256'], f'{arm} binary checksum mismatch')
    require(config['candidate']['sha256'] != config['pinned']['sha256'], 'identical candidate/pinned binary')
    require(pwd.getpwuid(1000).pw_gid == 1000, 'principal primary group is not 1000')
    return dict(config=config, kernel=os.uname().release, memory_kib=memory_kib,
                btf_sha256=sha256('/sys/kernel/btf/vmlinux'),
                harness_sha256=sha256(__file__), guest_cold=False, sink='file',
                principal=dict(auid=1000, euid=1000, egid=1000),
                image_provenance='Host-attested image digest; not measurable from inside guest')


def make_tree(tree, rung):
    tree.mkdir()
    os.chown(tree, 1000, 1000)
    # Files are distributed in fixed groups of 100; rung counts regular files.
    for index in range(rung):
        directory = tree / f'd{index // 100:04d}'
        if index % 100 == 0:
            directory.mkdir()
            os.chown(directory, 1000, 1000)
        path = directory / f'f{index:06d}'
        path.write_bytes(b'fixture\n')
        os.chown(path, 1000, 1000)


def warm(argv, stderr_path):
    # A root-owned inherited cwd makes GNU find's cwd restoration fail after
    # dropping privileges, even when the tree itself is fully accessible.
    with stderr_path.open('w') as errors:
        child = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=errors,
                                 preexec_fn=principal, start_new_session=True,
                                 cwd=pwd.getpwuid(1000).pw_dir,
                                 env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        try:
            require(wait_child(child)['return_code'] == 0,
                    f'untraced warmup failed; see {stderr_path}')
        finally:
            stop(child)


def run_ladder(output, config):
    metadata = validate_guest(config)
    output.mkdir()  # Never overwrite or resume another experiment.
    write_json(output / 'manifest.json', metadata)
    fixture = Path(pwd.getpwuid(1000).pw_dir) / 'fs-cost-ladder'
    fixture.mkdir()  # Refuse existing fixtures instead of deleting user data.
    os.chown(fixture, 1000, 1000)
    trials = []

    def record(trial):
        # Warm with NO tracer before every arm, not just the first trial.
        label = f"{trial['command']}-{trial['rung']}-{trial['arm']}-{trial['repetition']}"
        warm(trial['argv'], output / (label + '.warm.stderr'))
        trials.append(run_trial(output, trial, config))
        write_json(output / 'results.json', dict(metadata=metadata, trials=trials))

    for rung in RUNGS:
        tree = fixture / str(rung)
        make_tree(tree, rung)
        for command in COMMANDS:
            for trial in plan(command, rung, tree):
                record(trial)
    summary = ladder_summary(trials)
    write_json(output / 'summary.json', summary)
    for command, rung in summary['pinned_rungs'].items():
        for repetition in range(1, 4):
            record(dict(command=command, rung=rung, arm='pinned', repetition=repetition,
                        argv=workload(command, rung, fixture / str(rung))))
    write_json(output / 'summary.json', ladder_summary(trials))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    for name in ('cold-summary', 'ladder-summary'):
        sub.add_parser(name).add_argument('results', type=Path)
    sub.add_parser('plan')
    sub.add_parser('startup-plan')
    sub.add_parser('startup-summary').add_argument('results', type=Path)
    startup_parser = sub.add_parser('startup')
    startup_parser.add_argument('output', type=Path)
    startup_parser.add_argument('--manifest', required=True, type=Path)
    startup_parser.add_argument('--disposable-guest', required=True, action='store_true')
    cold = sub.add_parser('cold')
    cold.add_argument('output', type=Path)
    cold.add_argument('--binary', type=Path, default=Path('/opt/bloodhound/bloodhound'))
    cold.add_argument('--disposable-guest', required=True, action='store_true')
    ladder = sub.add_parser('ladder')
    ladder.add_argument('output', type=Path)
    ladder.add_argument('--manifest', required=True, type=Path)
    ladder.add_argument('--disposable-guest', required=True, action='store_true')
    args = parser.parse_args()
    if args.mode.startswith('startup'):
        import startup
        if args.mode == 'startup-plan':
            print(json.dumps(startup.plan(), indent=2))
        elif args.mode == 'startup-summary':
            print(json.dumps(startup.summary(json.loads(args.results.read_text())), indent=2))
        else:
            startup.run(args.output, json.loads(args.manifest.read_text()))
    elif args.mode == 'plan':
        print(json.dumps([t for n in RUNGS for cmd in COMMANDS
                          for t in plan(cmd, n, Path('/home/poc/fs-cost-ladder') / str(n))], indent=2))
    elif args.mode == 'cold':
        run_cold(args.output, args.binary)
    elif args.mode == 'ladder':
        run_ladder(args.output, json.loads(args.manifest.read_text()))
    else:
        data = json.loads(args.results.read_text())
        result = cold_summary(data) if args.mode == 'cold-summary' else ladder_summary(data['trials'])
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
