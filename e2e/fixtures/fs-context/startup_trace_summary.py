"""Offline S2 strace detail extraction; never exports raw syscall operands."""
import collections
import json
from pathlib import Path
import re
import sys


def summarize(text):
    commands = collections.defaultdict(lambda: dict(calls=0, elapsed_s=0.0))
    programs = collections.defaultdict(lambda: dict(calls=0, elapsed_s=0.0, insn_cnt=[]))
    for line in text.splitlines():
        call = re.search(r'bpf\((BPF_[A-Z_]+),.*<([0-9.]+)>$', line)
        if not call:
            continue
        command, elapsed = call[1], float(call[2])
        commands[command]['calls'] += 1
        commands[command]['elapsed_s'] += elapsed
        if command == 'BPF_PROG_LOAD':
            name = re.search(r'prog_name="([a-zA-Z0-9_]*)"', line)
            count = re.search(r'insn_cnt=([0-9]+)', line)
            if name and count:
                row = programs[name[1]]
                row['calls'] += 1
                row['elapsed_s'] += elapsed
                row['insn_cnt'].append(int(count[1]))
    return dict(bpf_commands=dict(sorted(commands.items())), programs=dict(sorted(programs.items())),
                caveat='One untimed strace run per arm. -T is elapsed syscall time under tracing, '
                       'not CPU or a timed-trial estimate. Counts include capability checks and '
                       'failed loads. No verifier-internal cause is inferred.')


if __name__ == '__main__':
    print(json.dumps({Path(p).name: summarize(Path(p).read_text()) for p in sys.argv[1:]}, indent=2))
