"""Focused offline BPF codegen/ABI regression check; never loads a program.

Run from any directory with the repository's pinned Rust toolchain, bpf-linker
and bpftool installed. This is separate from the fast Python fixture suite.
"""
import json
import os
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[3]


def check_abi(types):
    by_id = {item['id']: item for item in types}
    functions = [item for item in types
                 if item['kind'] == 'FUNC' and item.get('name') == 'enter_raw']
    if len(functions) != 1 or functions[0].get('linkage') != 'static':
        raise ValueError('enter_raw must be a single static BPF subprogram')
    proto = by_id[functions[0]['type_id']]
    if proto['kind'] != 'FUNC_PROTO' or proto['vlen'] != 5 or len(proto['params']) != 5:
        raise ValueError('enter_raw must have five BPF register arguments, without sret')
    result = by_id[proto['ret_type_id']]
    if result['kind'] != 'INT' or result['size'] != 8 or result['encoding'] != 'SIGNED':
        raise ValueError('enter_raw must return a signed 64-bit scalar')


def main():
    toolchain = re.search(r'^channel\s*=\s*"([^"]+)"',
                          (ROOT / 'rust-toolchain.toml').read_text(), re.MULTILINE).group(1)
    target_dir = ROOT / 'target' / 'fs-dispatch-bpf'
    env = dict(os.environ)
    # Match bloodhound/build.rs rather than host-target cargo check: only the
    # BPF backend detects the hidden sixth argument of a Result return value.
    env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join([
        '--cfg=bpf_target_arch="x86_64"', '-Cdebuginfo=2', '-Clink-arg=--btf'])
    subprocess.run(['rustup', 'run', toolchain, 'cargo', 'build',
                    '--manifest-path', 'bloodhound-ebpf/Cargo.toml',
                    '-Z', 'build-std=core', '--bins', '--release',
                    '--target', 'bpfel-unknown-none', '--target-dir', str(target_dir),
                    '--offline', '--locked'], cwd=ROOT, env=env, check=True)
    obj = target_dir / 'bpfel-unknown-none' / 'release' / 'bloodhound-ebpf'
    result = subprocess.run(['bpftool', '-j', 'btf', 'dump', 'file', str(obj)],
                            check=True, capture_output=True, text=True)
    check_abi(json.loads(result.stdout)['types'])
    print('BPF object build and static five-argument scalar-return ABI: OK')


if __name__ == '__main__':
    main()
