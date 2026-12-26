"""Focused binary -> Python IR -> Rust ARM64 backend executable receipts.

Source fixtures build ONLY original guest binaries. Rust consumes exported
binary-derived IR, never guest source. QEMU observes emitted ARM64 code only.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'v2/lifter'))
from ir_export import export_program
from chimera.elf import load_supported_elf
from chimera.x86_lifter import lift_x86_image
from chimera.pe_loader import load_pe
from chimera.win32_abi import lift_win32_image
from chimera.ir.reference import ir_eval

FIXTURES = ROOT / 'v2/lifter/tests/fixtures'
ZIG = Path(sys.prefix) / 'lib/python3.12/site-packages/ziglang/zig'
NATIVE = ROOT / 'rust/target/debug/chimera-native'


def run(args, *, data=None):
    return subprocess.run([str(a) for a in args], input=data, capture_output=True, timeout=180)


def checked(args):
    r = run(args)
    if r.returncode:
        raise RuntimeError(f'{args[0]} failed ({r.returncode}): {r.stderr.decode(errors="replace")}')
    return r


def outcome(r):
    return {'status': r.returncode, 'stdout_hex': r.stdout.hex(), 'stderr_hex': r.stderr.hex()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--ndk-cc', type=Path)
    parser.add_argument('--fixture', action='append')
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    report = {'rust_owned': ['ARM64 instruction selection', 'state and memory guards', 'native runtime adaptation', 'assembler/linker driver'],
              'python_frontend': True, 'generated_c': False, 'qemu_role': 'observe translated ARM64 only', 'physical_android_execution': False, 'cases': []}
    for name in args.fixture or ('exit42', 'loop', 'memory', 'nested_call', 'logical', 'pe_hello', 'pe_dynamic', 'pe_stream'):
        record = {'fixture': name}; report['cases'].append(record)
        try:
            work = args.out / name; work.mkdir()
            if name.startswith('pe_'):
                binary = work / (name + '.exe')
                checked([ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-nostdlib', '-O1', '-fno-stack-protector',
                         '-fno-builtin', '-mno-sse', '-mno-sse2', '-mno-mmx', '-fno-tree-vectorize',
                         '-fno-asynchronous-unwind-tables', '-fno-unwind-tables', '-Wl,--entry=entry',
                         '-Wl,--subsystem,console', FIXTURES / (name + '.c'), '-lkernel32', '-o', binary])
                p = lift_win32_image(load_pe(binary))
                inputs = (b'abc\n', b'Z09\x00!', b'') if name == 'pe_stream' else (b'',)
            else:
                binary = work / name
                obj = work / 'original.o'
                checked(['as', '--64', '-o', obj, FIXTURES / (name + '.S')])
                checked(['ld', '-static', '--build-id=none', '-o', binary, obj])
                p = lift_x86_image(load_supported_elf(binary), allow_linux_runtime=True)
                inputs = (b'',)
            payload = work / 'input.ir.json'
            payload.write_text(json.dumps(export_program(p), separators=(',', ':')))
            output = work / 'native-arm64'
            checked([NATIVE, payload, '--output', output, '--cc', ZIG])
            record.update(blocks=len(p.blocks), input_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                          output_sha256=hashlib.sha256(output.read_bytes()).hexdigest(), observations=[])
            for data in inputs:
                ref = ir_eval(p, stdin=data)
                expected = {'status': ref.status, 'stdout_hex': ref.stdout.hex(), 'stderr_hex': ref.stderr.hex()}
                native = run(['qemu-aarch64', output], data=data)
                obs = {'stdin_hex': data.hex(), 'reference': expected, 'reference_fault': ref.fault,
                       'arm64': outcome(native), 'parity': ref.fault is None and outcome(native) == expected}
                if name == 'pe_stream':
                    obs['independent_byte_oracle'] = native.stdout == bytes(x ^ 0x20 for x in data) and native.returncode == 0
                    obs['parity'] &= obs['independent_byte_oracle']
                elif not name.startswith('pe_'):
                    original = run([binary], data=data)
                    obs['original_x86'] = outcome(original); obs['parity'] &= outcome(original) == expected
                record['observations'].append(obs)
            record['passed'] = all(x['parity'] for x in record['observations'])
            if args.ndk_cc and name in ('memory', 'pe_stream'):
                android = work / 'native-android'
                receipt = checked([NATIVE, payload, '--output', android, '--target', 'aarch64-linux-android', '--cc', args.ndk_cc])
                record['android'] = {'artifact': str(android), 'sha256': hashlib.sha256(android.read_bytes()).hexdigest(),
                                     'validation': receipt.stdout.decode().strip(), 'execution': 'not attempted: no physical device'}
        except Exception as exc:
            record.update(passed=False, error=str(exc))
    report['all_passed'] = all(x.get('passed') for x in report['cases'])
    (args.out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    return 0 if report['all_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
