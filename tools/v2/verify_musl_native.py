"""Targeted genuine musl binary lifting and ARM64 output checks (no DBT campaign)."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
from ir_export import export_program, lift_elf_to_program

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'v2/lifter'))
from chimera.c_lowerer import emit_c
from chimera.__main__ import compiler_for, verify_target
from chimera.ir.reference import ir_eval


def run(args):
    return subprocess.run([str(x) for x in args], capture_output=True, timeout=180)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--rust-native', action='store_true')
    parser.add_argument('--skip-c', action='store_true')
    parser.add_argument('--ndk-cc', type=Path)
    args = parser.parse_args(); args.out.mkdir()
    report = {'guest': str(args.elf), 'libc': 'genuine statically linked musl from pinned Zig',
              'physical_android': False, 'cases': []}
    for i, value in enumerate(('hello', 'world', '')):
        original = run([args.elf, value])
        p = lift_elf_to_program(args.elf, allow_vector=True, allow_linux_runtime=True,
                               guest_argv=(os.fsencode(args.elf), value.encode()))
        ref = ir_eval(p)
        rec = {'argv': value, 'blocks': len(p.blocks), 'effects': dict(Counter(type(e).__name__ for b in p.blocks for e in b.effects)),
               'services': dict(Counter(getattr(b.terminator, 'service', '') for b in p.blocks if hasattr(b.terminator, 'service'))),
               'reference_fault': ref.fault, 'status': ref.status, 'stdout_hex': ref.stdout.hex(),
               'original_parity': (original.returncode, original.stdout, original.stderr) == (ref.status, ref.stdout, ref.stderr), 'aot': {}}
        payload = args.out / f'{i}.ir.json'; payload.write_text(json.dumps(export_program(p), separators=(',', ':')))
        c = args.out / f'{i}.c'; c.write_text(emit_c(p))
        for target in (() if args.skip_c else ('x86_64', 'aarch64')):
            output = args.out / f'{i}-c-{target}'
            built = run([*compiler_for(target), '-O2', '-static', c, '-o', output])
            if built.returncode: rec['aot'][target] = {'error': built.stderr.decode(errors='replace')}; continue
            verify_target(output, target)
            observed = run((["qemu-aarch64"] if target == 'aarch64' else []) + [output])
            rec['aot'][target] = {'status': observed.returncode, 'stdout_hex': observed.stdout.hex(),
                                  'parity': (observed.returncode, observed.stdout, observed.stderr) == (ref.status, ref.stdout, ref.stderr)}
        if args.rust_native:
            compiler = ROOT / 'rust/target/debug/chimera-native'
            zig = Path(sys.prefix) / 'lib/python3.12/site-packages/ziglang/zig'
            output = args.out / f'{i}-rust-arm64'
            built = run([compiler, payload, '--output', output, '--cc', zig])
            if built.returncode:
                rec['rust_aot'] = {'parity': False, 'error': built.stderr.decode(errors='replace')}
            else:
                verify_target(output, 'aarch64')
                observed = run(['qemu-aarch64', output])
                rec['rust_aot'] = {'status': observed.returncode, 'stdout_hex': observed.stdout.hex(),
                                   'stderr_hex': observed.stderr.hex(), 'generated_c': False,
                                   'parity': (observed.returncode, observed.stdout, observed.stderr) == (ref.status, ref.stdout, ref.stderr)}
            if args.ndk_cc and i == 0:
                android = args.out / 'musl-string-android'
                built = run([compiler, payload, '--output', android, '--target', 'aarch64-linux-android', '--cc', args.ndk_cc])
                rec['android'] = {'linked_and_validated': built.returncode == 0, 'artifact': str(android),
                                  'execution': 'not attempted; physical device unavailable',
                                  'error': built.stderr.decode(errors='replace')}
        report['cases'].append(rec)
    report['rust_aot_parity'] = args.rust_native and all(c.get('rust_aot', {}).get('parity') and c['original_parity'] and c['reference_fault'] is None for c in report['cases'])
    report['c_aot_parity'] = not args.skip_c and all(c['original_parity'] and c['reference_fault'] is None and all(x.get('parity') for x in c['aot'].values()) for c in report['cases'])
    (args.out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    passed = (args.skip_c or report['c_aot_parity']) and (not args.rust_native or report['rust_aot_parity'])
    if args.ndk_cc:
        passed = passed and report['cases'][0].get('android', {}).get('linked_and_validated', False)
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
