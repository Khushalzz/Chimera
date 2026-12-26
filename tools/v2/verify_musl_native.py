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
        for target in ('x86_64', 'aarch64'):
            output = args.out / f'{i}-c-{target}'
            built = run([*compiler_for(target), '-O2', '-static', c, '-o', output])
            if built.returncode: rec['aot'][target] = {'error': built.stderr.decode(errors='replace')}; continue
            verify_target(output, target)
            observed = run((["qemu-aarch64"] if target == 'aarch64' else []) + [output])
            rec['aot'][target] = {'status': observed.returncode, 'stdout_hex': observed.stdout.hex(),
                                  'parity': (observed.returncode, observed.stdout, observed.stderr) == (ref.status, ref.stdout, ref.stderr)}
        report['cases'].append(rec)
    report['c_aot_parity'] = all(c['original_parity'] and c['reference_fault'] is None and all(x.get('parity') for x in c['aot'].values()) for c in report['cases'])
    (args.out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    return 0 if report['c_aot_parity'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
