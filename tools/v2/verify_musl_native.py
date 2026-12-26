"""Targeted genuine musl binary lifting and ARM64 output checks (no DBT campaign)."""
import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import platform
from ir_export import runtime_payload
from chimera.elf import load_supported_elf
from chimera.linux_guest_abi import lift_x86_process, build_entry_stack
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


def run(args, data=b""):
    return subprocess.run([str(x) for x in args], capture_output=True, timeout=180, input=data)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def observe(result):
    return dict(status=result.returncode, stdout=result.stdout.hex(), stderr=result.stderr.hex())


def verify_runtime(args):
    """Lift once, link once per target, materialize each reference stack independently."""
    image = load_supported_elf(args.elf, allow_tls_metadata=True)
    p = lift_x86_process(image, (b'guest',), allow_vector=True, allow_linux_runtime=True,
                         allow_unsupported_traps=args.allow_unsupported_traps)
    payload = args.out / 'runtime.json'
    payload.write_text(json.dumps(runtime_payload(p, image), separators=(',', ':')))
    compiler = ROOT / 'rust/target/debug/chimera-native'
    zig = Path(sys.prefix) / 'lib/python3.12/site-packages/ziglang/zig'
    binary = args.out / 'linux-arm64'
    def trap_classes(program):
        """Classified trap sites: guest HLT is never mixed with unimplemented traps."""
        classes = {'guest_halt': [], 'unimplemented_instruction': [], 'unimplemented_service': []}
        for b in program.blocks:
            name = type(b.terminator).__name__
            if name == 'GuestTrap':
                classes['guest_halt'].append(hex(b.key.pc))
            elif name == 'UnimplementedTrap':
                classes['unimplemented_' + b.terminator.kind].append(
                    {'pc': hex(b.key.pc), 'text': b.terminator.text})
        return classes
    report = dict(command=sys.argv, platform=platform.platform(),
                  revision=run(['git', '-C', ROOT, 'rev-parse', 'HEAD']).stdout.decode().strip(),
                  qemu=run(['qemu-aarch64','--version']).stdout.decode().splitlines()[0],
                  input_sha256=digest(args.elf), blocks=len(p.blocks), cases=[],
                  traps=trap_classes(p),
                  trap_pcs=sorted({hex(b.key.pc) for b in p.blocks
                                   if type(b.terminator).__name__ in ('GuestTrap', 'UnimplementedTrap')}),
                  physical_android=False)
    def build(name, target, cc, path):
        result = run([compiler, payload, '--output', path, '--cc', cc, '--target', target])
        report[name] = dict(observe(result), path=str(path))
        if result.returncode:
            (args.out/'report.json').write_text(json.dumps(report, indent=2)+'\n')
            raise RuntimeError(result.stderr.decode(errors='replace')[:1200])
        report[name]['sha256'] = digest(path)
    build('linux', 'aarch64-linux-musl', zig, binary)
    verify_target(binary, 'aarch64')
    if args.ndk_cc:
        build('android', 'aarch64-linux-android', args.ndk_cc, args.out/'android-arm64')
    cases = [((),b''), (('hello',),b''), (('world',),b'A\x00B\n'), (('',),b''),
             (('hello world','--literal'),b'line two\n'), (('π','second','third'),b'xyz')]
    argv0 = os.fsencode(args.elf)
    for argv, data in cases:
        entry = build_entry_stack((argv0, *map(os.fsencode, argv)), (), entry=image.entry,
                                  phdr=image.phdr, top=p.stack.top, size=p.stack.size)
        regs = tuple((r, entry.sp if r=='rsp' else n, d) for r,n,d in p.initial_regs)
        ref = ir_eval(replace(p, initial_regs=regs, stack=replace(p.stack, initial=entry.initialized)), stdin=data)
        expected = observe(run([args.elf, *argv], data))
        actual = observe(run(['qemu-aarch64', '-0', args.elf, binary, *argv], data))
        reference = dict(status=ref.status, stdout=ref.stdout.hex(), stderr=ref.stderr.hex())
        report['cases'].append(dict(argv=argv, stdin=data.hex(), x86=expected, reference=reference,
                                    fault=ref.fault, arm64=actual, steps=ref.steps,
                                    passed=ref.fault is None and expected==reference==actual))
    report['rejected'] = []
    for reason, argv in [('count', ['x']*128), ('bytes', ['x'*16384])]:
        result = run(['qemu-aarch64',binary,*argv])
        report['rejected'].append(dict(reason=reason, **observe(result),
                                      passed=result.returncode==125 and not result.stdout and
                                      b'CHIMERA: native runtime fault' in result.stderr))
    report['passed'] = all(c['passed'] for c in report['cases']+report['rejected'])
    (args.out/'report.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))
    return int(not report['passed'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--specialize-argv', action='store_true', help='legacy per-case compilation with optional C backend')
    parser.add_argument('--allow-unsupported-traps', action='store_true')
    parser.add_argument('--rust-native', action='store_true')
    parser.add_argument('--skip-c', action='store_true')
    parser.add_argument('--ndk-cc', type=Path)
    args = parser.parse_args(); args.out.mkdir()
    if not args.specialize_argv:
        return verify_runtime(args)
    if args.allow_unsupported_traps:
        parser.error("trap diagnostics require runtime mode")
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
        c = args.out / f'{i}.c'
        if not args.skip_c:c.write_text(emit_c(p))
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
