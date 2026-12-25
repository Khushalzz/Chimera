#!/usr/bin/env python3
"""Verify the original bounded C library linked into owned compiled guests."""
import argparse, os, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from chimera.__main__ import translate, verify_target
from chimera.elf import load_supported_elf
from chimera.linux_guest_abi import lift_x86_process
from chimera.ir.reference import ir_eval
from chimera import dbt

FLAGS = ('-O1','-ffreestanding','-fno-builtin','-fno-stack-protector',
         '-fno-pie','-mno-sse','-mno-mmx','-fno-jump-tables',
         '-fno-optimize-sibling-calls','-fno-asynchronous-unwind-tables',
         '-nostdlib','-static','-no-pie','-Wl,--build-id=none,-s')

def run(cmd, timeout=180):
    r=subprocess.run([str(v) for v in cmd],capture_output=True,timeout=timeout)
    return (r.returncode,r.stdout,r.stderr)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',type=Path,required=True)
    out=ap.parse_args().out.resolve();out.mkdir()
    example=ROOT/'examples/minilibc'
    cases=(
        ('argv_stdio',ROOT/'tests/fixtures/argv_stdio.c',('hello world','--literal'),
         (37,b'argc=3|hello world|--literal\n',b'fixture stderr\n')),
        ('libc_alloc',ROOT/'tests/fixtures/libc_alloc.c',('x',),
         (37,b'sum=10480 argc=2\n',b'')),
        ('reuse',example/'reuse.c',(),(37,b'',b'')),
    )
    for name,source,args,expected in cases:
        binary=out/name
        built=run(['gcc',*FLAGS,example/'entry.S',example/'minilibc.c',source,'-o',binary])
        assert built[0]==0,built
        verify_target(binary,'x86_64')
        assert run([binary,*args])==expected, name
        argv=tuple(os.fsencode(v) for v in (binary,*args))
        p=lift_x86_process(load_supported_elf(binary),argv,allow_linux_runtime=True)
        ref=ir_eval(p)
        assert (ref.status,ref.stdout,ref.stderr,ref.fault)==(*expected,None)
        if len(p.blocks)<=dbt.MAX_BLOCKS:
            for shared in (False,True):
                r=dbt.execute(p,allow_linux_runtime=True,shared_engine=shared)
                assert (r.status,r.stdout,r.stderr,r.fault)==(*expected,None)
        else:
            # The existing DBT resource guard is intentionally not relaxed.
            actual=run([sys.executable,'-m','chimera','run',binary,'--backend','dbt',
                        '--guest-entry','--linux-runtime','--trust-input','--',*args])
            assert actual[0]==1 and b'DBT block cap exceeded' in actual[2], actual
        print(f'{name}: {len(p.blocks)} IR blocks, native/reference matched',flush=True)
        for target,oracle in (('x86_64',[]),('aarch64',['qemu-aarch64']),
                              ('riscv64',['qemu-riscv64'])):
            dest=out/(name+'-'+target)
            translate(binary,dest,target,guest_argv=argv,allow_linux_runtime=True)
            verify_target(dest,target)
            assert run([*oracle,dest])==expected, (name,target)
            print(f'  {target}: exact stdout/stderr/exit parity',flush=True)
    print('Three owned compiled C programs, nine emitted target ELF executions.')
    print('No full musl/glibc or arbitrary app claim.')
    return 0

if __name__=='__main__':raise SystemExit(main())
