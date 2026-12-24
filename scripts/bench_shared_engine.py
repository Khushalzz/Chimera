#!/usr/bin/env python3
"""Compare run-local and per-block MCJIT on the fixed owned VirtuMera replay."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from chimera import dbt
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.ir.reference import ir_eval

PAIR_COUNT=10
FLAGS=('-ffreestanding','-fno-builtin','-fno-pie','-fno-pic','-fno-stack-protector',
       '-fno-tree-vectorize','-fno-asynchronous-unwind-tables','-fno-unwind-tables',
       '-fno-optimize-sibling-calls','-fno-if-conversion','-fno-if-conversion2',
       '-fno-jump-tables','-fno-tree-switch-conversion','-mno-red-zone')
def tool(name):
    value=shutil.which(name)
    if not value:raise RuntimeError(f'{name} unavailable')
    return value
def command(*args):
    subprocess.run([str(a) for a in args],capture_output=True,check=True,timeout=45)
def owned_program(work):
    game=(ROOT/'examples'/'virtumera').resolve()
    entry,source=(game/'entry.S').resolve(),(game/'virtumera.c').resolve()
    if any(not path.is_relative_to(ROOT) or not path.is_file() for path in (entry,source)):
        raise RuntimeError('fixed owned source unavailable')
    o1,o2,elf=work/'entry.o',work/'game.o',work/'game.elf'
    command(tool('as'),'--64','-o',o1,entry)
    command(tool('gcc'),'-c','-O1',*FLAGS,source,'-o',o2)
    command(tool('ld'),'-m','elf_x86_64','-s','-static','--build-id=none','-o',elf,o1,o2)
    image=load_supported_elf(elf)
    if image.machine!=62:raise RuntimeError('unexpected fixture architecture')
    program=lift_image(image);dbt.admit(program)
    return program
def run_pairs(program):
    reference=ir_eval(program)
    if reference.fault:raise RuntimeError('owned reference fault: '+str(reference.fault))
    oracle=(reference.status,reference.stdout,reference.stderr,reference.fault)
    samples=[];baseline=None
    for pair_index in range(PAIR_COUNT):
        order=('legacy','shared') if pair_index%2==0 else ('shared','legacy')
        row={'pair':pair_index+1,'order':order}
        for mode in order:
            start=time.perf_counter()
            result=dbt.execute(program,shared_engine=mode=='shared',timeout=30)
            elapsed=time.perf_counter()-start
            if (result.status,result.stdout,result.stderr,result.fault)!=oracle:
                raise RuntimeError(f'{mode} oracle mismatch in pair {pair_index+1}')
            if baseline is None:baseline=result
            if result!=baseline:raise RuntimeError(f'{mode} counters or result mismatch')
            row[mode+'_seconds']=elapsed
        samples.append(row)
    legacy=statistics.median(row['legacy_seconds'] for row in samples)
    shared=statistics.median(row['shared_seconds'] for row in samples)
    return {'fixture':'virtumera', 'pairs':PAIR_COUNT,'exact_parity':True,
            'compiled_blocks':baseline.compiled_blocks,'block_visits':sum(n for _,n in baseline.hot_counts),
            'timing_scope':'fresh execute calls including lazy compilation, dispatch and cleanup; build/lift/reference excluded',
            'samples':samples,'legacy_median_seconds':legacy,'shared_median_seconds':shared,
            'median_speedup':legacy/shared}
def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trust-owned-fixtures',action='store_true')
    args=parser.parse_args(argv)
    if not args.trust_owned_fixtures:parser.error('explicit --trust-owned-fixtures required')
    if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64'):
        parser.error('fixed x86 Linux fixture expected')
    with tempfile.TemporaryDirectory(prefix='chimera-engine-bench-') as td:
        program=owned_program(Path(td));report=run_pairs(program)
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0
if __name__=='__main__':raise SystemExit(main())
