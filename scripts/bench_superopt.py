"""Measure only the repository-owned x86-64 freestanding C fixtures.

Run from project root: python -m scripts.bench_superopt
Requires Linux x86-64, gcc, GNU as/ld/size and z3-solver.
50 warm launches per variant include process startup and output capture.
"""
import argparse
import json
import platform
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
from time import perf_counter_ns

from chimera.c_lowerer import emit_c
from chimera.elf import load_supported_elf
from chimera.lift import lift_image
from chimera.ir.reference import ir_eval
from chimera.superopt import optimize_superopt,cost
from chimera.verify.smt import PROVEN_EQUIVALENT

FIX=Path(__file__).resolve().parents[1]/'tests'/'fixtures'
NAMES=('crc32','sort','bits','fib_recursive')
FLAGS=['-ffreestanding','-fno-builtin','-fno-pie','-fno-pic','-fno-stack-protector','-fno-tree-vectorize','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-optimize-sibling-calls']
RUNS=50
EXPECTED=(42,b'',b'')

def run(cmd):
    return subprocess.run([str(x) for x in cmd],capture_output=True,timeout=120)

def checked(cmd):
    p=run(cmd)
    if p.returncode:raise RuntimeError(f'{cmd[0]} failed: {p.stderr.decode(errors="replace")}')
    return p.stdout

def text_bytes(binary):
    rows=checked(['size','-A',binary]).decode().splitlines()
    found=[int(parts[1]) for row in rows if (parts:=row.split()) and parts[0]=='.text']
    if len(found)!=1:raise RuntimeError('expected one .text section')
    return found[0]

def execute_fixture(binary):
    p=run([binary]);actual=(p.returncode,p.stdout,p.stderr)
    if actual!=EXPECTED:raise RuntimeError(f'fixture output mismatch: {binary.name}: {actual!r}')

def measure(before,after):
    for path in (before,after):
        for _ in range(5):execute_fixture(path)
    samples=[[],[]]
    for i in range(RUNS):
        order=(0,1) if i%2==0 else (1,0)
        for v in order:
            start=perf_counter_ns();execute_fixture((before,after)[v]);samples[v].append((perf_counter_ns()-start)/1e6)
    return tuple({'median_ms':statistics.median(s),'mean_ms':statistics.mean(s),'min_ms':min(s),'max_ms':max(s),'samples_ms':s} for s in samples)

def benchmark(name,root,entry):
    d=root/name;d.mkdir();obj=d/'src.o';src=d/'src'
    checked(['gcc','-c','-O2',*FLAGS,FIX/f'c_{name}.c','-o',obj])
    checked(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',src,entry,obj])
    execute_fixture(src)
    dynamic=name=='fib_recursive'
    original=lift_image(load_supported_elf(src),dynamic_calls=dynamic)
    start=perf_counter_ns()
    optimized=optimize_superopt(original,cache_path=d/'cache.json')
    opt_ms=(perf_counter_ns()-start)/1e6
    for program in (original,optimized.program):
        r=ir_eval(program)
        if (r.status,r.stdout,r.stderr,r.fault)!=(42,b'',b'',None):raise RuntimeError(f'{name}: IR execution mismatch')
    for program,n in ((original,'baseline'),(optimized.program,'optimized')):
        c=d/(n+'.c');c.write_text(emit_c(program),encoding='utf-8')
        checked(['gcc','-static','-O2',c,'-o',d/n]);execute_fixture(d/n)
    before,after=measure(d/'baseline',d/'optimized')
    return {'fixture':name,'dynamic_calls':dynamic,
            'proven_rewrites':sum(x.status==PROVEN_EQUIVALENT for x in optimized.records),
            'candidate_records':len(optimized.records),'optimization_ms':opt_ms,
            'ir_effect_score_before':sum(cost(b) for b in original.blocks),
            'ir_effect_score_after':sum(cost(b) for b in optimized.program.blocks),
            'source_elf_text_bytes':text_bytes(src),
            'baseline_aot_text_bytes':text_bytes(d/'baseline'),
            'optimized_aot_text_bytes':text_bytes(d/'optimized'),
            'baseline_aot_launch':before,'optimized_aot_launch':after,
            'median_launch_delta_ms':after['median_ms']-before['median_ms'],
            'verified_status_stdout_stderr':True}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--fixture',choices=NAMES,action='append',help='Repeat to select fixtures; default all four')
    args=p.parse_args(argv)
    if platform.system()!='Linux' or platform.machine() not in ('x86_64','amd64'):raise RuntimeError('requires Linux x86-64')
    if not all(shutil.which(x) for x in ('gcc','as','ld','size')):raise RuntimeError('gcc and GNU binutils required')
    import z3
    names=tuple(dict.fromkeys(args.fixture or NAMES))
    with tempfile.TemporaryDirectory(prefix='chimera-superopt-bench-') as tmp:
        root=Path(tmp);entry=root/'entry.o';checked(['as','--64','-o',entry,FIX/'c_entry.S'])
        results=[benchmark(n,root,entry) for n in names]
    print(json.dumps({'launches_per_variant':RUNS,'warmup_per_variant':5,
                      'scope':'process launch + execution + capture; not kernel throughput or steady-state CPU gain',
                      'text_scope':'ELF .text includes unchanged static runtime; IR scores are structural',
                      'host':platform.platform(),'compiler':checked(['gcc','--version']).decode().splitlines()[0],
                      'z3':z3.get_version_string(),'results':results},indent=2,sort_keys=True))

if __name__=='__main__':main()
