"""Compile only the owned fixture; compare measured process latency and code size."""
import json,platform,shutil,statistics,subprocess,tempfile,time
from pathlib import Path
from collections import Counter
from chimera.elf import load_elf
from chimera.x86_lifter import lift_x86_image
from chimera.ir.reference import ir_eval
from chimera.ir.optimize import optimize_verified
from chimera.verify.smt import verify_equivalent
from chimera.c_lowerer import emit_c
ROOT=Path(__file__).resolve().parents[1];FIXTURE=ROOT/'tests/fixtures/flag_bench.S'
def run(args,check=True):return subprocess.run([str(x) for x in args],capture_output=True,check=check,timeout=60)
def output(exe):
    r=run([exe],False);return r.returncode,r.stdout,r.stderr
def text_size(exe):return next(int(row.split()[1]) for row in run(['size','-A',exe]).stdout.decode().splitlines() if row.split() and row.split()[0]=='.text')
def ref(p):
    r=ir_eval(p,max_steps=2000000);assert r.fault is None,r.fault
    return r.status,r.stdout,r.stderr
def main():
    if platform.machine().lower() not in ('x86_64','amd64'):raise RuntimeError('x86 host required')
    for tool in ('as','ld','gcc','size'):
        if not shutil.which(tool):raise RuntimeError('missing '+tool)
    with tempfile.TemporaryDirectory() as td:
        w=Path(td);obj=w/'fixture.o';original=w/'fixture'
        run(['as','--64','-o',obj,FIXTURE]);run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',original,obj])
        expected=output(original);p=lift_x86_image(load_elf(original));result=optimize_verified(p,verify_equivalent,exit_live_flags=())
        assert ref(p)==expected and ref(result.program)==expected
        exes=[];metrics=[]
        for name,program in [('baseline',p),('proven_opt',result.program)]:
            src=emit_c(program);c=w/(name+'.c');c.write_text(src);exe=w/name
            run(['gcc','-std=c11','-O2','-static',c,'-o',exe]);assert output(exe)==expected
            exes.append(exe);metrics.append({'name':name,'generated_c_lines':len(src.splitlines()),'text_bytes':text_size(exe)})
        for _ in range(5):
            for exe in exes:assert output(exe)==expected
        samples=[[],[]]
        for i in range(50):
            for n in ((0,1) if i%2==0 else (1,0)):
                start=time.perf_counter_ns();actual=output(exes[n]);elapsed=time.perf_counter_ns()-start
                assert actual==expected;samples[n].append(elapsed/1e6)
        for i,m in enumerate(metrics):m.update(samples=50,median_warm_process_ms=statistics.median(samples[i]))
        print(json.dumps({'fixture':'flag_bench.S','proof_status_counts':dict(Counter(r.status for r in result.records)), 'changed_blocks':sum(a!=b for a,b in zip(p.blocks,result.program.blocks)),'metrics':metrics,'host':platform.machine(),'compiler':run(['gcc','--version']).stdout.decode().splitlines()[0], 'observation':'50 alternating warm process launches per variant; includes process startup and stdout capture; static .text includes libc; excludes compilation'},indent=2))
if __name__=='__main__':main()
