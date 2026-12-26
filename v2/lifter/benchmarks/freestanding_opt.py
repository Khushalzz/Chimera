"""Measured optimization snapshot on owned C fixtures; proof per changed block."""
from collections import Counter
import json,platform,shutil,statistics,subprocess,tempfile,time
from pathlib import Path
from chimera.elf import load_elf
from chimera.lift import lift_image
from chimera.ir.reference import ir_eval
from chimera.c_lowerer import emit_c
from chimera.ir.optimize import optimize_verified
from chimera.verify.smt import verify_equivalent
ROOT=Path(__file__).resolve().parents[1];FIX=ROOT/'tests/fixtures'
FLAGS=['-ffreestanding','-fno-builtin','-fno-pie','-fno-pic','-fno-stack-protector','-fno-tree-vectorize','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-optimize-sibling-calls']
def run(args,check=True):return subprocess.run([str(x) for x in args],capture_output=True,check=check,timeout=120)
def output(exe):
    p=run([exe],False);return p.returncode,p.stdout,p.stderr
def text_size(exe):
    return next(int(row.split()[1]) for row in run(['size','-A',exe]).stdout.decode().splitlines() if row.split() and row.split()[0]=='.text')
def reference(p):
    r=ir_eval(p);assert r.fault is None,r.fault
    return r.status,r.stdout,r.stderr
def main():
    if platform.machine() not in ('x86_64','amd64'):raise RuntimeError('x86-64 Linux host required')
    for x in ('gcc','as','ld','size'):
        if not shutil.which(x):raise RuntimeError('missing '+x)
    results=[]
    with tempfile.TemporaryDirectory() as td:
        w=Path(td);entry=w/'entry.o';run(['as','--64','-o',entry,FIX/'c_entry.S'])
        for fixture in ('crc32','sort','fib_recursive','bits'):
            for opt in (1,2):
                key=f'{fixture}-O{opt}';obj=w/(key+'.o');original=w/(key+'-orig')
                run(['gcc','-c','-O'+str(opt),*FLAGS,FIX/f'c_{fixture}.c','-o',obj])
                run(['ld','-m','elf_x86_64','-s','-static','--build-id=none','-o',original,entry,obj])
                expected=output(original)
                assert expected==(42,b'',b''),expected
                p=lift_image(load_elf(original),dynamic_calls=(fixture=='fib_recursive'))
                rv=optimize_verified(p,verify_equivalent,exit_live_flags=())
                by_key={r.key:r.status for r in rv.records}
                changed=[a.key for a,b in zip(p.blocks,rv.program.blocks) if a!=b]
                assert all(by_key[k]=='PROVEN_EQUIVALENT' for k in changed)
                assert reference(p)==expected==reference(rv.program)
                exes=[];metrics=[]
                for label,program in [('baseline',p),('verified',rv.program)]:
                    c=w/(key+'-'+label+'.c');src=emit_c(program);c.write_text(src)
                    exe=w/(key+'-'+label);run(['gcc','-O2','-std=c11','-static',c,'-o',exe])
                    assert output(exe)==expected;exes.append(exe)
                    metrics.append({'variant':label,'c_loc':len(src.splitlines()),'text_bytes':text_size(exe)})
                for _ in range(5):
                    for exe in exes:assert output(exe)==expected
                samples=[[],[]]
                for n in range(50):
                    for i in ((0,1) if n%2==0 else (1,0)):
                        t=time.perf_counter_ns();out=output(exes[i]);elapsed=time.perf_counter_ns()-t
                        assert out==expected;samples[i].append(elapsed/1e6)
                for i,m in enumerate(metrics):m.update(samples=len(samples[i]),median_process_ms=statistics.median(samples[i]))
                result={'fixture':fixture,'gcc_optimization':'O'+str(opt),'dynamic_calls':fixture=='fib_recursive','changed_blocks':len(changed),'proof_status_counts':{'PROVEN_EQUIVALENT':0,'COUNTEREXAMPLE':0,'UNSUPPORTED':0,**dict(Counter(r.status for r in rv.records))},'proof_records':[{'pc':hex(r.key.pc),'context':[hex(x) for x in r.key.context],'status':r.status,'reason':r.reason,'live_flags':list(r.live_flags)} for r in rv.records],'metrics':metrics}
                results.append(result)
    print(json.dumps({'compiler':run(['gcc','--version']).stdout.decode().splitlines()[0],'host':platform.machine(),'observation':'50 alternating warm launches each, process startup and capture included, static libc text included; no compilation time; no speedup generalization','fixtures':results},indent=2))
if __name__=='__main__':main()
