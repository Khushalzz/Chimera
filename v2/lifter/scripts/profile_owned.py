#!/usr/bin/env python3
"""Bounded coverage/profiling of fixed repository-owned CHIMERA fixtures only."""
from __future__ import annotations
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from chimera.__main__ import compiler_for
from chimera.elf import load_supported_elf,MAX_FILE
from chimera.lift import lift_image
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval
from chimera import dbt
from chimera.jit import BackendUnavailable

SCHEMA_VERSION=1
BUILD_TIMEOUT=45
RUN_TIMEOUT=30
TOP_HOT=10
OUTPUT_LIMIT=4*1024*1024
FIXTURE_DIR=ROOT/'tests'/'fixtures'
GAME=ROOT/'examples'/'virtumera'

@dataclass(frozen=True)
class Fixture:
    name:str
    arch:str
    kind:str
    source:str
    expected_status:int|None
    expected_stdout:bytes|None
    rejection_only:bool=False
    allow_vector:bool=False
    allow_linux_runtime:bool=False

FIXTURES={f.name:f for f in (
    Fixture('x86-exit','x86_64','asm','exit42.S',42,b''),
    Fixture('x86-loop','x86_64','asm','loop.S',42,b''),
    Fixture('x86-write','x86_64','asm','write.S',0,b'CHIMERA AOT\n'),
    Fixture('x86-call','x86_64','asm','dbt_static_call.S',42,b''),
    Fixture('x86-bitcount','x86_64','c','dbt_bitcount.c',32,b''),
    Fixture('arm-loop','aarch64','asm','arm_loop.S',15,b''),
    Fixture('arm-memory','aarch64','asm','arm_memory.S',42,b''),
    Fixture('arm-nested','aarch64','asm','arm_nested.S',42,b''),
    Fixture('virtumera','x86_64','game','virtumera.c',0,None),
    Fixture('x86-reject','x86_64','asm','unsupported.S',None,None,True),
    Fixture('x86-vector-fill','x86_64','asm','x86_vector_fill.S',0,b'\x00'+b'\xa7'*32+b'\x00',allow_vector=True),
    Fixture('x86-linux-runtime','x86_64','asm','linux_runtime_owned.S',42,b'',allow_linux_runtime=True),
    Fixture('mini-vm','x86_64','game','mini_vm.c',0,None),
)}
DEFAULT=('x86-loop','x86-bitcount','x86-call','arm-loop','arm-memory','virtumera','x86-reject')
GAME_FLAGS=[
    '-ffreestanding','-fno-builtin','-fno-pie','-fno-pic','-fno-stack-protector',
    '-fno-tree-vectorize','-fno-asynchronous-unwind-tables','-fno-unwind-tables',
    '-fno-optimize-sibling-calls','-fno-if-conversion','-fno-if-conversion2',
    '-fno-jump-tables','-fno-tree-switch-conversion','-mno-red-zone',
]
class MissingTool(RuntimeError):pass
class BuildFailure(RuntimeError):pass

def assert_owned(spec):
    if type(spec) is not Fixture or FIXTURES.get(spec.name) is not spec:
        raise ValueError('only fixed repository-owned fixture specifications are accepted')
def require(exe):
    path=shutil.which(exe)
    if path is None:raise MissingTool(f'{exe} unavailable')
    return path
def source_file(path):
    path=path.resolve(strict=True)
    if not path.is_relative_to(ROOT) or not path.is_file():
        raise BuildFailure('owned source is missing or outside repository')
    return path
def build_command(args):
    result=subprocess.run([str(a) for a in args],capture_output=True,timeout=BUILD_TIMEOUT,check=False)
    if result.returncode:
        raise BuildFailure(f'fixture build exit {result.returncode}: '+result.stderr.decode('utf-8','replace')[-1024:])
def build_owned(spec,work):
    assert_owned(spec)
    dest=work/'owned-fixture.elf'
    if spec.kind=='game':
        entry=work/'entry.o';game=work/'game.o'
        build_command([require('as'),'--64','-o',entry,source_file(GAME/'entry.S')])
        build_command([require('gcc'),'-c','-O1',*GAME_FLAGS,source_file(GAME/spec.source),'-o',game])
        build_command([require('ld'),'-m','elf_x86_64','-s','-static','--build-id=none','-o',dest,entry,game])
    elif spec.arch=='aarch64':
        try:cc=compiler_for('aarch64')
        except RuntimeError as exc:raise MissingTool(str(exc)) from exc
        build_command([*cc,'-nostdlib','-static','-no-pie',
            f'-Wl,-T,{source_file(FIXTURE_DIR/"arm_layout.ld")},--build-id=none,-s,-e,_start',
            source_file(FIXTURE_DIR/spec.source),'-o',dest])
    elif spec.kind=='c':
        build_command([require('gcc'),'-O2','-ffreestanding','-fno-builtin','-fno-tree-vectorize','-fno-unroll-loops',
            '-fno-stack-protector','-fno-pie','-no-pie','-nostdlib','-static','-Wl,-e,_start',
            '-Wl,--build-id=none','-s',source_file(FIXTURE_DIR/spec.source),'-o',dest])
    elif spec.kind=='asm':
        obj=work/'fixture.o'
        build_command([require('as'),'--64','-o',obj,source_file(FIXTURE_DIR/spec.source)])
        build_command([require('ld'),'-m','elf_x86_64','-s','-static','--build-id=none','-o',dest,obj])
    else:raise BuildFailure('unknown owned build kind')
    return dest

def dbt_options(spec):
    assert_owned(spec)
    options={}
    if spec.allow_vector:options['allow_vectors']=True
    if spec.allow_linux_runtime:options['allow_linux_runtime']=True
    return options

def lift_owned(spec,image):
    assert_owned(spec)
    if not (spec.allow_vector or spec.allow_linux_runtime):return lift_image(image)
    if spec.arch!='x86_64' or image.machine!=62:raise ValueError('owned x86 opt-in fixture architecture mismatch')
    from chimera.x86_lifter import lift_x86_image
    return lift_x86_image(image,allow_vector=spec.allow_vector,allow_linux_runtime=spec.allow_linux_runtime)

def count_names(xs):return dict(sorted(Counter(xs).items()))
def static_summary(program):
    ir.validate(program)
    return {
        'blocks':len(program.blocks),
        'unique_guest_pcs':len({b.key.pc for b in program.blocks}),
        'context_blocks':sum(bool(b.key.context) for b in program.blocks),
        'max_context_depth':max((len(b.key.context) for b in program.blocks),default=0),
        'effects':count_names(type(op).__name__ for b in program.blocks for op in b.effects),
        'alu_ops':count_names(op.op for b in program.blocks for op in b.effects if type(op) is ir.Alu),
        'memory_width_bytes':count_names(str(op.out.ty//8 if type(op) is ir.Load else op.src.ty//8)
            for b in program.blocks for op in b.effects if type(op) in (ir.Load,ir.Store)),
        'terminators':count_names(type(b.terminator).__name__ for b in program.blocks),
        'segment_bytes':sum(s.memsz for s in program.segments),
        'stack_bytes':program.stack.size if program.stack else 0,
    }
def hot_summary(program,hot_counts):
    by_pc={}
    for b in program.blocks:by_pc.setdefault(b.key.pc,[]).append(b)
    rows=[]
    for pc,visits in sorted(hot_counts,key=lambda x:(-x[1],x[0]))[:TOP_HOT]:
        blocks=by_pc.get(pc,())
        rows.append({'guest_pc':f'0x{pc:x}','visits':visits,'static_contexts':len(blocks),
                     'static_effects_across_contexts':count_names(type(op).__name__ for b in blocks for op in b.effects),
                     'static_terminators_across_contexts':count_names(type(b.terminator).__name__ for b in blocks)})
    return rows
def bytes_record(data):
    return {'length':len(data),'sha256':hashlib.sha256(data).hexdigest()}
def result_record(status,stdout,stderr):
    return {'status':status,'stdout':bytes_record(stdout),'stderr':bytes_record(stderr)}
def native_owned(path,spec):
    # Called only after normal admission and successful IR/DBT evaluation of an
    # explicitly selected fixed fixture. The executable is this run's own build.
    assert_owned(spec)
    if spec.rejection_only:raise ValueError('rejection-only fixture cannot execute')
    if spec.arch=='aarch64':
        command=[require('qemu-aarch64'),str(path)];method='qemu-user-original'
    else:command=[str(path)];method='native-original'
    env=os.environ.copy()
    if spec.arch=='aarch64':env={k:v for k,v in env.items() if not k.startswith('QEMU_')}
    result=subprocess.run(command,capture_output=True,check=False,timeout=RUN_TIMEOUT,env=env)
    if len(result.stdout)+len(result.stderr)>OUTPUT_LIMIT:
        raise RuntimeError('owned fixture exceeded expected output budget')
    return method,(result.returncode,result.stdout,result.stderr)

def blank_record(spec):
    return {'fixture':spec.name,'architecture':spec.arch,'verdict':'not_run','phase':'build',
        'reason':None,'elf_sha256':None,'build_seconds':None,'lift_seconds':None,'static':None,
        'reference_seconds':None,'reference':None,'jit_seconds':None,'dbt':None,
        'original_seconds':None,'original':None,'exact_parity':None}
def elapsed(start):return round(time.perf_counter()-start,6)

def profile_owned(spec):
    assert_owned(spec);report=blank_record(spec)
    def fail(verdict,reason):report.update(verdict=verdict,reason=str(reason));return report
    try:
        with tempfile.TemporaryDirectory(prefix='chimera-owned-profile-') as td:
            start=time.perf_counter()
            try:
                path=build_owned(spec,Path(td))
                with path.open('rb') as f:data=f.read(MAX_FILE+1)
                if len(data)>MAX_FILE:raise BuildFailure('owned ELF exceeds loader file budget')
                report['elf_sha256']=hashlib.sha256(data).hexdigest()
            finally:report['build_seconds']=elapsed(start)
            report['phase']='lift';start=time.perf_counter()
            try:
                image=load_supported_elf(path)
                expected_machine={'x86_64':62,'aarch64':183}[spec.arch]
                if image.machine!=expected_machine:raise ValueError('owned fixture architecture mismatch')
                program=lift_owned(spec,image);report['static']=static_summary(program)
            except ValueError as exc:
                return fail('expected_rejection' if spec.rejection_only else 'rejected',exc)
            finally:report['lift_seconds']=elapsed(start)
            if spec.rejection_only:return fail('unexpected_admission','rejection-only fixture admitted; never executed')
            report['phase']='dbt_admission'
            try:dbt.admit(program,**dbt_options(spec))
            except ValueError as exc:return fail('dbt_rejected',exc)
            report['phase']='reference';start=time.perf_counter()
            try:reference=ir_eval(program,max_steps=dbt.MAX_STEPS,output_limit=OUTPUT_LIMIT)
            finally:report['reference_seconds']=elapsed(start)
            expected=(reference.status,reference.stdout,reference.stderr)
            report['reference']=result_record(*expected)
            if reference.fault:return fail('reference_fault',reference.fault)
            report['phase']='dbt';start=time.perf_counter()
            try:result=dbt.execute(program,timeout=RUN_TIMEOUT,output_limit=OUTPUT_LIMIT,**dbt_options(spec))
            finally:report['jit_seconds']=elapsed(start)
            actual=(result.status,result.stdout,result.stderr)
            report['dbt']={**result_record(*actual),'fault':result.fault,'steps':result.steps,
                'compiled_blocks':result.compiled_blocks,'memory_reads':result.memory_reads,
                'memory_writes':result.memory_writes,
                'block_visits':sum(n for _,n in result.hot_counts),'visited_unique_pcs':len(result.hot_counts),
                'hot_pcs':hot_summary(program,result.hot_counts)}
            if result.fault:return fail('dbt_fault',result.fault)
            report['phase']='original';start=time.perf_counter()
            try:method,original=native_owned(path,spec)
            finally:report['original_seconds']=elapsed(start)
            report['original']={**result_record(*original),'method':method}
            parity=actual==expected==original
            report['exact_parity']=parity
            known_ok=(spec.expected_status is None or original[0]==spec.expected_status) and (
                spec.expected_stdout is None or original[1]==spec.expected_stdout) and original[2]==b''
            report['phase']='comparison'
            if not parity or not known_ok:return fail('mismatch','exact byte/status parity or fixture expectation failed')
            return fail('verified','exact reference, DBT and original byte/status parity')
    except (MissingTool,BackendUnavailable) as exc:return fail('unavailable',exc)
    except (BuildFailure,OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:return fail('error',exc)

def make_report(names):
    return {'schema_version':SCHEMA_VERSION,'scope':'fixed repository-owned fixtures',
        'timing_note':'seconds; jit_seconds includes lazy compilation and dispatch, not execution-only',
        'results':[profile_owned(FIXTURES[name]) for name in dict.fromkeys(names)]}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture',action='append',choices=tuple(FIXTURES),help='select fixed fixture; repeat for several')
    parser.add_argument('--trust-owned-fixtures',action='store_true',help='explicitly trust the fixed local fixture sources; originals are executed')
    args=parser.parse_args(argv)
    if not args.trust_owned_fixtures:parser.error('explicit --trust-owned-fixtures required')
    if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64'):
        parser.error('this bounded profile requires native x86-64 Linux')
    names=DEFAULT if args.fixture is None else tuple(args.fixture)
    report=make_report(names);print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if all(r['verdict'] in ('verified','expected_rejection') for r in report['results']) else 1

if __name__=='__main__':raise SystemExit(main())
