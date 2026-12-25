"""Command-line entry for exact, bounded raw pure leaf function bytes."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
from .leaf_x86 import lift_x86
from .aarch64 import lift_aarch64
from .ir import evaluate
from .jit import compile_program,emit_object
def main(argv=None):
    parser=argparse.ArgumentParser(description='Lift an explicitly bounded raw x86-64 or AArch64 integer leaf function (not a full executable)')
    parser.add_argument('input',type=Path);parser.add_argument('--guest',required=True,choices=('x86_64','aarch64'))
    parser.add_argument('--argc',type=int,required=True);parser.add_argument('--result-width',type=int,choices=(32,64),default=64)
    parser.add_argument('--backend',choices=('reference','jit','object'),default='reference')
    parser.add_argument('--args',nargs='*',default=[],type=lambda x:int(x,0));parser.add_argument('--target',choices=('x86_64','aarch64','riscv64'))
    parser.add_argument('--output',type=Path)
    args=parser.parse_args(argv)
    try:
        if not args.input.is_file():raise ValueError('input must be a regular raw function file')
        with args.input.open('rb') as f:code=f.read(1025)
        p=(lift_x86 if args.guest=='x86_64' else lift_aarch64)(code,argc=args.argc,result_width=args.result_width)
        if args.backend=='object':
            if not args.target or not args.output or args.args:raise ValueError('object mode requires target and new output path, no args')
            if args.input.resolve()==args.output.resolve():raise ValueError('input and output must differ')
            obj=emit_object(p,args.target)
            with args.output.open('xb') as f:f.write(obj)
            print(json.dumps({'backend':'native-relocatable-object','target':args.target,'bytes':len(obj)}))
        else:
            if args.target or args.output:raise ValueError('target/output only valid for object mode')
            result=evaluate(p,args.args) if args.backend=='reference' else compile_program(p)(*args.args)
            print(json.dumps({'backend':args.backend,'guest':args.guest,'result':result}))
        return 0
    except (OSError,ValueError,TypeError,RuntimeError) as exc:print(f'chimera: {exc}',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
