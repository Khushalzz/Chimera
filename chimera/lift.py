"""Stable whole-program AOT entry: x86 decoder -> typed guest IR -> C."""
from .elf import load_elf
from .x86_lifter import lift_x86_image,Unsupported
from .c_lowerer import emit_c as lower_c

def emit_c(image,*,opt_verify=False):
    program=lift_x86_image(image)
    if opt_verify:
        from collections import Counter
        import json,sys
        from .ir.optimize import optimize_verified
        from .verify.smt import verify_equivalent
        result=optimize_verified(program,verify_equivalent,exit_live_flags=())
        print("CHIMERA verified optimization: "+json.dumps(dict(Counter(r.status for r in result.records))),file=sys.stderr)
        program=result.program
    return lower_c(program)
def lift_elf(path):
    return emit_c(load_elf(path))
translate=emit_c
