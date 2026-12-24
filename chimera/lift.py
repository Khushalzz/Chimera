"""Stable whole-program AOT entry: x86/AArch64 decode -> typed guest IR -> C."""
from .elf import load_supported_elf
from .x86_lifter import lift_x86_image,lift_x86_dynamic,Unsupported
from .arm_lifter import lift_arm_image
from .c_lowerer import emit_c as lower_c
def lift_image(image,*,dynamic_calls=False,allow_vector=False,allow_linux_runtime=False):
    if allow_linux_runtime and (dynamic_calls or image.machine!=62):raise Unsupported('virtual Linux runtime requires static x86-64 input')
    if allow_vector and (dynamic_calls or image.machine!=62):raise Unsupported('legacy vector opt-in requires static x86-64 input')
    if dynamic_calls:
        if image.machine!=62:raise Unsupported("dynamic calls currently require x86-64 input")
        return lift_x86_dynamic(image)
    if image.machine==62:return lift_x86_image(image,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime)
    if image.machine==183:return lift_arm_image(image)
    raise Unsupported('unsupported guest architecture')
def emit_c(image,*,opt_verify=False,freestanding=False,dynamic_calls=False,allow_vector=False,allow_linux_runtime=False):
    program=lift_image(image,dynamic_calls=dynamic_calls,allow_vector=allow_vector,allow_linux_runtime=allow_linux_runtime)
    if opt_verify:
        from collections import Counter
        import json,sys
        from .ir.optimize import optimize_verified
        from .verify.smt import verify_equivalent
        result=optimize_verified(program,verify_equivalent,exit_live_flags=())
        print("CHIMERA verified optimization: "+json.dumps(dict(Counter(r.status for r in result.records))),file=sys.stderr)
        program=result.program
    return lower_c(program,freestanding=freestanding)
def lift_elf(path):return emit_c(load_supported_elf(path))
translate=emit_c
