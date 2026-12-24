"""Stable whole-program AOT entry: x86 decoder -> typed guest IR -> C."""
from .elf import load_elf
from .x86_lifter import lift_x86_image,Unsupported
from .c_lowerer import emit_c as lower_c

def emit_c(image):
    return lower_c(lift_x86_image(image))
def lift_elf(path):
    return emit_c(load_elf(path))
translate=emit_c
