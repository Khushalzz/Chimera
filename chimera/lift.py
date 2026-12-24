"""Stable whole-program AOT entry: x86/AArch64 decode -> typed guest IR -> C."""
from .elf import load_supported_elf
from .x86_lifter import lift_x86_image,Unsupported
from .arm_lifter import lift_arm_image
from .c_lowerer import emit_c as lower_c
def lift_image(image):
    if image.machine==62:return lift_x86_image(image)
    if image.machine==183:return lift_arm_image(image)
    raise Unsupported('unsupported guest architecture')
def emit_c(image):return lower_c(lift_image(image))
def lift_elf(path):return emit_c(load_supported_elf(path))
translate=emit_c
