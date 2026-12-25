"""Bit-vector add/subtract flags for 8/16/32/64-bit widths."""


def _prep(a, b, width):
    if width not in (8, 16, 32, 64):
        raise ValueError("width must be 8, 16, 32, or 64")
    mask = (1 << width) - 1
    return a & mask, b & mask, mask, 1 << (width - 1)


def add_flags(a, b, width):
    a, b, mask, sign_bit = _prep(a, b, width)
    total = a + b
    result = total & mask
    zero = int(result == 0)
    sign = int(bool(result & sign_bit))
    carry = int(total > mask)
    overflow = int(((~(a ^ b)) & (a ^ result) & sign_bit) != 0)
    return result, zero, sign, carry, overflow


def sub_flags(a, b, width):
    a, b, mask, sign_bit = _prep(a, b, width)
    result = (a - b) & mask
    zero = int(result == 0)
    sign = int(bool(result & sign_bit))
    carry = int(a < b)  # x86 borrow is CF
    overflow = int(((a ^ b) & (a ^ result) & sign_bit) != 0)
    return result, zero, sign, carry, overflow
