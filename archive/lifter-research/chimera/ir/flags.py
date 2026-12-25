"""Full x86-style flag results for 8/16/32/64-bit arithmetic and logic."""

from ..bitvector import add_flags, sub_flags


def _parity(result):
    return int((result & 0xFF).bit_count() % 2 == 0)


def add_full(a, b, width):
    result, zf, sf, cf, of = add_flags(a, b, width)
    pf = _parity(result)
    af = int((a & 0xF) + (b & 0xF) > 0xF)
    return result, zf, sf, cf, of, pf, af


def sub_full(a, b, width):
    result, zf, sf, cf, of = sub_flags(a, b, width)
    pf = _parity(result)
    af = int((a & 0xF) < (b & 0xF))
    return result, zf, sf, cf, of, pf, af


def logic_full(result, width):
    if width not in (8, 16, 32, 64):
        raise ValueError("unsupported width")
    mask = (1 << width) - 1
    result &= mask
    zf = int(result == 0)
    sf = int(bool(result & (1 << (width - 1))))
    pf = _parity(result)
    return result, zf, sf, 0, 0, pf, None
