"""Single-byte reflected CRC-32/CRC-32C steps and a GF(2) linear-basis form.

Each step maps an explicit 32-bit state and one byte to a new 32-bit state.
It applies neither the initial 0xFFFFFFFF complement nor the final complement.

For a fixed polynomial, the eight-bit recurrence is linear over GF(2) in the
combined 40-bit input (32 state bits plus 8 data bits): T(x ^ y) = T(x) ^ T(y)
and T(0) = 0.  A linear map is determined by its images on the 40 unit basis
vectors, so XORing the precomputed images of the active input bits is an
independent implementation.  Equality on zero and all 40 basis vectors proves
equality on all 2**40 possible inputs for each polynomial.
"""

MASK32 = 0xFFFFFFFF
MASK8 = 0xFF

IEEE_CRC32_POLY = 0xEDB88320
CRC32C_POLY = 0x82F63B78


def recurrence_step(state, byte, poly):
    """Update one reflected CRC state by one byte using eight bit rounds."""
    state &= MASK32
    byte &= MASK8
    poly &= MASK32
    for _ in range(8):
        feedback = (state & 1) ^ (byte & 1)
        state = (state >> 1) ^ (poly if feedback else 0)
        byte >>= 1
    return state & MASK32


def crc32_step(state, byte):
    """Reflected IEEE CRC-32 single-byte step (no init/final complement)."""
    return recurrence_step(state, byte, IEEE_CRC32_POLY)


def crc32c_step(state, byte):
    """Reflected CRC-32C single-byte step (no init/final complement)."""
    return recurrence_step(state, byte, CRC32C_POLY)


def _shift_eight(state, poly):
    """Apply the reflected one-bit shift recurrence eight times."""
    state &= MASK32
    for _ in range(8):
        state = (state >> 1) ^ (poly if state & 1 else 0)
    return state & MASK32


def build_linear_basis(poly):
    """Return the 40 images: 32 state-bit images, then 8 byte-bit images."""
    poly &= MASK32
    state_images = [_shift_eight(1 << bit, poly) for bit in range(32)]
    byte_images = [_shift_eight(1 << bit, poly) for bit in range(8)]
    return tuple(state_images + byte_images)


def linear_basis_step(state, byte, basis):
    """XOR precomputed GF(2) basis images for the set bits of state and byte."""
    if len(basis) != 40:
        raise ValueError("basis must contain 40 images")
    state &= MASK32
    byte &= MASK8
    result = 0
    for bit in range(32):
        if state & (1 << bit):
            result ^= basis[bit]
    for bit in range(8):
        if byte & (1 << bit):
            result ^= basis[32 + bit]
    return result & MASK32


CRC32_BASIS = build_linear_basis(IEEE_CRC32_POLY)
CRC32C_BASIS = build_linear_basis(CRC32C_POLY)


def crc32_basis_step(state, byte):
    """IEEE CRC-32 step evaluated through its GF(2) linear basis."""
    return linear_basis_step(state, byte, CRC32_BASIS)


def crc32c_basis_step(state, byte):
    """CRC-32C step evaluated through its GF(2) linear basis."""
    return linear_basis_step(state, byte, CRC32C_BASIS)


def crc_bytes(data, step, init=0xFFFFFFFF, final_xor=0xFFFFFFFF):
    """Run a single-byte step over bytes, with init/final masks kept outside."""
    state = init & MASK32
    for byte in data:
        state = step(state, byte)
    return (state ^ final_xor) & MASK32
