"""Deterministic parser for a bounded, synthetic 64-bit iovec table.

This is an educational virtual-terminal I/O model.  The supplied ``bytes``
buffer is treated as an immutable synthetic address space in which every
pointer is a zero-based byte offset.  The table starts at offset 0 and uses
little-endian Linux-style records: an unsigned 64-bit pointer followed by an
unsigned 64-bit length.

No host memory addresses, files, terminals, or other I/O are used.
"""

from __future__ import annotations

from enum import Enum
import struct
from typing import Union

IOVEC_SIZE = 16
MAX_IOVEC_COUNT = 16
MAX_OUTPUT_BYTES = 4 * 1024 * 1024

_IOVEC_STRUCT = struct.Struct("<QQ")


class IovecError(Enum):
    """Explicit failures returned by :func:`parse_iovec_table`."""

    INVALID_COUNT = "invalid_count"
    COUNT_OVERFLOW = "count_overflow"
    INVALID_BUFFER = "invalid_buffer"
    TABLE_OUT_OF_BOUNDS = "table_out_of_bounds"
    PAYLOAD_OUT_OF_BOUNDS = "payload_out_of_bounds"
    OUTPUT_TOO_LARGE = "output_too_large"


def parse_iovec_table(buffer: bytes, count: int) -> Union[bytes, IovecError]:
    """Parse ``count`` little-endian iovec entries from the start of ``buffer``.

    ``buffer`` must be immutable ``bytes``.  Pointers are synthetic zero-based
    offsets into that buffer.  A zero-length entry contributes no bytes and
    ignores its pointer entirely.

    All table entries, nonzero payload ranges and
    the cumulative output limit are validated before any output bytes are
    assembled.  Bounds checks use subtraction rather than ``offset + length``
    so the check remains safe even if it is translated to fixed-width integer
    arithmetic.  On failure, an :class:`IovecError` member is returned and no
    partial output is produced.

    Because the input is immutable, overlapping table and payload bytes are
    safe and remain their original bytes throughout this toy model.

    Validation order is deterministic: count, buffer type, table bounds, each
    nonzero payload range in table order, then total output
    size.
    """
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return IovecError.INVALID_COUNT
    if count > MAX_IOVEC_COUNT:
        return IovecError.COUNT_OVERFLOW
    if not isinstance(buffer, bytes):
        return IovecError.INVALID_BUFFER

    buffer_length = len(buffer)
    if count > buffer_length // IOVEC_SIZE:
        return IovecError.TABLE_OUT_OF_BOUNDS

    # Prevalidate and parse the complete table before inspecting payloads.
    entries = [
        _IOVEC_STRUCT.unpack_from(buffer, index * IOVEC_SIZE)
        for index in range(count)
    ]

    # Prevalidate every nonzero payload range before assembling any output.
    spans = []
    for pointer, length in entries:
        if length == 0:
            # Zero-length payloads impose no requirement on the pointer.
            continue

        # Subtraction-based bounds check: the tail must be at least as long
        # as the requested payload.
        if pointer > buffer_length or length > buffer_length - pointer:
            return IovecError.PAYLOAD_OUT_OF_BOUNDS
        spans.append((pointer, length))

    # Subtraction-based cumulative cap check, inclusive of exactly 4 MiB.
    total = 0
    for _, length in spans:
        if length > MAX_OUTPUT_BYTES - total:
            return IovecError.OUTPUT_TOO_LARGE
        total += length

    view = memoryview(buffer)
    return b"".join(
        bytes(view[pointer:][:length]) for pointer, length in spans
    )


__all__ = [
    "IOVEC_SIZE",
    "MAX_IOVEC_COUNT",
    "MAX_OUTPUT_BYTES",
    "IovecError",
    "parse_iovec_table",
]
