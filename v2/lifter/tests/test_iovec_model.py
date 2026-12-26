"""Unit tests for the synthetic iovec parser."""

import unittest

from chimera.verify.iovec_model import (
    IOVEC_SIZE,
    MAX_IOVEC_COUNT,
    MAX_OUTPUT_BYTES,
    IovecError,
    parse_iovec_table,
)


def pack_iovecs(*entries):
    """Pack (offset, length) pairs as little-endian 64-bit iovec records."""
    return b"".join(
        pointer.to_bytes(8, "little") + length.to_bytes(8, "little")
        for pointer, length in entries
    )


class IovecModelTests(unittest.TestCase):
    def test_valid_multiple_vectors(self):
        # Table has three entries and therefore occupies 48 bytes.
        table = pack_iovecs((48, 5), (53, 4), (48, 5))
        buffer = table + b"alphabeta"

        result = parse_iovec_table(buffer, 3)

        self.assertIsInstance(result, bytes)
        self.assertEqual(result, b"alphabetaalpha")

    def test_empty_count(self):
        self.assertEqual(parse_iovec_table(b"", 0), b"")
        # Count zero consumes no table bytes and returns no output.
        self.assertEqual(parse_iovec_table(b"not a table", 0), b"")

    def test_zero_length_payload_ignores_pointer(self):
        table = pack_iovecs((0xFFFFFFFFFFFFFFFF, 0), (32, 3))
        buffer = table + b"abc"

        result = parse_iovec_table(buffer, 2)

        self.assertEqual(result, b"abc")

        # A zero-length pointer inside the table is ignored as well.
        overlapping_zero_table = pack_iovecs((3, 0), (33, 2))
        overlapping_zero_buffer = overlapping_zero_table + b"abc"
        self.assertEqual(
            parse_iovec_table(overlapping_zero_buffer, 2), b"bc"
        )

    def test_table_out_of_bounds(self):
        self.assertIs(
            parse_iovec_table(b"\x00" * (IOVEC_SIZE - 1), 1),
            IovecError.TABLE_OUT_OF_BOUNDS,
        )
        self.assertIs(
            parse_iovec_table(b"\x00" * (2 * IOVEC_SIZE - 1), 2),
            IovecError.TABLE_OUT_OF_BOUNDS,
        )

    def test_later_bad_payload_after_good_one(self):
        # First vector [32, 35) is valid; second needs bytes [34, 36), but the
        # buffer ends at 35.
        table = pack_iovecs((32, 3), (34, 2))
        buffer = table + b"abc"

        result = parse_iovec_table(buffer, 2)

        self.assertIs(result, IovecError.PAYLOAD_OUT_OF_BOUNDS)
        self.assertNotIsInstance(result, bytes)

    def test_count_overflow(self):
        too_many = MAX_IOVEC_COUNT + 1
        buffer = b"\x00" * (too_many * IOVEC_SIZE)

        self.assertIs(
            parse_iovec_table(buffer, too_many),
            IovecError.COUNT_OVERFLOW,
        )

    def test_maximum_entry_count_is_accepted(self):
        payload_offset = MAX_IOVEC_COUNT * IOVEC_SIZE
        entries = [(payload_offset, 4)]
        entries.extend((0xFFFFFFFFFFFFFFFF, 0) for _ in range(15))
        table = pack_iovecs(*entries)
        buffer = table + b"wxyz"

        self.assertEqual(
            parse_iovec_table(buffer, MAX_IOVEC_COUNT), b"wxyz"
        )

    def test_total_cap(self):
        # Reusing one payload keeps the input compact while the entries still
        # contribute more than 4 MiB in total to the output.
        chunk_length = MAX_OUTPUT_BYTES // 4 + 1
        chunk = b"\x5a" * chunk_length
        payload_offset = 4 * IOVEC_SIZE
        table = pack_iovecs(
            (payload_offset, chunk_length),
            (payload_offset, chunk_length),
            (payload_offset, chunk_length),
            (payload_offset, chunk_length),
        )
        buffer = table + chunk

        self.assertIs(
            parse_iovec_table(buffer, 4), IovecError.OUTPUT_TOO_LARGE
        )

    def test_exact_total_cap_is_accepted(self):
        chunk_length = MAX_OUTPUT_BYTES // 4
        chunk = b"\x3c" * chunk_length
        payload_offset = 4 * IOVEC_SIZE
        table = pack_iovecs(
            (payload_offset, chunk_length),
            (payload_offset, chunk_length),
            (payload_offset, chunk_length),
            (payload_offset, chunk_length),
        )
        buffer = table + chunk

        result = parse_iovec_table(buffer, 4)

        self.assertIsInstance(result, bytes)
        self.assertEqual(len(result), MAX_OUTPUT_BYTES)
        self.assertEqual(result, chunk * 4)

    def test_overlapping_table_payload(self):
        # The second vector [24, 32) is inside the 32-byte table and is also
        # entirely within the buffer.
        table = pack_iovecs((32, 3), (24, 8))
        buffer = table + b"abc" + b"12345"

        result = parse_iovec_table(buffer, 2)

        self.assertEqual(result, b"abc" + table[24:32])

    def test_raw_endian(self):
        raw_table = (
            b"\x20\x00\x00\x00\x00\x00\x00\x00"  # pointer 32, little-endian
            b"\x03\x00\x00\x00\x00\x00\x00\x00"  # length 3, little-endian
            b"\x24\x00\x00\x00\x00\x00\x00\x00"  # pointer 36, little-endian
            b"\x02\x00\x00\x00\x00\x00\x00\x00"  # length 2, little-endian
        )
        payload = b"ABC" + b"\x00" + b"YZ"

        result = parse_iovec_table(raw_table + payload, 2)

        self.assertEqual(result, b"ABCYZ")

        # Re-encoding the same logical table as big-endian must not parse as
        # valid little-endian offsets/lengths.
        big_endian_table = (
            (32).to_bytes(8, "big")
            + (3).to_bytes(8, "big")
            + (36).to_bytes(8, "big")
            + (2).to_bytes(8, "big")
        )
        self.assertIs(
            parse_iovec_table(big_endian_table + payload, 2),
            IovecError.PAYLOAD_OUT_OF_BOUNDS,
        )

    def test_invalid_inputs_return_errors(self):
        with self.subTest("negative count"):
            self.assertIs(
                parse_iovec_table(b"", -1), IovecError.INVALID_COUNT
            )
        with self.subTest("non-integer count"):
            self.assertIs(
                parse_iovec_table(b"", "0"), IovecError.INVALID_COUNT
            )
        with self.subTest("mutable buffer"):
            self.assertIs(
                parse_iovec_table(bytearray(), 0), IovecError.INVALID_BUFFER
            )


if __name__ == "__main__":
    unittest.main()
