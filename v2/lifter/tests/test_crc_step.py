import unittest

from chimera.verify import crc_step as crc


def run_chunks(chunks, step, init=0xFFFFFFFF, final_xor=0xFFFFFFFF):
    state = init & crc.MASK32
    for chunk in chunks:
        for byte in chunk:
            state = step(state, byte)
    return (state ^ final_xor) & crc.MASK32


class TestCRCStep(unittest.TestCase):
    def test_known_answer_standard_init_final(self):
        data = b"123456789"
        self.assertEqual(
            crc.crc_bytes(data, crc.crc32_step),
            0xCBF43926,
        )
        self.assertEqual(
            crc.crc_bytes(data, crc.crc32c_step),
            0xE3069283,
        )

    def test_known_answer_raw_seeds(self):
        data = b"123456789"
        cases = (
            (crc.crc32_step, 0x00000000, 0x2DFD2D88),
            (crc.crc32_step, 0x12345678, 0xE7FD94D5),
            (crc.crc32_step, 0xFFFFFFFF, 0x340BC6D9),
            (crc.crc32c_step, 0x00000000, 0x58E3FA20),
            (crc.crc32c_step, 0x12345678, 0x9C3D13C9),
            (crc.crc32c_step, 0xFFFFFFFF, 0x1CF96D7C),
        )
        for step, seed, expected in cases:
            with self.subTest(step=step.__name__, seed=hex(seed)):
                self.assertEqual(
                    crc.crc_bytes(data, step, init=seed, final_xor=0),
                    expected,
                )
                self.assertEqual(
                    crc.crc_bytes(b"", step, init=seed, final_xor=0),
                    seed,
                )

    def test_little_endian_byte_order(self):
        word = 0x12345678
        little = word.to_bytes(4, "little")
        big = word.to_bytes(4, "big")
        self.assertEqual(little, bytes([0x78, 0x56, 0x34, 0x12]))
        cases = (
            (crc.crc32_step, 0x5092782D, 0xB5F6F167),
            (crc.crc32c_step, 0x4DECE20C, 0xBCFF6E75),
        )
        for step, little_expected, big_expected in cases:
            with self.subTest(step=step.__name__):
                little_raw = crc.crc_bytes(
                    little, step, init=0xFFFFFFFF, final_xor=0
                )
                big_raw = crc.crc_bytes(
                    big, step, init=0xFFFFFFFF, final_xor=0
                )
                self.assertEqual(little_raw, little_expected)
                self.assertEqual(big_raw, big_expected)
                self.assertNotEqual(little_raw, big_raw)

    def test_chunk_composition(self):
        data = b"123456789"
        chunks = (b"123", b"", b"456", b"789")
        for step, expected in (
            (crc.crc32_step, 0xCBF43926),
            (crc.crc32c_step, 0xE3069283),
        ):
            with self.subTest(step=step.__name__):
                whole = run_chunks((data,), step)
                split = run_chunks(chunks, step)
                self.assertEqual(split, whole)
                self.assertEqual(split, expected)
                for cut in range(len(data) + 1):
                    self.assertEqual(
                        run_chunks((data[:cut], data[cut:]), step),
                        expected,
                    )
                raw_seed = 0x12345678
                self.assertEqual(
                    run_chunks(chunks, step, raw_seed, 0),
                    crc.crc_bytes(data, step, init=raw_seed, final_xor=0),
                )

    def test_crc32_and_crc32c_mismatch(self):
        data = b"123456789"
        crc32_value = crc.crc_bytes(data, crc.crc32_step)
        crc32c_value = crc.crc_bytes(data, crc.crc32c_step)
        self.assertNotEqual(crc32_value, crc32c_value)
        self.assertNotEqual(
            crc.crc32_step(0xFFFFFFFF, 0x00),
            crc.crc32c_step(0xFFFFFFFF, 0x00),
        )
        self.assertNotEqual(crc.CRC32_BASIS, crc.CRC32C_BASIS)

    def test_basis_equivalence_on_zero_and_all_40_basis_vectors(self):
        inputs = [(0, 0)]
        inputs.extend((1 << bit, 0) for bit in range(32))
        inputs.extend((0, 1 << bit) for bit in range(8))
        self.assertEqual(len(inputs), 41)
        for name, poly, step, basis_step in (
            (
                "CRC-32",
                crc.IEEE_CRC32_POLY,
                crc.crc32_step,
                crc.crc32_basis_step,
            ),
            (
                "CRC-32C",
                crc.CRC32C_POLY,
                crc.crc32c_step,
                crc.crc32c_basis_step,
            ),
        ):
            basis = crc.build_linear_basis(poly)
            for state, byte in inputs:
                with self.subTest(poly=name, state=hex(state), byte=hex(byte)):
                    expected = crc.recurrence_step(state, byte, poly)
                    self.assertEqual(step(state, byte), expected)
                    self.assertEqual(step(state, byte), basis_step(state, byte))
                    self.assertEqual(
                        crc.linear_basis_step(state, byte, basis),
                        expected,
                    )
                    self.assertGreaterEqual(expected, 0)
                    self.assertLessEqual(expected, crc.MASK32)

    def test_basis_equivalence_beyond_basis_vectors(self):
        vectors = (
            (0xFFFFFFFF, 0x00),
            (0xFFFFFFFF, 0xFF),
            (0x12345678, 0xA5),
            (0xDEADBEEF, 0x5A),
            (0x80000000, 0x80),
            (0x00000001, 0x01),
        )
        for name, step, basis_step in (
            ("CRC-32", crc.crc32_step, crc.crc32_basis_step),
            ("CRC-32C", crc.crc32c_step, crc.crc32c_basis_step),
        ):
            for state, byte in vectors:
                with self.subTest(poly=name, state=hex(state), byte=hex(byte)):
                    self.assertEqual(
                        basis_step(state, byte),
                        step(state, byte),
                    )
            for byte in range(256):
                self.assertEqual(
                    basis_step(0x9ABCDEF0, byte),
                    step(0x9ABCDEF0, byte),
                )

    def test_basis_step_is_gf2_linear(self):
        pairs = (
            (0x00000000, 0x00000000, 0xFFFFFFFF, 0xFF),
            (0x12345678, 0xA5, 0x9ABCDEF0, 0x5A),
            (0x80000000, 0x01, 0x00000001, 0x80),
        )
        for name, step in (
            ("CRC-32", crc.crc32_basis_step),
            ("CRC-32C", crc.crc32c_basis_step),
        ):
            with self.subTest(poly=name):
                self.assertEqual(step(0, 0), 0)
                for s1, b1, s2, b2 in pairs:
                    self.assertEqual(
                        step(s1 ^ s2, b1 ^ b2),
                        step(s1, b1) ^ step(s2, b2),
                    )


if __name__ == "__main__":
    unittest.main()
