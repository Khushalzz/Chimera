"""Binary-only translation of a locally built QOI tile encoder."""
import hashlib
import platform
import shutil
import tempfile
import unittest
from pathlib import Path

from chimera import dbt
from chimera.__main__ import compiler_for
from scripts import build_qoi as demo


BLACK = b"\0\0\0\xff" * 64
HEADER = bytes.fromhex("716f6966 00000008 00000008 04 00")
END = bytes(7) + b"\x01"
BLACK_QOI = HEADER + b"\xfd\xc1" + END  # Two runs of 62 and 2 pixels.


class QoiSource(unittest.TestCase):
    def test_upstream_snapshot(self):
        expected = {
            "LICENSE": "0caf25d92ae0e7e12107e144a86782ccaad37ddaa3ee51e86e193c7db9ed1487",
            "qoi.h": "7de6fca1a285b1c20d38f2723dec8b774eb9f144edb9710800a95feeea09375a",
        }
        for name, digest in expected.items():
            data = (demo.DEMO / "upstream" / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_decoder(self):
        self.assertEqual(demo.decode_tile(BLACK_QOI), BLACK)
        for invalid in (b"", BLACK_QOI[:-1], HEADER + END, HEADER + b"\xff" + END,
                        HEADER + b"\xfd\xfd" + END):
            with self.assertRaises(ValueError):
                demo.decode_tile(invalid)

    def test_input_size(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "bad"
            for size in (0, 255, 257):
                with self.assertRaises(ValueError):
                    demo.build(out, bytes(size))
            self.assertFalse(out.exists())


@unittest.skipUnless(platform.system() == "Linux" and
                     platform.machine() in ("x86_64", "amd64") and shutil.which("gcc"),
                     "Linux x86-64 and GCC required")
class QoiGuest(unittest.TestCase):
    def test_variable_input(self):
        with tempfile.TemporaryDirectory() as directory:
            guest = demo.compile_guest(Path(directory) / "guest")
            for raw in (BLACK, bytes(256), bytes(range(256)), demo.sample(),
                        b"".join(bytes([i, i, i, 255]) for i in range(64)),
                        b"".join(bytes([3*i, 3*i, 3*i, 255]) for i in range(64))):
                arg = raw.hex().upper()
                native = demo.execute([guest, arg])
                self.assertEqual((native.returncode, native.stderr), (0, b""))
                if raw == BLACK:
                    self.assertEqual(native.stdout, BLACK_QOI)
                self.assertEqual(demo.decode_tile(native.stdout), raw)
                ref = demo.reference(guest, arg)
                self.assertEqual((ref.status, ref.stderr, ref.stdout), (0, b"", native.stdout))
            for arg in ("", "a" * 511, "b" * 513, "g" * 512):
                native = demo.execute([guest, arg])
                self.assertEqual((native.returncode, native.stderr, native.stdout), (2, b"", b""))
                ref = demo.reference(guest, arg)
                self.assertEqual((ref.status, ref.stderr, ref.stdout), (2, b"", b""))

    def test_full_demo(self):
        available, why = dbt.backend_status()
        if not available:
            self.skipTest(why)
        for arch in ("aarch64", "riscv64"):
            if not shutil.which(f"qemu-{arch}"):
                self.skipTest(f"missing qemu-{arch}")
            try:
                compiler_for(arch)
            except RuntimeError as exc:
                self.skipTest(str(exc))
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "demo"
            report = demo.build(out, demo.sample())
            self.assertEqual(set(report["checks"]), {"native", "reference", "dbt",
                                                     "x86_64", "aarch64", "riscv64"})
            self.assertEqual((out / "aarch64.qoi").read_bytes(), (out / "native.qoi").read_bytes())
            with self.assertRaises(FileExistsError):
                demo.build(out, demo.sample())
