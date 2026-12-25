"""Differential tests for the locally compiled cobs-c demo."""
import hashlib
import platform
import shutil
import tempfile
import unittest
from pathlib import Path

from chimera import dbt
from chimera.__main__ import compiler_for
from scripts import build_cobs as demo


class CobsSource(unittest.TestCase):
    def test_upstream_snapshot(self):
        expected = {
            "LICENSE.txt": "d4c460c94f6aa8a37a2f732ca95906789916a23b7061b06a5774d0d8c702bc53",
            "cobs.c": "42b1577b95740af441adb6074ea46d7e74edcb301e1e7b01d973acf2ff09b5a2",
            "cobs.h": "44cf68ab511f2edf8ee1fd39989c2807e8454d12421bf04182aeb73111e1b04c",
        }
        for name, digest in expected.items():
            data = (demo.DEMO / "upstream" / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_known_answers(self):
        for raw, wire in [("", "0100"), ("0000", "01010100"),
                          ("11220033ff", "0311220333ff00"),
                          ("ab" * 254, "ff" + "ab" * 254 + "00"),
                          ("ab" * 254 + "00", "ff" + "ab" * 254 + "010100")]:
            self.assertEqual(demo.oracle(bytes.fromhex(raw)).hex(), wire + raw)

    def test_bad_builder_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "invalid"
            for arg in ("0", "gg", "00 11", "00" * 513):
                with self.assertRaises(ValueError):
                    demo.build(out, arg)
            self.assertFalse(out.exists())


@unittest.skipUnless(platform.system() == "Linux" and
                     platform.machine() in ("x86_64", "amd64") and shutil.which("gcc"),
                     "Linux x86-64 and GCC required")
class CobsGuest(unittest.TestCase):
    def test_single_binary_multiple_packets(self):
        with tempfile.TemporaryDirectory() as directory:
            guest = demo.compile_guest(Path(directory) / "native")
            for arg in ("", "0000", "00abFF00", "ab" * 254, "ab" * 254 + "00",
                        "ab" * 255, "ab" * 508, "ab" * 512, "00" * 512,
                        bytes(range(256)).hex(), "a", "GG", "00" * 513):
                with self.subTest(arg=arg):
                    expected = ((2, b"", b"") if arg in ("a", "GG", "00" * 513)
                                else (0, demo.oracle(bytes.fromhex(arg)), b""))
                    native = demo.execute([guest, arg])
                    self.assertEqual((native.returncode, native.stdout, native.stderr), expected)
                    ref = demo.reference(guest, arg)
                    self.assertEqual((ref.status, ref.stdout, ref.stderr), expected)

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
            report = demo.build(out, demo.DEFAULT)
            self.assertEqual(set(report["checks"]), {"native", "reference", "dbt",
                                                     "x86_64", "aarch64", "riscv64"})
            self.assertEqual(report["oracle_hex"], "0311220333ff0011220033ff")
            with self.assertRaises(FileExistsError):
                demo.build(out, demo.DEFAULT)
