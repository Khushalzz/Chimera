"""Owned stack-relative alias differential and fail-closed admission tests."""
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from chimera.__main__ import verify_target
from chimera.dbt import execute
from chimera.elf import load_supported_elf
from chimera.ir.reference import ir_eval
from chimera.x86_lifter import Unsupported, lift_x86_image

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NAMES = ("stack_alias_disjoint", "stack_alias_overlap", "stack_alias_indexed")


class OwnedStackAliasTests(unittest.TestCase):
    def setUp(self):
        if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
            self.skipTest("x86-64 Linux assembler/native reference required")
        if not all(shutil.which(tool) for tool in ("as", "ld")):
            self.skipTest("GNU x86-64 assembler and linker required")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def build(self, name):
        self.assertIn(name, NAMES)
        obj, elf = self.work / (name + ".o"), self.work / name
        for cmd in (
            ("as", "--64", "-o", obj, FIXTURES / (name + ".S")),
            ("ld", "-m", "elf_x86_64", "-s", "-static", "--build-id=none", "-o", elf, obj),
        ):
            result = subprocess.run([str(x) for x in cmd], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
        verify_target(elf, "x86_64")
        return elf

    def test_native_disjoint_scratch(self):
        elf = self.build("stack_alias_disjoint")
        native = subprocess.run([str(elf)], capture_output=True, timeout=10)
        self.assertEqual((native.stdout, native.stderr, native.returncode),
                         (b"", b"", 42))

    def test_disjoint_alias_preserves_saved_value(self):
        elf = self.build("stack_alias_disjoint")
        image = load_supported_elf(elf)
        with self.assertRaisesRegex(Unsupported, "statically resolved.*syscall"):
            lift_x86_image(image)
        program = lift_x86_image(image, allow_linux_runtime=True)
        native = subprocess.run([str(elf)], capture_output=True, timeout=10)
        expected = (native.stdout, native.stderr, native.returncode)
        self.assertEqual(expected, (b"", b"", 42))
        reference = ir_eval(program)
        self.assertIsNone(reference.fault)
        self.assertEqual((reference.stdout, reference.stderr, reference.status), expected)
        result = execute(program, allow_linux_runtime=True, timeout=30)
        self.assertIsNone(result.fault)
        self.assertEqual((result.stdout, result.stderr, result.status), expected)
        self.assertEqual(result.steps, reference.steps)

    def test_overlap_or_unproved_index_rejects(self):
        # Negative cases are only assembled/lifted, never run.
        for name in ("stack_alias_overlap", "stack_alias_indexed"):
            with self.subTest(name=name):
                image = load_supported_elf(self.build(name))
                with self.assertRaisesRegex(Unsupported, "statically resolved.*syscall"):
                    lift_x86_image(image, allow_linux_runtime=True)


if __name__ == "__main__":
    unittest.main()
