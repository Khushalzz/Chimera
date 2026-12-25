"""Independent owned scalar stack restoration tests for Linux-runtime admission."""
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


class OwnedStackFactsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        if not all(shutil.which(tool) for tool in ("as", "ld")):
            self.skipTest("GNU x86-64 assembler and linker required")

    def build(self, name):
        # Names are fixed internal test cases, and only locally owned files.
        self.assertIn(name, ("stack_known_nested", "stack_known_overwrite", "stack_known_alias"))
        obj, elf = self.work / (name + ".o"), self.work / name
        for command in (
            ("as", "--64", "-o", obj, FIXTURES / (name + ".S")),
            ("ld", "-m", "elf_x86_64", "-s", "-static", "--build-id=none", "-o", elf, obj),
        ):
            result = subprocess.run([str(x) for x in command], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
        verify_target(elf, "x86_64")
        return elf

    def test_native_nested_restoration(self):
        if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
            self.skipTest("native x86-64 Linux reference execution required")
        elf = self.build("stack_known_nested")
        # The only native execution is the known original positive fixture.
        result = subprocess.run([str(elf)], capture_output=True, timeout=10)
        self.assertEqual((result.stdout, result.stderr, result.returncode), (b"", b"", 42))

    def test_nested_restoration_explicit_runtime(self):
        image = load_supported_elf(self.build("stack_known_nested"))
        # No new constant recovery is silently enabled in the existing default.
        with self.assertRaisesRegex(Unsupported, "statically resolved.*syscall"):
            lift_x86_image(image)
        program = lift_x86_image(image, allow_linux_runtime=True)
        reference = ir_eval(program)
        self.assertIsNone(reference.fault)
        self.assertEqual((reference.stdout, reference.stderr, reference.status), (b"", b"", 42))
        translated = execute(program, allow_linux_runtime=True, timeout=30)
        self.assertIsNone(translated.fault)
        self.assertEqual((translated.stdout, translated.stderr, translated.status), (b"", b"", 42))
        self.assertEqual(translated.steps, reference.steps)

    def test_overlapping_or_alias_store_rejects_stale_fact(self):
        for name in ("stack_known_overwrite", "stack_known_alias"):
            with self.subTest(name=name):
                image = load_supported_elf(self.build(name))
                # Do not execute these negative fixtures, even if an implementation
                # accidentally admits them. Admission must reject the lost value.
                with self.assertRaisesRegex(Unsupported, "statically resolved.*syscall"):
                    lift_x86_image(image, allow_linux_runtime=True)


if __name__ == "__main__":
    unittest.main()
