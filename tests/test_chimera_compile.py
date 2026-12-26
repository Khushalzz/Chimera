"""Tests for the unified `chimera compile` CLI and v1.7 CLI preservation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def _run(args: list[str], *, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=180)


class TestChimeraCompile(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.native = ROOT / "rust" / "target" / "debug" / "chimera-native"
        self.musl_string = ROOT / "build" / "sprint2" / "musl-string" / "libc-string-original-x86"
        self.musl_alloc = ROOT / "build" / "sprint2" / "musl-alloc-original"

    def test_v17_help_and_version_preserved(self) -> None:
        proc = _run([PYTHON, "-m", "chimera", "--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("compile", proc.stdout)
        self.assertIn("inspect", proc.stdout)
        self.assertIn("run", proc.stdout)
        self.assertIn("mcp", proc.stdout)

    def test_rejects_unrecognized_binary(self) -> None:
        bad = self.work / "not_a_binary.bin"
        bad.write_bytes(b"NOT_ELF_OR_PE" * 10)
        out = self.work / "out"
        proc = _run([
            PYTHON, "-m", "chimera", "compile", str(bad),
            "--target", "aarch64-linux-musl", "--output", str(out), "--json",
        ])
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["category"], "format_error")
        self.assertFalse(out.exists())

    def test_strict_rejects_unimplemented_instruction(self) -> None:
        if not self.musl_alloc.is_file() or not self.native.is_file():
            self.skipTest("requires musl-alloc-original fixture and chimera-native")
        out = self.work / "alloc-strict"
        proc = _run([
            PYTHON, "-m", "chimera", "compile", str(self.musl_alloc),
            "--target", "aarch64-linux-android", "--output", str(out), "--json",
        ])
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["category"], "unimplemented_instruction")
        self.assertIn("fld", data["error"])
        self.assertFalse(out.exists())

    def test_compile_musl_string_linux_and_android(self) -> None:
        if not self.musl_string.is_file() or not self.native.is_file():
            self.skipTest("requires musl-string fixture and chimera-native")
        musl_out = self.work / "string-musl"
        p1 = _run([
            PYTHON, "-m", "chimera", "compile", str(self.musl_string),
            "--target", "aarch64-linux-musl", "--output", str(musl_out), "--json",
        ])
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        r1 = json.loads(p1.stdout)
        self.assertTrue(r1["ok"])
        self.assertTrue(r1["strict"])
        self.assertEqual(r1["input_format"], "elf")
        self.assertTrue(musl_out.is_file())
        if shutil.which("qemu-aarch64"):
            q = _run(["qemu-aarch64", str(musl_out), "hello"])
            self.assertEqual(q.returncode, 0)
            self.assertEqual(q.stdout, "hello")

        ndk_cc = ROOT / "build" / "sprint2" / "android-ndk-r30" / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin" / "aarch64-linux-android28-clang"
        if ndk_cc.is_file():
            android_out = self.work / "string-android"
            p2 = _run([
                PYTHON, "-m", "chimera", "compile", str(self.musl_string),
                "--target", "aarch64-linux-android", "--output", str(android_out), "--json",
            ])
            self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
            r2 = json.loads(p2.stdout)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["validation"]["elf_type"], "ET_DYN")
            self.assertEqual(r2["validation"]["interpreter"], "/system/bin/linker64")
            self.assertIn(16384, r2["validation"]["load_alignments"])


if __name__ == "__main__":
    unittest.main()
