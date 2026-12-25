"""Unit tests for deterministic Wine prefix-architecture selection (classic win32 vs new WoW64).

No Wine process is launched: loader binaries are synthetic files in a temporary directory and
`chimera.wine._tool` is patched. These tests never justify a Verified status.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chimera.runner import make_plan
from chimera.wine import _elf_class, _win32_prefix_support
from test_phase2_w4_wine import write_pe


def write_elf(path: Path, bits: int) -> Path:
    """Minimal ELF identification block; only EI_CLASS is inspected by the planner."""
    ident = bytearray(16)
    ident[:4] = b"\x7fELF"
    ident[4] = 1 if bits == 32 else 2
    ident[5] = 1  # little endian
    ident[6] = 1  # version
    path.write_bytes(bytes(ident) + b"\0" * 48)
    return path


class WinePrefixArchSelectionTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.exe32 = write_pe(self.root / "app32.exe", machine=0x14C, magic=0x10B)
        self.home = self.root / "home"
        self.home.mkdir()
        home = patch("pathlib.Path.home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)
        for target, value in (("chimera.runner.platform.system", "Linux"),
                              ("chimera.runner.host_architecture", "x86_64")):
            started = patch(target, return_value=value)
            started.start()
            self.addCleanup(started.stop)
        self.tools_dir = self.root / "tools"
        self.tools_dir.mkdir()

    def _tools(self, wine_bytes: bytes | None = None, include_wine: bool = True) -> dict:
        tools = {}
        for name in ("wine64", "wineserver", "wineserver64"):
            path = self.tools_dir / name
            path.write_bytes(name.encode())
            tools[name] = str(path)
        if include_wine:
            path = self.tools_dir / "wine"
            path.write_bytes(wine_bytes if wine_bytes is not None else b"wine")
            tools["wine"] = str(path)
        return tools

    @staticmethod
    def _resolver(tools):
        return lambda *names: next((tools[n] for n in names if n in tools), None)

    def test_elf_class_detection(self):
        self.assertEqual(_elf_class(write_elf(self.root / "e64", 64)), 64)
        self.assertEqual(_elf_class(write_elf(self.root / "e32", 32)), 32)
        script = self.root / "wrapper"
        script.write_bytes(b"#!/bin/sh\nexec wine64 \"$@\"\n")
        self.assertIsNone(_elf_class(script))
        self.assertIsNone(_elf_class(self.root / "missing"))

    def test_support_matrix(self):
        supported, _ = _win32_prefix_support(str(write_elf(self.root / "l32", 32)))
        self.assertTrue(supported)
        supported, why = _win32_prefix_support(str(write_elf(self.root / "l64", 64)))
        self.assertFalse(supported)
        self.assertIn("WoW64", why)
        supported, _ = _win32_prefix_support(str(self.root / "notelf"))
        self.assertTrue(supported, "non-ELF loaders keep the classic policy")
        supported, why = _win32_prefix_support(None)
        self.assertFalse(supported)
        self.assertIn("no Wine loader", why)

    def test_new_wow64_loader_selects_win64_prefix_for_32bit_guest(self):
        tools = self._tools(wine_bytes=write_elf(self.tools_dir / "wine.elf", 64).read_bytes())
        with patch("chimera.wine._tool", side_effect=self._resolver(tools)):
            plan = make_plan(self.exe32, "wine")
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["winearch"], "win64")
        self.assertEqual(plan["wow64_mode"], "new-wow64")
        self.assertEqual(plan["guest_bits"], 32)
        self.assertEqual(plan["wine_identity"]["identity"]["wow64_mode"], "new-wow64")
        json.dumps(plan)

    def test_classic_loader_keeps_win32_prefix(self):
        tools = self._tools(wine_bytes=b"wine")
        with patch("chimera.wine._tool", side_effect=self._resolver(tools)):
            plan = make_plan(self.exe32, "wine")
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["winearch"], "win32")
        self.assertEqual(plan["wow64_mode"], "win32-prefix")

    def test_classic_32bit_elf_loader_keeps_win32_prefix(self):
        tools = self._tools(wine_bytes=write_elf(self.tools_dir / "wine32.elf", 32).read_bytes())
        with patch("chimera.wine._tool", side_effect=self._resolver(tools)):
            plan = make_plan(self.exe32, "wine")
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["winearch"], "win32")
        self.assertEqual(plan["wow64_mode"], "win32-prefix")

    def test_wine64_only_host_still_refused(self):
        tools = self._tools(include_wine=False)
        with patch("chimera.wine._tool", side_effect=self._resolver(tools)):
            plan = make_plan(self.exe32, "wine")
        self.assertFalse(plan["admitted"])
        self.assertIn("win32", plan["reason"])

    def test_wine64_named_loader_rejected(self):
        tools = self._tools()
        with patch("chimera.wine._tool", side_effect=lambda *names: str(self.tools_dir / "wine64")):
            plan = make_plan(self.exe32, "wine")
        self.assertFalse(plan["admitted"])
        self.assertIn("wine64", plan["reason"])


if __name__ == "__main__":
    unittest.main()
