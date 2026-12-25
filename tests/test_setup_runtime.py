"""Local setup safety checks; no downloads or guest execution."""
from pathlib import Path
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from chimera.setup_runtime import unpack_payload, finish_links, release_hash
from chimera.runtime_registry import runtime_tool


def payload(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, kind, value in entries:
            m = tarfile.TarInfo(name)
            m.type = kind
            m.mode = 0o755
            if kind == tarfile.REGTYPE:
                m.size = len(value)
                t.addfile(m, io.BytesIO(value))
            else:
                m.linkname = value
                t.addfile(m)
    out.seek(0)
    return out


class SetupTests(unittest.TestCase):
    def test_escape_and_special_files(self):
        for entries in [
            [("../escape", tarfile.REGTYPE, b"bad")],
            [("/tmp/escape", tarfile.REGTYPE, b"bad")],
            [("bad", tarfile.SYMTYPE, "../../escape")],
            [("bad", tarfile.SYMTYPE, "/etc/passwd")],
            [("bad", tarfile.FIFOTYPE, "")],
            [("bad", tarfile.LNKTYPE, "../escape")],
        ]:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as td:
                root = Path(td) / "root"
                root.mkdir()
                with self.assertRaises(ValueError):
                    unpack_payload(payload(entries), root, {})
                self.assertFalse((Path(td) / "escape").exists())

    def test_relative_links_and_data(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            links = {}
            unpack_payload(payload([("usr/lib/lib.so", tarfile.REGTYPE, b"abc"),
                                    ("usr/lib/alias.so", tarfile.SYMTYPE, "lib.so"),
                                    ("usr/bin/prog", tarfile.LNKTYPE, "usr/lib/lib.so")]), root, links)
            finish_links(root, links)
            self.assertEqual((root / "usr/lib/alias.so").read_bytes(), b"abc")
            self.assertEqual((root / "usr/bin/prog").read_bytes(), b"abc")

    def test_signed_release_fields(self):
        data = "Origin: Ubuntu\nSuite: noble\nCodename: noble\nSHA256:\n " + "a"*64 + " 12 main/binary-arm64/Packages\n"
        self.assertEqual(release_hash(data, "main/binary-arm64/Packages", "noble"), ("a"*64, 12))
        with self.assertRaises(ValueError):
            release_hash(data, "main/binary-arm64/Packages", "noble-updates")

    def test_runtime_integrity(self):
        with tempfile.TemporaryDirectory() as td, patch("pathlib.Path.home", return_value=Path(td)):
            root = Path(td) / ".chimera/runtimes"
            root.mkdir(parents=True)
            tool = root / "qemu-aarch64-static"
            tool.write_bytes(b"fixture")
            tool.chmod(0o755)
            profile = {"schema": 1, "tools": {"qemu-aarch64": {"path": str(tool),
                       "sha256": hashlib.sha256(b"fixture").hexdigest()}}}
            (root / "profile.json").write_text(json.dumps(profile))
            self.assertEqual(runtime_tool("qemu-aarch64"), str(tool.resolve()))
            tool.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                runtime_tool("qemu-aarch64")


    def test_extended_qemu_profile_pins(self):
        from chimera.runtime_registry import NAMES
        for expected in ("qemu-s390x", "qemu-mips64el", "qemu-mips64el-static", "qemu-ppc64el", "qemu-loongarch64", "qemu-i386"):
            self.assertIn(expected, NAMES)
        with tempfile.TemporaryDirectory() as td, patch("pathlib.Path.home", return_value=Path(td)):
            root = Path(td) / ".chimera/runtimes"
            root.mkdir(parents=True)
            tool = root / "qemu-s390x-static"
            tool.write_bytes(b"pinned-qemu-bytes")
            tool.chmod(0o755)
            profile = {"schema": 1, "tools": {"qemu-s390x": {"path": str(tool),
                       "sha256": hashlib.sha256(b"pinned-qemu-bytes").hexdigest()}}}
            (root / "profile.json").write_text(json.dumps(profile))
            self.assertEqual(runtime_tool("qemu-s390x"), str(tool.resolve()))
            tool.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                runtime_tool("qemu-s390x")


if __name__ == "__main__":
    unittest.main()
