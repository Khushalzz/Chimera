from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from chimera.accelerated import RELEASES, preflight_translators, run_accelerated
from chimera.host import HostSpec
from chimera.inspector import inspect_target
from chimera.router import route


def elf(arch, loader=None):
    machine = {"x86_64": 62, "aarch64": 183, "riscv64": 243}[arch]
    base = 0x400000
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    n = 2 if loader else 1
    raw = bytearray(0x400)
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 2, machine, 1, base+0x180,
                     64, 0, 0, 64, 56, n, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, base, 0, len(raw), len(raw), 0x1000)
    if loader:
        data = loader.encode()+b"\0"
        raw[0x200:0x200+len(data)] = data
        struct.pack_into("<IIQQQQQQ", raw, 120, 3, 4, 0x200, base+0x200, 0,
                         len(data), len(data), 1)
    return bytes(raw)


class AcceleratedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.root = self.work / "root"
        self.root.mkdir()
        (self.root/"usr/bin").mkdir(parents=True)
        (self.root/"lib64").mkdir()
        self.guest = self.root/"usr/bin/app"
        self.guest.write_bytes(elf("x86_64", "/lib64/ld-linux-x86-64.so.2"))
        (self.root/"usr/bin/env").write_bytes(elf("x86_64", "/lib64/ld-linux-x86-64.so.2"))
        (self.root/"lib64/ld-linux-x86-64.so.2").write_bytes(elf("x86_64"))
        for p in (self.guest, self.root/"usr/bin/env", self.root/"lib64/ld-linux-x86-64.so.2"):
            p.chmod(0o755)
        self.registry = self.work/"accelerated.json"
        self.target = inspect_target(self.guest)
        self.features = ("fp", "asimd", "crc32")
        self.host = HostSpec("Linux", "aarch64", "test", 4096, {})
        self.entries = {}

    def add(self, name, arch="aarch64", **kw):
        path = self.work/name
        path.write_bytes(elf(arch))
        path.chmod(0o755)
        self.entries[name] = {
            "path": str(path.resolve()), "version": RELEASES[name],
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "rootfs": str(self.root.resolve()), **kw}
        self.registry.write_text(json.dumps({"schema": 1, "backends":self.entries}))

    def preflight(self, host=None, target=None, **kw):
        with patch("chimera.accelerated._cpu_features", return_value=self.features):
            return preflight_translators(host or self.host, target or self.target,
                                         registry=self.registry, **kw)

    def test_fex_before_box64_with_exact_command_and_env(self):
        self.add("fex")
        self.add("box64", dynarec=True)
        with patch("chimera.accelerated.subprocess.run") as launch:
            results = self.preflight(guest_args=("x y", "--literal"))
        launch.assert_not_called()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].backend, "fex")
        self.assertEqual(results[0].status, "available")
        self.assertEqual(results[0].command[-2:], ("x y", "--literal"))
        self.assertEqual(results[0].child_env_overrides["FEX_ROOTFS"], str(self.root.resolve()))
        self.assertEqual(results[0].translation_origin, "external")
        self.assertFalse(results[0].executes_guest)

    def test_wrong_host_isa_and_page_size(self):
        self.add("fex")
        result = self.preflight(replace(self.host, isa="x86_64"))
        self.assertTrue(all(r.status == "incompatible" for r in result))
        result = self.preflight(replace(self.host, page_size=16384))
        self.assertTrue(all(r.command is None for r in result))

    def test_path_only_and_hash_mismatch_do_not_launch(self):
        host = replace(self.host, tools={"FEX": str(self.work/"fex")})
        self.assertEqual(self.preflight(host)[0].status, "unverified")
        self.add("fex")
        (self.work/"fex").write_bytes(elf("aarch64")+b"changed")
        results = self.preflight(host)
        self.assertIn("digest changed", results[0].reason)
        self.assertTrue(all(r.command is None for r in results))

    def test_missing_root_or_guest_dependency_falls_through(self):
        self.add("fex", rootfs=str(self.work/"missing"))
        self.add("box64", dynarec=True)
        results = self.preflight()
        self.assertEqual(results[0].status, "unverified")
        self.assertEqual(results[1].backend, "box64")
        self.assertEqual(results[1].status, "available")
        self.assertEqual(results[1].child_env_overrides["BOX64_DYNAREC"], "1")
        self.assertIn(str((self.root/"lib64").resolve()), results[1].child_env_overrides["BOX64_LD_LIBRARY_PATH"])
        result = self.preflight(target=replace(self.target, dependencies=("libmissing.so",)))
        self.assertTrue(all(r.command is None for r in result))

    def test_felix_requires_rvv_and_supported_vlen(self):
        self.add("felix86", "riscv64", rvv_version="1.0", vlen_bits=128)
        host = replace(self.host, isa="riscv64")
        self.features = tuple(set("imafdc") | {"zba","zbb","zbs"})
        self.assertEqual(self.preflight(host)[0].status, "incompatible")
        self.features += ("v",)
        result = self.preflight(host)
        self.assertEqual(result[0].backend, "felix86")
        self.assertEqual(result[0].status, "available")
        self.assertEqual(result[0].child_env_overrides["FELIX86_ROOTFS"], str(self.root.resolve()))
        self.add("felix86", "riscv64", rvv_version="0.7", vlen_bits=128)
        self.assertEqual(self.preflight(host)[0].status, "unverified")

    def test_router_prefers_admitted_accelerator_without_qemu(self):
        self.add("fex")
        with patch("chimera.accelerated.Path.home", return_value=self.work), \
                patch("chimera.accelerated._cpu_features", return_value=self.features), \
                patch("chimera.accelerated._registry", return_value=self.entries), \
                patch("chimera.router.make_plan") as qemu:
            plan = route(self.target, self.host, guest_args=("hello",))
        qemu.assert_not_called()
        self.assertEqual(plan.backend, "fex")
        self.assertEqual(plan.to_dict()["cpu"]["translation_origin"], "external")
        self.assertEqual(plan.to_dict()["child_env_overrides"]["FEX_ROOTFS"], str(self.root.resolve()))

    def test_router_qemu_fallback_only_preflight(self):
        self.add("fex", rootfs=str(self.work/"missing"))
        host = replace(self.host, tools={"qemu-x86_64": "/some/qemu"})
        with patch("chimera.accelerated._cpu_features", return_value=self.features), \
                patch("chimera.accelerated._registry", return_value=self.entries), \
                patch("chimera.router.make_plan", return_value={"admitted":True,"command":["qemu", "app"],"reason":"QEMU available"}):
            plan = route(self.target, host, sysroot=self.root)
        self.assertEqual(plan.backend, "qemu")
        self.assertEqual(plan.candidates[-1].backend, "qemu")
        self.assertEqual(plan.candidates[-1].status, "available")

    def test_execution_no_fallback_and_child_only_env(self):
        self.add("fex")
        attempt = self.preflight()[0].to_dict()
        with patch.dict(os.environ, {"FEX_ROOTFS":"wrong", "LD_PRELOAD":"unrelated.so"}), \
                patch("chimera.accelerated.subprocess.run") as launch:
            launch.return_value.returncode = 17
            self.assertEqual(run_accelerated(attempt, 1), 17)
            launch.assert_called_once()
            self.assertEqual(launch.call_args.kwargs["env"]["FEX_ROOTFS"], str(self.root.resolve()))
            self.assertNotIn("LD_PRELOAD", launch.call_args.kwargs["env"])
            self.assertEqual(os.environ["FEX_ROOTFS"], "wrong")


if __name__ == "__main__":
    unittest.main()
