"""UNIT TESTS for W9 expanded OS mesh (WASM/WASI, DOS, BSD/illumos/Solaris).

All fixtures are hand-encoded in temp dirs and all child calls are mocked. These tests
are NOT live execution evidence and justify no 'Verified' label.
"""
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from chimera import dos_backend, os_mesh, wasm_backend
from chimera.host import HostSpec
from chimera.mesh_registry import collect_routes, validate_route_descriptor

HOST = HostSpec("Linux", "x86_64", "6.8.0", 4096, {})


def leb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + leb(len(payload)) + payload


def import_section(module="wasi_snapshot_preview1", field="fd_write", kind=0):
    entry = (leb(len(module)) + module.encode() + leb(len(field)) + field.encode()
             + bytes([kind]) + leb(0))
    return section(2, leb(1) + entry)


def export_section(name="memory", kind=2):
    return section(7, leb(1) + leb(len(name)) + name.encode() + bytes([kind]) + leb(0))


def wasm_core(*sections_) -> bytes:
    return b"\x00asm\x01\x00\x00\x00" + b"".join(sections_)


def elf_bytes(osabi: int, machine=62) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, osabi]) + b"\0" * 8
    return struct.pack("<16sHHIQQQIHHHHHH", ident, 2, machine, 1, 0, 0, 0, 0,
                       64, 0, 0, 0, 0, 0)


def pe_bytes() -> bytes:
    blob = bytearray(0x100)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\0\0"
    return bytes(blob)


class WasmInspectTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_wasi_preview1_module(self):
        blob = wasm_core(import_section(), export_section(),
                         section(5, leb(1) + bytes([0]) + leb(1)))
        p = self.root / "hello.wasm"
        p.write_bytes(blob)
        summary = wasm_backend.inspect_wasm(p)
        self.assertEqual(summary["format"], "WASM")
        self.assertEqual(summary["container"], "wasm-core-module")
        self.assertEqual(summary["wasi_kind"], "preview1")
        self.assertEqual(summary["imports"], ["wasi_snapshot_preview1.fd_write"])
        self.assertEqual(summary["exports"], ["memory"])
        self.assertTrue(summary["has_memory"])
        self.assertEqual(summary["memory_min_pages"], 1)
        self.assertEqual(len(summary["artifact_sha256"]), 64)

    def test_component_preamble(self):
        blob = b"\x00asm\x0d\x00\x01\x00" + section(10, leb(0))
        p = self.root / "comp.wasm"
        p.write_bytes(blob)
        summary = wasm_backend.inspect_wasm(p)
        self.assertEqual(summary["container"], "wasm-component")
        self.assertEqual(summary["wasi_kind"], "none")

    def test_non_wasi_module(self):
        p = self.root / "pure.wasm"
        p.write_bytes(wasm_core(import_section("env", "print")))
        self.assertEqual(wasm_backend.inspect_wasm(p)["wasi_kind"], "none")

    def test_bad_magic_version_and_truncation(self):
        bad = [
            b"NOPE\x01\x00\x00\x00",
            b"\x00asm\x02\x00\x00\x00",
            wasm_core(section(2, b"\x01")) + b"\x02\x10",
            wasm_core(b"\x02\xff\xff\xff\xff\x0f"),
        ]
        for index, blob in enumerate(bad):
            p = self.root / f"bad{index}.wasm"
            p.write_bytes(blob)
            with self.assertRaises(ValueError):
                wasm_backend.inspect_wasm(p)


class WasmPlanRunTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.wasm = self.root / "hello.wasm"
        self.wasm.write_bytes(wasm_core(import_section()))
        self.help_text = "wasmtime run --dir <DIR> -S env=NAME=VAL -S inherit-network=true --invoke --argv0"
        self._patches = [
            mock.patch.object(wasm_backend.shutil, "which", return_value="/usr/bin/wasmtime"),
            mock.patch.object(wasm_backend, "_runtime_version", return_value="20.0.0"),
            mock.patch.object(wasm_backend, "_runtime_help", return_value=self.help_text),
        ]
        for patch in self._patches:
            patch.start()
        self.addCleanup(self._stop)

    def _stop(self):
        for patch in reversed(self._patches):
            patch.stop()
        self._tmp.cleanup()

    def _plan(self, **kwargs):
        return wasm_backend.plan_wasm(self.wasm, HOST, **kwargs)

    def test_default_capability_plan_is_admitted_and_safe(self):
        plan = self._plan()
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["backend"], "wasmtime")
        self.assertEqual(plan["runtime_version"], "20.0.0")
        self.assertIn("--dir", plan["command"])
        self.assertEqual(Path(plan["command"][plan["command"].index("--dir") + 1]).resolve(), self.root.resolve())
        self.assertEqual(Path(plan["command"][-1]).resolve(), self.wasm.resolve())
        self.assertEqual(plan["child_env_overrides"], {})
        self.assertIn("read-write", plan["filesystem_permissions"])
        self.assertNotIn("-S", plan["command"])
        self.assertEqual(plan["sandbox"], "none")
        self.assertTrue(plan["trust_input_required"])
        json.dumps(plan)

    def test_missing_runtime_names_install_method(self):
        with mock.patch.object(wasm_backend.shutil, "which", return_value=None):
            plan = self._plan()
        self.assertFalse(plan["admitted"])
        self.assertIn("install", plan["reason"])

    def test_undocumented_flag_fails_closed(self):
        with mock.patch.object(wasm_backend, "_runtime_help", return_value="wasmtime run"):
            plan = self._plan()
        self.assertFalse(plan["admitted"])
        self.assertIn("--dir", plan["reason"])

    def test_unsafe_preopen_dirs_refused(self):
        for target in (Path("/"), Path.home()):
            with self.subTest(target=target):
                plan = self._plan(preopen_dirs=(target,))
                self.assertFalse(plan["admitted"])
                self.assertIn("preopen directory refused", plan["reason"])

    def test_allow_env_sanitized_and_explicit(self):
        with mock.patch.object(wasm_backend, "sanitized_env",
                               return_value={"CHIMERA_OK": "yes"}):
            plan = self._plan(allow_env=("CHIMERA_OK", "OPENAI_API_KEY"))
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertIn("env=CHIMERA_OK=yes", plan["command"])
        self.assertNotIn("OPENAI_API_KEY", json.dumps(plan["command"]))

    def test_network_requires_explicit_opt_in(self):
        plan = self._plan(allow_network=True)
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertIn("inherit-network=true", plan["command"])
        self.assertTrue(any("network access" in x for x in plan["limitations"]))

    def test_wasmer_refuses_args_and_preopens(self):
        with mock.patch.object(wasm_backend.shutil, "which", return_value=None), \
             mock.patch.object(wasm_backend.shutil, "which", return_value="/usr/bin/wasmer"):
            plain = self._plan(runtime="wasmer")
            self.assertTrue(plain["admitted"], plain["reason"])
            self.assertEqual(plain["command"][:2], ["/usr/bin/wasmer", "run"])
            refused = self._plan(runtime="wasmer", guest_args=("x",))
            self.assertFalse(refused["admitted"])

    def test_run_trust_gate_sha_mismatch_and_timeout(self):
        plan = self._plan()
        with self.assertRaises(ValueError):
            wasm_backend.run_wasm(plan, 10)
        self.wasm.write_bytes(wasm_core(import_section("wasi_snapshot_preview1", "fd_close")))
        with self.assertRaises(ValueError) as ctx:
            wasm_backend.run_wasm(plan, 10, trust_input=True)
        self.assertIn("sha256 changed", str(ctx.exception))
        self.wasm.write_bytes(wasm_core(import_section()))
        with mock.patch.object(wasm_backend.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(plan["command"], 1)):
            self.assertEqual(wasm_backend.run_wasm(plan, 1, trust_input=True), 124)
        with mock.patch.object(wasm_backend.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(plan["command"], 0)
            self.assertEqual(wasm_backend.run_wasm(plan, 10, trust_input=True), 0)
            self.assertEqual(run.call_count, 1)
            env = run.call_args.kwargs["env"]
            self.assertNotIn("OPENAI_API_KEY", env)


class DosTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _plan(self, name="HELLO.COM", content=b"\xb4\x09\xcd\x21\xc3", **kwargs):
        p = self.root / name
        p.write_bytes(content)
        with mock.patch.object(dos_backend.shutil, "which", return_value="/usr/bin/dosbox"), \
             mock.patch.object(dos_backend, "_runtime_version", return_value="0.74-3"):
            return p, dos_backend.plan_dos(p, HOST, **kwargs)

    def test_com_plan_has_no_c_shell_string(self):
        p, plan = self._plan()
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["command"], ["/usr/bin/dosbox", "HELLO.COM", "-exit", "-noautoexec"])
        self.assertNotIn("-c", plan["command"])
        self.assertEqual(plan["child_env_overrides"]["SDL_VIDEODRIVER"], "dummy")
        self.assertEqual(plan["child_env_overrides"]["SDL_AUDIODRIVER"], "dummy")
        self.assertIn("[ipx]", plan["config_text"])
        self.assertNotIn("[ne2000]", plan["config_text"])
        json.dumps(plan)

    def test_dos_mz_non_pe_accepted_but_pe_refused(self):
        mz = bytearray(0x80)
        mz[0:2] = b"MZ"
        _, plan = self._plan("OLDMZ.COM", bytes(mz))
        self.assertEqual(plan["format"], "DOS_MZ")
        self.assertTrue(plan["admitted"], plan["reason"])
        with self.assertRaises(ValueError) as ctx:
            dos_backend.inspect_dos(self.root / "REALPE.COM")
        with mock.patch.object(dos_backend.shutil, "which", return_value="/usr/bin/dosbox"):
            pe = self.root / "REALPE.COM"
            pe.write_bytes(pe_bytes())
            refused = dos_backend.plan_dos(pe, HOST)
        self.assertFalse(refused["admitted"])
        self.assertIn("Wine", refused["reason"])

    def test_injection_guards_refuse_unsafe_program_names(self):
        unsafe = ["A&B.COM", "A|B.COM", "A>B.COM", "A B.COM", 'A"B.COM', "A/B.COM", "..COM",
                  "VERYLONGNAME.COM", "A;B.COM"]
        for name in unsafe:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    dos_backend.inspect_dos(self.root / name)
        with mock.patch.object(dos_backend.shutil, "which", return_value="/usr/bin/dosbox"):
            self.root.joinpath("A&B.COM").write_bytes(b"\xc3")
            plan = dos_backend.plan_dos(self.root / "A&B.COM", HOST)
        self.assertFalse(plan["admitted"])

    def test_guest_args_refused(self):
        _, plan = self._plan(guest_args=("arg",))
        self.assertFalse(plan["admitted"])
        self.assertIn("arguments are refused", plan["reason"])

    def test_run_trust_sha_config_and_timeout(self):
        p, plan = self._plan()
        with self.assertRaises(ValueError):
            dos_backend.run_dos(plan, 10)
        p.write_bytes(b"\x90\xc3")
        with self.assertRaises(ValueError) as ctx:
            dos_backend.run_dos(plan, 10, trust_input=True)
        self.assertIn("sha256 changed", str(ctx.exception))
        p.write_bytes(b"\xb4\x09\xcd\x21\xc3")
        with mock.patch.object(dos_backend.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0)
            self.assertEqual(dos_backend.run_dos(plan, 10, trust_input=True), 0)
            argv = run.call_args.args[0]
            self.assertEqual(argv[1], "HELLO.COM")
            self.assertEqual(argv[2], "-conf")
            config_path = Path(argv[3])
            self.assertFalse(config_path.exists())  # cleaned up with TemporaryDirectory
            self.assertEqual(Path(run.call_args.kwargs["cwd"]), p.resolve().parent)
            self.assertEqual(run.call_count, 1)
        tampered = dict(plan, command=[plan["command"][0], "OTHER.COM", "-exit", "-noautoexec"])
        with self.assertRaises(ValueError) as ctx:
            dos_backend.run_dos(tampered, 10, trust_input=True)
        self.assertIn("8.3 program", str(ctx.exception))
        with mock.patch.object(dos_backend.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired([], 1)):
            self.assertEqual(dos_backend.run_dos(plan, 1, trust_input=True), 124)

    def test_dos_fixture_writes_result_file_layout(self):
        path = Path(__file__).resolve().parents[1] / "lab" / "w9" / "build_dos.py"
        spec = importlib.util.spec_from_file_location("chimera_lab_build_dos", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        blob = mod.build_com()
        self.assertEqual(len(blob), 69)
        name_ptr = int.from_bytes(blob[5:7], "little")
        data_ptr = int.from_bytes(blob[19:21], "little")
        # DS points at the PSP (0x0000); code/data begin at segment offset 0x100.
        self.assertEqual(name_ptr, 0x100 + 39)
        self.assertEqual(data_ptr, 0x100 + 50)
        self.assertEqual(name_ptr - 0x100, blob.index(b"RESULT.TXT\x00"))
        self.assertEqual(data_ptr - 0x100, blob.index(b"CHIMERA_W9_DOS_OK\r\n"))
        self.assertEqual(blob[7:9], b"\xcd\x21")
        self.assertEqual(int.from_bytes(blob[16:18], "little"), len(mod.RESULT_BYTES))
        # Both JC fail branches target file offset 34 (exit code 1 via AX=4C01h).
        self.assertEqual(blob[9], 0x72)
        self.assertEqual(11 + blob[10], 34)
        self.assertEqual(blob[23], 0x72)
        self.assertEqual(25 + blob[24], 34)
        self.assertEqual(blob[34:39], bytes.fromhex("b8014ccd21"))
        self.assertEqual(blob[39:50], b"RESULT.TXT\x00")
        self.assertEqual(blob[50:], b"CHIMERA_W9_DOS_OK\r\n")


class OsMeshTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_osabi_detection(self):
        for osabi, expected in ((2, "netbsd"), (6, "solaris"), (9, "freebsd"), (12, "openbsd")):
            with self.subTest(osabi=osabi):
                p = self.root / f"elf-{osabi}"
                p.write_bytes(elf_bytes(osabi))
                summary = os_mesh.inspect_os_artifact(p)
                self.assertEqual(summary["osabi"], osabi)
                self.assertEqual(summary["target_os"], expected)
                self.assertTrue(any("qemu-user" in note for note in summary["abi_compat_notes"]))

    def test_foreign_os_elf_refused_through_qemu_user(self):
        p = self.root / "freebsd-elf"
        p.write_bytes(elf_bytes(9))
        plan = os_mesh.plan_os_route(p, HOST)
        self.assertFalse(plan["admitted"])
        self.assertIn("user-supplied image or kernel", plan["reason"])

    def test_vm_delegation_uses_system_vm_when_image_supplied(self):
        p = self.root / "freebsd-elf"
        p.write_bytes(elf_bytes(9))
        image = self.root / "freebsd.img"
        image.write_bytes(b"image")
        fake = {"admitted": True, "backend": "qemu-system", "runtime": "qemu-system-x86_64",
                "command": ["/usr/bin/qemu-system-x86_64", "-machine", "pc"], "reason": "ok"}
        with mock.patch("chimera.system_vm.plan_system_vm", return_value=fake):
            plan = os_mesh.plan_os_route(p, HOST, image=image)
        self.assertTrue(plan["admitted"])
        self.assertEqual(plan["backend"], "qemu-system")
        self.assertEqual(plan["command"], fake["command"])
        self.assertIn("does not establish application-level compatibility",
                      " ".join(plan["limitations"]))

    def test_linuxulator_is_plan_only_read_only(self):
        p = self.root / "linux-elf"
        p.write_bytes(elf_bytes(3))
        plan = os_mesh.plan_os_route(p, HOST, backend="linuxulator")
        self.assertFalse(plan["admitted"])
        self.assertIn("FreeBSD host", plan["reason"])
        with mock.patch.object(os_mesh, "_linuxulator_prereqs",
                               return_value={"compat_linux_root": False}):
            plan = os_mesh.plan_os_route(p, HostSpec("FreeBSD", "x86_64", "14.0", 4096, {}),
                                         backend="linuxulator")
        self.assertFalse(plan["admitted"])
        self.assertIn("/compat/linux/etc", plan["reason"])

    def test_run_os_route_trust_gate(self):
        with self.assertRaises(ValueError):
            os_mesh.run_os_route({"admitted": True}, 10)


class RouteDescriptorTests(unittest.TestCase):
    def test_all_w9_descriptors_validate_and_collect_without_conflicts(self):
        for module in (wasm_backend, dos_backend, os_mesh):
            for route in module.get_mesh_routes():
                self.assertEqual(validate_route_descriptor(route), [], route["route_id"])
        routes, providers, invalid, conflicts = collect_routes()
        self.assertEqual(invalid, [])
        self.assertEqual(conflicts, [])
        for name in ("chimera.wasm_backend", "chimera.dos_backend", "chimera.os_mesh"):
            self.assertTrue(providers[name]["loaded"])
        ids = {r["route_id"] for r in routes}
        for rid in ("any-host-to-freebsd-x86_64-qemu-user",
                    "any-host-to-illumos-lxbrand-zone-unsupported",
                    "any-host-to-windows-pe-via-dosbox-unsupported",
                    "any-host-to-wasm32-non-wasi-module-unsupported"):
            self.assertIn(rid, ids)


if __name__ == "__main__":
    unittest.main()
