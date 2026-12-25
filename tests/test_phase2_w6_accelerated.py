"""Worker 6: Box86 32-bit route, per-translator guest pairs, RISC-V ISA parsing,
child-environment/digest hardening and mesh route descriptors.

All execution paths here are mocked; nothing in this file is execution evidence.
"""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from chimera import accelerated, mesh_registry
from chimera.accelerated import RELEASES, preflight_translators, run_accelerated
from chimera.host import HostSpec
from chimera.inspector import inspect_target

X86_64_LOADER = "/lib64/ld-linux-x86-64.so.2"
I386_LOADER = "/lib/ld-linux.so.2"


def elf64(arch, loader=None):
    machine = {"x86_64": 62, "aarch64": 183, "riscv64": 243, "loongarch64": 258}[arch]
    base = 0x400000
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    n = 2 if loader else 1
    raw = bytearray(0x400)
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 2, machine, 1, base + 0x180,
                     64, 0, 0, 64, 56, n, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, base, 0, len(raw), len(raw), 0x1000)
    if loader:
        data = loader.encode() + b"\0"
        raw[0x200:0x200 + len(data)] = data
        struct.pack_into("<IIQQQQQQ", raw, 120, 3, 4, 0x200, base + 0x200, 0,
                         len(data), len(data), 1)
    return bytes(raw)


def elf32(arch, loader=None):
    """Minimal but structurally valid ELF32 image (header + program headers)."""
    machine = {"x86": 3, "arm": 40}[arch]
    base = 0x8048000
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    n = 2 if loader else 1
    raw = bytearray(0x200)
    struct.pack_into("<16sHHIIIIIHHHHHH", raw, 0, ident, 2, machine, 1, base + 0x80,
                     52, 0, 0, 52, 32, n, 40, 0, 0)
    # p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align
    struct.pack_into("<IIIIIIII", raw, 52, 1, 0, base, 0, len(raw), len(raw), 5, 0x1000)
    if loader:
        data = loader.encode() + b"\0"
        raw[0x120:0x120 + len(data)] = data
        struct.pack_into("<IIIIIIII", raw, 84, 3, 0x120, base + 0x120, 0,
                         len(data), len(data), 4, 1)
    return bytes(raw)


class W6Fixture(unittest.TestCase):
    """Builds an isolated guest rootfs plus an operator registry."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.registry = self.work / "accelerated.json"
        self.entries = {}

    def write(self, path: Path, data: bytes) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o755)
        return path

    def build_rootfs(self, *, bits, loader):
        root = self.work / f"root{bits}"
        image = elf32 if bits == 32 else elf64
        arch = "x86" if bits == 32 else "x86_64"
        libdir = root / ("lib/i386-linux-gnu" if bits == 32 else "lib/x86_64-linux-gnu")
        libdir.mkdir(parents=True, exist_ok=True)
        self.write(root / "usr/bin/env", image(arch, loader))
        self.write(root / loader.lstrip("/"), image(arch))
        guest = self.write(root / "usr/bin/app", image(arch, loader))
        return root, guest

    def register(self, name, *, binary: bytes, rootfs: Path, **extra):
        path = self.write(self.work / name, binary)
        self.entries[name] = {
            "path": str(path.resolve()),
            "version": RELEASES[name],
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "rootfs": str(rootfs.resolve()),
            **extra,
        }
        self.registry.write_text(json.dumps({"schema": 1, "backends": self.entries}))
        return path

    def preflight(self, host, target, features, **kw):
        with patch("chimera.accelerated._cpu_features", return_value=features):
            return preflight_translators(host, target, registry=self.registry, **kw)


class W6Box86Tests(W6Fixture):
    def setUp(self):
        super().setUp()
        self.root, self.guest = self.build_rootfs(bits=32, loader=I386_LOADER)
        self.target = inspect_target(self.guest)
        self.arm_host = HostSpec("Linux", "armv7", "test", 4096, {})
        self.features = ("neon", "vfp", "vfpv3")

    def test_guest_metadata_is_32_bit_x86(self):
        self.assertEqual(self.target.architectures, ("x86",))
        self.assertEqual(self.target.bits, 32)
        self.assertEqual(self.target.endian, "little")
        self.assertEqual(self.target.interpreter, I386_LOADER)

    def test_box86_admitted_for_32_bit_guest_on_native_arm(self):
        self.register("box86", binary=elf32("arm"), rootfs=self.root,
                      dynarec=True, host_cpu_features=["vfp", "vfpv3"])
        results = self.preflight(self.arm_host, self.target, self.features)
        box86 = next(r for r in results if r.backend == "box86")
        self.assertEqual(box86.status, "available")
        self.assertEqual(box86.command[1], str(self.guest.resolve()))
        env = box86.child_env_overrides
        self.assertEqual(env["BOX86_DYNAREC"], "1")
        self.assertEqual(env["BOX86_NORCFILES"], "1")
        self.assertIn(str((self.root / "lib/i386-linux-gnu").resolve()),
                      env["BOX86_LD_LIBRARY_PATH"])
        self.assertNotIn("BOX86_LD_PRELOAD", env)
        self.assertEqual(box86.version, RELEASES["box86"])
        self.assertFalse(box86.executes_guest)
        self.assertEqual(box86.translation_origin, "external")

    def test_box86_is_not_tried_for_64_bit_guests(self):
        root64, guest64 = self.build_rootfs(bits=64, loader=X86_64_LOADER)
        target64 = inspect_target(guest64)
        self.register("box86", binary=elf32("arm"), rootfs=root64,
                      dynarec=True, host_cpu_features=["vfp"])
        results = self.preflight(self.arm_host, target64, self.features)
        box86 = next(r for r in results if r.backend == "box86")
        self.assertEqual(box86.status, "incompatible")
        self.assertIsNone(box86.command)
        self.assertIn("32-bit", box86.reason)

    def test_64_bit_translators_are_not_tried_for_32_bit_guests(self):
        host = HostSpec("Linux", "aarch64", "test", 4096, {})
        self.register("fex", binary=elf64("aarch64"), rootfs=self.root)
        self.register("box64", binary=elf64("aarch64"), rootfs=self.root, dynarec=True)
        results = self.preflight(host, self.target, ("fp", "asimd", "crc32"))
        by_backend = {r.backend: r for r in results}
        for name in ("fex", "box64"):
            self.assertEqual(by_backend[name].status, "incompatible", name)
            self.assertIsNone(by_backend[name].command, name)
            self.assertIn("64-bit little-endian x86_64 guests only", by_backend[name].reason)
        # felix86 on aarch64 is refused for the host ISA before the guest ABI
        # is considered; on its supported RISC-V host it reaches the guest check.
        self.assertEqual(by_backend["felix86"].status, "incompatible")
        self.assertIn("upstream felix86 supports only riscv64", by_backend["felix86"].reason)
        self.assertEqual(by_backend["box86"].status, "missing")
        riscv = HostSpec("Linux", "riscv64", "test", 4096, {})
        self.register("felix86", binary=elf64("riscv64"), rootfs=self.root,
                      rvv_version="1.0", vlen_bits=128)
        results = self.preflight(riscv, self.target,
                                 tuple(set("imafdcv") | {"zba", "zbb", "zbs"}))
        felix = next(r for r in results if r.backend == "felix86")
        self.assertEqual(felix.status, "incompatible")
        self.assertIn("64-bit little-endian x86_64 guests only", felix.reason)

    def test_box86_translator_must_be_a_32_bit_arm_executable(self):
        self.register("box86", binary=elf64("aarch64"), rootfs=self.root,
                      dynarec=True, host_cpu_features=["vfp"])
        results = self.preflight(self.arm_host, self.target, self.features)
        box86 = next(r for r in results if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("native to the admitted host ABI", box86.reason)

    def test_box86_requires_dynarec_registration(self):
        self.register("box86", binary=elf32("arm"), rootfs=self.root,
                      host_cpu_features=["vfp"])
        box86 = next(r for r in self.preflight(self.arm_host, self.target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("DynaRec", box86.reason)

    def test_box86_requires_attested_host_cpu_features(self):
        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True)
        box86 = next(r for r in self.preflight(self.arm_host, self.target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("host_cpu_features", box86.reason)

    def test_attestation_must_be_observed_on_the_host(self):
        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["vfp", "asimd"])
        box86 = next(r for r in self.preflight(self.arm_host, self.target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("not all observed", box86.reason)

    def test_malformed_attestation_token_is_refused_before_subset_check(self):
        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["vfp", "not-a-real-feature"])
        box86 = next(r for r in self.preflight(self.arm_host, self.target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("need registered host_cpu_features attestation", box86.reason)

    def test_aarch64_host_needs_registered_armhf_userspace(self):
        host = HostSpec("Linux", "aarch64", "test", 4096, {})
        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["vfp"])
        box86 = next(r for r in self.preflight(host, self.target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("32-bit ARM userspace", box86.reason)

        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["vfp"], host_armhf_userspace=True)
        box86 = next(r for r in self.preflight(host, self.target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "available")

    def test_box86_rejects_64_bit_rootfs_loader(self):
        # The 32-bit guest is inside its registered rootfs, but the rootfs
        # /usr/bin/env is a 64-bit ELF, so the ABI-specific rootfs check refuses it.
        self.write(self.root / "usr/bin/env", elf64("x86_64", X86_64_LOADER))
        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["vfp"])
        box86 = next(r for r in self.preflight(self.arm_host, self.target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("architecture mismatch", box86.reason)

    def test_box86_rejects_32_bit_guest_outside_registered_rootfs(self):
        outside = self.write(self.work / "outside", elf32("x86", I386_LOADER))
        target = inspect_target(outside)
        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["vfp"])
        box86 = next(r for r in self.preflight(self.arm_host, target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("inside the registered isolated rootfs", box86.reason)

    def test_box86_missing_guest_dependency_falls_through(self):
        self.register("box86", binary=elf32("arm"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["vfp"])
        target = replace(self.target, dependencies=("libmissing.so",))
        box86 = next(r for r in self.preflight(self.arm_host, target, self.features)
                     if r.backend == "box86")
        self.assertEqual(box86.status, "unverified")
        self.assertIn("absent from known rootfs directories", box86.reason)


class W6RiscvIsaTests(unittest.TestCase):
    """The v1.5 parser sliced fields[0][4:] and produced 'i2p1', which failed the
    [a-z]+ fullmatch and made every RISC-V translator report 'unverified'."""

    def test_modern_kernel_versioned_isa_string(self):
        flags = accelerated._riscv_isa_flags(
            "rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zba1p0_zbb1p0_zbs1p0")
        self.assertEqual(flags, set("imafdcv") | {"zba", "zbb", "zbs"})

    def test_legacy_and_canonical_strings(self):
        self.assertEqual(accelerated._riscv_isa_flags("rv64imafdcv"), set("imafdcv"))
        self.assertEqual(accelerated._riscv_isa_flags("rv64imafdc_zba_zbb_zbs"),
                         set("imafdc") | {"zba", "zbb", "zbs"})
        self.assertEqual(accelerated._riscv_isa_flags("rv64imafdc_zicbom_zicboz"),
                         set("imafdc") | {"zicbom", "zicboz"})

    def test_g_shorthand_is_expanded(self):
        # ``g`` expands to imafd and stays in the set as the canonical token
        # the kernel reported (see _riscv_isa_flags docstring).
        self.assertEqual(accelerated._riscv_isa_flags("rv64gc"),
                         {"g", "c", "i", "m", "a", "f", "d"})
        self.assertEqual(accelerated._riscv_isa_flags("rv64g"),
                         {"g", "i", "m", "a", "f", "d"})
        self.assertEqual(accelerated._riscv_isa_flags("rv64i2p1_g2p0"),
                         {"g", "i", "m", "a", "f", "d"})

    def test_non_rv64_and_malformed_strings(self):
        self.assertIsNone(accelerated._riscv_isa_flags("rv32imac"))
        self.assertIsNone(accelerated._riscv_isa_flags("not-an-isa-string"))
        for bad in ("rv64", "rv64i2p1__m2p0", "rv642p1", "rv64i2p1_M2p0!"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    accelerated._riscv_isa_flags(bad)

    def _cpuinfo(self, text):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "cpuinfo"
        path.write_text(text, encoding="ascii")
        return str(path)

    def test_cpu_features_from_real_world_cpuinfo(self):
        path = self._cpuinfo(
            "processor\t: 0\n"
            "hart\t\t: 1\n"
            "isa\t\t: rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zba1p0_zbb1p0_zbs1p0\n"
            "mmu\t\t: sv39\n"
            "\n"
            "processor\t: 1\n"
            "isa\t\t: rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zba1p0_zbb1p0_zbs1p0\n")
        self.assertEqual(accelerated._cpu_features("riscv64", cpuinfo=path),
                         tuple(sorted(set("imafdcv") | {"zba", "zbb", "zbs"})))

    def test_cpu_features_intersection_across_harts(self):
        path = self._cpuinfo(
            "isa\t\t: rv64imafdcv_zba1p0_zbb1p0_zbs1p0\n"
            "isa\t\t: rv64imafdc_zba1p0\n")
        self.assertEqual(accelerated._cpu_features("riscv64", cpuinfo=path),
                         tuple(sorted(set("imafdc") | {"zba"})))

    def test_unparsable_rv64_line_yields_no_features(self):
        path = self._cpuinfo("isa\t\t: rv64i2p1_m2p0_a2p1!!\n")
        self.assertIsNone(accelerated._cpu_features("riscv64", cpuinfo=path))

    def test_missing_or_foreign_cpuinfo_is_not_capability_proof(self):
        self.assertIsNone(accelerated._cpu_features("riscv64",
                                                    cpuinfo=str(Path("nope/cpuinfo"))))
        self.assertIsNone(accelerated._cpu_features("s390x"))

    def test_aarch64_and_loongarch_feature_lines(self):
        path = self._cpuinfo("Features\t: fp asimd crc32\n"
                             "Features\t: fp asimd crc32\n")
        self.assertEqual(accelerated._cpu_features("aarch64", cpuinfo=path),
                         ("asimd", "crc32", "fp"))
        path = self._cpuinfo("ISA\t\t: loongarch64\nFeatures\t: cpucfg fpu lsx lasx\n")
        self.assertEqual(accelerated._cpu_features("loongarch64", cpuinfo=path),
                         ("cpucfg", "fpu", "lasx", "lsx"))


class W6LoongArchTests(W6Fixture):
    def setUp(self):
        super().setUp()
        self.root, self.guest = self.build_rootfs(bits=64, loader=X86_64_LOADER)
        self.target = inspect_target(self.guest)
        self.host = HostSpec("Linux", "loongarch64", "test", 4096, {})
        self.features = ("cpucfg", "fpu", "lsx", "lasx")

    def test_box64_on_loongarch_needs_attested_features(self):
        self.register("box64", binary=elf64("loongarch64"), rootfs=self.root, dynarec=True)
        box64 = next(r for r in self.preflight(self.host, self.target, self.features)
                     if r.backend == "box64")
        self.assertEqual(box64.status, "unverified")
        self.assertIn("host_cpu_features", box64.reason)

    def test_box64_on_loongarch_admitted_with_matching_attestation(self):
        self.register("box64", binary=elf64("loongarch64"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["fpu", "lsx"])
        box64 = next(r for r in self.preflight(self.host, self.target, self.features)
                     if r.backend == "box64")
        self.assertEqual(box64.status, "available")
        self.assertEqual(box64.child_env_overrides["BOX64_DYNAREC"], "1")

    def test_fex_is_refused_on_loongarch_with_upstream_reason(self):
        self.register("fex", binary=elf64("loongarch64"), rootfs=self.root)
        fex = next(r for r in self.preflight(self.host, self.target, self.features)
                   if r.backend == "fex")
        self.assertEqual(fex.status, "incompatible")
        self.assertIn("upstream fex supports only aarch64", fex.reason)

    def test_unknown_host_features_never_admit(self):
        self.register("box64", binary=elf64("loongarch64"), rootfs=self.root, dynarec=True,
                      host_cpu_features=["fpu"])
        box64 = next(r for r in self.preflight(self.host, self.target, None)
                     if r.backend == "box64")
        self.assertEqual(box64.status, "unverified")
        self.assertIn("host CPU features not established", box64.reason)


class W6RunHardeningTests(W6Fixture):
    def setUp(self):
        super().setUp()
        self.translator = self.write(self.work / "box64", elf64("aarch64"))
        self.digest = hashlib.sha256(self.translator.read_bytes()).hexdigest()
        self.plan = {
            "backend": "box64",
            "command": (str(self.translator.resolve()), "/guest/app"),
            "executable_sha256": self.digest,
            "child_env_overrides": {"BOX64_DYNAREC": "1", "BOX64_NORCFILES": "1"},
        }

    def run_plan(self, plan=None, returncode=0):
        with patch("chimera.accelerated.subprocess.run") as launch:
            launch.return_value.returncode = returncode
            status = run_accelerated(plan or self.plan, 5)
        return status, launch

    def test_ambient_secrets_and_runtime_env_are_stripped(self):
        ambient = {
            "OPENAI_API_KEY": "sk-secret", "AWS_SECRET_ACCESS_KEY": "secret",
            "HOME": "/home/operator", "LD_PRELOAD": "evil.so",
            "LD_LIBRARY_PATH": "/tmp", "LD_AUDIT": "audit.so", "LD_DEBUG": "libs",
            "BOX64_DYNAREC": "0", "BOX86_DYNAREC": "0", "FEX_ROOTFS": "/wrong",
            "FELIX86_ROOTFS": "/wrong", "QEMU_LD_PREFIX": "/wrong",
        }
        with patch.dict(os.environ, ambient, clear=False):
            status, launch = self.run_plan(returncode=3)
        self.assertEqual(status, 3)
        env = launch.call_args.kwargs["env"]
        self.assertEqual(env["BOX64_DYNAREC"], "1")
        self.assertEqual(env["BOX64_NORCFILES"], "1")
        for leaked in ("OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "HOME", "LD_PRELOAD",
                       "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "BOX86_DYNAREC",
                       "FEX_ROOTFS", "FELIX86_ROOTFS", "QEMU_LD_PREFIX"):
            self.assertNotIn(leaked, env, leaked)
        launch.assert_called_once()
        self.assertFalse(launch.call_args.kwargs.get("shell", False))
        self.assertEqual(launch.call_args.args[0],
                         [str(self.translator.resolve()), "/guest/app"])

    def test_plan_overrides_are_applied_after_sanitizing(self):
        plan = dict(self.plan, child_env_overrides={"BOX64_LD_LIBRARY_PATH": "/rootfs/lib"})
        _, launch = self.run_plan(plan)
        self.assertEqual(launch.call_args.kwargs["env"]["BOX64_LD_LIBRARY_PATH"],
                         "/rootfs/lib")

    def test_digest_mismatch_fails_closed_without_launching(self):
        self.translator.write_bytes(elf64("aarch64") + b"tampered")
        with patch("chimera.accelerated.subprocess.run") as launch:
            with self.assertRaises(ValueError) as caught:
                run_accelerated(self.plan, 5)
        launch.assert_not_called()
        self.assertIn("digest changed since planning", str(caught.exception))

    def test_missing_or_malformed_digest_fails_closed(self):
        for plan in (dict(self.plan, executable_sha256=None),
                     dict(self.plan, executable_sha256="xyz"),
                     {k: v for k, v in self.plan.items() if k != "executable_sha256"}):
            with self.subTest(plan=plan):
                with patch("chimera.accelerated.subprocess.run") as launch:
                    with self.assertRaises(ValueError):
                        run_accelerated(plan, 5)
                launch.assert_not_called()

    def test_overrides_outside_the_backend_namespace_are_refused(self):
        for overrides in ({"LD_PRELOAD": "evil.so"}, {"PATH": "/tmp"},
                          {"BOX86_DYNAREC": "0"}, {"BOX64_DYNAREC": 1}):
            with self.subTest(overrides=overrides):
                plan = dict(self.plan, child_env_overrides=overrides)
                with patch("chimera.accelerated.subprocess.run") as launch:
                    with self.assertRaises(ValueError):
                        run_accelerated(plan, 5)
                launch.assert_not_called()

    def test_invalid_plans_are_refused_before_launch(self):
        bad_plans = (
            dict(self.plan, backend="qemu"),
            dict(self.plan, command=()),
            dict(self.plan, command=("",)),
            dict(self.plan, command=[str(self.translator.resolve()), 5]),
            dict(self.plan, command=["box64", "/guest/app"]),
            dict(self.plan, child_env_overrides=["not", "a", "mapping"]),
        )
        for plan in bad_plans:
            with self.subTest(plan=plan):
                with patch("chimera.accelerated.subprocess.run") as launch:
                    with self.assertRaises(ValueError):
                        run_accelerated(plan, 5)
                launch.assert_not_called()

    def test_timeout_reports_124_without_retry(self):
        import subprocess
        with patch("chimera.accelerated.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("box64", 5)) as launch:
            self.assertEqual(run_accelerated(self.plan, 5), 124)
        launch.assert_called_once()

    def test_negative_return_code_becomes_a_shell_status(self):
        status, _ = self.run_plan(returncode=-11)
        self.assertEqual(status, 139)


class W6MeshRouteTests(unittest.TestCase):
    def setUp(self):
        self.routes = accelerated.get_mesh_routes()

    def test_every_descriptor_validates(self):
        self.assertGreaterEqual(len(self.routes), 8)
        for route in self.routes:
            with self.subTest(route_id=route["route_id"]):
                self.assertEqual(mesh_registry.validate_route_descriptor(route), [])

    def test_descriptors_are_json_serializable_and_unique(self):
        json.dumps(self.routes, allow_nan=False)
        ids = [r["route_id"] for r in self.routes]
        self.assertEqual(len(ids), len(set(ids)))

    def test_static_statuses_never_claim_verified(self):
        for route in self.routes:
            self.assertIn(route["base_status"], mesh_registry.STATIC_STATUSES)
            self.assertNotEqual(route["base_status"], "Verified")

    def test_unsupported_combinations_are_published_with_reasons(self):
        unsupported = {r["route_id"]: r for r in self.routes
                       if r["base_status"] == "Unsupported"}
        self.assertEqual(set(unsupported), set(accelerated.UNSUPPORTED_ROUTE_IDS))
        for route_id in ("linux-x86_64-to-linux-x86_64-fex",
                         "linux-x86_64-to-linux-x86_64-box64",
                         "linux-x86_64-to-linux-x86_64-felix86",
                         "linux-x86_64-to-linux-i386-box86",
                         "linux-riscv64-to-linux-i386-box86",
                         "linux-ppc64le-to-linux-x86_64-box64"):
            self.assertIn(route_id, unsupported)
            self.assertIsNone(unsupported[route_id]["plan_func"])
            self.assertIsNone(unsupported[route_id]["run_func"])
            self.assertTrue(unsupported[route_id]["limitations"])

    def test_box86_routes_are_32_bit_only(self):
        box86 = [r for r in self.routes if r["backend"] == "box86"
                 and r["base_status"] != "Unsupported"]
        self.assertEqual({tuple(r["guest_arch"]) for r in box86}, {("i386",)})
        self.assertEqual({tuple(r["host_arch"]) for r in box86},
                         {("arm",), ("aarch64",)})

    def test_registry_accepts_the_provider(self):
        routes, status, invalid, conflicts = mesh_registry.collect_routes(
            providers=("chimera.accelerated",))
        self.assertTrue(status["chimera.accelerated"]["loaded"])
        self.assertEqual(invalid, [])
        self.assertEqual(conflicts, [])
        self.assertEqual(len(routes), len(self.routes))


if __name__ == "__main__":
    unittest.main()
