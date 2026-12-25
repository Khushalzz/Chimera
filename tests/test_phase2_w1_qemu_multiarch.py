"""Track 1 Phase 2 unit tests: synthetic ELF, multi-arch precheck, sysroot and plans.

All ELF files here are synthetic byte buffers built by make_elf; QEMU paths and
execution are mocked except test_real_host_subprocess_* which launches only the
local Python interpreter as a harness check (never cross-arch guest evidence).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from chimera import qemu_multiarch as qm
from chimera.metadata import MetadataError, classify_binary
from chimera.rootfs_discovery import discover_multiarch_sysroot, discover_sysroot
from chimera.runner import elf_metadata, make_plan


def make_elf(
    machine=22,
    bits=64,
    endian="big",
    etype=2,
    interp=b"/lib/ld64.so.1\0",
    entry=0x1004,
    seg_va=0x1000,
    seg_filesz=32,
    seg_memsz=64,
    seg_flags=5,
    phnum_override=None,
    phentsize_override=None,
    ehsize_override=None,
    version=1,
    osabi=0,
    phoff_override=None,
    extra_ph=None,
):
    e = "<" if endian == "little" else ">"
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if endian == "little" else 2, 1, osabi]) + bytes(8)
    ehsize = (64 if bits == 64 else 52) if ehsize_override is None else ehsize_override
    phsize = 56 if bits == 64 else 32
    if phentsize_override is not None:
        phsize_out = phentsize_override
    else:
        phsize_out = phsize

    ph_entries = []
    seg_off = ehsize + 2 * phsize
    if interp is not None:
        interp_off = seg_off + seg_filesz
        if bits == 64:
            ph_entries.append(struct.pack(e + "IIQQQQQQ", 3, 4, interp_off, 0, 0, len(interp), len(interp), 1))
        else:
            ph_entries.append(struct.pack(e + "8I", 3, interp_off, 0, 0, len(interp), len(interp), 4, 1))
    if bits == 64:
        ph_entries.append(struct.pack(e + "IIQQQQQQ", 1, seg_flags, seg_off, seg_va, 0, seg_filesz, seg_memsz, 0x1000))
    else:
        ph_entries.append(struct.pack(e + "8I", 1, seg_off, seg_va, 0, seg_filesz, seg_memsz, seg_flags, 0x1000))
    if extra_ph:
        ph_entries.extend(extra_ph)
    phnum = len(ph_entries) if phnum_override is None else phnum_override
    phoff = ehsize if phoff_override is None else phoff_override
    hdr = struct.pack(
        e + ("16sHHIIIIIHHHHHH" if bits == 32 else "16sHHIQQQIHHHHHH"),
        ident, etype, machine, version, entry, phoff, 0, 0, ehsize, phsize_out, phnum, 64 if bits == 64 else 40, 0, 0,
    )
    body = bytearray(hdr + b"".join(ph_entries))
    if len(body) < seg_off:
        body.extend(b"\0" * (seg_off - len(body)))
    body[seg_off:seg_off + seg_filesz] = bytes((i % 251 for i in range(seg_filesz)))
    if interp is not None and interp_off + len(interp) > len(body):
        body.extend(interp[:max(0, interp_off + len(interp) - len(body))])
    return bytes(body)


MACHINE_BY_ARCH = {
    "x86_64": (62, 64, "little"), "x86": (3, 32, "little"), "aarch64": (183, 64, "little"),
    "arm": (40, 32, "little"), "riscv64": (243, 64, "little"), "ppc64": (21, 64, "big"),
    "ppc64le": (21, 64, "little"), "ppc": (20, 32, "big"), "mips64": (8, 64, "big"),
    "mips64el": (8, 64, "little"), "mips": (8, 32, "big"), "mipsel": (8, 32, "little"),
    "s390x": (22, 64, "big"), "loongarch64": (258, 64, "little"),
}


class ElfPrecheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def write(self, data, name="elf"):
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_all_archspecs_precheck_and_classify(self):
        for arch, (machine, bits, endian) in MACHINE_BY_ARCH.items():
            interp = b"/lib/ld.so.1\0"
            with self.subTest(arch=arch):
                p = self.write(make_elf(machine, bits, endian, interp=interp), arch)
                info = qm.elf_precheck(p)
                self.assertEqual((info["guest_arch"], info["bits"], info["endian"], info["machine"]), (arch, bits, endian, machine))
                self.assertEqual(info["interpreter"], "/lib/ld.so.1")
                self.assertEqual(info["elf_type"], "ET_EXEC")
                m = classify_binary(p)
                self.assertEqual((m.architectures, m.bits, m.endian), ((arch,), bits, endian))
                # Legacy strict ELF64 LE subset refuses non-matching class/endian/arches.
                if arch not in ("x86_64", "aarch64", "riscv64"):
                    with self.assertRaises(ValueError):
                        elf_metadata(p)

    def test_arm_float_loader_distinction(self):
        hard = qm.elf_precheck(self.write(make_elf(40, 32, "little", interp=b"/lib/ld-linux-armhf.so.3\0"), "hf"))
        soft = qm.elf_precheck(self.write(make_elf(40, 32, "little", interp=b"/lib/ld-linux.so.3\0"), "sf"))
        self.assertEqual(hard["arm_float_abi"], "hard")
        self.assertEqual(soft["arm_float_abi"], "soft")
        self.assertEqual((hard["guest_arch"], soft["guest_arch"]), ("arm", "arm"))

    def test_class_mismatch_metadata_and_precheck(self):
        cases = [(3, 64, "little"), (20, 64, "big"), (21, 32, "little"), (22, 32, "big"), (258, 32, "little"), (183, 32, "little")]
        for machine, bits, endian in cases:
            with self.subTest(machine=machine, bits=bits):
                p = self.write(make_elf(machine, bits, endian))
                with self.assertRaises(MetadataError):
                    classify_binary(p)
                with self.assertRaises(ValueError):
                    qm.elf_precheck(p)

    def test_unsupported_endian_tuples(self):
        for machine, bits, endian in [(3, 32, "big"), (258, 64, "big"), (183, 64, "big"), (62, 64, "big"), (22, 64, "little")]:
            with self.subTest(machine=machine, endian=endian):
                p = self.write(make_elf(machine, bits, endian))
                with self.assertRaises(ValueError):
                    qm.elf_precheck(p)

    def test_adversarial_headers_for_every_new_machine(self):
        new_isas = ["ppc", "ppc64", "ppc64le", "mips", "mipsel", "mips64", "mips64el", "s390x", "loongarch64"]
        for arch in new_isas:
            machine, bits, endian = MACHINE_BY_ARCH[arch]
            base = make_elf(machine, bits, endian)
            # Offset of phnum / phentsize / ehsize / phoff inside ehdr:
            p = ">" if endian == "big" else "<"
            eh_fmt = p + ("16sHHIIIIIHHHHHH" if bits == 32 else "16sHHIQQQIHHHHHH")
            eh_struct = struct.Struct(eh_fmt)
            fields = list(eh_struct.unpack(base[:eh_struct.size]))

            variants = {
                "truncated_ident": base[:15],
                "truncated_ehdr": base[:eh_struct.size - 1],
                "bad_magic": b"\x00ELF" + base[4:],
                "bad_class": base[:4] + bytes([3]) + base[5:],
                "bad_data": base[:5] + bytes([3]) + base[6:],
                "bad_osabi": base[:7] + bytes([9]) + base[8:],
                "bad_version": make_elf(machine, bits, endian, version=2),
                "et_rel": make_elf(machine, bits, endian, etype=1),
                "bad_ehsize": make_elf(machine, bits, endian, ehsize_override=eh_struct.size - 4),
                "phnum_zero": make_elf(machine, bits, endian, phnum_override=0),
                "phnum_xnum": make_elf(machine, bits, endian, phnum_override=0xFFFF),
                "phnum_300": make_elf(machine, bits, endian, phnum_override=300),
                "bad_phentsize": make_elf(machine, bits, endian, phentsize_override=ph_struct_size(bits) - 8),
                "phoff_too_small": make_elf(machine, bits, endian, phoff_override=4),
                "phoff_outside": make_elf(machine, bits, endian, phoff_override=len(base) + 64),
                "seg_past_eof": make_elf(machine, bits, endian, seg_filesz=200000),
                "filesz_gt_memsz": make_elf(machine, bits, endian, seg_filesz=48, seg_memsz=16),
                "va_overflow": make_elf(machine, bits, endian, seg_va=(1 << bits) - 16, entry=(1 << bits) - 16, seg_memsz=64),
                "interp_no_nul": make_elf(machine, bits, endian, interp=b"/lib/ld.so.1X"),
                "interp_embedded_nul": make_elf(machine, bits, endian, interp=b"/lib/\0d.so.1"),
                "interp_relative": make_elf(machine, bits, endian, interp=b"lib/ld.so.1\0"),
                "interp_dotdot": make_elf(machine, bits, endian, interp=b"/../lib/ld.so.1\0"),
                "interp_root": make_elf(machine, bits, endian, interp=b"/\0"),
                "entry_outside_seg": make_elf(machine, bits, endian, entry=0x9000),
                "entry_nonexec_seg": make_elf(machine, bits, endian, seg_flags=4),
                "non_elf": b"MZ" + bytes(200),
            }
            # phoff + phnum * phentsize exceeding size without overflowing Python ints
            fields[9] = len(base) - eh_struct.size + 10  # phoff
            fields[12] = 200  # phnum
            raw = bytearray(base)
            raw[:eh_struct.size] = eh_struct.pack(*fields)
            variants["ph_table_overrun"] = bytes(raw)

            for name, blob in variants.items():
                with self.subTest(arch=arch, case=name):
                    pth = self.write(blob, f"{arch}-{name}")
                    with self.assertRaises(ValueError):
                        qm.elf_precheck(pth)

    def test_duplicate_and_oversized_interp(self):
        bits = 64
        phsize = 56
        interp = b"/lib/ld64.so.1\0"
        dup_extra = [struct.pack("<IIQQQQQQ", 3, 4, 64 + 2 * phsize + 32, 0, 0, len(interp), len(interp), 1)]
        p = self.write(make_elf(62, 64, "little", extra_ph=dup_extra))
        with self.assertRaises(ValueError):
            qm.elf_precheck(p)
        big_interp = b"/" + b"a" * 5000 + b"\0"
        with self.assertRaises(ValueError):
            qm.elf_precheck(self.write(make_elf(62, 64, "little", interp=big_interp), "big"))
        with self.assertRaises((OSError, ValueError)):
            qm.elf_precheck(self.dir)

    def test_mips_n32_refused_o32_accepted(self):
        with self.assertRaisesRegex(ValueError, "n32"):
            qm.elf_precheck(self.write(make_elf(8, 32, "big", interp=b"/lib32/ld.so.1\0"), "n32"))
        info = qm.elf_precheck(self.write(make_elf(8, 32, "little", interp=b"/lib/ld.so.1\0"), "o32"))
        self.assertEqual(info["guest_arch"], "mipsel")


def ph_struct_size(bits):
    return 56 if bits == 64 else 32


class SysrootAndPlanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.fake_qemu_dir = self.dir / "fake-qemu-bin"
        self.fake_qemu_dir.mkdir()
        self.qemu_bins = {}

    def put_qemu(self, name):
        p = self.fake_qemu_dir / name
        p.write_bytes(b"#!/bin/sh\n")
        self.qemu_bins[name] = str(p)
        return str(p)

    def mock_qemu(self, *available):
        for name in available:
            self.put_qemu(name)
        patcher = patch("chimera.qemu_multiarch.runtime_tool", side_effect=lambda n: self.qemu_bins.get(n))
        mock = patcher.start()
        self.addCleanup(patcher.stop)
        return mock

    def put_loader(self, root, interp, guest_arch):
        machine, bits, endian = MACHINE_BY_ARCH[guest_arch]
        p = root / interp.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(make_elf(machine, bits, endian, etype=3, interp=None))
        return p

    def test_static_guest_command_and_guest_args(self):
        self.mock_qemu("qemu-s390x")
        src = self.dir / "prog-s390x"
        src.write_bytes(make_elf(22, 64, "big", interp=None))
        plan = qm.plan_qemu_linux(src, {"os": "Linux", "isa": "x86_64"}, guest_args=("arg 1", "--flag=$HOME"))
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["backend"], "qemu")
        self.assertEqual(plan["command"], [str(Path(self.qemu_bins["qemu-s390x"]).resolve()), str(src.resolve()), "arg 1", "--flag=$HOME"])
        self.assertIsNone(plan["sysroot"])
        self.assertTrue(plan["requires_trust"])
        self.assertEqual(plan["sandbox"], "bwrap")
        self.assertTrue(plan["software_emulation"])

    def test_dynamic_sysroot_validation_and_command(self):
        self.mock_qemu("qemu-ppc64el")
        src = self.dir / "prog-ppc64le"
        interp = "/lib64/ld64.so.2"
        src.write_bytes(make_elf(21, 64, "little", interp=interp.encode() + b"\0"))
        root = self.dir / "sysroot-ppc64le"
        self.put_loader(root, interp, "ppc64le")
        plan = qm.plan_qemu_linux(src, {"os": "Linux", "isa": "x86_64"}, sysroot=root)
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["command"], [str(Path(self.qemu_bins["qemu-ppc64el"]).resolve()), "-L", str(root.resolve()), str(src.resolve())])
        self.assertEqual(plan["sysroot"], str(root.resolve()))

    def test_dynamic_guest_missing_or_mismatched_loader_fails_closed(self):
        self.mock_qemu("qemu-ppc64")
        src = self.dir / "prog-ppc64"
        interp = "/lib/custom-ld.so.1"
        src.write_bytes(make_elf(21, 64, "big", interp=interp.encode() + b"\0"))
        # No sysroot in registry/ancestors/standard paths -> real refusal, never launched without -L sysroot
        plan = qm.plan_qemu_linux(src, {"os": "Linux", "isa": "x86_64"}, registry=self.dir / "missing-rootfs.json")
        self.assertFalse(plan["admitted"])
        self.assertIn("sysroot", plan["reason"])
        self.assertIsNone(plan["command"])

        # Endianness mismatch: LE loader for BE ppc64 guest (same EM_PPC64, bits)
        wrong_end = self.dir / "root-le"
        self.put_loader(wrong_end, interp, "ppc64le")
        plan = qm.plan_qemu_linux(src, {"os": "Linux", "isa": "x86_64"}, sysroot=wrong_end)
        self.assertFalse(plan["admitted"])
        self.assertIn("explicit sysroot", plan["reason"])

        # Bits mismatch: ELF32 loader vs ELF64 guest (same endianness/arch-family)
        wrong_bits_root = self.dir / "root-32"
        self.put_loader(wrong_bits_root, interp, "ppc")
        # Custom shared interp path with a real ELF32 loader for an ELF64 guest:
        from chimera.rootfs_discovery import _multiarch_root_ok
        self.assertFalse(_multiarch_root_ok(wrong_bits_root, "ppc64", 64, "big", interp))

    def test_loader_symlink_escape_rejected(self):
        outside = self.dir / "outside-loader"
        outside.mkdir()
        interp = "/lib/ld64.so.1"
        self.put_loader(outside, interp, "s390x")
        root = self.dir / "root-link"
        link = root / "lib" / "ld64.so.1"
        link.parent.mkdir(parents=True)
        try:
            link.symlink_to(outside / "lib" / "ld64.so.1")
        except OSError as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        from chimera.rootfs_discovery import _multiarch_root_ok
        with self.assertRaisesRegex(ValueError, "escapes"):
            _multiarch_root_ok(root, "s390x", 64, "big", interp)

    def test_sysroot_search_order_and_ambiguity(self):
        # Configured beats ancestor and standard tiers
        interp = "/lib/ld.so.1"
        guest_bytes = make_elf(8, 32, "little", interp=interp.encode() + b"\0")
        ancestor = self.dir / "sysroot"
        guest = ancestor / "bin" / "prog"
        guest.parent.mkdir(parents=True)
        guest.write_bytes(guest_bytes)
        self.put_loader(ancestor, interp, "mipsel")

        configured = self.dir / "configured-mipsel"
        self.put_loader(configured, interp, "mipsel")
        reg = self.dir / "rootfs.json"
        reg.write_text(json.dumps({"mipsel": str(configured)}))
        found = discover_multiarch_sysroot(guest, registry=reg, standard=False)
        self.assertEqual(found, configured.resolve())

        # Without configured entry, ancestor root is found (legacy discover_sysroot with multiarch=True too)
        reg2 = self.dir / "empty-rootfs.json"
        reg2.write_text("{}")
        self.assertEqual(discover_multiarch_sysroot(guest, registry=reg2, standard=False), ancestor.resolve())
        self.assertEqual(discover_sysroot(guest, registry=reg2, multiarch=True), ancestor.resolve())
        self.assertIsNone(discover_sysroot(self.write_static(), registry=reg2, multiarch=True))

        # Two matching ancestors named sysroot -> ambiguity fails closed
        outer = self.dir / "outer-sysroot" / "sysroot"
        inner = outer / "a" / "sysroot"
        for r in (outer, inner):
            self.put_loader(r, interp, "mipsel")
        nested = inner / "bin" / "prog"
        nested.parent.mkdir(parents=True, exist_ok=True)
        nested.write_bytes(guest_bytes)
        with self.assertRaisesRegex(ValueError, "ambiguous.*--sysroot"):
            discover_multiarch_sysroot(nested, registry=reg2, standard=False)

    def write_static(self):
        p = self.dir / "static-prog"
        p.write_bytes(make_elf(22, 64, "big", interp=None))
        return p

    def test_standard_cross_sysroot_tier(self):
        interp = "/lib/ld-linux-armhf.so.3"
        guest = self.dir / "armhf-prog"
        guest.write_bytes(make_elf(40, 32, "little", interp=interp.encode() + b"\0"))
        usr_root = self.dir / "usr"
        # arm-linux-gnueabi has no loader at armhf path; only armhf triplet matches -> no ambiguity
        self.put_loader(usr_root / "arm-linux-gnueabihf", interp, "arm")
        found = discover_multiarch_sysroot(guest, registry=self.dir / "none.json", standard=True, usr_root=usr_root)
        self.assertEqual(found, (usr_root / "arm-linux-gnueabihf").resolve())

        # Add second triplet also providing the exact armhf loader -> ambiguous
        self.put_loader(usr_root / "arm-linux-gnueabi", interp, "arm")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            discover_multiarch_sysroot(guest, registry=self.dir / "none.json", standard=True, usr_root=usr_root)

    def test_qemu_binary_candidate_fallback_order(self):
        # ppc64le candidates: qemu-ppc64el, qemu-ppc64, then -static variants
        self.put_qemu("qemu-ppc64")
        with patch("chimera.qemu_multiarch.runtime_tool", side_effect=lambda n: self.qemu_bins.get(n)):
            spec = qm.ARCH_SPECS["ppc64le"]
            exe, _ = qm._find_qemu(spec)
            self.assertEqual(Path(exe).name, "qemu-ppc64")
        self.put_qemu("qemu-ppc64el")
        with patch("chimera.qemu_multiarch.runtime_tool", side_effect=lambda n: self.qemu_bins.get(n)):
            exe, _ = qm._find_qemu(spec)
            self.assertEqual(Path(exe).name, "qemu-ppc64el")
        self.qemu_bins.clear()
        self.put_qemu("qemu-mips64el-static")
        with patch("chimera.qemu_multiarch.runtime_tool", side_effect=lambda n: self.qemu_bins.get(n)):
            exe, _ = qm._find_qemu(qm.ARCH_SPECS["mips64el"])
            self.assertEqual(Path(exe).name, "qemu-mips64el-static")

    def test_runtime_unavailable_and_profile_tamper_fail_closed(self):
        with patch("chimera.qemu_multiarch.runtime_tool", return_value=None):
            p = self.write_static()
            plan = qm.plan_qemu_linux(p, {"os": "Linux", "isa": "x86_64"})
            self.assertFalse(plan["admitted"])
            self.assertIn("QEMU runtime unavailable", plan["reason"])
            self.assertIsNone(plan["command"])
        with patch("chimera.qemu_multiarch.runtime_tool", side_effect=ValueError("local runtime tool SHA256 mismatch")):
            plan = qm.plan_qemu_linux(self.write_static(), {"os": "Linux", "isa": "x86_64"})
            self.assertFalse(plan["admitted"])
            self.assertIn("SHA256 mismatch", plan["reason"])

    def test_same_isa_and_32bit_native_policy(self):
        self.mock_qemu("qemu-x86_64", "qemu-i386")
        x64 = self.dir / "x64-prog"
        x64.write_bytes(make_elf(62, 64, "little", interp=None))
        plan = qm.plan_qemu_linux(x64, {"os": "Linux", "isa": "x86_64"})
        self.assertFalse(plan["admitted"])
        self.assertEqual(plan["backend"], "native")
        self.assertIsNone(plan["command"])

        forced = qm.plan_qemu_linux(x64, {"os": "Linux", "isa": "x86_64"}, allow_same_isa_qemu=True)
        self.assertTrue(forced["admitted"])
        self.assertEqual(forced["backend"], "qemu")

        x32 = self.dir / "x32-prog"
        x32.write_bytes(make_elf(3, 32, "little", interp=None))
        x32.chmod(0o755)
        default_p = qm.plan_qemu_linux(x32, {"os": "Linux", "isa": "x86_64"})
        self.assertTrue(default_p["admitted"])
        self.assertEqual(Path(default_p["command"][0]).name, "qemu-i386")
        self.assertTrue(default_p["software_emulation"])

        native32 = qm.plan_qemu_linux(x32, {"os": "Linux", "isa": "x86_64"}, prefer_native_32=True)
        self.assertTrue(native32["admitted"])
        self.assertEqual(native32["backend"], "native")
        self.assertEqual(native32["command"], [str(x32.resolve())])
        self.assertFalse(native32["software_emulation"])

    def test_non_linux_host_and_runner_make_plan_integration(self):
        src = self.write_static()
        plan = qm.plan_qemu_linux(src, {"os": "Windows", "isa": "x86_64"})
        self.assertFalse(plan["admitted"])

        self.mock_qemu("qemu-s390x")
        with patch("chimera.runner.platform.system", return_value="Linux"), patch("chimera.runner.host_architecture", return_value="x86_64"):
            mp = make_plan(src, "qemu", guest_args=("hello",))
            self.assertTrue(mp["admitted"], mp["reason"])
            self.assertEqual(mp["guest_arch"], "s390x")
            self.assertEqual(mp["command"][-2:], [str(src.resolve()), "hello"])
            # Explicit native admission not weakened on x86_64 for s390x
            mp_native = make_plan(src, "native")
            self.assertFalse(mp_native["admitted"])

    def test_legacy_discover_sysroot_signature_unchanged(self):
        # Legacy behavior still requires guest inside rootfs and ELF64 LE loader
        guest = self.dir / "root" / "bin" / "prog"
        guest.parent.mkdir(parents=True)
        guest.write_bytes(make_elf(183, 64, "little", interp=b"/lib/ld-linux-aarch64.so.1\0"))
        self.put_loader(guest.parents[1], "/lib/ld-linux-aarch64.so.1", "aarch64")
        self.assertEqual(discover_sysroot(guest), (self.dir / "root").resolve())


class RunQemuPlanTests(unittest.TestCase):
    def test_trust_and_plan_validation_never_launch(self):
        good = {"admitted": True, "backend": "native", "command": [sys.executable, "-c", "import sys; sys.exit(42)"]}
        with self.assertRaises(ValueError):
            qm.run_qemu_plan(good, 5, trust_input=False)
        with self.assertRaises(ValueError):
            qm.run_qemu_plan({"admitted": False, "command": good["command"]}, 5, trust_input=True)
        with self.assertRaises(ValueError):
            qm.run_qemu_plan(good, -1, trust_input=True)
        with self.assertRaises(ValueError):
            qm.run_qemu_plan(good, 5, trust_input=True, sandbox="chroot")
        with patch("chimera.runner._child_status", return_value=42) as child:
            self.assertEqual(qm.run_qemu_plan(good, 5, trust_input=True), 42)
            child.assert_called_once()
        # Invalid plan never reaches _child_status
        with patch("chimera.runner._child_status") as child:
            with self.assertRaises(ValueError):
                qm.run_qemu_plan({"admitted": False, "command": ["x"]}, 5, trust_input=True)
            child.assert_not_called()

    def test_real_host_subprocess_exit_status_and_timeout_no_retry(self):
        # Host Python harness only — verifies exit passthrough, timeout=124 and no retry.
        marker = Path(tempfile.mkdtemp()) / "count.txt"
        script = (
            "import pathlib,sys,time; p=pathlib.Path(sys.argv[1]); "
            "n=int(p.read_text() or '0') if p.exists() else 0; p.write_text(str(n+1)); sys.exit(42)"
        )
        cmd = [sys.executable, "-c", script, str(marker)]
        rc = qm.run_qemu_plan({"admitted": True, "backend": "native", "command": cmd}, 10, trust_input=True)
        self.assertEqual(rc, 42)
        self.assertEqual(marker.read_text(), "1")  # ran exactly once

        start = __import__("time").monotonic()
        rc_t = qm.run_qemu_plan({"admitted": True, "backend": "native", "command": [sys.executable, "-c", "import time; time.sleep(5)"]}, 0.4, trust_input=True)
        self.assertEqual(rc_t, 124)
        self.assertLess(__import__("time").monotonic() - start, 4.0)

    def test_bwrap_passes_sysroot_and_target_readonly_to_child_status(self):
        plan = {"admitted": True, "backend": "qemu", "command": ["/usr/bin/qemu-ppc64", "/x/prog"], "sysroot": "/x/sysroot", "input": "/x/prog"}
        with patch("chimera.qemu_multiarch.platform.system", return_value="Linux"), patch("chimera.runner._child_status", return_value=0) as child:
            self.assertEqual(qm.run_qemu_plan(plan, 10, trust_input=True, sandbox="bwrap"), 0)
            _, kw = child.call_args
            self.assertTrue(kw["qemu"])
            self.assertEqual(kw["sandbox"], "bwrap")
            self.assertEqual(kw["sysroot"], Path("/x/sysroot"))
            self.assertEqual(kw["target_path"], Path("/x/prog"))


class MeshRoutesTests(unittest.TestCase):
    EXPECTED_KEYS = {
        "route_id", "track", "host_os", "host_arch", "guest_os", "guest_arch",
        "formats", "backend", "runtime", "base_status", "sandbox", "requires_trust",
        "dependencies", "graphics", "limitations", "module", "plan_func", "run_func",
    }

    def test_routes_schema_json_and_coverage(self):
        routes = qm.get_mesh_routes()
        json.dumps(routes)
        ids = [r["route_id"] for r in routes]
        self.assertEqual(len(ids), len(set(ids)))
        unsupported = set()
        seen_guest = set()
        for r in routes:
            self.assertEqual(set(r), self.EXPECTED_KEYS)
            self.assertEqual(r["track"], 1)
            self.assertIn(r["base_status"], ("Implemented but unverified", "Experimental", "Unsupported"))
            self.assertNotEqual(r["base_status"], "Verified")
            self.assertTrue(r["requires_trust"])
            self.assertIn(r["sandbox"], ("bwrap", "none"))
            self.assertEqual(r["module"], "chimera.qemu_multiarch")
            self.assertIsInstance(r["guest_arch"], list)
            seen_guest.update(r["guest_arch"])
            if r["base_status"] == "Unsupported":
                unsupported.add(r["route_id"])
                self.assertIsNone(r["plan_func"])
                self.assertIsNone(r["run_func"])
            else:
                self.assertIsNotNone(getattr(qm, r["plan_func"], None))
                self.assertIsNotNone(getattr(qm, r["run_func"], None))
        self.assertEqual(unsupported, set(qm.UNSUPPORTED_ROUTE_IDS))
        for fam in ("x86_64", "x86", "i386", "aarch64", "arm", "riscv64", "ppc64", "ppc64le", "ppc", "mips64", "mips64el", "mips", "s390x", "loongarch64"):
            self.assertIn(fam, seen_guest)


if __name__ == "__main__":
    unittest.main()
