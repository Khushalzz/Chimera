"""UNIT TESTS for W7 iOS artifact inspection (synthetic fixtures only).

Every fixture is built in a temporary directory from hand-packed Mach-O headers and
plistlib. Nothing here is live execution evidence and nothing here may justify a
'Verified' label.
"""
import plistlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from chimera import ios_backend as ib

ARM64 = 0x0100000C
X86_64 = 0x01000007
PLATFORM_MACOS = 1
PLATFORM_IOS = 2
PLATFORM_IOSSIMULATOR = 7


def build_version_cmd(platform_id, minos=0x00100000, sdk=0x00100000, ntools=0):
    tools = b"".join(struct.pack("<II", 1, 0) for _ in range(ntools))
    return struct.pack("<6I", 0x32, 24 + 8 * ntools, platform_id, minos, sdk, ntools) + tools


def version_min_cmd(cmd=0x25, version=0x00100000, sdk=0x00100000):
    return struct.pack("<4I", cmd, 16, version, sdk)


def encryption_cmd(cryptid=1, *, bits=64, cryptoff=0x1000, cryptsize=0x2000):
    if bits == 64:
        # cmd, cmdsize, cryptoff, cryptsize, cryptid (offset 16), pad
        return struct.pack("<6I", 0x2C, 24, cryptoff, cryptsize, cryptid, 0)
    # cmd, cmdsize, cryptoff, cryptsize, cryptid (offset 16)
    return struct.pack("<5I", 0x21, 20, cryptoff, cryptsize, cryptid)


def dylib_cmd(path="/System/Library/Frameworks/UIKit.framework/UIKit"):
    raw = path.encode() + b"\0"
    size = (24 + len(raw) + 7) // 8 * 8
    return struct.pack("<6I", 0x0C, size, 24, 0, 0, 0) + raw.ljust(size - 24, b"\0")


def build_thin(cpu=ARM64, subtype=0, filetype=2, cmds=(), bits=64):
    table = b"".join(cmds)
    if bits == 64:
        header = struct.pack("<8I", 0xFEEDFACF, cpu, subtype, filetype, len(cmds), len(table), 0, 0)
    else:
        header = struct.pack("<7I", 0xFEEDFACE, cpu, subtype, filetype, len(cmds), len(table), 0)
    return header + table


def build_fat(slices, align=4):
    """slices: list of (cpu, subtype, blob). Big-endian fat32 header (0xCAFEBABE)."""
    count = len(slices)
    header_size = 8 + count * 20
    step = 1 << align
    offset = (header_size + step - 1) // step * step
    entries, body = [], b""
    for cpu, subtype, blob in slices:
        entries.append(struct.pack(">IIIII", cpu, subtype, offset, len(blob), align))
        pad = (-len(blob)) % step
        body += blob + b"\0" * pad
        offset += len(blob) + pad
    return struct.pack(">II", 0xCAFEBABE, count) + b"".join(entries) + body


def make_bundle(root, *, exe_bytes, bundle_id="com.example.chimeralab",
                exe_name="ChimeraLab", supported_platforms=("iPhoneSimulator",),
                minimum_os="16.0", provisioning=False, sc_info=False, layout="ios-flat"):
    bundle = Path(root) / f"{exe_name}.app"
    bundle.mkdir(parents=True)
    info = {
        "CFBundleExecutable": exe_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleSupportedPlatforms": list(supported_platforms),
        "CFBundlePackageType": "APPL",
        "MinimumOSVersion": minimum_os,
    }
    if layout == "ios-flat":
        (bundle / "Info.plist").write_bytes(plistlib.dumps(info))
        exe_path = bundle / exe_name
    else:
        (bundle / "Contents").mkdir()
        (bundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps(info))
        (bundle / "Contents" / "MacOS").mkdir()
        exe_path = bundle / "Contents" / "MacOS" / exe_name
    exe_path.write_bytes(exe_bytes)
    if provisioning:
        (bundle / "embedded.mobileprovision").write_bytes(b"mobileprovision-blob")
    if sc_info:
        (bundle / "SC_Info").mkdir()
        (bundle / "SC_Info" / "ChimeraLab.sinf").write_bytes(b"\0" * 16)
    return bundle


def make_ipa(path, bundle, *, extra=()):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(bundle.rglob("*")):
            if item.is_file():
                archive.write(item, f"Payload/{bundle.name}/{item.relative_to(bundle).as_posix()}")
        for entry in extra:
            if isinstance(entry, zipfile.ZipInfo):
                archive.writestr(entry, b"payload")
            else:
                archive.writestr(entry[0], entry[1])
    return Path(path)


class InspectPlatformTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_simulator_platform_slice(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        bundle = make_bundle(self.root, exe_bytes=blob)
        summary = ib.inspect_ios_artifact(bundle)
        self.assertEqual(summary["format"], "IOS_APP")
        self.assertEqual(summary["platforms"], [PLATFORM_IOSSIMULATOR])
        self.assertEqual(summary["platform_kinds"], ["ios-simulator"])
        self.assertEqual(summary["arches"], ["aarch64"])
        self.assertFalse(summary["encrypted"])
        self.assertFalse(summary["slices"][0]["legacy_platform_hint"])

    def test_device_platform_slice_is_not_simulator(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOS)])
        bundle = make_bundle(self.root, exe_bytes=blob, supported_platforms=("iPhoneOS",))
        summary = ib.inspect_ios_artifact(bundle)
        self.assertEqual(summary["platforms"], [PLATFORM_IOS])
        self.assertEqual(summary["platform_kinds"], ["ios-device"])
        # platform id and architecture string stay separate facts
        self.assertEqual(summary["arches"], ["aarch64"])
        self.assertNotIn("ios-simulator", summary["platform_kinds"])

    def test_fat_universal_with_both_platforms(self):
        device = build_thin(cpu=ARM64, cmds=[build_version_cmd(PLATFORM_IOS)])
        simulator = build_thin(cpu=ARM64, subtype=1, cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        blob = build_fat([(ARM64, 0, device), (ARM64, 1, simulator)])
        bundle = make_bundle(self.root, exe_bytes=blob)
        summary = ib.inspect_ios_artifact(bundle)
        self.assertEqual(sorted(summary["platforms"]), [PLATFORM_IOS, PLATFORM_IOSSIMULATOR])
        self.assertEqual(summary["platform_kinds"], ["ios-device", "ios-simulator"])
        self.assertEqual(len(summary["slices"]), 2)

    def test_macos_platform_is_not_ios(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_MACOS)])
        bundle = make_bundle(self.root, exe_bytes=blob, supported_platforms=("MacOSX",))
        summary = ib.inspect_ios_artifact(bundle)
        self.assertEqual(summary["platform_kinds"], ["unknown"])
        self.assertTrue(any("no iOS device/simulator platform metadata" in w
                            for w in summary["warnings"]))

    def test_legacy_version_min_uses_plist_and_flags_hint(self):
        blob = build_thin(cmds=[version_min_cmd(0x25)])
        sim_bundle = make_bundle(self.root / "sim", exe_bytes=blob,
                                 supported_platforms=("iPhoneSimulator",))
        summary = ib.inspect_ios_artifact(sim_bundle)
        self.assertEqual(summary["platform_kinds"], ["ios-simulator"])
        self.assertTrue(summary["slices"][0]["legacy_platform_hint"])
        self.assertTrue(any("legacy platform metadata" in w for w in summary["warnings"]))

        device_bundle = make_bundle(self.root / "dev", exe_bytes=blob,
                                    supported_platforms=("iPhoneOS",))
        device_summary = ib.inspect_ios_artifact(device_bundle)
        self.assertEqual(device_summary["platform_kinds"], ["ios-device"])


class EncryptionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_cryptid_nonzero_marks_encrypted(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOS), encryption_cmd(cryptid=1)])
        bundle = make_bundle(self.root, exe_bytes=blob, supported_platforms=("iPhoneOS",))
        summary = ib.inspect_ios_artifact(bundle)
        self.assertTrue(summary["encrypted"])
        self.assertEqual(summary["drm_marker"], "LC_ENCRYPTION_INFO")
        self.assertEqual(summary["cryptid"], 1)

    def test_cryptid_zero_is_not_encrypted(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOS), encryption_cmd(cryptid=0)])
        bundle = make_bundle(self.root, exe_bytes=blob, supported_platforms=("iPhoneOS",))
        summary = ib.inspect_ios_artifact(bundle)
        self.assertFalse(summary["encrypted"])
        self.assertIsNone(summary["drm_marker"])

    def test_32bit_encryption_info_command(self):
        blob = build_thin(cpu=12, bits=32,
                          cmds=[version_min_cmd(0x25), encryption_cmd(cryptid=1, bits=32)])
        bundle = make_bundle(self.root, exe_bytes=blob, supported_platforms=("iPhoneOS",))
        summary = ib.inspect_ios_artifact(bundle)
        self.assertTrue(summary["encrypted"])
        self.assertEqual(summary["arches"], ["arm"])

    def test_sc_info_directory_marks_encrypted(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOS)])
        bundle = make_bundle(self.root, exe_bytes=blob, supported_platforms=("iPhoneOS",),
                             sc_info=True)
        summary = ib.inspect_ios_artifact(bundle)
        self.assertTrue(summary["encrypted"])
        self.assertEqual(summary["drm_marker"], "SC_Info")


class BundleLayoutTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_flat_ios_layout_is_primary(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        bundle = make_bundle(self.root, exe_bytes=blob)
        summary = ib.inspect_ios_artifact(bundle)
        self.assertEqual(summary["bundle_layout"], "ios-flat")
        self.assertTrue((bundle / "Info.plist").is_file())
        self.assertFalse((bundle / "Contents").exists())
        self.assertEqual(Path(summary["executable_path"]).name, "ChimeraLab")

    def test_macos_contents_layout_is_fallback(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        bundle = make_bundle(self.root, exe_bytes=blob, layout="macos-contents")
        summary = ib.inspect_ios_artifact(bundle)
        self.assertEqual(summary["bundle_layout"], "macos-contents")
        self.assertTrue(any("macOS Contents/" in w for w in summary["warnings"]))

    def test_missing_info_plist_refuses(self):
        bundle = self.root / "Empty.app"
        bundle.mkdir()
        with self.assertRaises(ValueError) as ctx:
            ib.inspect_ios_artifact(bundle)
        self.assertIn("missing Info.plist", str(ctx.exception))

    def test_unsafe_executable_name_refuses(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        bundle = make_bundle(self.root, exe_bytes=blob)
        info = plistlib.loads((bundle / "Info.plist").read_bytes())
        info["CFBundleExecutable"] = "../escape"
        (bundle / "Info.plist").write_bytes(plistlib.dumps(info))
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(bundle)

    def test_missing_executable_refuses(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        bundle = make_bundle(self.root, exe_bytes=blob)
        (bundle / "ChimeraLab").unlink()
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(bundle)

    def test_malformed_plist_becomes_value_error(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        bundle = make_bundle(self.root, exe_bytes=blob)
        (bundle / "Info.plist").write_bytes(b"not-a-plist-at-all")
        with self.assertRaises(ValueError) as ctx:
            ib.inspect_ios_artifact(bundle)
        self.assertIn("Info.plist", str(ctx.exception))

    def test_non_macho_executable_refuses(self):
        bundle = make_bundle(self.root, exe_bytes=b"\x7fELF" + b"\0" * 64)
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(bundle)

    def test_directory_without_app_suffix_refuses(self):
        plain = self.root / "notabundle"
        plain.mkdir()
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(plain)

    def test_provisioning_and_uikit_hints(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOS), dylib_cmd()])
        bundle = make_bundle(self.root, exe_bytes=blob, supported_platforms=("iPhoneOS",),
                             provisioning=True)
        summary = ib.inspect_ios_artifact(bundle)
        self.assertTrue(summary["has_provisioning_profile"])
        self.assertTrue(summary["ui_kit_hint"])


class IpaTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR)])
        self.bundle = make_bundle(self.root / "src", exe_bytes=self.blob)

    def tearDown(self):
        self._tmp.cleanup()

    def test_ipa_round_trip(self):
        ipa = make_ipa(self.root / "app.ipa", self.bundle)
        summary = ib.inspect_ios_artifact(ipa)
        self.assertEqual(summary["format"], "IPA")
        self.assertEqual(summary["bundle_id"], "com.example.chimeralab")
        self.assertEqual(summary["platform_kinds"], ["ios-simulator"])
        self.assertEqual(summary["ipa_app_root"], "Payload/ChimeraLab.app")

    def test_zip_slip_entry_refused(self):
        ipa = make_ipa(self.root / "slip.ipa", self.bundle,
                       extra=[("Payload/../../evil.txt", b"boom")])
        with self.assertRaises(ValueError) as ctx:
            ib.inspect_ios_artifact(ipa)
        self.assertIn("zip-slip", str(ctx.exception))

    def test_absolute_member_refused(self):
        ipa = make_ipa(self.root / "abs.ipa", self.bundle, extra=[("/etc/passwd", b"boom")])
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(ipa)

    def test_symlink_member_refused(self):
        entry = zipfile.ZipInfo("Payload/ChimeraLab.app/evil-link")
        entry.external_attr = (0o120777 << 16)
        ipa = make_ipa(self.root / "link.ipa", self.bundle, extra=[entry])
        with self.assertRaises(ValueError) as ctx:
            ib.inspect_ios_artifact(ipa)
        self.assertIn("symlink", str(ctx.exception))

    def test_oversize_uncompressed_refused(self):
        ipa = make_ipa(self.root / "big.ipa", self.bundle)
        original = ib.MAX_IPA_UNCOMPRESSED
        ib.MAX_IPA_UNCOMPRESSED = 16
        try:
            with self.assertRaises(ValueError) as ctx:
                ib.inspect_ios_artifact(ipa)
            self.assertIn("uncompressed", str(ctx.exception))
        finally:
            ib.MAX_IPA_UNCOMPRESSED = original

    def test_entry_count_refused(self):
        ipa = make_ipa(self.root / "many.ipa", self.bundle)
        original = ib.MAX_IPA_ENTRIES
        ib.MAX_IPA_ENTRIES = 1
        try:
            with self.assertRaises(ValueError) as ctx:
                ib.inspect_ios_artifact(ipa)
            self.assertIn("entry count", str(ctx.exception))
        finally:
            ib.MAX_IPA_ENTRIES = original

    def test_zip_without_payload_refuses(self):
        path = self.root / "empty.ipa"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("readme.txt", b"hello")
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(path)

    def test_not_a_zip_refuses(self):
        path = self.root / "broken.ipa"
        path.write_bytes(b"PK\x03\x04" + b"\xff" * 32)
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(path)

    def test_extraction_is_zip_slip_safe(self):
        ipa = make_ipa(self.root / "extract.ipa", self.bundle)
        dest = self.root / "out"
        dest.mkdir()
        bundle = ib._extract_ipa(ipa, dest)
        self.assertTrue(bundle.is_dir())
        self.assertTrue((bundle / "Info.plist").is_file())
        self.assertEqual(sorted(p.name for p in dest.iterdir()), ["Payload"])

    def test_extraction_refuses_symlink_archive(self):
        entry = zipfile.ZipInfo("Payload/ChimeraLab.app/evil-link")
        entry.external_attr = (0o120777 << 16)
        ipa = make_ipa(self.root / "extract-link.ipa", self.bundle, extra=[entry])
        dest = self.root / "out2"
        dest.mkdir()
        with self.assertRaises(ValueError):
            ib._extract_ipa(ipa, dest)


class BareMachOTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_bare_macho_file(self):
        path = self.root / "ChimeraLab"
        path.write_bytes(build_thin(cmds=[build_version_cmd(PLATFORM_IOS)]))
        summary = ib.inspect_ios_artifact(path)
        self.assertIsNone(summary["format"])
        self.assertEqual(summary["platform_kinds"], ["ios-device"])

    def test_unknown_file_refuses(self):
        path = self.root / "junk.bin"
        path.write_bytes(b"not a binary at all")
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(path)

    def test_missing_path_refuses(self):
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(self.root / "nope.ipa")

    def test_ambiguous_platform_commands_refuse(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOS),
                                build_version_cmd(PLATFORM_IOSSIMULATOR)])
        path = self.root / "ambiguous"
        path.write_bytes(blob)
        with self.assertRaises(ValueError) as ctx:
            ib.inspect_ios_artifact(path)
        self.assertIn("ambiguous", str(ctx.exception))

    def test_out_of_bounds_load_command_refuses(self):
        blob = build_thin(cmds=[struct.pack("<2I", 0x32, 4096)])
        path = self.root / "bad"
        path.write_bytes(blob)
        with self.assertRaises(ValueError):
            ib.inspect_ios_artifact(path)


if __name__ == "__main__":
    unittest.main()
