import struct
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import zipfile

from chimera.artifact_inspection import inspect_artifact


def elf_fixture():
    base = 0x400000
    raw = bytearray(0x400)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 3, 62, 1, base+0x180,
                     64, 0, 0, 64, 56, 3, 64, 0, 0)
    loader = b"/lib64/ld-linux-x86-64.so.2\0"
    strings = b"\0libc.so.6\0libvulkan.so.1\0"
    def ph(i, kind, offset, n):
        struct.pack_into("<IIQQQQQQ", raw, 64+i*56, kind, 5, offset, base+offset,
                         0, n, n, 0x1000)
    ph(0, 1, 0, len(raw))
    ph(1, 3, 0x200, len(loader))
    ph(2, 2, 0x240, 5*16)
    raw[0x200:0x200+len(loader)] = loader
    raw[0x300:0x300+len(strings)] = strings
    for i, (tag, value) in enumerate(((1, 1), (1, 11), (5, base+0x300),
                                      (10, len(strings)), (0, 0))):
        struct.pack_into("<qQ", raw, 0x240+i*16, tag, value)
    return raw


def mach_fixture(cpu=0x0100000c, platform_id=1):
    name = b"/System/Library/Frameworks/Metal.framework/Versions/A/Metal\0"
    dylib = struct.pack("<6I", 0xc, 24+len(name)+(8-len(name)%8)%8, 24, 0, 0, 0) + name
    dylib = dylib.ljust((len(dylib)+7)//8*8, b"\0")
    build = struct.pack("<6I", 0x32, 24, platform_id, 0x0e0000, 0x0f0000, 0)
    commands = build + dylib
    return struct.pack("<8I", 0xfeedfacf, cpu, 0, 2, 2, len(commands), 0, 0) + commands


def pe_fixture():
    raw = bytearray(0x400)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 60, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", raw, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 0x98
    struct.pack_into("<H", raw, opt, 0x20b)
    struct.pack_into("<Q", raw, opt+24, 0x140000000)
    struct.pack_into("<II", raw, opt+32, 0x1000, 0x200)
    struct.pack_into("<II", raw, opt+56, 0x2000, 0x200)
    struct.pack_into("<H", raw, opt+68, 3)
    struct.pack_into("<I", raw, opt+108, 16)
    struct.pack_into("<II", raw, opt+112+8, 0x1000, 40)
    sec = opt+240
    raw[sec:sec+8] = b".rdata\0\0"
    struct.pack_into("<IIIIIIHHI", raw, sec+8, 0x200, 0x1000, 0x200, 0x200,
                     0, 0, 0, 0, 0x40000040)
    struct.pack_into("<5I", raw, 0x200, 0x1050, 0, 0, 0x1040, 0x1060)
    raw[0x240:0x24a] = b"d3d11.dll\0"
    struct.pack_into("<QQ", raw, 0x250, 0x1080, 0)
    struct.pack_into("<QQ", raw, 0x260, 0x1080, 0)
    raw[0x280:0x280+20] = b"\0\0D3D11CreateDevice\0"
    return raw


class InspectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "input"

    def inspect(self, blob):
        self.path.write_bytes(blob)
        return inspect_artifact(self.path)

    def test_elf_direct_dependencies_and_interpreter(self):
        spec = self.inspect(elf_fixture())
        self.assertEqual(spec.target_os, "linux")
        self.assertEqual(spec.interpreter, "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(spec.dependencies, ("libc.so.6", "libvulkan.so.1"))
        self.assertEqual(spec.graphics_apis, ("Vulkan",))

    def test_invalid_dynamic_table_unknown(self):
        data = elf_fixture()
        struct.pack_into("<Q", data, 0x240+2*16+8, 0x999999)
        spec = self.inspect(data)
        self.assertIsNone(spec.dependencies)
        self.assertIsNone(spec.graphics_apis)
        self.assertTrue(any("not uniquely file-backed" in w for w in spec.warnings))

    def test_elf_sysv_no_os_claim(self):
        ident = b"\x7fELF\x02\x01\x01" + bytes(9)
        data = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0, 0, 0, 0,
                           64, 56, 0, 64, 0, 0)
        spec = self.inspect(data)
        self.assertIsNone(spec.target_os)
        self.assertEqual(spec.dependencies, ())
        self.assertEqual(spec.details["interpreter_status"], "absent")

    def test_macho_platform_and_dylib(self):
        spec = self.inspect(mach_fixture())
        self.assertEqual(spec.target_os, "macos")
        self.assertEqual(spec.platforms, ("macos",))
        self.assertEqual(spec.graphics_apis, ("Metal",))
        self.assertEqual(spec.details["slices"][0]["minimum_os"], "14.0.0")

    def test_fat_mixed_platform_not_claimed(self):
        arm = mach_fixture()
        amd = mach_fixture(0x01000007, 7)
        a, b = 64, 64+len(arm)
        header = struct.pack(">2I", 0xcafebabe, 2)
        header += struct.pack(">5I", 0x0100000c, 0, a, len(arm), 0)
        header += struct.pack(">5I", 0x01000007, 0, b, len(amd), 0)
        spec = self.inspect(header.ljust(a, b"\0") + arm + amd)
        self.assertEqual(spec.architectures, ("aarch64", "x86_64"))
        self.assertIsNone(spec.target_os)
        self.assertEqual(spec.platforms, ("macos", "ios-simulator"))

    def test_pe_direct_imports_if_optional_parser_present(self):
        try:
            import pefile
        except ImportError:
            self.skipTest("optional pefile unavailable")
        spec = self.inspect(pe_fixture())
        self.assertEqual(spec.target_os, "windows")
        self.assertEqual(spec.dependencies, ("d3d11.dll",))
        self.assertEqual(spec.graphics_apis, ("Direct3D 11",))

    def test_apk_abi_and_manifest_package_unknown(self):
        with zipfile.ZipFile(self.path, "w") as z:
            z.writestr("AndroidManifest.xml", b"opaque synthetic manifest")
            z.writestr("classes.dex", b"opaque dex")
            z.writestr("lib/arm64-v8a/libexample.so", b"opaque")
            z.writestr("lib/x86_64/libexample.so", b"opaque")
            z.writestr("lib/new-abi/libother.so", b"opaque")
        spec = inspect_artifact(self.path)
        self.assertEqual(spec.target_os, "android")
        self.assertEqual(spec.native_abis, ("arm64-v8a", "new-abi", "x86_64"))
        self.assertEqual(spec.architectures, ("aarch64", "x86_64"))
        self.assertIsNone(spec.package_name)
        self.assertIsNone(spec.graphics_apis)
        self.assertEqual(spec.details["dex_filenames"], ("classes.dex",))

    def test_apk_package_from_explicit_aapt2(self):
        with zipfile.ZipFile(self.path, "w") as z:
            z.writestr("AndroidManifest.xml", b"opaque synthetic manifest")
        tool = Path(self.temp.name) / "aapt2"
        tool.write_bytes(b"test placeholder")
        with patch("chimera.artifact_inspection.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "package: name='org.example.app' versionCode='1'\nsdkVersion:'26'\n"
            spec = inspect_artifact(self.path, aapt2=tool)
        self.assertEqual(spec.package_name, "org.example.app")
        self.assertEqual(spec.details["sdkVersion"], 26)
        self.assertEqual(run.call_args.args[0][1:3], ["dump", "badging"])


if __name__ == "__main__":
    unittest.main()
