"""Phase 3 differential and integration tests: Rust core vs Python inspector.

Rust-specific tests skip cleanly when the optional ``_chimera_rust`` extension
is not installed, so a pure-Python install keeps working and stays testable.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from chimera import rust_core
from chimera.artifact_inspection import TargetSpec, inspect_artifact
from chimera.metadata import MetadataError
from tests import phase3_fixtures as fx

RUST = rust_core.rust_available()


def _normalized(spec: TargetSpec) -> dict:
    data = asdict(spec)
    data.pop("inspection_backend")
    data.pop("inspection_engine")
    details = dict(data["details"])
    # Entry points and PE parser provenance are backend-specific.
    details.pop("entry_point", None)
    if spec.format == "PE":
        details.pop("dependency_source", None)
        details.pop("pefile_version", None)
    data["details"] = details
    return data


class _TempMixin:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write(self, name: str, blob: bytes) -> Path:
        path = self.root / name
        path.write_bytes(blob)
        return path


@unittest.skipUnless(RUST, "optional _chimera_rust extension not installed")
class DifferentialTests(_TempMixin, unittest.TestCase):
    NATIVE = {
        "elf64_x86_64_dynamic": fx.elf64_x86_64_dynamic,
        "elf32_mips_big_endian": fx.elf32_mips_big_endian,
        "elf64_aarch64_little_endian": fx.elf64_aarch64_little_endian,
        "pe64_x64_console": fx.pe64_x64_console,
        "pe32_x86_console": fx.pe32_x86_console,
        "mach_thin": fx.mach_thin,
        "mach_fat": fx.mach_fat,
        "apk_container": fx.apk_container,
    }

    def test_python_and_rust_agree(self):
        for name, builder in self.NATIVE.items():
            with self.subTest(name=name):
                path = self.write(name, builder())
                py = inspect_artifact(path, backend="python")
                rs = inspect_artifact(path, backend="rust")
                self.assertEqual(py.inspection_backend, "python")
                self.assertEqual(rs.inspection_backend, "rust")
                self.assertEqual(rs.inspection_engine, rust_core.ENGINE_NAME)
                self.assertEqual(_normalized(py), _normalized(rs))

    def test_expected_inspection_shape(self):
        cases = {
            "elf64_x86_64_dynamic": ("ELF", ("x86_64",), "linux", "little"),
            "elf32_mips_big_endian": ("ELF", ("mips",), None, "big"),
            "elf64_aarch64_little_endian": ("ELF", ("aarch64",), None, "little"),
            "pe64_x64_console": ("PE", ("x86_64",), "windows", "little"),
            "pe32_x86_console": ("PE", ("x86",), "windows", "little"),
            "mach_thin": ("Mach-O", ("aarch64",), "macos", "little"),
            "mach_fat": ("Mach-O", ("aarch64", "x86_64"), None, None),
            "apk_container": ("APK", ("aarch64", "x86_64"), "android", None),
        }
        for name, (fmt, arches, target_os, endian) in cases.items():
            with self.subTest(name=name):
                spec = inspect_artifact(self.write(name, self.NATIVE[name]()), backend="rust")
                self.assertEqual(spec.format, fmt)
                self.assertEqual(tuple(spec.architectures), arches)
                self.assertEqual(spec.target_os, target_os)
                self.assertEqual(spec.endian, endian)

    def test_entry_point_is_bounded_detail(self):
        path = self.write("elf64", fx.elf64_x86_64_dynamic())
        spec = inspect_artifact(path, backend="rust")
        self.assertIsInstance(spec.details.get("entry_point"), int)

    def test_pe_dependency_source_label(self):
        path = self.write("pe64", fx.pe64_x64_console())
        spec = inspect_artifact(path, backend="rust")
        self.assertIn("import", str(spec.details.get("dependency_source", "")).lower())
        self.assertEqual(tuple(spec.dependencies), ("d3d11.dll",))
        self.assertEqual(tuple(spec.graphics_apis), ("Direct3D 11",))

    def test_apk_native_abis_include_unrecognized(self):
        path = self.write("apk", fx.apk_container())
        spec = inspect_artifact(path, backend="rust")
        self.assertEqual(tuple(spec.native_abis), ("arm64-v8a", "new-abi", "x86_64"))
        self.assertEqual(tuple(spec.details["dex_filenames"]), ("classes.dex", "classes2.dex"))
        self.assertIn("unrecognized native ABI", " ".join(spec.warnings))

    def test_native_file_names(self):
        names = ["exécutable"]
        # The Linux test filesystem accepts raw filename bytes. APFS requires Unicode.
        if sys.platform.startswith("linux"):
            names.append(os.fsdecode(b"input-\xff"))
        for name in names:
            with self.subTest(name=repr(name)):
                path = self.write(name, fx.elf32_mips_big_endian())
                python = inspect_artifact(path, backend="python")
                rust = inspect_artifact(path, backend="rust")
                self.assertEqual(rust.inspection_backend, "rust")
                self.assertEqual(_normalized(python), _normalized(rust))

    def test_inspect_bytes_matches_inspect_path(self):
        blob = fx.elf64_x86_64_dynamic()
        from_bytes = rust_core.inspect_bytes(blob)
        from_path = rust_core.inspect_path(self.write("elf", blob))
        self.assertEqual(_normalized(from_bytes), _normalized(from_path))


@unittest.skipUnless(RUST, "optional _chimera_rust extension not installed")
class RustOnlyFormatTests(_TempMixin, unittest.TestCase):
    def test_wasm_wasi_preview1(self):
        spec = inspect_artifact(self.write("app.wasm", fx.wasm_wasi_preview1()), backend="rust")
        self.assertEqual(spec.format, "WASM")
        self.assertIsNone(spec.target_os)
        wasm = spec.details["wasm"]
        self.assertEqual(wasm["wasi_kind"], "preview1")
        self.assertIn("wasi_snapshot_preview1.proc_exit", wasm["imports"])
        self.assertIn("_start", wasm["exports"])
        self.assertTrue(wasm["has_memory"])
        self.assertEqual(wasm["memory_min_pages"], 1)

    def test_wasm_no_wasi(self):
        spec = inspect_artifact(self.write("plain.wasm", fx.wasm_no_wasi()), backend="rust")
        self.assertEqual(spec.format, "WASM")
        self.assertIsNone(spec.target_os)
        self.assertEqual(spec.details["wasm"]["wasi_kind"], "none")

    def test_wasm_component(self):
        spec = inspect_artifact(self.write("comp.wasm", fx.wasm_component()), backend="rust")
        self.assertEqual(spec.format, "WASM")
        self.assertEqual(spec.details["wasm"]["wasm_version"], 13)
        self.assertEqual(spec.details["wasm"]["wasi_kind"], "none")

    def test_dos_mz(self):
        spec = inspect_artifact(self.write("game.exe", fx.dos_mz_executable()), backend="rust")
        self.assertEqual(spec.format, "DOS")
        self.assertEqual(spec.target_os, "dos")
        dos = spec.details["dos"]
        self.assertEqual(dos["header_paragraphs"], 4)
        self.assertEqual(dos["pages"], 1)
        self.assertEqual(dos["initial_ip"], 0x12)
        self.assertEqual(dos["initial_cs"], 0x03)
        self.assertEqual(spec.details["entry_point"], 0x42)
        self.assertEqual(dos["pe_header_offset"], 64)

    def test_python_backend_still_rejects_wasm_and_dos(self):
        for name, blob in (("app.wasm", fx.wasm_wasi_preview1()),
                           ("game.exe", fx.dos_mz_executable())):
            with self.subTest(name=name):
                with self.assertRaises(MetadataError):
                    inspect_artifact(self.write(name, blob), backend="python")


@unittest.skipUnless(RUST, "optional _chimera_rust extension not installed")
class RustErrorTests(_TempMixin, unittest.TestCase):
    MALFORMED = {
        "malformed_elf_ident": fx.malformed_elf_ident,
        "truncated_elf": fx.truncated_elf,
        "malformed_pe": fx.malformed_pe,
        "malformed_mach": fx.malformed_mach,
        "malformed_wasm": fx.malformed_wasm_truncated_section,
        "unrecognized": fx.unrecognized_bytes,
    }

    def test_malformed_inputs_report_structured_error(self):
        for name, builder in self.MALFORMED.items():
            with self.subTest(name=name):
                path = self.write(name, builder())
                with self.assertRaises(MetadataError) as ctx:
                    inspect_artifact(path, backend="rust")
                self.assertIsInstance(ctx.exception.code, str)
                self.assertTrue(ctx.exception.code)
                # Python must still reject the same inputs (format errors are
                # not silently accepted by either backend).
                with self.assertRaises(MetadataError):
                    inspect_artifact(path, backend="python")

    def test_no_silent_fallback_after_rust_rejection(self):
        path = self.write("truncated", fx.truncated_elf())
        with patch("chimera.artifact_inspection.classify_binary",
                   side_effect=AssertionError("Python parser must not be called")):
            with self.assertRaises(MetadataError) as ctx:
                inspect_artifact(path, backend="rust")
        self.assertEqual(ctx.exception.code, "malformed")
        self.assertEqual(str(ctx.exception), "metadata range outside file")
        self.assertIsNone(ctx.exception.detail)

    def test_input_limit_enforced(self):
        blob = fx.elf64_x86_64_dynamic()
        with self.assertRaises(MetadataError) as ctx:
            rust_core.inspect_bytes(blob, max_input_bytes=16)
        self.assertEqual(ctx.exception.code, "too_large")
        self.assertEqual(ctx.exception.detail, "max_input_bytes")

    def test_backend_selection_from_environment(self):
        path = self.write("elf", fx.elf64_x86_64_dynamic())
        with patch.dict(os.environ, {"CHIMERA_INSPECT_BACKEND": "rust"}):
            self.assertEqual(inspect_artifact(path).inspection_backend, "rust")
        with patch.dict(os.environ, {"CHIMERA_INSPECT_BACKEND": "python"}):
            self.assertEqual(inspect_artifact(path).inspection_backend, "python")
        with patch.dict(os.environ, {"CHIMERA_INSPECT_BACKEND": "auto"}):
            self.assertEqual(inspect_artifact(path).inspection_backend, "rust")
        with patch.dict(os.environ, {"CHIMERA_INSPECT_BACKEND": "bogus"}):
            with self.assertRaises(ValueError):
                inspect_artifact(path)

    def test_explicit_rust_missing_extension(self):
        with patch("chimera.rust_core.load_extension", return_value=None):
            self.assertEqual(rust_core.resolve_backend("python"), "python")
            self.assertEqual(rust_core.resolve_backend("auto"), "python")
            with self.assertRaises(rust_core.RustCoreUnavailable):
                rust_core.resolve_backend("rust")
            with self.assertRaises(rust_core.RustCoreUnavailable):
                rust_core.inspect_bytes(b"\0")

    def test_core_info_reports_identity(self):
        info = rust_core.core_info()
        self.assertEqual(info["engine"], rust_core.ENGINE_NAME)
        self.assertFalse(info["native_translation"])
        self.assertGreater(info["max_input_bytes"], 0)
        self.assertIn("Verified", rust_core.compatibility_statuses())
        caps = rust_core.host_capabilities()
        self.assertEqual(caps["inspection_engine"], rust_core.ENGINE_NAME)


@unittest.skipUnless(RUST, "optional _chimera_rust extension not installed")
class RustApkIntegrationTests(_TempMixin, unittest.TestCase):
    def test_rust_apk_keeps_manifest_hint(self):
        path = self.write("app.apk", fx.apk_container())
        manifest = {"package": "com.example.demo", "source": "binary AndroidManifest.xml"}
        with patch("chimera.artifact_inspection._apk_manifest",
                   return_value=({"package_name": "com.example.demo"},
                                 {"package_source": "binary AndroidManifest.xml",
                                  "manifest": manifest}, [])):
            spec = inspect_artifact(path, backend="rust")
        self.assertEqual(spec.inspection_backend, "rust")
        self.assertEqual(spec.package_name, "com.example.demo")
        self.assertEqual(spec.details["package_source"], "binary AndroidManifest.xml")
        self.assertEqual(spec.details["manifest"], manifest)
        # The shared dependency note stays last.
        self.assertEqual(spec.warnings[-1],
                         "Direct dependency/graphics fingerprint only; dynamic and transitive use can be absent")

    def test_rust_apk_aapt2_failure_is_warning(self):
        path = self.write("app.apk", fx.apk_container())
        tool = self.write("aapt2", b"test placeholder")
        with patch("chimera.artifact_inspection.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 3)):
            spec = inspect_artifact(path, backend="rust", aapt2=tool)
        self.assertEqual(spec.format, "APK")
        self.assertIn("APK manifest inspection incomplete: aapt2 exited 3", spec.warnings)

    def test_rust_apk_aapt2_badging_hint(self):
        path = self.write("app.apk", fx.apk_container())
        tool = self.write("aapt2", b"test placeholder")
        output = "package: name='com.example.rust' versionCode='1'\nsdkVersion:'24'\ntargetSdkVersion:'34'\n"
        with patch("chimera.artifact_inspection.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, stdout=output)) as run:
            spec = inspect_artifact(path, backend="rust", aapt2=tool)
        self.assertEqual(run.call_args.args[0], [str(tool.resolve()), "dump", "badging", str(path.resolve())])
        self.assertEqual(spec.package_name, "com.example.rust")
        self.assertEqual(spec.details["package_source"], "aapt2 dump badging (unverified manifest)")
        self.assertEqual(spec.details["sdkVersion"], 24)
        self.assertEqual(spec.details["targetSdkVersion"], 34)


@unittest.skipUnless(RUST, "optional _chimera_rust extension not installed")
class RustCliAndMcpSmokeTests(_TempMixin, unittest.TestCase):
    def _env(self):
        env = dict(os.environ)
        env["CHIMERA_INSPECT_BACKEND"] = "rust"
        return env

    def test_cli_inspect_smoke(self):
        path = self.write("prog", fx.elf64_x86_64_dynamic())
        proc = subprocess.run([sys.executable, "-m", "chimera", "inspect", str(path)],
                              capture_output=True, text=True, env=self._env(), timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual((data["format"], data["architectures"]), ("ELF", ["x86_64"]))

    def test_mcp_inspect_worker_uses_selected_backend(self):
        path = self.write("prog", fx.elf64_x86_64_dynamic())
        proc = subprocess.run([sys.executable, "-m", "chimera.mcp_server",
                               "--inspect-worker", str(path)],
                              capture_output=True, text=True, env=self._env(), timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["format"], "ELF")
        self.assertEqual(data["inspection_backend"], "rust")
        self.assertEqual(data["inspection_engine"], rust_core.ENGINE_NAME)
        self.assertEqual(data["path"], str(path.resolve()))

    def test_cli_inspect_error_exit_status(self):
        path = self.write("bad", fx.truncated_elf())
        proc = subprocess.run([sys.executable, "-m", "chimera", "inspect", str(path)],
                              capture_output=True, text=True, env=self._env(), timeout=30)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("chimera:", proc.stderr)


@unittest.skipIf(RUST, "runs only on a pure-Python install without the extension")
class PythonOnlyFallbackTests(_TempMixin, unittest.TestCase):
    def test_auto_uses_python_when_extension_missing(self):
        path = self.write("elf", fx.elf32_mips_big_endian())
        with patch.dict(os.environ, {"CHIMERA_INSPECT_BACKEND": "auto"}):
            spec = inspect_artifact(path)
        self.assertEqual(spec.inspection_backend, "python")
        self.assertEqual(spec.format, "ELF")

    def test_explicit_rust_without_extension_fails_clearly(self):
        path = self.write("elf", fx.elf32_mips_big_endian())
        with self.assertRaises(rust_core.RustCoreUnavailable):
            inspect_artifact(path, backend="rust")


if __name__ == "__main__":
    unittest.main()
