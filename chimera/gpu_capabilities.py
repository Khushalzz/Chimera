"""Read-only GPU/translation-layer preflight; never runs a guest.

File/registry discovery is evidence of artifacts, not of usable Vulkan devices.
An optional probe runs only the installed system vulkaninfo, not PATH or guest
executables. No driver installation, system configuration, or launch/retry.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
from typing import Mapping

MAX_MANIFEST_BYTES = 64 * 1024
MAX_MANIFESTS = 256
MAX_PROBE_OUTPUT = 1024 * 1024
VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
SOFTWARE_MARKERS = ("lavapipe", "llvmpipe", "swiftshader", "software rasterizer")
BRIDGES = ("dxvk", "vkd3d-proton", "zink", "angle")
# Extracted without installation from Ubuntu noble vulkan-tools 1.3.275.0+dfsg1-1.
# Package SHA256 verified against APT metadata before extraction. This exact
# executable is the only non-system probe currently admitted; never trust PATH.
VERIFIED_EXTRACTED_PROBES = {("Linux", "x86_64"): "f850851cd176c646851f42287902d5ee737849f275c1a64cb319b4985bdfbb4c"}


def host_architecture() -> str:
    raw = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(raw, raw)


def _local_absolute(path: Path) -> bool:
    # Never open remote registry paths, network manifests, or relative CWD input.
    value = str(path)
    return path.is_absolute() and not value.startswith(("\\\\", "//"))


def _file(path: Path) -> bool:
    try:
        return _local_absolute(path) and stat.S_ISREG(path.stat().st_mode)
    except OSError:
        return False


def _files(directory: Path, suffix=".json") -> list[Path]:
    if not _local_absolute(directory):
        return []
    try:
        # Hard bound on enumerated directory entries, not just JSON files.
        with os.scandir(directory) as entries:
            result = []
            for i, entry in enumerate(entries):
                if i >= 4096:
                    return []  # fail closed on oversized directory
                p = Path(entry.path)
                if p.suffix.lower() == suffix and _file(p):
                    result.append(p)
        return sorted(result, key=lambda p: str(p).lower())[:MAX_MANIFESTS]
    except OSError:
        return []


def _linux_manifest_roots(env: Mapping[str, str]) -> list[Path]:
    def parts(key, default):
        return [Path(p) / "vulkan" / "icd.d" for p in env.get(key, default).split(":") if p]
    home = env.get("HOME", str(Path.home()))
    return (
        parts("XDG_CONFIG_HOME", home + "/.config")
        + parts("XDG_CONFIG_DIRS", "/etc/xdg")
        + [Path("/etc/vulkan/icd.d"), Path("/usr/local/etc/vulkan/icd.d")]
        + parts("XDG_DATA_HOME", home + "/.local/share")
        + parts("XDG_DATA_DIRS", "/usr/local/share:/usr/share")
    )


def _registry_manifests() -> list[tuple[Path, str]]:
    """Inspect HKLM registry only, matching the running Python bitness.

    PnP adapter/software-component class keys are enumerated, not tested for
    active adapter status. Known AppX/MSIX package lookup is not implemented.
    """
    import winreg
    import struct
    result = []
    native64 = struct.calcsize("P") == 8
    access = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if native64 else winreg.KEY_WOW64_32KEY)
    with_access = access
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Khronos\Vulkan\Drivers", 0, access) as key:
            for i in range(min(winreg.QueryInfoKey(key)[1], MAX_MANIFESTS)):
                name, value, typ = winreg.EnumValue(key, i)
                if typ == winreg.REG_DWORD and value == 0:
                    result.append((Path(name), "windows-enabled-driver-registry"))
    except OSError:
        pass
    # Display and SoftwareComponent class GUIDs.
    base = r"SYSTEM\CurrentControlSet\Control\Class"
    guids = ("{4d36e968-e325-11ce-bfc1-08002be10318}", "{5c4c3332-344d-483c-8739-259e934c9cc8}")
    # For a 32-bit process on 64-bit Windows, driver-specific values use Wow.
    wow = not native64 and bool(os.environ.get("PROCESSOR_ARCHITEW6432"))
    name = "VulkanDriverNameWow" if wow else "VulkanDriverName"
    for guid in guids:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "\\" + guid, 0, with_access) as cls:
                for i in range(min(winreg.QueryInfoKey(cls)[0], MAX_MANIFESTS)):
                    sub = winreg.EnumKey(cls, i)
                    if not re.fullmatch(r"\d{4}", sub):
                        continue
                    try:
                        with winreg.OpenKey(cls, sub, 0, winreg.KEY_READ) as entry:
                            value, typ = winreg.QueryValueEx(entry, name)
                        names = [value] if typ == winreg.REG_SZ else value if typ == winreg.REG_MULTI_SZ else []
                        result.extend((Path(p), "windows-device-class-registry") for p in names if isinstance(p, str))
                    except OSError:
                        pass
        except OSError:
            pass
    return result[:MAX_MANIFESTS]


def _system_library_dirs(system, arch) -> list[Path]:
    if system == "Windows":
        # Locate the Windows directory from the OS, not user-supplied PATH.
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        size = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        return [Path(buf.value)] if 0 < size < len(buf) else []
    if system == "Linux":
        triple = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu", "riscv64": "riscv64-linux-gnu"}.get(arch)
        dirs = [Path("/usr/lib"), Path("/lib"), Path("/usr/lib64"), Path("/lib64")]
        if triple:
            dirs[0:0] = [Path("/usr/lib") / triple, Path("/lib") / triple]
        return dirs
    return []


def _candidate_library(manifest: Path, name: str, system: str, library_dirs: list[Path]) -> str | None:
    if "\0" in name or len(name) > 4096:
        return None
    p = Path(name)
    if p.is_absolute():
        options = [p]
    elif "/" in name or "\\" in name:
        options = [manifest.parent / p]
    else:
        options = [manifest.parent / p, *(d / p for d in library_dirs)]
    for item in options:
        if _file(item):
            return str(item.resolve())
    return None


def _root_owned(path: Path) -> bool:
    try:
        for p in (path, *path.parents):
            info = p.stat()
            if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False
        return True
    except OSError:
        return False


def _trusted_linux_icd(path: Path, library: str | None, system: str) -> bool:
    # Candidate override must resolve to system-owned immutable-by-user files,
    # not an arbitrary caller-supplied or XDG manifest. The runtime loader still
    # makes actual device/provider decisions; discovery is not a security sandbox.
    if system != "Linux" or not library:
        return False
    try:
        p, lib = path.resolve(strict=True), Path(library).resolve(strict=True)
        return (any(p.is_relative_to(Path(root)) for root in ("/usr/share/vulkan/icd.d", "/etc/vulkan/icd.d", "/usr/local/share/vulkan/icd.d"))
                and any(lib.is_relative_to(Path(root)) for root in ("/usr/lib", "/lib", "/usr/lib64", "/usr/local/lib"))
                and _root_owned(p) and _root_owned(lib))
    except OSError:
        return False


def _read_manifest(path: Path, source: str, system: str, library_dirs: list[Path]) -> dict:
    row = {"manifest": str(path), "source": source, "status": "invalid_manifest",
           "library_path": None, "library_file": None, "api_version": None,
           "driver_hint": "unknown", "device_verified": False, "trusted_system_candidate": False}
    try:
        if not _file(path):
            raise ValueError("manifest missing or not a local regular file")
        with path.open("rb") as f:
            data = f.read(MAX_MANIFEST_BYTES + 1)
        if len(data) > MAX_MANIFEST_BYTES:
            raise ValueError("manifest exceeds size limit")
        obj = json.loads(data)
        icd = obj["ICD"]
        if not isinstance(icd, dict):
            raise ValueError("invalid ICD object")
        ver, api, lib = obj["file_format_version"], icd["api_version"], icd["library_path"]
        if (not isinstance(ver, str) or not VERSION.fullmatch(ver)
                or not isinstance(api, str) or not VERSION.fullmatch(api)
                or not isinstance(lib, str) or not lib or len(lib) > 4096 or "\0" in lib):
            raise ValueError("invalid manifest fields")
        found = _candidate_library(path, lib, system, library_dirs)
        tags = (path.name + " " + lib).lower()
        if "lvp" in path.stem.lower().split(".")[0].split("_") or "vulkan_lvp" in tags or "lavapipe" in tags:
            hint = "lavapipe"
        elif any(marker in tags for marker in SOFTWARE_MARKERS):
            hint = "software"
        else:
            hint = "unknown"
        row.update(status="library_file_found" if found else "library_not_resolved",
                   library_path=lib, library_file=found, api_version=api, driver_hint=hint,
                   trusted_system_candidate=_trusted_linux_icd(path, found, system))
        if row["trusted_system_candidate"]:
            row["trusted_system_manifest"] = str(path.resolve(strict=True))
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError) as exc:
        row["reason"] = str(exc)
    return row


def discover_icds(system: str, env: Mapping[str, str], library_dirs: list[Path], extra_dirs=()) -> list[dict]:
    candidates: list[tuple[Path, str]] = []
    # Overrides are explicitly labeled: existence doesn't imply loader selected.
    sep = ";" if system == "Windows" else ":"
    for key in ("VK_DRIVER_FILES", "VK_ICD_FILENAMES", "VK_ADD_DRIVER_FILES"):
        for raw in env.get(key, "").split(sep)[:MAX_MANIFESTS]:
            if not raw:
                continue
            p = Path(raw)
            if not _local_absolute(p):
                continue
            candidates.extend((item, key) for item in (_files(p) if p.is_dir() else [p]))
    for p in extra_dirs:
        candidates.extend((item, "explicit-search-directory") for item in _files(Path(p)))
    if system == "Windows":
        candidates.extend(_registry_manifests())
    elif system == "Linux":
        for root in _linux_manifest_roots(env):
            candidates.extend((p, "linux-manifest-directory") for p in _files(root))
    rows = []
    seen = set()
    for p, source in candidates:
        if not _local_absolute(p):
            continue
        identity = str(p).casefold() if system == "Windows" else str(p)
        if identity in seen:
            continue
        seen.add(identity)
        rows.append(_read_manifest(p, source, system, library_dirs))
        if len(rows) >= MAX_MANIFESTS:
            break
    return rows


def _pe_file_info(path: Path) -> dict:
    """Bounded PE machine/magic/DLL read for candidate bridge DLLs (never loaded)."""
    row = {"path": str(path), "arch": "unknown", "pe_type": None, "is_dll": None}
    try:
        with path.open("rb") as f:
            head = f.read(64)
            if len(head) != 64 or head[:2] != b"MZ":
                return row
            off = struct.unpack_from("<I", head, 0x3C)[0]
            if not 64 <= off <= 16 * 1024 * 1024:
                return row
            f.seek(off)
            hdr = f.read(26)
        if len(hdr) != 26 or hdr[:4] != b"PE\0\0":
            return row
        machine, = struct.unpack_from("<H", hdr, 4)
        characteristics, magic = struct.unpack_from("<HH", hdr, 22)
        arch = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "aarch64", 0xA641: "arm64ec", 0xA64E: "arm64x"}.get(machine, "other")
        row.update(arch=arch, pe_type="PE32+" if magic == 0x20B else "PE32" if magic == 0x10B else "other",
                   is_dll=bool(characteristics & 0x2000), machine=f"0x{machine:x}")
    except OSError:
        pass
    return row


def _default_bridge_roots(system: str, env: Mapping[str, str] | None = None) -> dict[str, tuple[Path, ...]]:
    """Sensible local candidate roots for bridge discovery (filenames only).

    Never marks provenance verified; UNC/network paths are excluded by _local_absolute.
    """
    env = os.environ if env is None else env
    home = Path(env.get("HOME") or str(Path.home()))
    managed = home / ".chimera" / "runtimes"
    out: dict[str, list[Path]] = {name: [] for name in BRIDGES}

    def add(name: str, candidate):
        p = Path(candidate)
        if _local_absolute(p) and p not in out[name] and len(out[name]) < 64:
            out[name].append(p)

    # User-configured bridges.json: {"dxvk": ["/path"], "vkd3d-proton": [...], ...}
    bridges_cfg = managed / "bridges.json"
    try:
        if bridges_cfg.is_file() and not bridges_cfg.is_symlink() and bridges_cfg.stat().st_size <= 65536:
            obj = json.loads(bridges_cfg.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                for name in BRIDGES:
                    entries = obj.get(name)
                    if isinstance(entries, list):
                        for item in entries[:64]:
                            if isinstance(item, str) and item:
                                add(name, item)
    except (OSError, ValueError, UnicodeError):
        pass

    for env_key, name in (("CHIMERA_DXVK_PATH", "dxvk"), ("CHIMERA_VKD3D_PATH", "vkd3d-proton"),
                          ("CHIMERA_ZINK_PATH", "zink"), ("CHIMERA_ANGLE_PATH", "angle")):
        if env.get(env_key):
            add(name, env[env_key])

    # Managed runtime bundles (e.g. extracted DXVK alongside the pinned archive).
    add("dxvk", managed / "wine-dxvk-9.0-2.6.2" / "dxvk")
    add("dxvk", managed / "wine-dxvk-9.0-2.6.2")
    add("dxvk", managed / "bridges" / "dxvk")
    add("vkd3d-proton", managed / "bridges" / "vkd3d-proton")
    add("vkd3d-proton", Path("/usr/share/vkd3d-proton"))
    add("vkd3d-proton", Path("/usr/local/share/vkd3d-proton"))

    # Bounded Steam/Proton common libraries layout discovery.
    steam_roots = ([Path(env["STEAM_COMPAT_CLIENT_INSTALL_PATH"]) / "steamapps" / "common"]
                   if env.get("STEAM_COMPAT_CLIENT_INSTALL_PATH") else [])
    steam_roots += [home / ".steam/steam/steamapps/common", home / ".local/share/Steam/steamapps/common"]
    for common in steam_roots:
        if not _local_absolute(common) or not common.is_dir():
            continue
        try:
            proton_dirs = sorted(p for p in common.iterdir()
                                 if p.is_dir() and p.name.lower().startswith("proton"))[:16]
        except OSError:
            continue
        for pd in proton_dirs:
            wine_lib = pd / "files" / "lib" / "wine"
            add("dxvk", wine_lib)
            add("vkd3d-proton", wine_lib)
    if system == "Windows":
        prog = env.get("ProgramFiles", "C:/Program Files")
        add("angle", Path(prog) / "ANGLE")
    return {name: tuple(paths) for name, paths in out.items()}


def _bridge_rows(system: str, library_dirs: list[Path], roots: Mapping[str, tuple[Path, ...]] | None) -> list[dict]:
    """Exact artifact groups; generic system D3D/EGL DLLs do not prove a bridge."""
    signatures = {
        "dxvk": (("dxgi.dll", "d3d11.dll"), ("libdxvk_dxgi.so", "libdxvk_d3d11.so")),
        "vkd3d-proton": (("d3d12.dll", "d3d12core.dll"),),
        "zink": (("zink_dri.so",),),
        "angle": (("libEGL.dll", "libGLESv2.dll"), ("libEGL.so", "libGLESv2.so")),
    }
    explicit = roots or {}
    defaults = _default_bridge_roots(system)
    out = []
    for name in BRIDGES:
        dirs: list[Path] = []
        for p in [Path(p) for p in explicit.get(name, ())] + list(defaults.get(name, ())):
            if p not in dirs:
                dirs.append(p)
        if name == "zink" and system == "Linux":
            dirs.extend(d / "dri" for d in library_dirs)
        groups = set()
        searched = 0
        for root in dirs[:MAX_MANIFESTS]:
            # Only inspect explicitly named roots and documented layout levels.
            for folder in (root, root / "x64", root / "x32", root / "bin", root / "lib",
                           root / "x86_64-windows", root / "i386-windows"):
                searched += 1
                for files in signatures[name]:
                    if all(_file(folder / f) for f in files):
                        groups.add(tuple(str(folder / f) for f in files))
        group_lists = sorted(groups)
        details = []
        for group in group_lists[:64]:
            entries = []
            for item in group:
                info = _pe_file_info(Path(item)) if item.lower().endswith(".dll") else {
                    "path": item, "arch": "elf-or-other", "pe_type": None, "is_dll": None}
                entries.append(info)
            details.append(entries)
        searched_roots = sorted({str(p) for p in dirs[:MAX_MANIFESTS]})[:128]
        out.append({"bridge": name, "status": "candidate_artifacts" if group_lists else "not_discovered",
                    "artifact_groups": group_lists, "artifact_details": details,
                    "searched_roots": searched_roots,
                    "provenance_verified": False,
                    "runtime_verified": False,
                    "reason": "Matching filenames only (arch field is header metadata, not compatibility); version, provenance and runtime use unverified"
                    if group_lists else "No matching artifacts in searched locations; not proof of absence"})
    return out


def parse_vulkan_summary(output: str) -> list[dict]:
    """Parse vulkaninfo --summary GPU sections, not names in other output."""
    devices = []
    current = None
    for line in output.splitlines():
        if re.fullmatch(r"\s*GPU\d+\s*:\s*", line):
            current = {}
            devices.append(current)
        elif current is not None:
            match = re.match(r"^\s*(deviceName|deviceType|apiVersion|driverName|driverID|driverInfo)\s*=\s*(.*?)\s*$", line)
            if match:
                current[match[1]] = match[2]
    rows = []
    for device in devices:
        if not device.get("deviceName") or not device.get("deviceType"):
            raise ValueError("incomplete vulkaninfo device record")
        label = " ".join(device.values()).lower()
        typ = device["deviceType"]
        if typ.endswith("_CPU") or any(x in label for x in SOFTWARE_MARKERS):
            category = "software"
        elif typ.endswith(("_DISCRETE_GPU", "_INTEGRATED_GPU")):
            category = "hardware"
        elif typ.endswith("_VIRTUAL_GPU"):
            category = "virtual"
        else:
            category = "unknown"
        rows.append({"name": device["deviceName"], "type": typ, "classification": category,
                     "api_version": device.get("apiVersion"), "driver_name": device.get("driverName"),
                     "driver_id": device.get("driverID"),
                     "lavapipe": "lavapipe" in label or "llvmpipe" in label})
    return rows


def _system_vulkaninfo(system: str, library_dirs: list[Path]) -> Path | None:
    path = (library_dirs[0] / "vulkaninfo.exe" if system == "Windows" and library_dirs
            else Path("/usr/bin/vulkaninfo") if system == "Linux" else None)
    if path is None or not _file(path):
        return None
    try:
        resolved = path.resolve(strict=True)
        if system == "Linux":
            if not resolved.is_relative_to(Path("/usr/bin")):
                return None
            for p in (resolved, *resolved.parents):
                info = p.stat()
                if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    return None
            if not os.access(resolved, os.X_OK):
                return None
        elif resolved.parent != library_dirs[0].resolve():
            return None
        return resolved
    except OSError:
        return None


def _probe_env(system: str, system_dir: Path) -> dict:
    # Intentionally omit arbitrary PATH, dynamic loader injection variables,
    # VK_ICD/VK_LAYER overrides and user-selected GPU switches. The explicit
    # probe still trusts installed system Vulkan drivers/layers.
    if system == "Windows":
        root = str(system_dir.parent)
        return {"SystemRoot": root, "WINDIR": root, "PATH": str(system_dir),
                "VK_LOADER_LAYERS_DISABLE": "~implicit~"}
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent",
            "XDG_CONFIG_HOME": "/nonexistent", "XDG_DATA_HOME": "/nonexistent",
            "XDG_CONFIG_DIRS": "/etc/xdg", "XDG_DATA_DIRS": "/usr/share",
            "VK_LOADER_LAYERS_DISABLE": "~implicit~"}


def _verified_extracted_probe(path: Path, system: str) -> Path | None:
    expected = VERIFIED_EXTRACTED_PROBES.get((system, host_architecture()))
    if expected is None or path.name != "vulkaninfo" or not _file(path):
        return None
    try:
        path = path.resolve(strict=True)
        if not _local_absolute(path) or not os.access(path, os.X_OK) or path.stat().st_size > 2 * 1024 * 1024:
            return None
        with path.open("rb") as f:
            digest = hashlib.sha256(f.read(2 * 1024 * 1024 + 1)).hexdigest()
        return path if digest == expected else None
    except OSError:
        return None


def probe_devices(system: str, library_dirs: list[Path], *, enabled=False, extracted_probe=None) -> dict:
    info = (_verified_extracted_probe(Path(extracted_probe), system) if extracted_probe is not None
            else _system_vulkaninfo(system, library_dirs))
    result = {"status": "not_requested", "tool": str(info) if info else None,
              "devices": [], "reason": "No device enumeration performed"}
    if not enabled:
        return result
    if info is None:
        result.update(status="unavailable", reason="Trusted system or pinned extracted vulkaninfo not located")
        return result
    try:
        proc = subprocess.run([str(info), "--summary"], cwd=info.parent,
                              env=_probe_env(system, info.parent), stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=15, check=False)
        if len(proc.stdout) + len(proc.stderr) > MAX_PROBE_OUTPUT:
            raise ValueError("vulkaninfo output exceeds limit")
        if proc.returncode:
            result.update(status="failed", reason=f"vulkaninfo exited {proc.returncode}; device availability unverified")
            return result
        devices = parse_vulkan_summary(proc.stdout.decode("utf-8", "replace"))
        if not devices:
            result.update(status="inconclusive", reason="No complete physical-device records parsed")
        else:
            result.update(status="ok", devices=devices, reason="Physical devices enumerated; logical-device, feature and application compatibility untested")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        result.update(status="failed", reason=str(exc))
    return result


def choose_preflight(icds: list[dict], probe: dict, *, allow_lavapipe=False) -> dict:
    """Recommend once, before launch. No execution or environment mutation.

    Software fallback requires explicit approval and successful enumeration
    showing software-only devices, including Lavapipe. It never retries a
    failed application or silently replaces a hardware/virtual device.
    """
    plan = {"selection": "undetermined", "reason": "", "child_env_overrides": {},
            "launch_authorized": False, "retries_after_launch": 0}
    if probe["status"] != "ok":
        plan["reason"] = "No successful Vulkan device enumeration; files alone cannot select a renderer"
        return plan
    devs = probe["devices"]
    if any(d["classification"] == "hardware" for d in devs):
        plan.update(selection="native-vulkan-hardware", reason="Integrated/discrete Vulkan device enumerated; application compatibility unverified")
    elif any(d["classification"] == "virtual" for d in devs):
        plan.update(selection="native-vulkan-virtual", reason="Virtual Vulkan device enumerated; physical hardware acceleration not established")
    elif any(d["classification"] == "unknown" for d in devs):
        plan["reason"] = "Device classification inconclusive; no automatic software fallback"
    elif not allow_lavapipe:
        plan["reason"] = "Only software devices enumerated; Lavapipe fallback requires explicit opt-in"
    elif not any(d["lavapipe"] for d in devs):
        plan["reason"] = "Software devices enumerated but Lavapipe was not observed"
    else:
        paths = sorted({row["trusted_system_manifest"] for row in icds if row["driver_hint"] == "lavapipe"
                        and row["status"] == "library_file_found" and row.get("trusted_system_candidate") and row.get("trusted_system_manifest")})
        # Multiple installed manifests may target different bitness; do not guess.
        if len(paths) != 1:
            plan["reason"] = "Lavapipe enumerated but no unique resolved manifest; choose an exact native driver separately"
        else:
            plan.update(selection="lavapipe-software-preflight",
                        reason="Only software devices enumerated; explicitly opted-in unique Lavapipe candidate. Child-only override proposal, not a launch.",
                        child_env_overrides={"VK_DRIVER_FILES": paths[0]})
    return plan


def preflight(*, probe=False, allow_lavapipe=False, icd_dirs=(), bridge_roots=None, extracted_probe=None) -> dict:
    system = platform.system()
    arch = host_architecture()
    dirs = _system_library_dirs(system, arch)
    icds = discover_icds(system, os.environ, dirs, extra_dirs=icd_dirs)
    observed = probe_devices(system, dirs, enabled=probe, extracted_probe=extracted_probe)
    return {"schema": 1, "host_os": system, "host_arch": arch,
            "executes_guest": False, "modifies_system": False,
            "vulkan_icds": icds, "vulkan_probe": observed,
            "bridges": _bridge_rows(system, dirs, bridge_roots),
            "preflight": choose_preflight(icds, observed, allow_lavapipe=allow_lavapipe),
            "scope": "Discovery and optional system device enumeration only; no API translation, GPU execution or compatibility guarantee"}


# Official Ubuntu noble vulkan-tools 1.3.275.0+dfsg1-1 amd64 executables
# resolve Vulkan dynamically, so DT_NEEDED deliberately does not list it.
# Exact package-vetted identity is a narrow hint, not generic dlopen analysis.
VETTED_VULKAN_ARTIFACTS = {
    649712: "f850851cd176c646851f42287902d5ee737849f275c1a64cb319b4985bdfbb4c",
    280920: "14785e71ea04584c4ef4b29b8ea17e7d8f988755d144feefa86e711f201a2b1d",
}


def vulkan_fingerprint(path: Path, graphics_apis) -> str | None:
    if "Vulkan" in (graphics_apis or ()):
        return "direct Vulkan library/import metadata fingerprint"
    try:
        if not _file(path):
            return None
        size = path.stat().st_size
        expected = VETTED_VULKAN_ARTIFACTS.get(size)
        if expected is None:
            return None
        with path.open("rb") as f:
            data = f.read(size + 1)
        if len(data) == size and hashlib.sha256(data).hexdigest() == expected:
            return "exact vetted Ubuntu vulkan-tools artifact fingerprint (dynamic loading)"
    except OSError:
        pass
    return None


def automatic_preflight() -> dict:
    # A caller may provision one trusted diagnostic path for the environment;
    # it must match the pinned executable digest. Prefer installed system tool.
    system, arch = platform.system(), host_architecture()
    dirs = _system_library_dirs(system, arch)
    configured = os.environ.get("CHIMERA_VERIFIED_VULKANINFO")
    if not configured:
        durable = Path.home() / ".chimera" / "runtimes" / "wine-dxvk-9.0-2.6.2" / "local" / "usr" / "bin" / "vulkaninfo"
        configured = str(durable) if durable.is_file() else None
    if not configured:
        cached = Path(__file__).resolve().parents[1] / "build" / "vulkaninfo"
        configured = str(cached) if cached.is_file() else None
    extracted = Path(configured) if configured and _system_vulkaninfo(system, dirs) is None else None
    report = preflight(probe=True, allow_lavapipe=True, extracted_probe=extracted)
    if report["preflight"]["selection"] == "lavapipe-software-preflight":
        report["preflight"]["reason"] = "Automatic policy selected unique trusted Lavapipe before launch after software-only enumeration; child-only override, no retry."
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true", help="Explicitly run trusted installed system vulkaninfo --summary (loads system drivers)")
    parser.add_argument("--verified-extracted-vulkaninfo", type=Path, help="Allow only the pinned, digest-verified Ubuntu noble probe extracted from vulkan-tools")
    parser.add_argument("--allow-lavapipe", action="store_true", help="Allow a preflight-only Lavapipe recommendation after successful software-only enumeration")
    parser.add_argument("--icd-dir", type=Path, action="append", default=[], help="Additional local manifest directory to inspect without loading")
    for name in BRIDGES:
        parser.add_argument("--" + name + "-dir", type=Path, action="append", default=[], help="Inspect a known local package directory; no loading")
    args = parser.parse_args(argv)
    roots = {name: tuple(getattr(args, name.replace("-", "_") + "_dir")) for name in BRIDGES}
    print(json.dumps(preflight(probe=args.probe, allow_lavapipe=args.allow_lavapipe, icd_dirs=args.icd_dir, bridge_roots=roots, extracted_probe=args.verified_extracted_vulkaninfo), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
