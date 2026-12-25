"""iOS / Apple-ecosystem external runtime adapter (Track 6).

Chimera orchestrates *existing* Apple runtimes only:

* ``ios-simulator`` — ``xcrun simctl`` on a macOS host with Xcode. Only apps built
  for the **iOS simulator platform** (Mach-O ``LC_BUILD_VERSION`` platform ``7``,
  ``CFBundleSupportedPlatforms`` containing ``iPhoneSimulator``) are admitted.
  A device-platform binary (platform ``2``) can never run in the Simulator, not
  even on an Apple Silicon Mac where the ``arm64`` CPU ISA matches — platform id
  and architecture string are tracked separately everywhere in this module.
* ``ios-device`` — ``xcrun devicectl`` (Xcode 15+) against an already paired and
  connected physical iOS device. ``Experimental``: needs authorized hardware and
  a valid provisioning profile, which Apple's own stack verifies at install time.

Everything else is an explicit ``Unsupported`` route descriptor. Chimera never
bypasses code signing, provisioning profiles, FairPlay DRM, device activation or
Apple licensing; it never pairs devices, never enables Developer Mode, never
re-signs a user artifact in place and never retries after a failed install or a
launch that may have had side effects.

Plan-time discovery is read-only and bounded (``simctl list`` and
``devicectl list devices`` never boot, install or launch anything).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

from .metadata import FAT, MACH_CPUS, THIN
from .sandbox import sanitized_env

# --------------------------------------------------------------------------- Mach-O constants
# Values verified against apple-oss-distributions/xnu EXTERNAL_HEADERS/mach-o/loader.h
# (https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/EXTERNAL_HEADERS/mach-o/loader.h,
# verified 2026-12-25).
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_REEXPORT_DYLIB = 0x8000001F
LC_CODE_SIGNATURE = 0x1D
LC_MAIN = 0x80000028
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_BUILD_VERSION = 0x32

PLATFORM_MACOS = 1
PLATFORM_IOS = 2
PLATFORM_TVOS = 3
PLATFORM_WATCHOS = 4
PLATFORM_BRIDGEOS = 5
PLATFORM_MACCATALYST = 6
PLATFORM_IOSSIMULATOR = 7
PLATFORM_TVOSSIMULATOR = 8
PLATFORM_WATCHOSSIMULATOR = 9
PLATFORM_DRIVERKIT = 10

PLATFORM_NAMES = {
    PLATFORM_MACOS: "macos",
    PLATFORM_IOS: "ios",
    PLATFORM_TVOS: "tvos",
    PLATFORM_WATCHOS: "watchos",
    PLATFORM_BRIDGEOS: "bridgeos",
    PLATFORM_MACCATALYST: "maccatalyst",
    PLATFORM_IOSSIMULATOR: "ios-simulator",
    PLATFORM_TVOSSIMULATOR: "tvos-simulator",
    PLATFORM_WATCHOSSIMULATOR: "watchos-simulator",
    PLATFORM_DRIVERKIT: "driverkit",
}

# Legacy LC_VERSION_MIN_* commands carry no platform field; the platform is
# implied by the command id itself.
_VERSION_MIN_PLATFORMS = {
    LC_VERSION_MIN_MACOSX: PLATFORM_MACOS,
    LC_VERSION_MIN_IPHONEOS: PLATFORM_IOS,
    LC_VERSION_MIN_TVOS: PLATFORM_TVOS,
    LC_VERSION_MIN_WATCHOS: PLATFORM_WATCHOS,
}

_DYLIB_CMDS = frozenset({
    LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_LAZY_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB, LC_REEXPORT_DYLIB,
})

# --------------------------------------------------------------------------- bounds
MAX_PLIST_BYTES = 4 * 1024 * 1024
MAX_LOAD_COMMAND_BYTES = 4 * 1024 * 1024
MAX_LOAD_COMMANDS = 16384
MAX_SLICES = 32
MAX_TOOLS_PER_BUILD_VERSION = 64
MAX_IPA_ENTRIES = 10000
MAX_IPA_UNCOMPRESSED = 512 * 1024 * 1024
MAX_IPA_MEMBER_BYTES = 512 * 1024 * 1024
MAX_MACHO_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TREE_ENTRIES = 10000
MAX_FILE_DIGEST_BYTES = 512 * 1024 * 1024
MAX_CAPTURE_BYTES = 2 * 1024 * 1024
MAX_SIMCTL_JSON_BYTES = 1024 * 1024
MAX_DEVICECTL_JSON_BYTES = 2 * 1024 * 1024
MAX_SCREENSHOT_BYTES = 32 * 1024 * 1024
MAX_GUEST_ARGS = 64
MAX_GUEST_ARG_LENGTH = 4096
DEFAULT_OBSERVATION_SECONDS = 8.0
BOOT_TIMEOUT = 60.0
BOOTSTATUS_TIMEOUT = 120.0
INSTALL_TIMEOUT = 300.0
CLEANUP_TIMEOUT = 30.0
DEVICE_INSTALL_TIMEOUT = 120.0

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

UDID_RE = re.compile(r"^[0-9A-Fa-f-]{36}$")
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$")
IOS_RUNTIME_RE = re.compile(r"\.SimRuntime\.iOS-\d")

SIMCTL_BACKEND = "ios-simulator"
DEVICE_BACKEND = "ios-device"
SIMCTL_RUNTIME = "xcrun simctl"
DEVICECTL_RUNTIME = "xcrun devicectl"

ROUTE_SIMULATOR_ARM64 = "darwin-aarch64-to-ios-simulator-aarch64"
ROUTE_SIMULATOR_X86_64 = "darwin-x86_64-to-ios-simulator-x86_64"
ROUTE_DEVICE_ARM64 = "darwin-aarch64-to-ios-device-aarch64"
ROUTE_DEVICE_X86_64 = "darwin-x86_64-to-ios-device-aarch64"

ROUTE_DEVICE_IPA_ON_SIMULATOR = "darwin-to-ios-device-app-on-ios-simulator-unsupported"
ROUTE_DRM_IPA = "any-host-to-ios-fairplay-drm-encrypted-app-unsupported"
ROUTE_WINDOWS_IOS = "windows-to-ios-app-unsupported"
ROUTE_LINUX_IOS = "linux-to-ios-app-unsupported"
ROUTE_QEMU_IOS = "any-host-to-ios-qemu-full-system-ipsw-unsupported"

UNSUPPORTED_ROUTE_IDS = (
    ROUTE_DEVICE_IPA_ON_SIMULATOR,
    ROUTE_DRM_IPA,
    ROUTE_WINDOWS_IOS,
    ROUTE_LINUX_IOS,
    ROUTE_QEMU_IOS,
)


class _Deadline(Exception):
    """Raised when the bounded run budget is exhausted."""


# --------------------------------------------------------------------------- small helpers
def _host_system() -> str:
    return platform.system()


def _norm_isa(value) -> str:
    key = str(value or "").lower().strip()
    return {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64"}.get(key, key)


def _version(value: int) -> tuple[int, int, int]:
    return (value >> 16, (value >> 8) & 0xFF, value & 0xFF)


def _version_string(value) -> str:
    return ".".join(str(part) for part in value)


def _parse_version(text) -> tuple[int, int, int] | None:
    if not isinstance(text, str):
        return None
    parts = text.strip().split(".")
    if not 1 <= len(parts) <= 3 or not all(p.isdecimal() and len(p) <= 6 for p in parts):
        return None
    numbers = [int(p) for p in parts]
    return tuple(numbers + [0] * (3 - len(numbers)))


def _cstring(block: bytes, offset: int) -> str:
    if not 0 <= offset < len(block):
        raise ValueError("invalid Mach-O string offset")
    end = block.find(b"\0", offset)
    if end < 0 or end - offset > 4096:
        raise ValueError("unterminated Mach-O string")
    return block[offset:end].decode("utf-8", "backslashreplace")


def _file_sha256(path: Path, limit: int = MAX_FILE_DIGEST_BYTES) -> str:
    size = path.stat().st_size
    if size > limit:
        raise ValueError(f"file exceeds bounded digest limit ({limit} bytes)")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tree_hash(root: Path) -> str:
    """Deterministic hash over every path, mode and content/link of a bundle tree."""
    digest = hashlib.sha256()
    entries = sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix())
    if len(entries) > MAX_TREE_ENTRIES:
        raise ValueError("bundle tree exceeds bounded entry count")
    for path in entries:
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            entry = ["link", rel, os.readlink(path)]
        elif path.is_dir():
            entry = ["dir", rel]
        elif path.is_file():
            entry = ["file", rel, stat.S_IMODE(path.stat().st_mode), _file_sha256(path)]
        else:
            raise ValueError("unexpected filesystem object inside app bundle")
        digest.update(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
    return digest.hexdigest()


def _guest_args(values) -> list[str]:
    args = [str(value) for value in (values or ())]
    if len(args) > MAX_GUEST_ARGS:
        raise ValueError("too many guest arguments")
    for arg in args:
        if len(arg) > MAX_GUEST_ARG_LENGTH or "\x00" in arg:
            raise ValueError("invalid guest argument")
    return args


# --------------------------------------------------------------------------- bounded reader
class _Reader:
    """Bounded random-access reader over a host file or a zip member stream."""

    def __init__(self, stream, size: int):
        self._stream = stream
        self.size = int(size)
        self._pos = 0

    def read_at(self, offset: int, count: int) -> bytes:
        if offset < 0 or count < 0 or offset > self.size or count > self.size - offset:
            raise ValueError("read outside bounded object")
        if offset < self._pos:
            try:
                self._stream.seek(offset)
            except (AttributeError, OSError, ValueError) as exc:
                raise ValueError("object does not support backward seek") from exc
            self._pos = offset
        elif offset > self._pos:
            skip = offset - self._pos
            while skip:
                chunk = self._stream.read(min(skip, 1024 * 1024))
                if not chunk:
                    raise ValueError("truncated object")
                skip -= len(chunk)
                self._pos += len(chunk)
        data = self._stream.read(count)
        if len(data) != count:
            raise ValueError("truncated object")
        self._pos += count
        return data


# --------------------------------------------------------------------------- Mach-O parsing
def _parse_slice(reader: _Reader, offset: int, extent: int) -> dict:
    magic = reader.read_at(offset, 4)
    if magic not in THIN:
        raise ValueError("invalid Mach-O slice magic")
    endian, bits = THIN[magic]
    header_size = 32 if bits == 64 else 28
    if extent < header_size:
        raise ValueError("truncated Mach-O slice header")
    header = reader.read_at(offset + 4, header_size - 4)
    cpu, subtype, filetype, ncmds, sizeofcmds, _flags = struct.unpack_from(endian + "6I", header, 0)
    if (ncmds > MAX_LOAD_COMMANDS or sizeofcmds > MAX_LOAD_COMMAND_BYTES
            or sizeofcmds > extent - header_size or ncmds * 8 > sizeofcmds):
        raise ValueError("invalid Mach-O load command bounds")
    table = reader.read_at(offset + header_size, sizeofcmds)

    platforms: list[tuple[int, int, str]] = []
    dependencies: list[str] = []
    cryptid = None
    encrypted = False
    has_code_signature = False
    has_lc_main = False
    pos = 0
    for _ in range(ncmds):
        if len(table) - pos < 8:
            raise ValueError("truncated Mach-O load command")
        cmd, length = struct.unpack_from(endian + "II", table, pos)
        if length < 8 or length % 4 or length > len(table) - pos:
            raise ValueError("invalid Mach-O load command length")
        block = table[pos:pos + length]
        if cmd == LC_BUILD_VERSION:
            if length < 24:
                raise ValueError("invalid LC_BUILD_VERSION length")
            plat, minos, _sdk, ntools = struct.unpack_from(endian + "4I", block, 8)
            if ntools > MAX_TOOLS_PER_BUILD_VERSION or length != 24 + 8 * ntools:
                raise ValueError("invalid LC_BUILD_VERSION tool table")
            platforms.append((plat, minos, "lc_build_version"))
        elif cmd in _VERSION_MIN_PLATFORMS:
            if length != 16:
                raise ValueError("invalid minimum OS version command")
            version, _sdk = struct.unpack_from(endian + "2I", block, 8)
            platforms.append((_VERSION_MIN_PLATFORMS[cmd], version, "lc_version_min"))
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            # struct encryption_info_command[_64]:
            #   cmd(4) cmdsize(4) cryptoff(4) cryptsize(4) cryptid(4) [pad(4)]
            # cryptid is the fifth uint32, i.e. offset 16 from the command start
            # for both the 32-bit (cmdsize 20) and 64-bit (cmdsize 24) variants.
            if not 20 <= length <= 24:
                raise ValueError("invalid encryption info command length")
            _cryptoff, _cryptsize, cid = struct.unpack_from(endian + "3I", block, 8)
            if cryptid is None:
                cryptid = cid
            if cid != 0:
                encrypted = True
        elif cmd in _DYLIB_CMDS and length >= 24:
            name_off = struct.unpack_from(endian + "I", block, 8)[0]
            dependencies.append(_cstring(block, name_off))
        elif cmd == LC_CODE_SIGNATURE and length >= 16:
            has_code_signature = True
        elif cmd == LC_MAIN and length >= 16:
            has_lc_main = True
        pos += length
    if pos != sizeofcmds:
        raise ValueError("Mach-O load command size mismatch")

    unique = {(plat, minos) for plat, minos, _ in platforms}
    if len(unique) > 1:
        raise ValueError("ambiguous Mach-O target platform/minimum OS")
    platform_id = platforms[0][0] if platforms else None
    platform_source = platforms[0][2] if platforms else None
    minimum_os = _version(platforms[0][1]) if platforms else None

    arch = MACH_CPUS.get(cpu, (f"unknown-mach-{cpu}", None))[0]
    return {
        "architecture": arch,
        "cpu_type": cpu,
        "cpu_subtype": subtype,
        "bits": bits,
        "file_type": filetype,
        "platform_id": platform_id,
        "platform_name": PLATFORM_NAMES.get(platform_id) if platform_id is not None else None,
        "platform_source": platform_source,
        "minimum_os": list(minimum_os) if minimum_os else None,
        "minimum_os_string": _version_string(minimum_os) if minimum_os else None,
        "encrypted": encrypted,
        "cryptid": cryptid,
        "dependencies": dependencies,
        "has_code_signature": has_code_signature,
        "has_lc_main": has_lc_main,
    }


def _parse_slices(reader: _Reader) -> list[dict]:
    magic = reader.read_at(0, 4)
    if magic in THIN:
        return [_parse_slice(reader, 0, reader.size)]
    if magic not in FAT:
        raise ValueError("not a Mach-O file")
    endian, bits = FAT[magic]
    count = struct.unpack(endian + "I", reader.read_at(4, 4))[0]
    if not 1 <= count <= MAX_SLICES:
        raise ValueError("invalid Mach universal slice count")
    entry = struct.Struct(endian + ("IIQQII" if bits == 64 else "IIIII"))
    table = reader.read_at(8, count * entry.size)
    table_end = 8 + len(table)
    spans = []
    for index in range(count):
        cpu, subtype, offset, extent, align, *_ = entry.unpack_from(table, index * entry.size)
        if (offset < table_end or extent < 28 or offset > reader.size
                or extent > reader.size - offset or align > 31
                or offset % (1 << align)):
            raise ValueError("invalid Mach universal slice bounds")
        spans.append((cpu, subtype, offset, extent))
    slices = []
    for cpu, subtype, offset, extent in spans:
        parsed = _parse_slice(reader, offset, extent)
        if (parsed["cpu_type"], parsed["cpu_subtype"]) != (cpu, subtype):
            raise ValueError("Mach universal CPU mismatch")
        slices.append(parsed)
    return slices


# --------------------------------------------------------------------------- bundle / IPA
def _load_plist(data: bytes) -> dict:
    if len(data) > MAX_PLIST_BYTES:
        raise ValueError("Info.plist exceeds bounded size")
    try:
        info = plistlib.loads(data)
    except Exception as exc:  # noqa: BLE001 - malformed plists become a clean ValueError
        raise ValueError(f"invalid Info.plist: {exc}") from exc
    if not isinstance(info, dict):
        raise ValueError("Info.plist root must be a dictionary")
    return info


def _executable_name(info: dict) -> str:
    name = info.get("CFBundleExecutable")
    if (not isinstance(name, str) or not name or "/" in name or "\\" in name
            or "\x00" in name or name in (".", "..") or len(name) > 255):
        raise ValueError("Info.plist CFBundleExecutable missing or unsafe")
    return name


def _string_list(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if isinstance(item, (str, bytes))]
    return []


def _platform_kind(slice_: dict, supported_platforms: list[str]) -> tuple[str, bool]:
    """Return (kind, legacy_hint). Platform id wins; plist only disambiguates legacy slices."""
    platform_id = slice_["platform_id"]
    source = slice_["platform_source"]
    if source == "lc_build_version":
        if platform_id == PLATFORM_IOS:
            return "ios-device", False
        if platform_id == PLATFORM_IOSSIMULATOR:
            return "ios-simulator", False
        return "unknown", False
    # Legacy LC_VERSION_MIN_IPHONEOS (or no platform command at all): the command id
    # cannot distinguish a device build from an old simulator build, so the bundle's
    # CFBundleSupportedPlatforms decides and the result is flagged as a legacy hint.
    if "iPhoneSimulator" in supported_platforms and "iPhoneOS" not in supported_platforms:
        return "ios-simulator", True
    if "iPhoneOS" in supported_platforms:
        return "ios-device", True
    if platform_id == PLATFORM_IOS:
        return "ios-device", True
    if platform_id == PLATFORM_IOSSIMULATOR:
        return "ios-simulator", True
    return "unknown", True


def _bundle_plist_fields(info: dict) -> dict:
    return {
        "bundle_id": info.get("CFBundleIdentifier") if isinstance(info.get("CFBundleIdentifier"), str) else None,
        "supported_platforms": _string_list(info.get("CFBundleSupportedPlatforms")),
        "minimum_os_version": info.get("MinimumOSVersion") if isinstance(info.get("MinimumOSVersion"), str) else None,
        "package_type": info.get("CFBundlePackageType") if isinstance(info.get("CFBundlePackageType"), str) else None,
        "has_ui_scene_manifest": "UIApplicationSceneManifest" in info,
        "has_main_storyboard": any(key in info for key in ("UIMainStoryboardFile", "UIMainStoryboardFile~ipad")),
        "principal_class": info.get("NSPrincipalClass") if isinstance(info.get("NSPrincipalClass"), str) else None,
    }


def _ui_kit_hint(fields: dict, slices: list[dict]) -> bool:
    if fields["has_ui_scene_manifest"] or fields["has_main_storyboard"]:
        return True
    if fields["principal_class"] == "UIApplication":
        return True
    for slice_ in slices:
        for dep in slice_["dependencies"]:
            if dep.endswith("/UIKit.framework/UIKit") or "/UIKit.framework/" in dep:
                return True
    return False


def _finish_summary(base: dict, info: dict, slices: list[dict], warnings: list[str]) -> dict:
    fields = _bundle_plist_fields(info)
    supported = fields["supported_platforms"]
    kinds: set[str] = set()
    legacy = False
    for slice_ in slices:
        kind, is_legacy = _platform_kind(slice_, supported)
        slice_["platform_kind"] = kind
        slice_["legacy_platform_hint"] = is_legacy
        kinds.add(kind)
        legacy = legacy or is_legacy
    if legacy:
        warnings.append(
            "legacy platform metadata (LC_VERSION_MIN_IPHONEOS or no platform command); "
            "platform kind inferred from CFBundleSupportedPlatforms and must be treated as Experimental")
    if "unknown" in kinds:
        warnings.append("one or more Mach-O slices carry no iOS device/simulator platform metadata")
    platforms = sorted({s["platform_id"] for s in slices if s["platform_id"] is not None})
    arches = sorted({s["architecture"] for s in slices})
    min_versions = [tuple(s["minimum_os"]) for s in slices if s["minimum_os"]]
    slice_min = list(min(min_versions)) if min_versions else None
    plist_min = _parse_version(fields["minimum_os_version"])
    min_os_tuple = plist_min or (tuple(slice_min) if slice_min else None)
    encrypted = any(s["encrypted"] for s in slices)
    drm_marker = None
    if encrypted:
        drm_marker = "LC_ENCRYPTION_INFO"
    elif base.pop("_sc_info", False):
        encrypted = True
        drm_marker = "SC_Info"
    if encrypted:
        warnings.append("artifact carries FairPlay/DRM encryption markers; Chimera refuses it")
    base.update({
        "bundle_id": fields["bundle_id"],
        "executable_name": info.get("CFBundleExecutable") if isinstance(info.get("CFBundleExecutable"), str) else None,
        "supported_platforms": supported,
        "platforms": platforms,
        "platform_names": [PLATFORM_NAMES.get(p, f"unknown-{p}") for p in platforms],
        "arches": arches,
        "platform_kinds": sorted(kinds),
        "min_os": _version_string(min_os_tuple) if min_os_tuple else None,
        "min_os_tuple": list(min_os_tuple) if min_os_tuple else None,
        "encrypted": encrypted,
        "cryptid": next((s["cryptid"] for s in slices if s["cryptid"] is not None), None),
        "drm_marker": drm_marker,
        "code_signature_present_hint": any(s["has_code_signature"] for s in slices),
        "ui_kit_hint": _ui_kit_hint(fields, slices),
        "slices": slices,
        "warnings": warnings,
    })
    base.pop("_sc_info", None)
    return base


def _inspect_app_dir(bundle: Path) -> dict:
    if not bundle.is_dir():
        raise ValueError("requires an existing .app bundle directory")
    flat_plist = bundle / "Info.plist"
    contents_plist = bundle / "Contents" / "Info.plist"
    if flat_plist.is_file() and not flat_plist.is_symlink():
        layout = "ios-flat"
        plist_path = flat_plist
    elif contents_plist.is_file() and not contents_plist.is_symlink():
        layout = "macos-contents"
        plist_path = contents_plist
    else:
        raise ValueError(
            "app bundle is missing Info.plist (iOS layout is <bundle>.app/Info.plist; "
            "macOS fallback is <bundle>.app/Contents/Info.plist)")
    if plist_path.stat().st_size > MAX_PLIST_BYTES:
        raise ValueError("Info.plist exceeds bounded size")
    info = _load_plist(plist_path.read_bytes())
    exe_name = _executable_name(info)
    if layout == "ios-flat":
        exe_path = bundle / exe_name
    else:
        exe_path = bundle / "Contents" / "MacOS" / exe_name
    root = bundle.resolve()
    resolved = exe_path.resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("bundle CFBundleExecutable not found inside the bundle")
    if resolved.stat().st_size > MAX_MACHO_MEMBER_BYTES:
        raise ValueError("bundle executable exceeds bounded Mach-O read limit")

    warnings: list[str] = []
    if layout == "macos-contents":
        warnings.append("bundle uses the macOS Contents/ layout; iOS bundles are flat directories")
    sc_info = False
    entries = 0
    for dirpath, dirnames, filenames in os.walk(root):
        entries += len(dirnames) + len(filenames)
        if entries > MAX_TREE_ENTRIES:
            raise ValueError("bundle tree exceeds bounded entry count")
        if "SC_Info" in dirnames:
            sc_info = True
    provisioning = (bundle / "embedded.mobileprovision").is_file()
    if not provisioning and layout == "macos-contents":
        provisioning = (bundle / "Contents" / "embedded.mobileprovision").is_file()
    code_resources = (bundle / "_CodeSignature" / "CodeResources").is_file()

    with resolved.open("rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        slices = _parse_slices(_Reader(handle, size))

    base = {
        "input": str(bundle),
        "format": "IOS_APP",
        "container": "ios-app-bundle",
        "bundle_layout": layout,
        "bundle_path": str(root),
        "executable_path": str(resolved),
        "has_provisioning_profile": provisioning,
        "code_resources_present": code_resources,
        "_sc_info": sc_info,
    }
    return _finish_summary(base, info, slices, warnings)


def _safe_member_name(name: str) -> str:
    if not name or "\x00" in name:
        raise ValueError("invalid zip member name")
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        raise ValueError(f"absolute zip member path refused: {name!r}")
    if "\\" in name:
        raise ValueError(f"backslash in zip member path refused: {name!r}")
    for part in name.split("/"):
        if part == "..":
            raise ValueError(f"zip-slip path refused: {name!r}")
    return name


def _is_symlink_member(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def _open_ipa(path: Path):
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError(f"not a readable zip archive: {exc}") from exc
    try:
        infos = archive.infolist()
        if not infos:
            raise ValueError("empty zip archive")
        if len(infos) > MAX_IPA_ENTRIES:
            raise ValueError("zip archive exceeds bounded entry count")
        total = 0
        for info in infos:
            _safe_member_name(info.filename)
            if _is_symlink_member(info):
                raise ValueError(f"symlink zip member refused: {info.filename!r}")
            if info.file_size < 0 or info.file_size > MAX_IPA_MEMBER_BYTES:
                raise ValueError(f"oversized zip member refused: {info.filename!r}")
            total += info.file_size
            if total > MAX_IPA_UNCOMPRESSED:
                raise ValueError("zip archive exceeds bounded uncompressed size")
    except Exception:
        archive.close()
        raise
    return archive, infos


def _ipa_app_root(infos) -> tuple[str, str]:
    roots = []
    for info in infos:
        parts = info.filename.split("/")
        if len(parts) >= 2 and parts[0] == "Payload" and parts[1].endswith(".app"):
            if parts[1] not in roots:
                roots.append(parts[1])
    if len(roots) != 1:
        raise ValueError("IPA must contain exactly one Payload/<Name>.app bundle")
    return f"Payload/{roots[0]}", roots[0]


def _inspect_ipa(path: Path) -> dict:
    archive, infos = _open_ipa(path)
    try:
        app_root, app_name = _ipa_app_root(infos)
        names = {info.filename: info for info in infos}
        flat_plist = f"{app_root}/Info.plist"
        contents_plist = f"{app_root}/Contents/Info.plist"
        if flat_plist in names and not flat_plist.endswith("/"):
            layout = "ios-flat"
            plist_name = flat_plist
        elif contents_plist in names:
            layout = "macos-contents"
            plist_name = contents_plist
        else:
            raise ValueError("IPA app bundle is missing Info.plist")
        if names[plist_name].file_size > MAX_PLIST_BYTES:
            raise ValueError("Info.plist exceeds bounded size")
        with archive.open(plist_name) as handle:
            info = _load_plist(handle.read(MAX_PLIST_BYTES + 1))
        exe_name = _executable_name(info)
        exe_member = (f"{app_root}/{exe_name}" if layout == "ios-flat"
                      else f"{app_root}/Contents/MacOS/{exe_name}")
        if exe_member not in names:
            raise ValueError("IPA app bundle CFBundleExecutable not found inside the bundle")
        if names[exe_member].file_size > MAX_MACHO_MEMBER_BYTES:
            raise ValueError("IPA executable exceeds bounded Mach-O read limit")
        sc_info = any("/SC_Info/" in info_.filename or info_.filename.endswith("/SC_Info")
                      for info_ in infos)
        provisioning = f"{app_root}/embedded.mobileprovision" in names
        code_resources = f"{app_root}/_CodeSignature/CodeResources" in names
        with archive.open(exe_member) as handle:
            slices = _parse_slices(_Reader(handle, names[exe_member].file_size))
        warnings: list[str] = []
        if layout == "macos-contents":
            warnings.append("IPA bundle uses the macOS Contents/ layout; iOS bundles are flat directories")
        base = {
            "input": str(path),
            "format": "IPA",
            "container": "ipa",
            "bundle_layout": layout,
            "bundle_path": None,
            "ipa_app_root": app_root,
            "ipa_app_name": app_name,
            "executable_path": None,
            "has_provisioning_profile": provisioning,
            "code_resources_present": code_resources,
            "_sc_info": sc_info,
        }
        return _finish_summary(base, info, slices, warnings)
    finally:
        archive.close()


def _inspect_macho_file(path: Path) -> dict:
    if path.stat().st_size > MAX_MACHO_MEMBER_BYTES:
        raise ValueError("Mach-O file exceeds bounded read limit")
    with path.open("rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        slices = _parse_slices(_Reader(handle, size))
    base = {
        "input": str(path),
        "format": None,
        "container": "mach-o-file",
        "bundle_layout": None,
        "bundle_path": None,
        "executable_path": str(path),
        "has_provisioning_profile": False,
        "code_resources_present": False,
    }
    return _finish_summary(base, {}, slices, ["bare Mach-O file without an app bundle"])


def inspect_ios_artifact(path) -> dict:
    """Read-only iOS artifact metadata. Never executes, extracts or modifies anything.

    Raises ``ValueError`` with a clear message for malformed or non-iOS inputs;
    library-specific exceptions (zip/plist/struct) never escape.
    """
    target = Path(path)
    try:
        if not target.exists():
            raise ValueError("path does not exist")
        if target.is_dir():
            if target.suffix.lower() != ".app":
                raise ValueError("only .app bundle directories are inspected")
            return _inspect_app_dir(target)
        if target.suffix.lower() == ".ipa":
            return _inspect_ipa(target)
        with target.open("rb") as handle:
            magic = handle.read(4)
        if magic in THIN or magic in FAT:
            return _inspect_macho_file(target)
        if magic == b"PK\x03\x04":
            return _inspect_ipa(target)
        raise ValueError("not an iOS .app bundle, .ipa archive or Mach-O file")
    except ValueError:
        raise
    except (OSError, zipfile.BadZipFile, struct.error, KeyError, TypeError, OverflowError) as exc:
        raise ValueError(f"cannot inspect iOS artifact {target}: {exc}") from exc


def _extract_ipa(path: Path, dest: Path) -> Path:
    """Extract a validated IPA into a fresh directory. Returns the .app bundle path."""
    archive, infos = _open_ipa(path)
    try:
        dest_resolved = dest.resolve()
        for info in infos:
            name = _safe_member_name(info.filename)
            target = (dest / name).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"zip-slip path refused: {info.filename!r}")
        written = 0
        try:
            for info in infos:
                name = _safe_member_name(info.filename)
                target = dest / name
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as source, target.open("wb") as sink:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > MAX_IPA_UNCOMPRESSED:
                            raise ValueError("zip archive exceeds bounded uncompressed size")
                        sink.write(chunk)
        except (OSError, zipfile.BadZipFile, RuntimeError, EOFError) as exc:
            # Conflicting entries (file used as a directory), corrupt streams and
            # CRC failures become a clean fail-closed refusal, never a partial install.
            raise ValueError(f"IPA extraction failed: {exc}") from exc
        app_root, _app_name = _ipa_app_root(infos)
        bundle = dest / app_root
        if not bundle.is_dir():
            raise ValueError("extracted IPA is missing its Payload/*.app bundle")
        return bundle
    finally:
        archive.close()


# --------------------------------------------------------------------------- child processes
def _xcrun_env() -> dict[str, str]:
    """Sanitized child env plus the small allowlist xcrun/CoreSimulator needs.

    ``SIMCTL_CHILD_*`` variables are never forwarded into the guest app.
    """
    env = sanitized_env()
    for key in ("HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "DEVELOPER_DIR"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    for key in list(env):
        if key.startswith("SIMCTL_CHILD_"):
            env.pop(key)
    env.setdefault("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
    return env


def _terminate(proc) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        elif proc.poll() is None:
            proc.kill()
    except (OSError, AttributeError):
        pass


def _invoke(argv, timeout, *, env=None, max_bytes=MAX_CAPTURE_BYTES) -> dict:
    """Bounded, non-retrying child call. argv list only, shell=False, DEVNULL stdin."""
    argv = [str(part) for part in argv]
    if timeout is None or not math.isfinite(timeout) or timeout <= 0:
        raise _Deadline()
    result = {"argv": argv, "returncode": 127, "stdout": "", "stderr": "",
              "timed_out": False, "error": None}
    try:
        with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=out_file, stderr=err_file,
                env=env if env is not None else _xcrun_env(), shell=False,
                start_new_session=os.name == "posix",
            )
            try:
                result["returncode"] = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                result["timed_out"] = True
                result["returncode"] = 124
                _terminate(proc)
                try:
                    proc.wait(timeout=min(CLEANUP_TIMEOUT, 5.0))
                except subprocess.TimeoutExpired:
                    pass
            out_file.seek(0)
            err_file.seek(0)
            result["stdout"] = out_file.read(max_bytes).decode("utf-8", "replace")
            result["stderr"] = err_file.read(8192).decode("utf-8", "replace")
    except OSError as exc:
        result["error"] = str(exc)[:2048]
        result["returncode"] = 127
    return result


def _remaining(deadline: float, cap: float | None = None) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _Deadline()
    return remaining if cap is None else min(remaining, cap)


def _soft_remaining(deadline: float, cap: float | None = None) -> float | None:
    remaining = deadline - time.monotonic()
    if remaining <= 0.5:
        return None
    return remaining if cap is None else min(remaining, cap)


def _bounded_json(text: str, what: str):
    if not text.strip():
        raise ValueError(f"{what} returned no JSON output")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{what} returned unparsable JSON: {exc}") from exc


# --------------------------------------------------------------------------- read-only discovery
def _simctl_list(xcrun: str, env: dict, what: str, *extra: str) -> dict:
    result = _invoke([xcrun, "simctl", "list", what, *extra, "--json"], 60.0,
                     env=env, max_bytes=MAX_SIMCTL_JSON_BYTES)
    if result["error"]:
        raise ValueError(f"xcrun simctl list {what} failed: {result['error']}")
    if result["timed_out"]:
        raise ValueError(f"xcrun simctl list {what} timed out")
    if result["returncode"] != 0:
        raise ValueError(f"xcrun simctl list {what} failed: "
                         f"{(result['stderr'] or result['stdout']).strip()[:300]}")
    parsed = _bounded_json(result["stdout"], f"simctl list {what}")
    if not isinstance(parsed, dict):
        raise ValueError(f"simctl list {what} returned an unexpected JSON shape")
    return parsed


def _devicectl_devices(xcrun: str, env: dict) -> list[dict]:
    with tempfile.TemporaryDirectory(prefix="chimera-ios-devicectl-") as work:
        out_path = Path(work) / "devices.json"
        result = _invoke([xcrun, "devicectl", "list", "devices",
                          "--json-output", str(out_path)], 20.0, env=env)
        if result["error"]:
            raise ValueError(f"xcrun devicectl list devices failed: {result['error']}")
        if result["timed_out"]:
            raise ValueError("xcrun devicectl list devices timed out")
        if result["returncode"] != 0:
            raise ValueError("xcrun devicectl list devices failed: "
                             f"{(result['stderr'] or result['stdout']).strip()[:300]}")
        if not out_path.is_file():
            raise ValueError("devicectl did not write its --json-output file")
        if out_path.stat().st_size > MAX_DEVICECTL_JSON_BYTES:
            raise ValueError("devicectl JSON output exceeds bounded size")
        parsed = _bounded_json(out_path.read_text(encoding="utf-8", errors="replace"),
                               "devicectl list devices")
    if not isinstance(parsed, dict):
        raise ValueError("devicectl JSON output has an unexpected shape")
    devices = parsed.get("result", {}).get("devices") if isinstance(parsed.get("result"), dict) else None
    if not isinstance(devices, list):
        raise ValueError("devicectl JSON output has no result.devices list")
    return [item for item in devices if isinstance(item, dict)]


def _device_gate(device: dict) -> tuple[bool, str]:
    connection = device.get("connectionProperties") if isinstance(device.get("connectionProperties"), dict) else {}
    pairing = str(device.get("pairingState") or connection.get("pairingState") or "").lower()
    tunnel = str(connection.get("tunnelState") or "").lower()
    if pairing != "paired":
        return False, f"device pairingState is {pairing or 'unknown'!r}; Chimera never pairs devices"
    if tunnel != "connected":
        return False, f"device tunnelState is {tunnel or 'unknown'!r}; Chimera never enables Developer Mode"
    return True, ""


def _select_simulator(xcrun: str, env: dict, *, udid, runtime_id, device_type, host_isa) -> dict:
    runtimes_doc = _simctl_list(xcrun, env, "runtimes")
    devicetypes_doc = _simctl_list(xcrun, env, "devicetypes")
    devices_doc = _simctl_list(xcrun, env, "devices", "available")

    runtimes = [r for r in (runtimes_doc.get("runtimes") or []) if isinstance(r, dict)]
    ios_runtimes = {}
    for runtime in runtimes:
        identifier = runtime.get("identifier")
        if not isinstance(identifier, str) or not IOS_RUNTIME_RE.search(identifier):
            continue
        if runtime.get("isAvailable") is False:
            continue
        ios_runtimes[identifier] = runtime
    if not ios_runtimes:
        raise ValueError("no available iOS Simulator runtime found; install one with Xcode "
                         "(Chimera never downloads or installs runtimes)")

    devicetypes = {d.get("identifier"): d for d in (devicetypes_doc.get("devicetypes") or [])
                   if isinstance(d, dict) and isinstance(d.get("identifier"), str)}

    devices = []
    for runtime_identifier, entries in (devices_doc.get("devices") or {}).items():
        if runtime_identifier not in ios_runtimes or not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if entry.get("isAvailable") is False:
                continue
            entry_udid = entry.get("udid")
            if not isinstance(entry_udid, str) or not UDID_RE.fullmatch(entry_udid):
                continue
            devices.append({**entry, "runtimeIdentifier": runtime_identifier})

    if udid is not None:
        if not isinstance(udid, str) or not UDID_RE.fullmatch(udid):
            raise ValueError("device_udid must match ^[0-9A-Fa-f-]{36}$")
        chosen = next((d for d in devices if d["udid"].lower() == udid.lower()), None)
        if chosen is None:
            raise ValueError(f"simulator UDID {udid} is not an available iOS Simulator device")
    else:
        if runtime_id is not None and runtime_id not in ios_runtimes:
            raise ValueError(f"requested simulator runtime {runtime_id!r} is not available")
        if device_type is not None and device_type not in devicetypes:
            raise ValueError(f"requested simulator device type {device_type!r} is not available")
        candidates = [d for d in devices
                      if (runtime_id is None or d["runtimeIdentifier"] == runtime_id)
                      and (device_type is None or d.get("deviceTypeIdentifier") == device_type)]
        if not candidates:
            raise ValueError("no available iOS Simulator device matches the requested "
                             "runtime/device type; create one manually with 'xcrun simctl create'")
        # Deterministic preference: an already booted device (no side effects),
        # then the newest runtime, then the device name.
        def sort_key(entry):
            runtime = ios_runtimes[entry["runtimeIdentifier"]]
            version = _parse_version(runtime.get("version")) or (0, 0, 0)
            return (0 if str(entry.get("state")) == "Booted" else 1,
                    tuple(-part for part in version),
                    str(entry.get("name") or ""),
                    entry["udid"])
        chosen = sorted(candidates, key=sort_key)[0]

    runtime = ios_runtimes[chosen["runtimeIdentifier"]]
    runtime_version = _parse_version(runtime.get("version"))
    if runtime_version is None:
        raise ValueError("simulator runtime version could not be parsed")
    return {
        "udid": chosen["udid"],
        "name": str(chosen.get("name") or ""),
        "state": str(chosen.get("state") or "Unknown"),
        "already_booted": str(chosen.get("state")) == "Booted",
        "device_type": str(chosen.get("deviceTypeIdentifier") or ""),
        "runtime_id": chosen["runtimeIdentifier"],
        "runtime_version": _version_string(runtime_version),
        "runtime_version_tuple": list(runtime_version),
        "runtime_name": str(runtime.get("name") or ""),
        "host_isa": host_isa,
    }


def _select_device(xcrun: str, env: dict, *, udid) -> dict:
    if not isinstance(udid, str) or not UDID_RE.fullmatch(udid):
        raise ValueError("ios-device requires an explicit device UDID matching ^[0-9A-Fa-f-]{36}$")
    devices = _devicectl_devices(xcrun, env)
    match = next((d for d in devices if str(d.get("identifier", "")).lower() == udid.lower()), None)
    if match is None:
        raise ValueError(f"device {udid} was not reported by 'xcrun devicectl list devices'")
    ok, why = _device_gate(match)
    if not ok:
        raise ValueError(why)
    properties = match.get("deviceProperties") if isinstance(match.get("deviceProperties"), dict) else {}
    return {
        "udid": str(match.get("identifier")),
        "name": str(properties.get("name") or ""),
        "pairing_state": "paired",
        "tunnel_state": "connected",
    }


# --------------------------------------------------------------------------- planning
def _base_plan(path, host) -> dict:
    host_os = getattr(host, "os", None) or _host_system()
    host_isa = _norm_isa(getattr(host, "isa", None) or platform.machine())
    return {
        "schema": 1,
        "input": str(path),
        "format": None,
        "guest_os": "ios",
        "guest_arch": None,
        "host_os": host_os,
        "host_arch": host_isa,
        "backend": None,
        "runtime": None,
        "route_id": None,
        "unsupported_route_id": None,
        "command": None,
        "steps": [],
        "admitted": False,
        "executes_guest": False,
        "sandbox": "none",
        "sandboxed": False,
        "requires_trust": True,
        "trust_input_required": True,
        "software_emulation": False,
        "translation": False,
        "cpu_translation": False,
        "translation_origin": None,
        "runtime_verified": False,
        "child_env_policy": "sanitized-allowlist-plus-HOME-USER-LOGNAME-TMPDIR-LANG-DEVELOPER_DIR",
        "reason": None,
        "limitations": [],
        "artifact_summary": None,
        "xcrun": None,
    }


def _simulator_route_id(host_isa: str) -> str:
    return ROUTE_SIMULATOR_ARM64 if host_isa == "aarch64" else ROUTE_SIMULATOR_X86_64


def _device_route_id(host_isa: str) -> str:
    return ROUTE_DEVICE_ARM64 if host_isa == "aarch64" else ROUTE_DEVICE_X86_64


def plan_ios(path, host=None, *, guest_args=(), device_udid=None, runtime_id=None,
             device_type=None, expect_exit=False, allow_gui=True, uninstall_after=False,
             expect_marker=None, capture_screenshot=None, capture_logs=None) -> dict:
    """Build a deterministic, JSON-serializable iOS plan. Never boots, installs or launches."""
    report = _base_plan(path, host)
    try:
        args = _guest_args(guest_args)
        summary = inspect_ios_artifact(path)
        report["artifact_summary"] = summary
        report["format"] = summary["format"] or "Mach-O"
        report["warnings"] = list(summary["warnings"])
        artifact = Path(path)

        if summary["encrypted"]:
            report["unsupported_route_id"] = ROUTE_DRM_IPA
            raise ValueError(
                "FairPlay/DRM-encrypted iOS app refused "
                f"(marker: {summary['drm_marker']}); Chimera never bypasses DRM or code signing. "
                "Use Xcode / Apple Configurator with a legally obtained build.")

        kinds = set(summary["platform_kinds"])
        wants_device = device_udid is not None
        if wants_device:
            if "ios-device" not in kinds:
                raise ValueError(
                    "the ios-device route requires a device-platform app "
                    "(LC_BUILD_VERSION platform 2 / CFBundleSupportedPlatforms iPhoneOS); "
                    f"this artifact reports {sorted(kinds)}")
            route = "device"
        elif "ios-simulator" in kinds:
            route = "simulator"
        elif "ios-device" in kinds:
            report["unsupported_route_id"] = ROUTE_DEVICE_IPA_ON_SIMULATOR
            raise ValueError(
                "device-platform iOS app (LC_BUILD_VERSION platform 2) cannot run in the iOS "
                "Simulator even when the CPU architecture matches; the Simulator only runs "
                "platform 7 (ios-simulator) builds. Pass device_udid=... for the Experimental "
                "physical-device route.")
        else:
            raise ValueError(
                "no iOS device or simulator platform metadata found "
                f"(platforms={summary['platform_names']}, arches={summary['arches']})")

        if report["host_os"] != "Darwin":
            report["unsupported_route_id"] = (ROUTE_WINDOWS_IOS if report["host_os"] == "Windows"
                                              else ROUTE_LINUX_IOS)
            raise ValueError(
                f"iOS routes require a macOS host with Xcode; the iOS Simulator and devicectl "
                f"do not exist on {report['host_os']}")

        bundle_id = summary["bundle_id"]
        if not isinstance(bundle_id, str) or not BUNDLE_ID_RE.fullmatch(bundle_id):
            raise ValueError("Info.plist CFBundleIdentifier missing or unsafe")
        report["bundle_id"] = bundle_id
        report["executable_name"] = summary["executable_name"]
        report["bundle_layout"] = summary["bundle_layout"]

        tools = getattr(host, "tools", None) or {}
        xcrun = shutil.which("xcrun") or tools.get("xcrun")
        if not xcrun:
            raise ValueError("xcrun not found on PATH; install Xcode command line tools manually "
                             "(Chimera never installs runtimes)")
        xcrun = str(xcrun)
        report["xcrun"] = xcrun
        env = _xcrun_env()

        if route == "simulator":
            selection = _select_simulator(xcrun, env, udid=device_udid, runtime_id=runtime_id,
                                          device_type=device_type, host_isa=report["host_arch"])
            simulator_slices = [s for s in summary["slices"] if s["platform_kind"] == "ios-simulator"]
            matching = [s for s in simulator_slices if s["architecture"] == report["host_arch"]]
            if len(matching) != 1:
                arches = sorted({s["architecture"] for s in simulator_slices})
                raise ValueError(
                    f"no ios-simulator slice for host ISA {report['host_arch']} "
                    f"(simulator slices: {arches}); an x86_64-only simulator build on Apple "
                    "Silicon needs Rosetta-in-Simulator, which Chimera does not claim")
            chosen_slice = matching[0]
            report["guest_arch"] = chosen_slice["architecture"]
            runtime_version = tuple(selection["runtime_version_tuple"])
            min_os = summary["min_os_tuple"]
            if min_os and tuple(min_os) > runtime_version:
                raise ValueError(
                    f"app MinimumOSVersion {summary['min_os']} is newer than the selected "
                    f"simulator runtime {selection['runtime_version']}")
            if summary["ui_kit_hint"] and not allow_gui:
                raise ValueError("GUI iOS app requires explicit allow_gui=True; window lifecycle "
                                 "is not supervised")
            if expect_exit and summary["ui_kit_hint"]:
                report["limitations"].append(
                    "expect_exit=True requested for a UIKit app; most iOS GUI apps never exit "
                    "on their own and the bounded timeout will be reached")

            report.update({
                "backend": SIMCTL_BACKEND,
                "runtime": SIMCTL_RUNTIME,
                "route_id": _simulator_route_id(report["host_arch"]),
                "udid": selection["udid"],
                "device_name": selection["name"],
                "device_type": selection["device_type"],
                "runtime_id": selection["runtime_id"],
                "runtime_version": selection["runtime_version"],
                "runtime_name": selection["runtime_name"],
                "already_booted": selection["already_booted"],
                "booted_by_chimera": not selection["already_booted"],
                "translation_origin": "external-ios-simulator-runtime",
                "selected_slice": chosen_slice,
                "legacy_platform_hint": bool(chosen_slice.get("legacy_platform_hint")),
            })
            if selection["already_booted"]:
                report["limitations"].append(
                    "target simulator was already Booted; Chimera will never shut it down")
            else:
                report["limitations"].append(
                    "target simulator is not booted; Chimera boots it and shuts it down again "
                    "only because Chimera booted it")
            observation = DEFAULT_OBSERVATION_SECONDS
            report["observation_window_seconds"] = observation
            report["expect_exit"] = bool(expect_exit)
            report["expect_marker"] = expect_marker if isinstance(expect_marker, str) else None
            report["capture_logs"] = (not expect_exit) if capture_logs is None else bool(capture_logs)
            report["capture_screenshot"] = (
                (bool(allow_gui) and not expect_exit) if capture_screenshot is None
                else bool(capture_screenshot))
            report["uninstall_after"] = bool(uninstall_after)
            report["guest_args"] = args
            if summary["format"] == "IPA":
                report["artifact_kind"] = "ipa"
                report["artifact_path"] = str(artifact.resolve())
                report["artifact_sha256"] = _file_sha256(artifact)
                install_path = "<extracted .app from ipa>"
                report["install_path_resolved_at_run"] = True
            else:
                report["artifact_kind"] = "app-dir"
                report["artifact_path"] = str(Path(summary["bundle_path"]))
                report["bundle_tree_sha256"] = _tree_hash(Path(summary["bundle_path"]))
                install_path = report["artifact_path"]
                report["install_path_resolved_at_run"] = False
            launch_argv = ([xcrun, "simctl", "launch"] + (["--console"] if expect_exit else [])
                           + [selection["udid"], bundle_id] + args)
            report["command"] = launch_argv
            report["steps"] = [
                {"action": "boot", "argv": [xcrun, "simctl", "boot", selection["udid"]],
                 "only_if": "simulator is not already Booted"},
                {"action": "bootstatus", "argv": [xcrun, "simctl", "bootstatus", selection["udid"], "-b"]},
                {"action": "install", "argv": [xcrun, "simctl", "install", selection["udid"], install_path]},
                {"action": "launch", "argv": launch_argv},
            ]
            report["limitations"].extend([
                "plan-time discovery is read-only (simctl list ...); nothing was booted, installed or launched",
                "simctl install/launch success proves the process started, not that the app UI works",
                "app liveness is not verified (the iOS Simulator has no reliable ps); only launch rc and bounded logs are observed",
                "no post-launch retry or backend fallback; a failed install or launch returns immediately",
            ])
            report["admitted"] = True
            report["reason"] = (
                f"iOS Simulator route: {selection['name'] or selection['udid']} "
                f"({selection['runtime_id']} {selection['runtime_version']}), "
                f"ios-simulator slice {chosen_slice['architecture']}; app behavior unverified")
            return report

        # ---- physical device route
        device = _select_device(xcrun, env, udid=device_udid)
        device_slices = [s for s in summary["slices"] if s["platform_kind"] == "ios-device"]
        arm64_slices = [s for s in device_slices if s["architecture"] == "aarch64"]
        if not arm64_slices:
            arches = sorted({s["architecture"] for s in device_slices})
            raise ValueError(f"ios-device requires an arm64 device slice (found {arches})")
        if not summary["has_provisioning_profile"]:
            raise ValueError(
                "device app has no embedded.mobileprovision; Chimera never re-signs artifacts "
                "and devicectl would reject the install")
        report["guest_arch"] = "aarch64"
        report.update({
            "backend": DEVICE_BACKEND,
            "runtime": DEVICECTL_RUNTIME,
            "route_id": _device_route_id(report["host_arch"]),
            "udid": device["udid"],
            "device_name": device["name"],
            "pairing_state": device["pairing_state"],
            "tunnel_state": device["tunnel_state"],
            "signature_validity": "not-verified-in-plan",
            "translation_origin": "external-ios-device-runtime",
            "already_booted": True,
            "booted_by_chimera": False,
            "observation_window_seconds": 0.0,
            "expect_exit": bool(expect_exit),
            "expect_marker": expect_marker if isinstance(expect_marker, str) else None,
            "capture_logs": False if capture_logs is None else bool(capture_logs),
            "capture_screenshot": False,
            "uninstall_after": bool(uninstall_after),
            "guest_args": args,
        })
        if summary["format"] == "IPA":
            report["artifact_kind"] = "ipa"
            report["artifact_path"] = str(artifact.resolve())
            report["artifact_sha256"] = _file_sha256(artifact)
            install_path = "<extracted .app from ipa>"
            report["install_path_resolved_at_run"] = True
        else:
            report["artifact_kind"] = "app-dir"
            report["artifact_path"] = str(Path(summary["bundle_path"]))
            report["bundle_tree_sha256"] = _tree_hash(Path(summary["bundle_path"]))
            install_path = report["artifact_path"]
            report["install_path_resolved_at_run"] = False
        launch_argv = [xcrun, "devicectl", "device", "process", "launch", "--device", device["udid"]]
        if expect_exit:
            launch_argv.append("--console")
        launch_argv.append(bundle_id)
        launch_argv.extend(args)
        report["command"] = launch_argv
        report["steps"] = [
            {"action": "install", "argv": [xcrun, "devicectl", "device", "install", "app",
                                           "--device", device["udid"], install_path]},
            {"action": "launch", "argv": launch_argv},
        ]
        report["limitations"].extend([
            "Experimental: requires an authorized, already paired and connected physical iOS device",
            "provisioning/signature validity is verified by Apple's stack at install time; "
            "Chimera never re-signs, never pairs and never enables Developer Mode",
            "plan-time discovery is read-only (devicectl list devices --json-output)",
            "no post-launch retry or backend fallback",
        ])
        report["admitted"] = True
        report["reason"] = (
            f"Experimental physical iOS device route: {device['name'] or device['udid']} "
            "(paired + connected); provisioning verified by devicectl at install time")
        return report
    except (OSError, ValueError, _Deadline) as exc:
        report["admitted"] = False
        report["command"] = None
        report["steps"] = []
        report["reason"] = str(exc)
        return report


# --------------------------------------------------------------------------- execution
def _materialize(plan: dict) -> tuple[Path, str | None]:
    """Re-verify the planned artifact (TOCTOU) and return the installable .app path."""
    source = Path(plan["artifact_path"])
    if not source.exists():
        raise ValueError("planned artifact no longer exists; refusing to install")
    if plan["artifact_kind"] == "ipa":
        digest = _file_sha256(source)
        if digest != plan.get("artifact_sha256"):
            raise ValueError("IPA sha256 changed since planning; refusing to install")
        workdir = tempfile.mkdtemp(prefix="chimera-ios-ipa-")
        try:
            bundle = _extract_ipa(source, Path(workdir))
            summary = inspect_ios_artifact(bundle)
            if (summary["bundle_id"] != plan.get("bundle_id")
                    or summary["encrypted"]
                    or plan["backend"] == SIMCTL_BACKEND and "ios-simulator" not in summary["platform_kinds"]
                    or plan["backend"] == DEVICE_BACKEND and "ios-device" not in summary["platform_kinds"]):
                raise ValueError("extracted IPA no longer matches the admitted plan; refusing to install")
        except Exception:
            shutil.rmtree(workdir, ignore_errors=True)
            raise
        return bundle, workdir
    digest = _tree_hash(source)
    if digest != plan.get("bundle_tree_sha256"):
        raise ValueError("app bundle tree changed since planning; refusing to install")
    return source, None


def _parse_launch_pid(stdout: str, bundle_id: str) -> int | None:
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith(bundle_id + ":"):
            continue
        tail = line[len(bundle_id) + 1:].strip()
        if tail.isdecimal():
            return int(tail)
    return None


def _validate_png(path: Path) -> dict:
    size = path.stat().st_size
    if size > MAX_SCREENSHOT_BYTES:
        raise ValueError("screenshot exceeds bounded size")
    with path.open("rb") as handle:
        head = handle.read(8)
    if head != PNG_MAGIC:
        raise ValueError("screenshot is not a PNG file")
    return {"bytes": size, "png": True}


def _run_simulator(plan: dict, xcrun: str, env: dict, deadline: float, started: float,
                   app_path: Path, observation: dict) -> int:
    udid = plan["udid"]
    bundle_id = plan["bundle_id"]
    state_result = _invoke([xcrun, "simctl", "list", "devices", "--json"],
                           _remaining(deadline, 15.0),
                           env=env, max_bytes=MAX_SIMCTL_JSON_BYTES)
    if state_result["error"] or state_result["timed_out"] or state_result["returncode"] != 0:
        raise ValueError("could not re-read simulator state before booting; refusing to guess")
    state_doc = _bounded_json(state_result["stdout"], "simctl list devices")
    current_state = "Unknown"
    for entries in (state_doc.get("devices") or {}).values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, dict) and str(entry.get("udid", "")).lower() == udid.lower():
                current_state = str(entry.get("state") or "Unknown")
    observation["device_state_at_start"] = current_state

    booted_by_chimera = False
    installed = False
    try:
        if current_state != "Booted":
            boot = _invoke([xcrun, "simctl", "boot", udid], _remaining(deadline, BOOT_TIMEOUT), env=env)
            observation["boot"] = {"returncode": boot["returncode"], "timed_out": boot["timed_out"],
                                   "stderr": boot["stderr"][:500]}
            if boot["timed_out"]:
                return 124
            if boot["returncode"] != 0:
                print(f"chimera: simctl boot failed with {boot['returncode']}; no retry, "
                      f"no other device is selected", file=sys.stderr)
                return boot["returncode"] if boot["returncode"] > 0 else 1
            booted_by_chimera = True
            observation["booted_by_chimera"] = True
            status = _invoke([xcrun, "simctl", "bootstatus", udid, "-b"],
                             _remaining(deadline, BOOTSTATUS_TIMEOUT), env=env)
            observation["bootstatus"] = {"returncode": status["returncode"],
                                         "timed_out": status["timed_out"],
                                         "stderr": status["stderr"][:500]}
            if status["timed_out"]:
                return 124
            if status["returncode"] != 0:
                print(f"chimera: simctl bootstatus failed with {status['returncode']}; no retry",
                      file=sys.stderr)
                return status["returncode"] if status["returncode"] > 0 else 1
        observation["booted_by_chimera"] = booted_by_chimera

        install = _invoke([xcrun, "simctl", "install", udid, str(app_path)],
                          _remaining(deadline, INSTALL_TIMEOUT), env=env)
        observation["install"] = {"argv": install["argv"], "returncode": install["returncode"],
                                  "timed_out": install["timed_out"],
                                  "stderr": install["stderr"][:1000]}
        if install["timed_out"]:
            return 124
        if install["returncode"] != 0:
            print(f"chimera: simctl install failed with {install['returncode']}; "
                  f"no retry and no re-sign", file=sys.stderr)
            return install["returncode"] if install["returncode"] > 0 else 1
        installed = True

        args = list(plan.get("guest_args") or ())
        if plan.get("expect_exit"):
            argv = [xcrun, "simctl", "launch", "--console", udid, bundle_id, *args]
            launch = _invoke(argv, _remaining(deadline), env=env)
            observation["launch"] = {"argv": launch["argv"], "returncode": launch["returncode"],
                                     "timed_out": launch["timed_out"],
                                     "stdout_excerpt": launch["stdout"][:4096],
                                     "stderr_excerpt": launch["stderr"][:4096]}
            observation["process_launched"] = launch["returncode"] == 0
            observation["guest_clean_exit"] = launch["returncode"] == 0 and not launch["timed_out"]
            marker = plan.get("expect_marker")
            if marker:
                observation["expected_marker"] = marker
                observation["marker_found"] = marker in (launch["stdout"] + launch["stderr"])
                observation["observable_output_match"] = bool(observation["marker_found"])
            if launch["timed_out"]:
                print("chimera: simctl launch --console timed out; no retry or fallback",
                      file=sys.stderr)
                return 124
            return launch["returncode"] if launch["returncode"] >= 0 else 128 - launch["returncode"]

        argv = [xcrun, "simctl", "launch", udid, bundle_id, *args]
        launch = _invoke(argv, _remaining(deadline), env=env)
        observation["launch"] = {"argv": launch["argv"], "returncode": launch["returncode"],
                                 "timed_out": launch["timed_out"],
                                 "stdout_excerpt": launch["stdout"][:4096],
                                 "stderr_excerpt": launch["stderr"][:4096]}
        observation["process_launched"] = launch["returncode"] == 0
        observation["process_identifier"] = _parse_launch_pid(launch["stdout"], bundle_id)
        observation["guest_clean_exit"] = None
        if launch["timed_out"]:
            return 124
        if launch["returncode"] != 0:
            print(f"chimera: simctl launch failed with {launch['returncode']}; no retry",
                  file=sys.stderr)
            return launch["returncode"] if launch["returncode"] > 0 else 1

        window = float(plan.get("observation_window_seconds") or 0.0)
        budget = _soft_remaining(deadline, window)
        observation["observation_window_seconds"] = window
        if budget is not None and window > 0:
            time.sleep(min(window, max(0.0, deadline - time.monotonic() - 1.0)))
        observation["process_stayed_alive_window_seconds"] = None

        if plan.get("capture_logs"):
            budget = _soft_remaining(deadline, 20.0)
            if budget is not None:
                exe = plan.get("executable_name") or ""
                predicate = (f'processImagePath CONTAINS "{exe}"' if SAFE_TOKEN_RE.fullmatch(exe)
                             else "processImagePath CONTAINS \"\"")
                logs = _invoke([xcrun, "simctl", "spawn", udid, "log", "show",
                                "--last", f"{int(window) + 1}s", "--style", "compact",
                                "--predicate", predicate], budget, env=env)
                observation["log_show"] = {"returncode": logs["returncode"],
                                           "timed_out": logs["timed_out"],
                                           "excerpt": (logs["stdout"] or logs["stderr"])[:4096]}
        if plan.get("capture_screenshot"):
            budget = _soft_remaining(deadline, 30.0)
            if budget is not None:
                with tempfile.TemporaryDirectory(prefix="chimera-ios-shot-") as work:
                    png = Path(work) / "screen.png"
                    shot = _invoke([xcrun, "simctl", "io", udid, "screenshot", str(png)],
                                   budget, env=env)
                    record = {"returncode": shot["returncode"], "timed_out": shot["timed_out"],
                              "stderr": shot["stderr"][:500], "png": False}
                    if shot["returncode"] == 0 and png.is_file():
                        try:
                            record.update(_validate_png(png))
                        except (OSError, ValueError) as exc:
                            record["error"] = str(exc)
                    observation["screenshot"] = record
        return 0
    finally:
        if plan.get("uninstall_after") and installed:
            _invoke([xcrun, "simctl", "uninstall", udid, bundle_id],
                    min(CLEANUP_TIMEOUT, 10.0), env=env)
        if booted_by_chimera:
            _invoke([xcrun, "simctl", "shutdown", udid],
                    min(CLEANUP_TIMEOUT, 10.0), env=env)
        observation["duration_seconds"] = round(time.monotonic() - started, 3)


def _run_device(plan: dict, xcrun: str, env: dict, deadline: float, started: float,
                app_path: Path, observation: dict) -> int:
    udid = plan["udid"]
    bundle_id = plan["bundle_id"]
    installed = False
    try:
        devices = _devicectl_devices(xcrun, env)
        match = next((d for d in devices if str(d.get("identifier", "")).lower() == udid.lower()), None)
        if match is None:
            print("chimera: target device is no longer listed by devicectl; refusing to proceed",
                  file=sys.stderr)
            return 1
        ok, why = _device_gate(match)
        observation["device_gate"] = {"ok": ok, "reason": why}
        if not ok:
            print(f"chimera: {why}", file=sys.stderr)
            return 1

        install = _invoke([xcrun, "devicectl", "device", "install", "app", "--device", udid,
                           str(app_path)], _remaining(deadline, DEVICE_INSTALL_TIMEOUT), env=env)
        observation["install"] = {"argv": install["argv"], "returncode": install["returncode"],
                                  "timed_out": install["timed_out"],
                                  "stderr": install["stderr"][:1000]}
        if install["timed_out"]:
            return 124
        if install["returncode"] != 0:
            print(f"chimera: devicectl install failed with {install['returncode']}; no retry, "
                  f"no re-signing", file=sys.stderr)
            return install["returncode"] if install["returncode"] > 0 else 1
        installed = True

        args = list(plan.get("guest_args") or ())
        with tempfile.TemporaryDirectory(prefix="chimera-ios-launch-") as work:
            json_path = Path(work) / "launch.json"
            argv = [xcrun, "devicectl", "device", "process", "launch", "--device", udid,
                    "--json-output", str(json_path)]
            if plan.get("expect_exit"):
                argv.append("--console")
            argv.append(bundle_id)
            argv.extend(args)
            launch = _invoke(argv, _remaining(deadline), env=env)
            observation["launch"] = {"argv": launch["argv"], "returncode": launch["returncode"],
                                     "timed_out": launch["timed_out"],
                                     "stdout_excerpt": launch["stdout"][:4096],
                                     "stderr_excerpt": launch["stderr"][:4096]}
            observation["process_launched"] = launch["returncode"] == 0
            if json_path.is_file() and json_path.stat().st_size <= MAX_DEVICECTL_JSON_BYTES:
                try:
                    doc = _bounded_json(json_path.read_text(encoding="utf-8", errors="replace"),
                                        "devicectl process launch")
                    process = doc.get("result", {}).get("process", {})
                    pid = process.get("processIdentifier") if isinstance(process, dict) else None
                    if isinstance(pid, int):
                        observation["process_identifier"] = pid
                except ValueError as exc:
                    observation["launch"]["json_error"] = str(exc)
            if plan.get("expect_exit"):
                observation["guest_clean_exit"] = launch["returncode"] == 0 and not launch["timed_out"]
                marker = plan.get("expect_marker")
                if marker:
                    observation["expected_marker"] = marker
                    observation["marker_found"] = marker in (launch["stdout"] + launch["stderr"])
                    observation["observable_output_match"] = bool(observation["marker_found"])
            if launch["timed_out"]:
                print("chimera: devicectl process launch timed out; no retry or fallback",
                      file=sys.stderr)
                return 124
            return launch["returncode"] if launch["returncode"] >= 0 else 128 - launch["returncode"]
    finally:
        if plan.get("uninstall_after") and installed:
            _invoke([xcrun, "devicectl", "device", "uninstall", "app", "--device", udid, bundle_id],
                    CLEANUP_TIMEOUT, env=env)
        observation["duration_seconds"] = round(time.monotonic() - started, 3)


def run_ios_detailed(plan, timeout, *, trust_input=False) -> dict:
    """Execute an admitted iOS plan and return the full honest observation dict."""
    if trust_input is not True:
        raise ValueError("run requires --trust-input; execution is unsandboxed")
    if not isinstance(plan, dict):
        raise ValueError("iOS plan must be a dict")
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError("timeout must be positive and finite")
    backend = plan.get("backend")
    if backend not in (SIMCTL_BACKEND, DEVICE_BACKEND):
        raise ValueError(f"unsupported iOS backend {backend!r}")
    if not plan.get("admitted"):
        raise ValueError(plan.get("reason") or "iOS plan is not admitted")
    if _host_system() != "Darwin":
        raise ValueError("the iOS adapter can only execute on a real macOS host")
    xcrun = shutil.which("xcrun") or plan.get("xcrun")
    if not xcrun:
        raise ValueError("xcrun not found on PATH")
    xcrun = str(xcrun)

    started = time.monotonic()
    deadline = started + float(timeout)
    observation = {
        "backend": backend,
        "route_id": plan.get("route_id"),
        "bundle_id": plan.get("bundle_id"),
        "udid": plan.get("udid"),
        "xcrun": xcrun,
        "software_emulation": False,
        "process_launched": False,
        "process_identifier": None,
        "process_stayed_alive_window_seconds": None,
        "guest_clean_exit": None,
        "observable_output_match": None,
        "booted_by_chimera": False,
        "duration_seconds": None,
        "exit_status": None,
        "limitations": [
            "simulator/device launch proves the process started; app UI behavior is not semantically verified",
            "app liveness is not verified (no reliable ps inside the iOS Simulator)",
        ],
    }
    env = _xcrun_env()
    workdir = None
    try:
        app_path, workdir = _materialize(plan)
        if backend == SIMCTL_BACKEND:
            status = _run_simulator(plan, xcrun, env, deadline, started, app_path, observation)
        else:
            status = _run_device(plan, xcrun, env, deadline, started, app_path, observation)
        observation["exit_status"] = status
        return observation
    except _Deadline:
        print("chimera: iOS backend exhausted its bounded timeout; no retry or fallback",
              file=sys.stderr)
        observation["exit_status"] = 124
        observation["duration_seconds"] = round(time.monotonic() - started, 3)
        return observation
    finally:
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def run_ios(plan, timeout, *, trust_input=False) -> int:
    """Router-compatible run entry point: ``(plan, timeout, *, trust_input=False) -> int``."""
    return int(run_ios_detailed(plan, timeout, trust_input=trust_input)["exit_status"])


# --------------------------------------------------------------------------- route descriptors
def _route(route_id, *, host_os, host_arch, guest_arch, formats, backend, runtime,
           base_status, dependencies, graphics, limitations, plan_func, run_func):
    return {
        "route_id": route_id,
        "track": 6,
        "host_os": host_os,
        "host_arch": list(host_arch),
        "guest_os": "ios",
        "guest_arch": list(guest_arch),
        "formats": list(formats),
        "backend": backend,
        "runtime": runtime,
        "base_status": base_status,
        "sandbox": "none",
        "requires_trust": True,
        "dependencies": list(dependencies),
        "graphics": graphics,
        "limitations": list(limitations),
        "module": "chimera.ios_backend",
        "plan_func": plan_func,
        "run_func": run_func,
    }


def get_mesh_routes() -> list[dict]:
    """Static route descriptors (status_kind='base'). Never claims Verified statically."""
    impl = "Implemented but unverified"
    exp = "Experimental"
    sim_deps = ["xcrun", "Xcode with an available iOS Simulator runtime", "existing simulator device"]
    device_deps = ["xcrun", "Xcode 15+ devicectl", "paired and connected physical iOS device",
                   "valid provisioning profile in the app bundle"]
    return [
        _route(ROUTE_SIMULATOR_ARM64, host_os="Darwin", host_arch=["aarch64"],
               guest_arch=["aarch64"], formats=["APP", "IPA"], backend=SIMCTL_BACKEND,
               runtime=SIMCTL_RUNTIME, base_status=impl, dependencies=sim_deps,
               graphics="iOS Simulator window (GUI lifecycle unsupervised); screenshot probe optional",
               limitations=[
                   "only Mach-O slices built for the iOS simulator platform (LC_BUILD_VERSION platform 7) "
                   "are admitted; a device-platform (platform 2) arm64 binary is refused even though the CPU ISA matches",
                   "requires an existing available simulator device and runtime; Chimera never creates, downloads or installs runtimes",
                   "plan-time discovery is read-only and bounded (simctl list runtimes/devicetypes/devices --json); "
                   "nothing is booted during explain",
                   "a simulator that was already Booted is never shut down; only a device Chimera booted itself is shut down in cleanup",
                   "install/launch success proves the process started, not that the UI works; liveness is not verified",
                   "no post-launch retry or backend fallback; requires --trust-input; unsandboxed (sandbox='none')",
               ], plan_func="plan_ios", run_func="run_ios"),
        _route(ROUTE_SIMULATOR_X86_64, host_os="Darwin", host_arch=["x86_64"],
               guest_arch=["x86_64"], formats=["APP", "IPA"], backend=SIMCTL_BACKEND,
               runtime=SIMCTL_RUNTIME, base_status=impl, dependencies=sim_deps,
               graphics="iOS Simulator window (GUI lifecycle unsupervised); screenshot probe optional",
               limitations=[
                   "Intel macOS host: only x86_64 ios-simulator slices are admitted",
                   "x86_64-only simulator builds on Apple Silicon (Rosetta-in-Simulator) are not claimed by Chimera",
                   "same read-only plan-time discovery, boot ownership and no-retry rules as the arm64 simulator route",
               ], plan_func="plan_ios", run_func="run_ios"),
        _route(ROUTE_DEVICE_ARM64, host_os="Darwin", host_arch=["aarch64"],
               guest_arch=["aarch64"], formats=["APP", "IPA"], backend=DEVICE_BACKEND,
               runtime=DEVICECTL_RUNTIME, base_status=exp, dependencies=device_deps,
               graphics="device screen; Chimera never drives or unlocks the device",
               limitations=[
                   "Experimental: requires an authorized physical iOS device that is already paired and connected",
                   "explicit device UDID is mandatory; Chimera never pairs devices and never enables Developer Mode",
                   "device-platform (platform 2) arm64 app with embedded.mobileprovision and no DRM; "
                   "provisioning validity is checked by Apple's stack at install time",
                   "Chimera never re-signs a user artifact; a failed install returns immediately without retry",
                   "plan-time discovery is read-only (devicectl list devices --json-output)",
               ], plan_func="plan_ios", run_func="run_ios"),
        _route(ROUTE_DEVICE_X86_64, host_os="Darwin", host_arch=["x86_64"],
               guest_arch=["aarch64"], formats=["APP", "IPA"], backend=DEVICE_BACKEND,
               runtime=DEVICECTL_RUNTIME, base_status=exp, dependencies=device_deps,
               graphics="device screen; Chimera never drives or unlocks the device",
               limitations=[
                   "Experimental: Intel macOS host driving an authorized paired/connected physical iOS device",
                   "same pairing, provisioning, no-re-sign and no-retry constraints as the arm64 device route",
               ], plan_func="plan_ios", run_func="run_ios"),
        _route(ROUTE_DEVICE_IPA_ON_SIMULATOR, host_os="Darwin",
               host_arch=["aarch64", "x86_64"], guest_arch=["aarch64"],
               formats=["IPA", "APP"], backend="unsupported-ios-device-app-on-simulator",
               runtime="none", base_status="Unsupported", dependencies=[],
               graphics="none",
               limitations=[
                   "a device-platform iOS app (LC_BUILD_VERSION platform 2, CFBundleSupportedPlatforms iPhoneOS) "
                   "cannot run in the iOS Simulator, even on an Apple Silicon Mac where the arm64 CPU ISA matches",
                   "the Simulator only executes platform 7 (ios-simulator) builds; platform id and arch string are different things",
                   "use the Experimental ios-device route with an authorized physical device instead",
               ], plan_func=None, run_func=None),
        _route(ROUTE_DRM_IPA, host_os="*", host_arch=["aarch64", "x86_64"],
               guest_arch=["aarch64"], formats=["IPA", "APP"],
               backend="unsupported-ios-fairplay-drm", runtime="none",
               base_status="Unsupported", dependencies=[], graphics="none",
               limitations=[
                   "App Store IPAs carry FairPlay encryption (LC_ENCRYPTION_INFO/LC_ENCRYPTION_INFO_64 with cryptid != 0, "
                   "or an SC_Info directory) and cannot be installed or launched by any Chimera route",
                   "Chimera never decrypts, re-signs or bypasses DRM, provisioning or Apple licensing",
                   "use Xcode / Apple Configurator with a legally obtained build",
               ], plan_func=None, run_func=None),
        _route(ROUTE_WINDOWS_IOS, host_os="Windows", host_arch=["x86_64", "aarch64"],
               guest_arch=["aarch64", "x86_64"], formats=["IPA", "APP"],
               backend="unsupported-ios-on-windows", runtime="none",
               base_status="Unsupported", dependencies=[], graphics="none",
               limitations=[
                   "the iOS Simulator and devicectl exist only on macOS with Xcode; there is no Apple-supported "
                   "iOS runtime on Windows",
                   "Chimera does not ship or orchestrate research emulators for modern arm64 iOS apps",
               ], plan_func=None, run_func=None),
        _route(ROUTE_LINUX_IOS, host_os="Linux", host_arch=["x86_64", "aarch64"],
               guest_arch=["aarch64", "x86_64"], formats=["IPA", "APP"],
               backend="unsupported-ios-on-linux", runtime="none",
               base_status="Unsupported", dependencies=[], graphics="none",
               limitations=[
                   "the iOS Simulator and devicectl exist only on macOS with Xcode; there is no Apple-supported "
                   "iOS runtime on Linux",
                   "research runtimes such as touchHLE cover only early 32-bit iOS apps and are not integrated "
                   "(see docs/phase2-integration/w7-feasibility.md)",
               ], plan_func=None, run_func=None),
        _route(ROUTE_QEMU_IOS, host_os="*", host_arch=["aarch64", "x86_64"],
               guest_arch=["aarch64"], formats=["DISK"], backend="unsupported-qemu-ios-fullsystem",
               runtime="none", base_status="Unsupported", dependencies=[], graphics="none",
               limitations=[
                   "QEMU has no documented full-system iOS/iPhone target; its only Apple-related machine model "
                   "(vmapple) emulates the Virtualization.framework device model for macOS guests, not iOS",
                   "running an iOS IPSW/kernelcache would require proprietary Apple firmware, SEP and "
                   "Apple-specific hardware support that Chimera must never bundle or redistribute",
               ], plan_func=None, run_func=None),
    ]


def main(argv=None) -> int:
    """Small read-only CLI: inspect/plan an iOS artifact. Never executes."""
    import argparse

    argv = list(sys.argv[1:] if argv is None else argv)
    guest_args: tuple[str, ...] = ()
    if "--" in argv:
        cut = argv.index("--")
        guest_args = tuple(argv[cut + 1:])
        argv = argv[:cut]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    inspect_parser = sub.add_parser("inspect")
    inspect_parser.add_argument("input", type=Path)
    plan_parser = sub.add_parser("plan")
    plan_parser.add_argument("input", type=Path)
    plan_parser.add_argument("--device-udid")
    plan_parser.add_argument("--runtime-id")
    plan_parser.add_argument("--device-type")
    plan_parser.add_argument("--expect-exit", action="store_true")
    plan_parser.add_argument("--no-gui", action="store_true")
    plan_parser.add_argument("--uninstall-after", action="store_true")
    plan_parser.add_argument("--expect-marker")
    args = parser.parse_args(argv)
    try:
        if args.action == "inspect":
            print(json.dumps(inspect_ios_artifact(args.input), indent=2))
            return 0
        plan = plan_ios(args.input, None, guest_args=guest_args, device_udid=args.device_udid,
                        runtime_id=args.runtime_id, device_type=args.device_type,
                        expect_exit=args.expect_exit, allow_gui=not args.no_gui,
                        uninstall_after=args.uninstall_after, expect_marker=args.expect_marker)
        print(json.dumps(plan, indent=2))
        return 0 if plan["admitted"] else 1
    except (OSError, ValueError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
