"""Optional, non-executing supplemental inspection for routing.

Metadata and direct import/load-command fingerprints are hints, not proof of
loadability, OS compatibility, graphics use, or complete dependencies.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
import os
import re
import stat
import struct
import subprocess
import zipfile

from .metadata import (
    APK_ARCHES, FAT, MACH_CPUS, THIN, MetadataError, _need, classify_binary,
)

_MAX_TABLE = 16 * 1024 * 1024
_MAX_PE = 256 * 1024 * 1024


@dataclass(frozen=True)
class TargetSpec:
    format: str
    architectures: tuple[str, ...]
    abi: str
    kind: str
    bits: int | None
    endian: str | None
    target_os: str | None = None
    interpreter: str | None = None
    dependencies: tuple[str, ...] | None = None
    graphics_apis: tuple[str, ...] | None = None
    package_name: str | None = None
    native_abis: tuple[str, ...] | None = None
    platforms: tuple[str, ...] = ()
    details: dict = field(default_factory=dict)
    warnings: tuple[str, ...] = ()
    # Which inspection implementation produced this result, and its engine id.
    # Rust is optional; "python" is always available.
    inspection_backend: str = "python"
    inspection_engine: str = "chimera-python-inspector"

    def to_dict(self) -> dict:
        return asdict(self)


def _cstring(buf: bytes, off: int = 0) -> str:
    if not 0 <= off < len(buf):
        raise MetadataError("invalid string-table index")
    end = buf.find(b"\0", off)
    if end < 0 or end - off > 4096:
        raise MetadataError("unterminated/oversized metadata string")
    if end == off:
        raise MetadataError("empty metadata string")
    return buf[off:end].decode("utf-8", "backslashreplace")


def _graphics(dependencies: tuple[str, ...] | None) -> tuple[str, ...] | None:
    if dependencies is None:
        return None
    apis = set()
    for dependency in dependencies:
        # Match direct library/import names, not arbitrary binary strings.
        name = dependency.replace("\\", "/").lower().rsplit("/", 1)[-1]
        full = dependency.lower()
        if re.match(r"^d3d(8|9|10|11|12)(?:core)?\.dll$", name):
            apis.add("Direct3D " + re.match(r"^d3d(\d+)", name).group(1))
        if name == "dxgi.dll":
            apis.add("DXGI")
        if name == "d2d1.dll":
            apis.add("Direct2D")
        if re.match(r"^(?:lib)?vulkan(?:[-.]|$)", name) or "moltenvk" in name:
            apis.add("Vulkan")
        if (name == "opengl32.dll" or re.match(r"^lib(?:gl|glx|opengl)\.so(?:\.|$)", name)
                or "/opengl.framework/" in full):
            apis.add("OpenGL")
        if re.match(r"^(?:lib)?egl(?:\.|$)", name):
            apis.add("EGL")
        if re.match(r"^(?:lib)?gles(?:v[123])?(?:[_a-z0-9]*)\.", name):
            apis.add("OpenGL ES")
        if "/metal.framework/" in full or name == "metal":
            apis.add("Metal")
    return tuple(sorted(apis))


def _elf(f, size: int, meta) -> dict:
    p = "<" if meta.endian == "little" else ">"
    is64 = meta.bits == 64
    efmt = struct.Struct(p + ("16sHHIQQQIHHHHHH" if is64 else "16sHHIIIIIHHHHHH"))
    header = efmt.unpack(_need(f, 0, efmt.size, size))
    phoff, phentsize, phnum = header[5], header[9], header[10]
    if phnum > 4096:
        raise MetadataError("oversized ELF program-header table")
    pfmt = struct.Struct(p + ("IIQQQQQQ" if is64 else "IIIIIIII"))
    loads = []
    interp = None
    dynamic = None
    for i in range(phnum):
        fields = pfmt.unpack(_need(f, phoff + i * phentsize, pfmt.size, size))
        if is64:
            typ, _, off, va, _, filesz, memsz, _ = fields
        else:
            typ, off, va, _, filesz, memsz, _, _ = fields
        if typ not in (1, 2, 3):
            continue
        if off > size or filesz > size - off or filesz > memsz and typ == 1:
            raise MetadataError("ELF program segment exceeds file/memory")
        if typ == 1:
            loads.append((va, off, filesz))
        elif typ == 3:
            if interp is not None or not 2 <= filesz <= 4096:
                raise MetadataError("invalid/multiple PT_INTERP")
            raw = _need(f, off, filesz, size)
            if raw[-1:] != b"\0" or b"\0" in raw[:-1]:
                raise MetadataError("malformed PT_INTERP string")
            interp = _cstring(raw)
        else:
            if dynamic is not None:
                raise MetadataError("multiple PT_DYNAMIC segments")
            dynamic = (off, filesz)

    deps = ()
    if dynamic is not None:
        off, extent = dynamic
        fmt = struct.Struct(p + ("qQ" if is64 else "iI"))
        if extent < fmt.size or extent % fmt.size or extent > _MAX_TABLE:
            raise MetadataError("invalid/oversized PT_DYNAMIC segment")
        raw = _need(f, off, extent, size)
        needed = []
        strtab = strsz = None
        terminated = False
        for tag, value in fmt.iter_unpack(raw):
            if tag == 0:
                terminated = True
                break
            if tag == 1:  # DT_NEEDED
                if len(needed) >= 4096:
                    raise MetadataError("too many DT_NEEDED entries")
                needed.append(value)
            elif tag == 5:  # DT_STRTAB
                if strtab is not None and strtab != value:
                    raise MetadataError("inconsistent DT_STRTAB")
                strtab = value
            elif tag == 10:  # DT_STRSZ
                if strsz is not None and strsz != value:
                    raise MetadataError("inconsistent DT_STRSZ")
                strsz = value
        if not terminated:
            raise MetadataError("PT_DYNAMIC has no DT_NULL")
        if needed:
            if strtab is None or strsz is None or not 1 <= strsz <= _MAX_TABLE:
                raise MetadataError("missing/oversized dynamic string table")
            offsets = {off + strtab - va for va, off, extent in loads
                       if va <= strtab and strtab - va <= extent
                       and strsz <= extent - (strtab - va)}
            if len(offsets) != 1:
                raise MetadataError("dynamic string table is not uniquely file-backed")
            strings = _need(f, offsets.pop(), strsz, size)
            deps = tuple(dict.fromkeys(_cstring(strings, i) for i in needed))

    target_os = None
    if "GNU/Linux hint" in meta.abi:
        target_os = "linux"
    elif "FreeBSD hint" in meta.abi:
        target_os = "freebsd"
    # OSABI 0 does not identify an OS; infer only conventional interpreter hints.
    elif interp:
        loader = interp.rsplit("/", 1)[-1]
        if loader.startswith(("ld-linux", "ld-musl")):
            target_os = "linux"
        elif loader == "ld-elf.so.1":
            target_os = "freebsd"
    return {
        "target_os": target_os, "interpreter": interp,
        "dependencies": deps,
        "details": {
            "interpreter_status": "present" if interp else "absent",
            "dependency_source": "PT_DYNAMIC/DT_NEEDED" if dynamic else "no PT_DYNAMIC",
        },
    }


def _bounded_pe_imports(path: Path, size: int) -> tuple[tuple[str, ...], dict]:
    """Parse only normal and delay-import descriptors; no executable mapping."""
    with path.open("rb") as f:
        dos = _need(f, 0, 64, size)
        peoff, = struct.unpack_from("<I", dos, 0x3c)
        coff = _need(f, peoff, 24, size)
        if coff[:4] != b"PE\0\0":
            raise MetadataError("invalid PE signature")
        sections, optlen = struct.unpack_from("<H", coff, 6)[0], struct.unpack_from("<H", coff, 20)[0]
        if not 1 <= sections <= 96 or not 96 <= optlen <= 4096:
            raise MetadataError("invalid PE section count or optional header")
        opt = _need(f, peoff + 24, optlen, size)
        magic, = struct.unpack_from("<H", opt)
        if magic == 0x10b:
            image_base, = struct.unpack_from("<I", opt, 28)
            dirs_off, count_off = 96, 92
        elif magic == 0x20b and optlen >= 112:
            image_base, = struct.unpack_from("<Q", opt, 24)
            dirs_off, count_off = 112, 108
        else:
            raise MetadataError("unsupported PE optional header")
        count, = struct.unpack_from("<I", opt, count_off)
        if count > (optlen - dirs_off) // 8:
            raise MetadataError("PE data directory table outside optional header")
        headers_size, = struct.unpack_from("<I", opt, 60)
        if headers_size > size:
            raise MetadataError("PE headers exceed file")
        table_off = peoff + 24 + optlen
        table = _need(f, table_off, sections * 40, size)
        regions = []
        for i in range(sections):
            _, rva, raw_size, raw_off = struct.unpack_from("<IIII", table, i * 40 + 8)
            if raw_size and (raw_off > size or raw_size > size - raw_off or rva + raw_size > 1 << 32):
                raise MetadataError("PE section data outside file/RVA range")
            if raw_size:
                regions.append((rva, raw_off, raw_size))
        if headers_size:
            regions.append((0, 0, headers_size))

        def locate(rva, n):
            hits = [(off + rva - start, span - (rva - start)) for start, off, span in regions
                    if start <= rva and rva - start < span and n <= span - (rva - start)]
            if len(hits) != 1:
                raise MetadataError("PE import RVA is not uniquely file-backed")
            return hits[0]

        def cstring(rva):
            if not rva:
                raise MetadataError("PE import descriptor has no DLL name")
            off, span = locate(rva, 1)
            raw = _need(f, off, min(span, 4097), size)
            end = raw.find(b"\0")
            if not 1 <= end <= 4096:
                raise MetadataError("invalid PE DLL import name")
            return raw[:end].decode("ascii", "backslashreplace").lower()

        dependencies = []
        stats = {}
        for index, width, label in ((1, 20, "DIRECTORY_ENTRY_IMPORT"),
                                    (13, 32, "DIRECTORY_ENTRY_DELAY_IMPORT")):
            n = 0
            if index < count:
                rva, extent = struct.unpack_from("<II", opt, dirs_off + index * 8)
                if bool(rva) != bool(extent):
                    raise MetadataError("incomplete PE import directory")
                if rva:
                    if extent < width or extent > 16 * 1024 * 1024 or rva + extent > 1 << 32:
                        raise MetadataError("invalid PE import directory size")
                    terminated = False
                    for i in range(min(extent // width, 4097)):
                        off, _ = locate(rva + i * width, width)
                        fields = struct.unpack("<" + "I" * (width // 4),
                                               _need(f, off, width, size))
                        if not any(fields):
                            terminated = True
                            break
                        if i == 4096:
                            raise MetadataError("too many PE import descriptors")
                        if index == 1:
                            name_rva = fields[3]
                        else:
                            attrs, name_rva = fields[:2]
                            if attrs not in (0, 1):
                                raise MetadataError("unsupported delayed import attributes")
                            if attrs == 0:
                                if name_rva < image_base:
                                    raise MetadataError("invalid delayed import name VA")
                                name_rva -= image_base
                        dependencies.append(cstring(name_rva))
                        n += 1
                    if not terminated:
                        raise MetadataError("PE import directory lacks null terminator")
            stats[label] = n
        return tuple(dict.fromkeys(dependencies)), stats


def _pe(path: Path, size: int, meta) -> dict:
    target_os = None
    if meta.abi.startswith("Windows "):
        target_os = "windows"
    elif meta.abi.startswith("EFI "):
        target_os = "uefi"
    result = {"target_os": target_os,
              "details": {"dependency_source": "unavailable"}}
    warnings = []
    if size > _MAX_PE:
        warnings.append("PE import scan omitted: file exceeds 256 MiB limit")
        result["warnings"] = tuple(warnings)
        return result
    try:
        import pefile
    except ImportError:
        try:
            deps, counts = _bounded_pe_imports(path, size)
            result.update(dependencies=deps, details={
                "dependency_source": "bounded normal and delay-load PE import tables",
                "descriptor_counts": counts})
        except (OSError, ValueError, MetadataError, struct.error) as exc:
            result["warnings"] = (f"bounded PE import scan incomplete: {exc}",)
        return result
    pe = None
    try:
        pe = pefile.PE(str(path), fast_load=True)
        normal = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
        delayed = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]
        pe.parse_data_directories(directories=[normal, delayed])
        deps = []
        count_by_type = {}
        for ident, attr in ((normal, "DIRECTORY_ENTRY_IMPORT"),
                            (delayed, "DIRECTORY_ENTRY_DELAY_IMPORT")):
            items = getattr(pe, attr, None)
            dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
            if len(dirs) > ident and dirs[ident].VirtualAddress and not items:
                raise MetadataError(f"PE {attr} declared but not parsed")
            items = items or ()
            if len(items) > 4096:
                raise MetadataError("too many PE import descriptors")
            for entry in items:
                name = entry.dll
                if not isinstance(name, bytes) or not 1 <= len(name) <= 4096:
                    raise MetadataError("invalid PE DLL import name")
                deps.append(name.decode("ascii", "backslashreplace"))
            count_by_type[attr] = len(items)
        # DLL names are case-insensitive on Windows.
        deps = tuple(dict.fromkeys(name.lower() for name in deps))
        result.update(dependencies=deps, details={
            "dependency_source": "pefile normal and delay-load DLL imports",
            "pefile_version": pefile.__version__, "descriptor_counts": count_by_type})
    except (OSError, ValueError, pefile.PEFormatError, MetadataError, AttributeError,
            IndexError, struct.error) as exc:
        warnings.append(f"PE DLL import scan incomplete: {exc}")
    finally:
        if pe is not None:
            pe.close()
    result["warnings"] = tuple(warnings)
    return result


_PLATFORMS = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos",
    6: "mac-catalyst", 7: "ios-simulator", 8: "tvos-simulator",
    9: "watchos-simulator", 10: "driverkit", 11: "visionos",
    12: "visionos-simulator",
}
_LEGACY_PLATFORMS = {0x24: "macos", 0x25: "ios", 0x2f: "tvos", 0x30: "watchos"}
_DYLIB_LOADS = {0x0c, 0x80000018, 0x8000001f, 0x20, 0x80000023}


def _mach_slice(f, offset: int, extent: int, size: int) -> dict:
    magic = _need(f, offset, 4, size)
    p, bits = THIN[magic]
    n = 32 if bits == 64 else 28
    cpu, _, _, ncmds, sizeofcmds, _ = struct.unpack_from(
        p + "6I", _need(f, offset, n, size), 4)
    if n + sizeofcmds > extent:
        raise MetadataError("Mach-O load commands outside slice")
    data = _need(f, offset + n, sizeofcmds, size)
    pos = 0
    deps = []
    platforms = []
    interp = None
    min_os = None
    for _ in range(ncmds):
        cmd, length = struct.unpack_from(p + "II", data, pos)
        block = data[pos:pos+length]
        if cmd in _DYLIB_LOADS or cmd == 0x0e:
            minimum = 24 if cmd in _DYLIB_LOADS else 12
            if length < minimum:
                raise MetadataError("truncated Mach-O load command string fields")
            name_off = struct.unpack_from(p+"I", block, 8)[0]
            if name_off < minimum:
                raise MetadataError("invalid Mach-O load command string offset")
            name = _cstring(block, name_off)
            if cmd == 0x0e:
                if interp is not None:
                    raise MetadataError("multiple LC_LOAD_DYLINKER commands")
                interp = name
            else:
                deps.append(name)
        elif cmd == 0x32:  # LC_BUILD_VERSION
            if length < 24:
                raise MetadataError("truncated LC_BUILD_VERSION")
            platform_id, minver, _, nt = struct.unpack_from(p + "4I", block, 8)
            if 24 + nt * 8 > length:
                raise MetadataError("LC_BUILD_VERSION tools exceed command")
            platforms.append(_PLATFORMS.get(platform_id, f"unknown-{platform_id}"))
            min_os = f"{minver>>16}.{(minver>>8)&255}.{minver&255}"
        elif cmd in _LEGACY_PLATFORMS:
            if length < 16:
                raise MetadataError("truncated LC_VERSION_MIN command")
            platforms.append(_LEGACY_PLATFORMS[cmd])
            minver = struct.unpack_from(p+"I", block, 8)[0]
            min_os = f"{minver>>16}.{(minver>>8)&255}.{minver&255}"
        pos += length
    return {
        "arch": MACH_CPUS.get(cpu, (f"unknown-mach-{cpu}", None))[0],
        "platforms": tuple(dict.fromkeys(platforms)),
        "minimum_os": min_os, "interpreter": interp,
        "dependencies": tuple(dict.fromkeys(deps)),
    }


def _mach(f, size: int) -> dict:
    magic = _need(f, 0, 4, size)
    slices = []
    if magic in THIN:
        slices.append(_mach_slice(f, 0, size, size))
    else:
        p, bits = FAT[magic]
        count = struct.unpack(p + "I", _need(f, 4, 4, size))[0]
        entry = struct.Struct(p + ("IIQQII" if bits == 64 else "IIIII"))
        for i in range(count):
            _, _, off, extent, *_ = entry.unpack(_need(f, 8 + i*entry.size, entry.size, size))
            slices.append(_mach_slice(f, off, extent, size))
    platforms = tuple(dict.fromkeys(v for s in slices for v in s["platforms"]))
    interp = {s["interpreter"] for s in slices}
    target_os = platforms[0] if (len(platforms) == 1 and
                                 all(s["platforms"] for s in slices)
                                 and not platforms[0].startswith("unknown-")) else None
    return {"platforms": platforms, "target_os": target_os,
            "interpreter": next(iter(interp)) if len(interp) == 1 else None,
            "dependencies": tuple(dict.fromkeys(d for s in slices for d in s["dependencies"])),
            "details": {"dependency_source": "Mach-O LC_LOAD_DYLIB family (union; see slices)",
                        "slices": slices}}


def _apk_manifest(path: Path, aapt2: str | Path | None) -> tuple[dict, dict, list[str]]:
    """Decode only APK package hints from an Android manifest or explicit aapt2."""
    details = {"package_source": "unknown"}
    result: dict = {}
    warnings: list[str] = []
    if aapt2 is None:
        try:
            from .android_manifest import read_manifest
            manifest = read_manifest(path)
            details["manifest"] = manifest
            details["package_source"] = manifest["source"]
            result["package_name"] = manifest["package"]
        except (OSError, ValueError) as exc:
            warnings.append(f"APK manifest/package not decoded: {exc}")
    else:
        try:
            tool = Path(aapt2).resolve(strict=True)
            proc = subprocess.run([str(tool), "dump", "badging", str(path.resolve())],
                                  capture_output=True, text=True, errors="replace",
                                  timeout=20, check=False)
            if proc.returncode:
                raise MetadataError(f"aapt2 exited {proc.returncode}")
            # Parse only the tool's package hints, never treat aapt2 as a signer.
            for line in proc.stdout.splitlines():
                match = re.match(r"package: name='([A-Za-z0-9_.]+)'", line)
                if match:
                    result["package_name"] = match.group(1)
                    details["package_source"] = "aapt2 dump badging (unverified manifest)"
                sdk = re.fullmatch(r"(sdkVersion|targetSdkVersion):'([0-9]+)'", line)
                if sdk:
                    details[sdk.group(1)] = int(sdk.group(2))
            if "package_name" not in result:
                warnings.append("aapt2 did not return a package name")
        except (OSError, ValueError, subprocess.TimeoutExpired, MetadataError) as exc:
            warnings.append(f"APK manifest inspection incomplete: {exc}")
    return result, details, warnings


def _apk(path: Path, aapt2: str | Path | None) -> dict:
    with zipfile.ZipFile(path) as z:
        names = z.namelist()  # Already bounded/validated by classify_binary.
        libs = tuple(sorted(name for name in names if len(name.split("/")) == 3
                            and name.startswith("lib/") and name.endswith(".so")))
        native_abis = tuple(sorted({name.split("/")[1] for name in libs}))
        dex = tuple(sorted(name for name in names if re.fullmatch(r"classes(?:\d+)?\.dex", name)))
    details = {"native_libraries_from_filenames": libs, "dex_filenames": dex,
               "known_native_abis": tuple(a for a in native_abis if a in APK_ARCHES),
               "package_source": "unknown"}
    result = {"target_os": "android", "native_abis": native_abis, "details": details}
    warnings = []
    if not native_abis:
        warnings.append("No conventional lib/<ABI>/*.so entries; this does not prove universal ABI compatibility")
    if any(a not in APK_ARCHES for a in native_abis):
        warnings.append("APK has unrecognized native ABI directory names")
    manifest_result, manifest_details, manifest_warnings = _apk_manifest(path, aapt2)
    details.update(manifest_details)
    result.update(manifest_result)
    warnings.extend(manifest_warnings)
    result["warnings"] = tuple(warnings)
    return result


_DEPENDENCY_NOTE = "Direct dependency/graphics fingerprint only; dynamic and transitive use can be absent"
_RUST_APK_MANIFEST_WARNING = (
    "APK manifest/package not decoded: the Rust core does not decode Android binary XML"
)


def _supplement_rust_apk(spec: TargetSpec, path: Path, aapt2: str | Path | None) -> TargetSpec:
    """Add the optional Python manifest/package hint to a Rust APK inspection.

    The Rust core validates ZIP structure and ABI filenames; Android binary XML
    decoding stays in the Python helper (or explicit aapt2) so APK package
    hints keep working when Rust is the selected inspection backend.
    """
    manifest_result, manifest_details, manifest_warnings = _apk_manifest(path, aapt2)
    details = dict(spec.details)
    details.update(manifest_details)
    warnings = [
        warning for warning in spec.warnings
        if warning not in (_RUST_APK_MANIFEST_WARNING, _DEPENDENCY_NOTE)
    ]
    warnings.extend(manifest_warnings)
    warnings.append(_DEPENDENCY_NOTE)
    return replace(
        spec,
        package_name=manifest_result.get("package_name", spec.package_name),
        details=details,
        warnings=tuple(warnings),
    )


def inspect_artifact(
    path: str | Path, *, aapt2: str | Path | None = None, backend: str | None = None
) -> TargetSpec:
    """Classify and inspect without launching the guest, resolving its imports,
    decompressing native APK libraries, or mapping executable pages.

    Unsupported supplemental metadata becomes an explicit warning and unknown
    value. Malformed base metadata still raises MetadataError.

    ``backend`` (or ``CHIMERA_INSPECT_BACKEND``) selects ``auto``, ``python``
    or ``rust``.  Rust is optional; ``auto`` uses it only when the compiled
    extension is installed.  The result records ``inspection_backend`` and
    ``inspection_engine``.  A Rust rejection raises MetadataError and is never
    retried on the Python parser.
    """
    path = Path(path)
    from .rust_core import ENGINE_NAME as RUST_ENGINE_NAME, inspect_path, resolve_backend
    selected = resolve_backend(backend)
    if selected == "rust":
        spec = inspect_path(path)
        if spec.format == "APK":
            spec = _supplement_rust_apk(spec, path, aapt2)
        return replace(spec, inspection_backend="rust", inspection_engine=RUST_ENGINE_NAME)
    meta = classify_binary(path)
    extra = {}
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) |
                     getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise MetadataError("input not a regular file")
            if meta.format == "ELF":
                extra = _elf(f, st.st_size, meta)
            elif meta.format == "PE":
                extra = _pe(path, st.st_size, meta)
            elif meta.format == "Mach-O":
                extra = _mach(f, st.st_size)
            elif meta.format == "APK":
                extra = _apk(path, aapt2)
    except (OSError, MetadataError, ValueError, struct.error, KeyError, zipfile.BadZipFile) as exc:
        extra = {"warnings": (f"supplemental inspection incomplete: {exc}",)}
    extra["graphics_apis"] = _graphics(extra.get("dependencies"))
    extra["warnings"] = (*extra.get("warnings", ()), _DEPENDENCY_NOTE)
    return TargetSpec(
        **asdict(meta), **extra,
        inspection_backend="python", inspection_engine="chimera-python-inspector",
    )
