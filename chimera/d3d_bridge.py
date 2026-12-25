"""Pinned DXVK D3D11 bridge: preflight only, no application retry."""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import tarfile

from .artifact_inspection import inspect_artifact
from .gpu_capabilities import automatic_preflight

VERSION = "2.6.2"
ARCHIVE_SHA256 = "17761876556afd55736cb895d184f5a1c55d43350f1b1e3b129f8d28706d7992"
ARCHIVE_URL = "https://github.com/doitsujin/dxvk/releases/download/v2.6.2/dxvk-2.6.2.tar.gz"
TEXCONV_SHA256 = "0b45ededa2cd2ef99e90bdbbc4c201ed96e1cf6497ce188c8a6aedca91f7fa3c"
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_DLL = 16 * 1024 * 1024
DLLS = ("d3d11.dll", "dxgi.dll")


def _read_regular(path: Path, limit: int) -> bytes:
    with path.open("rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("runtime artifact is not a bounded regular file")
        data = f.read(limit + 1)
        if len(data) != st.st_size:
            raise ValueError("runtime artifact size changed while reading")
    return data


PE_ARCH_PARAMS = {"x64": (0x8664, 0x20B, "PE32+"), "x32": (0x14C, 0x10B, "PE32")}


def _pe_dll(data: bytes, dll_arch: str = "x64") -> None:
    if dll_arch not in PE_ARCH_PARAMS:
        raise ValueError("unsupported DXVK DLL architecture")
    want_machine, want_magic, label = PE_ARCH_PARAMS[dll_arch]
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("DXVK member is not PE")
    off = struct.unpack_from("<I", data, 0x3c)[0]
    if not 64 <= off <= len(data) - 26 or data[off:off + 4] != b"PE\0\0":
        raise ValueError("DXVK member has invalid PE header")
    machine, = struct.unpack_from("<H", data, off + 4)
    characteristics, magic = struct.unpack_from("<HH", data, off + 22)
    if machine != want_machine or magic != want_magic or not characteristics & 0x2000:
        raise ValueError(f"DXVK member is not a matching {label} DLL for {dll_arch}")


def _pe64_dll(data: bytes) -> None:
    _pe_dll(data, "x64")


def verified_dlls(archive: Path, *, dll_arch: str = "x64") -> dict[str, bytes]:
    if dll_arch not in PE_ARCH_PARAMS:
        raise ValueError("DXVK dll_arch must be 'x64' or 'x32'")
    data = _read_regular(archive, MAX_ARCHIVE)
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("DXVK package digest mismatch; use the pinned official release")
    result = {}
    names = {f"dxvk-{VERSION}/{dll_arch}/{dll}": dll for dll in DLLS}
    # Read only the two exact vetted members, never extract archive paths or links.
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for member in tf:
            if member.name not in names:
                continue
            dll = names[member.name]
            if dll in result or not member.isfile() or not 0 < member.size <= MAX_DLL:
                raise ValueError("invalid/duplicate DXVK DLL archive member")
            stream = tf.extractfile(member)
            if stream is None:
                raise ValueError("cannot read DXVK DLL member")
            raw = stream.read(MAX_DLL + 1)
            if len(raw) != member.size:
                raise ValueError("DXVK DLL member size mismatch")
            _pe_dll(raw, dll_arch)
            result[dll] = raw
    if set(result) != set(DLLS):
        raise ValueError(f"official DXVK archive is missing required {dll_arch} DLLs")
    return result


def _texconv_profile(src: Path, args) -> bool:
    # This exact official app loads D3D11 dynamically. The documented BC6H/BC7
    # conversion profile uses DirectCompute unless -nogpu was requested.
    lowered = [a.lower() for a in args]
    if "-nogpu" in lowered or "--nogpu" in lowered:
        return False
    formats = {
        lowered[i + 1] for i, a in enumerate(lowered[:-1])
        if a in ("-f", "--format")
    }
    if not any(x.startswith(("bc6h_", "bc7_")) for x in formats):
        return False
    if src.stat().st_size != 969536:
        return False
    return hashlib.sha256(_read_regular(src, 2 * 1024 * 1024)).hexdigest() == TEXCONV_SHA256


def local_display() -> dict:
    """Wine's x11 Vulkan bridge needs a real local display socket; never guess one."""
    import re
    display = os.environ.get("DISPLAY", "")
    match = re.fullmatch(r":(\d{1,4})(?:\.\d{1,4})?", display)
    if not match:
        return {}
    socket = Path("/tmp/.X11-unix") / ("X" + match.group(1))
    try:
        if stat.S_ISSOCK(socket.stat().st_mode):
            return {"DISPLAY": display}
    except OSError:
        pass
    return {}


def plan_d3d(src: Path, args, artifact=None, *, guest_arch: str | None = None) -> dict | None:
    if artifact is None:
        artifact = inspect_artifact(src)
    direct = set(artifact.graphics_apis or ())
    d3d = sorted(a for a in direct if a.startswith("Direct3D "))
    profile = _texconv_profile(src, args)
    if not d3d and not profile:
        return None
    # DXVK bridges Direct3D 11 only. Non-D3D11 imports (D3D8/9/10/12, or mixed
    # D3D11+D3D12 where DXVK cannot serve all graphics imports) are left to the
    # caller's VKD3D or diagnostic-only policy instead of raising an error.
    if any(a != "Direct3D 11" for a in d3d):
        return None
    arch = guest_arch or (artifact.architectures[0] if getattr(artifact, "architectures", None) else "x86_64")
    dll_arch = {"x86_64": "x64", "x86": "x32"}.get(arch)
    if dll_arch is None:
        return None
    evidence = "direct PE D3D11 import" if d3d else "exact official DirectXTex dec2026 BC6H/BC7 DirectCompute profile (dynamic D3D11 load)"
    requested = os.environ.get("CHIMERA_DXVK_ARCHIVE")
    if not requested:
        requested = str(Path.home() / ".chimera/runtimes/wine-dxvk-9.0-2.6.2" / f"dxvk-{VERSION}.tar.gz")
    archive = Path(requested)
    if not archive.is_absolute():
        raise ValueError("CHIMERA_DXVK_ARCHIVE must be absolute")
    if not archive.is_file():
        raise ValueError("pinned official DXVK archive missing; provision it before running Direct3D 11")
    archive = archive.resolve(strict=True)
    dlls = verified_dlls(archive, dll_arch=dll_arch)
    display = local_display()
    if not display:
        raise ValueError("DXVK through Wine requires a verified local X11/WSLg socket; no guest launched")
    gpu = automatic_preflight()
    preflight = gpu["preflight"]
    if preflight["selection"] == "undetermined":
        raise ValueError("DXVK Vulkan preflight rejected: " + preflight["reason"])
    # DXVK v2.x requires Vulkan 1.3; enumeration is not a feature/extension proof.
    devices = gpu["vulkan_probe"]["devices"]
    def compatible(device):
        version = device.get("api_version") or ""
        try:
            return tuple(map(int, version.split(".")[:2])) >= (1, 3)
        except ValueError:
            return False
    chosen = devices
    if preflight["selection"] == "lavapipe-software-preflight":
        chosen = [d for d in devices if d.get("lavapipe")]
    elif preflight["selection"] == "native-vulkan-hardware":
        chosen = [d for d in devices if d.get("classification") == "hardware"]
    elif preflight["selection"] == "native-vulkan-virtual":
        chosen = [d for d in devices if d.get("classification") == "virtual"]
    if not any(compatible(d) for d in chosen):
        raise ValueError("selected Vulkan device does not report Vulkan 1.3 or higher")
    return {
        "bridge": "dxvk", "version": VERSION, "api": "Direct3D 11",
        "dll_arch": dll_arch, "guest_arch": arch,
        "evidence": evidence, "archive": str(archive), "archive_sha256": ARCHIVE_SHA256,
        "official_release": ARCHIVE_URL, "license": "zlib/libpng",
        "dll_sha256": {k: hashlib.sha256(v).hexdigest() for k, v in dlls.items()},
        "placement": f"fresh Wine prefix drive_c/windows/system32 only ({dll_arch} native DLLs)",
        "dll_arch_limitations": (["32-bit DXVK x32 DLLs placed in system32; Wine's SysWOW64 redirection and builtin override behavior are unverified until runtime DXVK log inspection"]
                                 if dll_arch == "x32" else []),
        "dll_override": "d3d11,dxgi=n", "fallback_after_launch": False,
        "vulkan": gpu, "child_env_overrides": preflight["child_env_overrides"],
        "display_environment": display,
        "wsi_scope": "local X11 socket present; WineVulkan instance extension/feature compatibility not established by host enumeration",
        "runtime_verified": False,
    }


def stage_d3d(prefix: Path, bridge: dict, env: dict) -> Path:
    """Recheck the package after planning, replace only DLL entries in this prefix."""
    dll_arch = bridge.get("dll_arch", "x64")
    dlls = verified_dlls(Path(bridge["archive"]), dll_arch=dll_arch)
    if {k: hashlib.sha256(v).hexdigest() for k, v in dlls.items()} != bridge["dll_sha256"]:
        raise ValueError("DXVK DLL digest changed after planning")
    system32 = (prefix / "drive_c/windows/system32").resolve(strict=True)
    if not system32.is_relative_to(prefix.resolve(strict=True)):
        raise ValueError("Wine system32 escapes fresh prefix")
    for dll, data in dlls.items():
        # Wine may create a symlink to its builtin DLL; never open it for writing.
        dest = system32 / dll
        dest.unlink(missing_ok=True)
        with dest.open("xb") as f:
            f.write(data)
    logs = prefix / "chimera-dxvk-logs"
    logs.mkdir()
    config = prefix / "chimera-dxvk.conf"
    config.write_text("", encoding="utf-8")
    env.update(WINEDLLOVERRIDES="mscoree,mshtml=;d3d11,dxgi=n",
               DXVK_LOG_PATH=str(logs), DXVK_LOG_LEVEL="info", DXVK_CONFIG_FILE=str(config))
    return logs


def bridge_log(logs: Path) -> str:
    """Bounded actual runtime log excerpts, distinct from explain-time evidence."""
    parts = []
    for p in sorted(logs.glob("*.log"))[:4]:
        if p.is_symlink() or not p.is_file():
            continue
        with p.open("rb") as f:
            head = f.read(4096)
        parts.append(f"chimera: DXVK runtime log {p.name}:\n" + head.decode("utf-8", "replace"))
    return "\n".join(parts) if parts else "chimera: DXVK runtime log absent; bridge use unverified"
