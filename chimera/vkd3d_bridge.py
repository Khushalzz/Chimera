"""VKD3D-Proton D3D12 to Vulkan bridge: explicit opt-in plan and fresh-prefix staging.

Unlike the pinned official DXVK tar.gz bridge, VKD3D-Proton DLLs come from a
user-located directory (Proton installation or extracted release). Provenance
is therefore False unless the caller pins SHA-256 digests via environment.
Vulkan 1.3 is assumed required by VKD3D-Proton 2.x (documented assumption).
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct

from .artifact_inspection import inspect_artifact
from .gpu_capabilities import automatic_preflight

DLLS = ("d3d12.dll", "d3d12core.dll")
VKD3D_MIN_VULKAN = (1, 3)
ARCH_PARAMS = {
    "x86_64": (0x8664, 0x20B, ("x86_64-windows", "x64", "")),
    "x86": (0x14C, 0x10B, ("i386-windows", "x32", "")),
}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _pe_matches(path: Path, guest_arch: str) -> bool:
    """Bounded PE header check: machine, optional-header magic, DLL flag."""
    want_machine, want_magic, _ = ARCH_PARAMS[guest_arch]
    try:
        if not path.is_file() or path.is_symlink():
            return False
        with path.open("rb") as f:
            head = f.read(64)
            if len(head) != 64 or head[:2] != b"MZ":
                return False
            off = struct.unpack_from("<I", head, 0x3C)[0]
            if not 64 <= off <= 16 * 1024 * 1024:
                return False
            f.seek(off)
            hdr = f.read(26)
        if len(hdr) != 26 or hdr[:4] != b"PE\0\0":
            return False
        machine, = struct.unpack_from("<H", hdr, 4)
        characteristics, magic = struct.unpack_from("<HH", hdr, 22)
        return (machine == want_machine and magic == want_magic
                and bool(characteristics & 0x2000))
    except OSError:
        return False


def _find_dll_dir(root: Path, guest_arch: str) -> Path | None:
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        return None
    _, _, subdirs = ARCH_PARAMS[guest_arch]
    resolved_root = root.resolve(strict=True)
    for sub in subdirs:
        folder = (resolved_root / sub).resolve(strict=False) if sub else resolved_root
        try:
            if not folder.is_relative_to(resolved_root) or not folder.is_dir():
                continue
        except OSError:
            continue
        if all(_pe_matches(folder / dll, guest_arch) for dll in DLLS):
            return folder
    return None


def _compatible_device(gpu: dict) -> bool:
    preflight = gpu["preflight"]
    selection = preflight["selection"]
    if selection == "undetermined":
        return False
    devices = gpu["vulkan_probe"]["devices"]
    if selection == "lavapipe-software-preflight":
        chosen = [d for d in devices if d.get("lavapipe")]
    elif selection == "native-vulkan-hardware":
        chosen = [d for d in devices if d.get("classification") == "hardware"]
    elif selection == "native-vulkan-virtual":
        chosen = [d for d in devices if d.get("classification") == "virtual"]
    else:
        chosen = devices

    def ok(device):
        version = device.get("api_version") or ""
        try:
            return tuple(map(int, version.split(".")[:2])) >= VKD3D_MIN_VULKAN
        except ValueError:
            return False

    return any(ok(d) for d in chosen)


def plan_vkd3d(src: Path, args, artifact=None, *, guest_arch: str | None = None) -> dict | None:
    """Plan VKD3D-Proton staging for direct D3D12 imports, or return None.

    Raises ValueError when VKD3D-Proton was explicitly requested but artifacts,
    architecture match, provenance or Vulkan 1.3 preflight fail; callers that
    offer diagnostic-only fallback must catch ValueError and record the reason.
    """
    if artifact is None:
        artifact = inspect_artifact(src)
    apis = set(artifact.graphics_apis or ())
    if "Direct3D 12" not in apis:
        return None
    arch = guest_arch or (artifact.architectures[0] if getattr(artifact, "architectures", None) else None)
    if arch not in ARCH_PARAMS:
        return None
    configured = os.environ.get("CHIMERA_VKD3D_PATH")
    if not configured:
        # Explicit opt-in directory required; filename discovery alone never admits.
        return None
    folder = _find_dll_dir(Path(configured), arch)
    if folder is None:
        raise ValueError(f"VKD3D-Proton path lacks matching {arch} {ARCH_PARAMS[arch][2][0]} d3d12/d3d12core DLLs")
    digests = {dll: _sha256(folder / dll) for dll in DLLS}
    pin12 = os.environ.get("CHIMERA_VKD3D_SHA256_D3D12")
    pincore = os.environ.get("CHIMERA_VKD3D_SHA256_D3D12CORE")
    provenance = bool(pin12 and pincore and pin12 == digests["d3d12.dll"] and pincore == digests["d3d12core.dll"])
    gpu = automatic_preflight()
    if not _compatible_device(gpu):
        raise ValueError("VKD3D-Proton Vulkan 1.3 device preflight unmet; D3D12 compatibility not claimed on unverified GPUs")
    from .d3d_bridge import local_display
    return {
        "bridge": "vkd3d",
        "api": "Direct3D 12",
        "guest_arch": arch,
        "dll_arch": "x64" if arch == "x86_64" else "x32",
        "dll_dir": str(folder),
        "dll_sha256": digests,
        "provenance_verified": provenance,
        "status": "Experimental",
        "vulkan_version_assumption": "VKD3D-Proton 2.x requires Vulkan 1.3+; enumeration is not a feature/extension proof",
        "dll_override": "d3d12,d3d12core=n",
        "placement": "fresh Wine prefix drive_c/windows/system32 only",
        "vulkan": gpu,
        "child_env_overrides": gpu["preflight"]["child_env_overrides"],
        "display_environment": local_display(),
        "fallback_after_launch": False,
        "runtime_verified": False,
    }


def stage_vkd3d(prefix: Path, bridge: dict, env: dict) -> Path:
    """Re-verify pinned/planned VKD3D-Proton DLLs and stage into fresh system32."""
    if bridge.get("bridge") != "vkd3d":
        raise ValueError("not a VKD3D bridge plan")
    arch = bridge.get("guest_arch")
    if arch not in ARCH_PARAMS:
        raise ValueError("invalid VKD3D guest architecture")
    folder = Path(bridge["dll_dir"])
    for dll in DLLS:
        src = folder / dll
        if _sha256(src) != bridge["dll_sha256"].get(dll) or not _pe_matches(src, arch):
            raise ValueError("VKD3D-Proton DLL digest or architecture changed after planning")
    system32 = (prefix / "drive_c" / "windows" / "system32").resolve(strict=True)
    if not system32.is_relative_to(prefix.resolve(strict=True)):
        raise ValueError("Wine system32 escapes fresh prefix")
    for dll in DLLS:
        dest = system32 / dll
        dest.unlink(missing_ok=True)
        with (folder / dll).open("rb") as src, dest.open("xb") as out:
            out.write(src.read())
    logs = prefix / "chimera-vkd3d-logs"
    logs.mkdir(exist_ok=True)
    env.update(WINEDLLOVERRIDES="mscoree,mshtml=;d3d12,d3d12core=n", VKD3D_DEBUG="info")
    return logs
