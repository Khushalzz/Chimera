"""Application-class support and graphics capability routing (Phase 2 spec §7).

This module classifies applications and describes their runtime/graphics requirements;
it does **not** add new execution backends or claim compatibility. Graphics routing
distinguishes headless compute, software rendering, hardware acceleration and
interactive graphical execution. Successful graphics initialization is never treated
as proof that a game or GUI application works.
"""
from __future__ import annotations

from pathlib import Path
import platform

from .gpu_capabilities import preflight as gpu_preflight

APP_CLASSES = (
    "CLI", "Desktop GUI", "Game", "Android app", "iOS app",
    "VM-hosted application", "Unknown",
)
DISK_SUFFIXES = frozenset({".iso", ".img", ".qcow2", ".vmdk", ".vdi", ".raw", ".qcow"})
GRAPHICS_API_HINTS = {
    "DirectX 12": ("d3d12", "dxgi.dll", "dxgi"),
    "DirectX 9/10/11": ("d3d9", "d3d10", "d3d11", "d3dx"),
    "Vulkan": ("vulkan", "libvulkan", "vkcreateinstance"),
    "OpenGL": ("libgl.so", "libegl", "libgles", "opengl", "glx", "libosmesa"),
    "Metal": ("metal", "metalkit", "quartzcore"),
}
GUI_HINTS = ("libx11", "libwayland", "x11", "wayland", "libgtk", "gtk",
             "libqt", "qt5", "qt6", "appkit", "windows gui hint", "uikit",
             "libsdl", "sdl2", "sdl3")
GAME_HINTS = ("libsdl2", "sdl2", "sdl3", "unityplayer", "unrealengine",
              "libglfw", "liballegro", "steam_api", "raylib")
LIMITATION = "Graphics initialization or display detection is not proof that an entire game or GUI application works"


def _norm_isa(value) -> str:
    key = str(value or "").lower()
    return {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64"}.get(key, key)


def _host_fields(host) -> tuple[str, str]:
    return (getattr(host, "os", None) or platform.system(),
            _norm_isa(getattr(host, "isa", None) or platform.machine()))


def _detect_apis(hints: list[str]) -> list[str]:
    text = " ".join(hints).lower()
    return sorted(api for api, needles in GRAPHICS_API_HINTS.items()
                  if any(needle in text for needle in needles))


def _starts_with_mz(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"MZ"
    except OSError:
        return False


def _gpu_facts() -> dict:
    """Offline, non-executing GPU/bridge inventory; never probes devices."""
    return gpu_preflight(probe=False, allow_lavapipe=True)


def _bridge_names(facts: dict) -> set[str]:
    bridges = facts.get("bridges") or []
    names: set[str] = set()
    for row in bridges:
        if isinstance(row, dict):
            name = str(row.get("name") or row.get("id") or "").lower()
            if name:
                names.add(name)
            present = row.get("present") or row.get("detected")
            if name and present and row.get("root"):
                names.add(name)
    return names


def _icd_names(facts: dict) -> list[str]:
    return [str(icd.get("name") or "").lower() for icd in (facts.get("vulkan_icds") or [])
            if isinstance(icd, dict)]


def graphics_route(profile: dict, host=None, *, allow_software=False, facts=None) -> dict:
    """Describe deterministic graphics backend candidates; never claims app compatibility."""
    host_os, host_arch = _host_fields(host)
    facts = facts if facts is not None else _gpu_facts()
    icds = _icd_names(facts)
    bridges = _bridge_names(facts)
    has_icd = bool(icds)
    has_lavapipe = any("lavapipe" in name or "llvmpipe" in name for name in icds)
    candidates = []
    for api in profile.get("graphics_apis") or ():
        if api == "DirectX 12":
            candidates.append({
                "api": api,
                "backend": "vkd3d-proton",
                "host_os": "Linux",
                "available": host_os == "Linux" and ("vkd3d" in bridges),
                "rendering_mode": "hardware-or-software-via-vulkan",
                "reason": ("VKD3D-Proton bridge detected" if "vkd3d" in bridges else
                           "VKD3D-Proton not detected; DirectX 12 requires Wine + VKD3D-Proton + Vulkan"),
            })
        elif api == "DirectX 9/10/11":
            candidates.append({
                "api": api,
                "backend": "dxvk",
                "host_os": "Linux",
                "available": host_os == "Linux" and ("dxvk" in bridges),
                "rendering_mode": "hardware-or-software-via-vulkan",
                "reason": ("DXVK bridge detected" if "dxvk" in bridges else
                           "DXVK not detected; DirectX 9/10/11 requires Wine + DXVK + Vulkan"),
            })
        elif api == "Vulkan":
            if has_icd:
                candidates.append({
                    "api": api, "backend": "vulkan-native", "host_os": host_os,
                    "available": True, "rendering_mode": "hardware-or-software-icd",
                    "reason": "Vulkan ICD manifest discovered (device capability not probed)",
                })
            elif allow_software and has_lavapipe:
                candidates.append({
                    "api": api, "backend": "lavapipe", "host_os": host_os,
                    "available": True, "rendering_mode": "software",
                    "reason": "Lavapipe software ICD available",
                })
            else:
                candidates.append({
                    "api": api, "backend": "vulkan-icd", "host_os": host_os,
                    "available": False, "rendering_mode": "unavailable",
                    "reason": "no trusted Vulkan ICD discovered; Chimera never downloads drivers",
                })
        elif api == "OpenGL":
            candidates.append({
                "api": api,
                "backend": "mesa-or-vulkan-zink",
                "host_os": host_os,
                "available": has_icd or host_os in ("Linux", "Windows", "Darwin"),
                "rendering_mode": "software-or-hardware-undetermined",
                "reason": ("Mesa/Vulkan ICD present; renderer selection requires device enumeration"
                           if has_icd else "host display stack required; no graphics initialization verified"),
            })
        elif api == "Metal":
            candidates.append({
                "api": api, "backend": "apple-metal", "host_os": "Darwin",
                "available": host_os == "Darwin",
                "rendering_mode": "hardware-accelerated" if host_os == "Darwin" else "unavailable",
                "reason": ("Metal is available through supported Apple runtimes on macOS"
                           if host_os == "Darwin" else "Metal has no Linux/Windows external runtime in Chimera"),
            })
    if not candidates:
        rendering_mode = "headless"
    elif all(c["rendering_mode"] == "software" for c in candidates):
        rendering_mode = "software"
    elif any(c["available"] and "hardware" in c["rendering_mode"] for c in candidates):
        rendering_mode = "hardware-accelerated-candidate"
    elif any(c["available"] for c in candidates):
        rendering_mode = "interactive"
    else:
        rendering_mode = "unavailable"
    return {
        "host_os": host_os,
        "host_arch": host_arch,
        "graphics_apis": profile.get("graphics_apis") or [],
        "candidates": candidates,
        "rendering_mode": rendering_mode,
        "display_required": profile.get("display_requirement") == "display-required",
        "limitations": [
            LIMITATION,
            "offline inventory only: no Vulkan/OpenGL device enumeration was executed",
        ],
    }


def _runtime_requirements(app_class: str, fmt: str, target_os: str | None, host_os: str) -> list[dict]:
    reqs = []
    if app_class == "iOS app":
        reqs.append({
            "backend": "ios-simulator" if host_os == "Darwin" else "unsupported-ios-on-" + host_os.lower(),
            "requirement": "macOS + Xcode + simulator-platform (7) app + existing simulator device",
            "available_on_host": host_os == "Darwin",
        })
        reqs.append({
            "backend": "ios-device",
            "requirement": "macOS + Xcode 15+ devicectl + paired/connected device + provisioning profile",
            "available_on_host": host_os == "Darwin",
        })
    elif app_class == "Android app":
        for backend, need in (("adb+emulator", "Android SDK emulator + AVD"),
                              ("waydroid", "Linux kernel + Waydroid container"),
                              ("adb", "paired Android device with USB debugging")):
            reqs.append({"backend": backend, "requirement": need,
                         "available_on_host": host_os == "Linux" or backend != "waydroid"})
    elif app_class == "VM-hosted application":
        reqs.append({
            "backend": "qemu-system",
            "requirement": "user-supplied guest OS image + qemu-system-* or KVM/WHPX/HVF",
            "available_on_host": None,
        })
    elif fmt == "WASM":
        reqs.append({"backend": "wasmtime", "requirement": "wasmtime CLI with WASI preview1 support",
                     "available_on_host": None})
    elif fmt in ("COM", "DOS_MZ"):
        reqs.append({"backend": "dosbox", "requirement": "dosbox or dosbox-x on PATH",
                     "available_on_host": None})
    elif fmt == "PE":
        if host_os == "Windows":
            reqs.append({"backend": "native", "requirement": "matching-ISA Windows host",
                         "available_on_host": True})
        else:
            reqs.append({"backend": "wine", "requirement": "wine/wine64 + optional DXVK/VKD3D-Proton",
                         "available_on_host": None})
    elif fmt == "ELF":
        if target_os not in (None, "linux"):
            reqs.append({"backend": "qemu-system",
                         "requirement": f"user-supplied {target_os} OS image; qemu-user is invalid for foreign OS ABI",
                         "available_on_host": None})
        else:
            reqs.append({"backend": "native", "requirement": "matching-ISA Linux host + glibc",
                         "available_on_host": None})
            reqs.append({"backend": "qemu", "requirement": "qemu-user + matching sysroot",
                         "available_on_host": None})
    elif fmt == "Mach-O":
        reqs.append({"backend": "mac-native", "requirement": "macOS host",
                     "available_on_host": host_os == "Darwin"})
        reqs.append({"backend": "darling", "requirement": "Linux host with Darling",
                     "available_on_host": host_os == "Linux"})
    if app_class in ("Desktop GUI", "Game"):
        display = ("X11/Wayland + Mesa/Vulkan" if host_os == "Linux" else
                   "Win32 display + WDDM/DXGI" if host_os == "Windows" else
                   "Quartz/Metal display")
        reqs.append({"backend": "display-stack", "requirement": display,
                     "available_on_host": None})
    return reqs


def classify_application(path, host=None, *, allow_software=False, gpu_facts=None) -> dict:
    """Classify an artifact and report its runtime and graphics requirements.

    Purely descriptive: never launches a guest, installs a runtime, or claims compatibility.
    """
    target = Path(path)
    host_os, host_arch = _host_fields(host)
    profile = {
        "input": str(target),
        "app_class": "Unknown",
        "format": None,
        "target_os": None,
        "architectures": [],
        "graphics_apis": [],
        "display_requirement": "unknown",
        "runtime_requirements": [],
        "graphics": None,
        "limitations": [LIMITATION,
                        "classification is a static hint; the deterministic router makes the final admission decision"],
        "warnings": [],
    }
    hints: list[str] = []
    fmt = None
    target_os = None
    arches: list[str] = []
    try:
        if target.is_dir() and target.suffix.lower() == ".app":
            from .ios_backend import inspect_ios_artifact
            summary = inspect_ios_artifact(target)
            profile["app_class"] = "iOS app"
            fmt = summary["format"] or "IOS_APP"
            target_os = "ios"
            arches = list(summary["arches"])
            hints.extend(summary["supported_platforms"])
            profile["display_requirement"] = (
                "display-required" if summary["ui_kit_hint"] else "headless")
        elif target.suffix.lower() == ".ipa":
            from .ios_backend import inspect_ios_artifact
            summary = inspect_ios_artifact(target)
            profile["app_class"] = "iOS app"
            fmt = "IPA"
            target_os = "ios"
            arches = list(summary["arches"])
            hints.extend(summary["supported_platforms"] + summary["dependencies"])
            profile["display_requirement"] = (
                "display-required" if summary["ui_kit_hint"] else "headless")
        elif target.suffix.lower() == ".wasm":
            from .wasm_backend import inspect_wasm
            summary = inspect_wasm(target)
            fmt = "WASM"
            target_os = "wasi"
            arches = ["wasm32"]
            profile["app_class"] = "CLI"
            profile["display_requirement"] = "headless"
        elif target.suffix.lower() in DISK_SUFFIXES:
            profile["app_class"] = "VM-hosted application"
            fmt = "DISK"
            profile["display_requirement"] = "display-required"
            profile["limitations"].append(
                "booting a guest OS image is distinct from running an application inside the guest")
        elif target.suffix.lower() == ".com" or _starts_with_mz(target):
            from .dos_backend import inspect_dos
            try:
                summary = inspect_dos(target)
            except ValueError:
                # A real Windows PE is not a DOS artifact; let the normal inspector handle it.
                summary = None
            if summary is not None:
                fmt = summary["format"]
                target_os = "dos"
                arches = ["x86"]
                profile["app_class"] = "CLI"
                profile["display_requirement"] = "headless"
            else:
                from .artifact_inspection import inspect_artifact
                spec = inspect_artifact(target)
                fmt, target_os, arches = spec.format, spec.target_os, list(spec.architectures)
                hints.extend([spec.abi or "", *(spec.dependencies or ()), target.name])
                profile["app_class"] = "Desktop GUI" if "gui" in (spec.abi or "").lower() else "CLI"
                profile["display_requirement"] = ("display-required" if profile["app_class"] == "Desktop GUI"
                                                  else "headless")
        else:
            from .artifact_inspection import inspect_artifact
            spec = inspect_artifact(target)
            fmt = spec.format
            target_os = spec.target_os
            arches = list(spec.architectures)
            hints.extend([spec.abi or "", *(spec.dependencies or ()),
                          *(spec.graphics_apis or ()), target.name])
            if fmt == "APK":
                profile["app_class"] = "Android app"
                profile["display_requirement"] = "display-required"
            elif fmt in ("COM", "DOS_MZ"):
                from .dos_backend import inspect_dos
                summary = inspect_dos(target)
                fmt = summary["format"]
                profile["app_class"] = "CLI"
                profile["display_requirement"] = "headless"
            else:
                apis = _detect_apis(hints)
                hint_text = " ".join(hints).lower()
                game = any(needle in hint_text for needle in GAME_HINTS)
                gui = any(needle in hint_text for needle in GUI_HINTS) or bool(apis)
                if game:
                    profile["app_class"] = "Game"
                    profile["display_requirement"] = "display-required"
                elif gui:
                    profile["app_class"] = "Desktop GUI"
                    profile["display_requirement"] = "display-required"
                else:
                    profile["app_class"] = "CLI"
                    profile["display_requirement"] = "headless"
        profile["graphics_apis"] = _detect_apis(hints)
        profile["format"] = fmt
        profile["target_os"] = target_os
        profile["architectures"] = arches
        profile["runtime_requirements"] = _runtime_requirements(
            profile["app_class"], fmt or "", target_os, host_os)
        profile["graphics"] = graphics_route(
            profile, host, allow_software=allow_software, facts=gpu_facts)
        return profile
    except (OSError, ValueError) as exc:
        profile["warnings"].append(f"inspection incomplete: {exc}")
        profile["limitations"].append("no backend or compatibility claim made for an uninspectable artifact")
        return profile


def main(argv=None) -> int:
    """Read-only CLI: classify an artifact. Never executes."""
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", type=Path)
    args = parser.parse_args(argv)
    print(json.dumps(classify_application(args.input), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
