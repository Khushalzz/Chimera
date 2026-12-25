"""Track 4 mesh: Windows ARM64 host capabilities, WSL2 execution chains and route registry.

Planning functions perform read-only metadata inspection and bounded WSL system
utility probes only; no guest is launched while planning. Execution functions
never retry or fall back after a child process has been launched.
"""
from __future__ import annotations

import math
import os
from pathlib import Path, PureWindowsPath
import platform
import re
from types import SimpleNamespace

from .metadata import classify_binary
from .runner import _child_status, elf_metadata
from .wsl_chain import find_distro_tool, plan_chain, resolve_path

_DISTRO_RE = re.compile(r"[\w.-]+")
_HYBRID_PE_MACHINES = {0xA641: ("arm64ec", "ARM64EC hybrid binary (x64 ABI with ARM64 code)"),
                       0xA64E: ("arm64x", "ARM64X pure-ARM64 forwarding/hybrid binary")}


def _norm_arch(raw: str) -> str:
    low = (raw or "").lower()
    return {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64", "i386": "x86"}.get(low, low)


def _valid_distro(name) -> bool:
    return (isinstance(name, str) and bool(_DISTRO_RE.fullmatch(name))
            and not name.startswith(("-", ".")))


def pe_machine_hint(path) -> dict | None:
    """Bounded PE machine read including ARM64EC (0xA641) / ARM64X (0xA64E) notes."""
    import struct
    try:
        with Path(path).open("rb") as f:
            head = f.read(64)
            if len(head) != 64 or head[:2] != b"MZ":
                return None
            off = struct.unpack_from("<I", head, 0x3C)[0]
            if not 64 <= off <= 16 * 1024 * 1024:
                return None
            f.seek(off)
            hdr = f.read(8)
        if len(hdr) != 8 or hdr[:4] != b"PE\0\0":
            return None
        machine, = struct.unpack_from("<H", hdr, 4)
        hybrid = _HYBRID_PE_MACHINES.get(machine)
        return {"machine": f"0x{machine:x}",
                "arch": ({0x14C: "x86", 0x8664: "x86_64", 0xAA64: "aarch64", 0xA641: "arm64ec", 0xA64E: "arm64x"}.get(machine, "other")),
                "hybrid_note": hybrid[1] if hybrid else None}
    except OSError:
        return None


def windows_host_capabilities() -> dict:
    """Pure read-only Windows ARM64 / WSL2 / Hyper-V capability hints (no guest launch)."""
    system = platform.system()
    machine_raw = platform.machine()
    arch = _norm_arch(machine_raw)
    env_arch = os.environ.get("PROCESSOR_ARCHITECTURE", "").upper()
    env_w6432 = os.environ.get("PROCESSOR_ARCHITEW6432", "").upper()
    env_ident = os.environ.get("PROCESSOR_IDENTIFIER", "").upper()
    native_machine = None
    notes = []

    if system == "Windows" and getattr(__import__("ctypes"), "windll", None) is not None:
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            pmachine, nm = ctypes.c_ushort(0), ctypes.c_ushort(0)
            ok = kernel32.IsWow64Process2(kernel32.GetCurrentProcess(), ctypes.byref(pmachine), ctypes.byref(nm))
            if ok:
                native_machine = f"0x{nm.value:x}"
                if nm.value == 0xAA64:
                    arch = "aarch64"
                notes.append("IsWow64Process2 reported native machine " + native_machine)
        except (AttributeError, OSError, ValueError) as exc:
            notes.append(f"IsWow64Process2 unavailable: {exc}")

    is_win_arm64 = system == "Windows" and (
        arch == "aarch64" or env_arch == "ARM64" or env_w6432 == "ARM64"
        or "ARM64" in env_ident or native_machine == "0xaa64")

    wsl_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wsl.exe"
    wsl_present = system == "Windows" and wsl_exe.is_file()
    distros: list[str] = []
    if system == "Windows":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Lxss") as key:
                count = min(winreg.QueryInfoKey(key)[0], 64)
                for i in range(count):
                    try:
                        with winreg.OpenKey(key, winreg.EnumKey(key, i)) as sub:
                            if winreg.QueryValueEx(sub, "Version")[0] == 2:
                                name = winreg.QueryValueEx(sub, "DistributionName")[0]
                                if isinstance(name, str):
                                    distros.append(name)
                    except OSError:
                        continue
        except OSError:
            pass

    hyperv_hint = None
    if system == "Windows":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SYSTEM\CurrentControlSet\Services\vmcompute"):
                hyperv_hint = True
        except FileNotFoundError:
            hyperv_hint = False
        except OSError:
            hyperv_hint = None

    notes.extend([
        "Read-only capability hints only; no WSL session, Wine process or guest was started.",
        "Windows on ARM64 runs x86 PE via built-in WOW64 (xtajit) and x86_64 PE via OS x64 emulation (xtajit64/Prism, OS-build dependent); label as cpu_translation=True, translation_origin='windows-os-emulation', never as native ISA.",
        "ARM64EC (0xA641) and ARM64X (0xA64E) PE machine types are distinct from plain AArch64 (0xAA64); metadata.py may report them as unknown-pe-*.",
    ])
    return {
        "is_windows_arm64": is_win_arm64,
        "os_native_x86_emulation_hint": bool(is_win_arm64),
        "os_native_x64_emulation_hint": bool(is_win_arm64),
        "wsl2_available": bool(wsl_present),
        "hyperv_hint": hyperv_hint,
        "host_machine": arch,
        "host_os": system,
        "wsl_exe_path": str(wsl_exe) if wsl_present else None,
        "wsl2_distributions": sorted(distros),
        "native_machine_code": native_machine,
        "notes": notes,
    }


def windows_to_wsl_posix(path) -> tuple[str, str | None]:
    """Translate UNC \\\\wsl.localhost\\D\\p or local C:\\... into (posix_path, distro)."""
    text = str(path)
    m = re.fullmatch(r"\\\\(?:wsl\.localhost|wsl\$)\\([^\\]+)(?:\\(.*))?", text, re.I)
    if m:
        distro, rel = m.group(1), m.group(2) or ""
        if not _valid_distro(distro):
            raise ValueError("invalid WSL distribution name in UNC path")
        parts = [p for p in rel.replace("/", "\\").split("\\") if p]
        if ".." in parts:
            raise ValueError("traversal not allowed in WSL UNC guest path")
        return "/" + "/".join(parts), distro
    if text.startswith("\\\\"):
        raise ValueError("only \\\\wsl.localhost or \\\\wsl$ shares map to WSL distributions")
    pw = PureWindowsPath(text)
    drive = pw.drive
    if not re.fullmatch(r"[A-Za-z]:", drive or ""):
        raise ValueError("expected a Windows drive path or \\\\wsl.localhost\\DISTRO\\... UNC path")
    parts = list(pw.parts[1:])
    if ".." in parts or not parts:
        raise ValueError("Windows path must be a concrete non-root path without '..'")
    return f"/mnt/{drive[0].lower()}/" + "/".join(parts), None


def plan_wsl_mesh(target_or_path, host_or_ctx=None, guest_args=(), *,
                  distro=None, backend=None, translator=None) -> dict:
    """Plan a WSL2 native or foreign-ISA (QEMU / opt-in Box64) ELF chain inside WSL2.

    ``target_or_path`` may be a Path/str or a router TargetSpec. Local Windows
    drive files are addressed inside WSL via /mnt/<drive>/...; UNC paths use
    their distribution-local Linux path. Never shell-quotes (argv list only).
    """
    args = tuple(str(a) for a in (guest_args or ()))
    result = {"admitted": False, "backend": None, "command": None, "reason": None,
              "sysroot": None, "requires_trust": True, "sandbox": "none",
              "fallback": False, "distro": None, "guest_arch": None}
    try:
        host_os = getattr(host_or_ctx, "os", None) if host_or_ctx is not None else None
        if isinstance(host_or_ctx, dict):
            host_os = host_or_ctx.get("os") or host_or_ctx.get("host_os")
        if (host_os or platform.system()) != "Windows":
            raise ValueError("wsl2 chains require a Windows host with WSL2")

        target_path = getattr(target_or_path, "path", None) or (
            target_or_path.get("path") if isinstance(target_or_path, dict) else None) or str(target_or_path)
        target_guest = getattr(target_or_path, "guest_path", None) or (
            target_or_path.get("guest_path") if isinstance(target_or_path, dict) else None)
        target_distro = getattr(target_or_path, "distro", None) or (
            target_or_path.get("distro") if isinstance(target_or_path, dict) else None)

        if target_guest:
            posix_target = target_guest
            unc_distro = target_distro
        else:
            posix_target, unc_distro = windows_to_wsl_posix(target_path)
        distro_name = distro or target_distro or unc_distro
        if not _valid_distro(distro_name):
            raise ValueError("need a valid registered WSL distribution name (explicit distro= or \\\\wsl.localhost\\DISTRO\\... path)")

        wsl_exe = None
        tools = getattr(host_or_ctx, "tools", None) if host_or_ctx is not None else None
        if isinstance(tools, dict):
            wsl_exe = tools.get("wsl2")
        if wsl_exe is None and isinstance(host_or_ctx, dict):
            wsl_exe = host_or_ctx.get("wsl_exe")
        if not wsl_exe:
            wsl_exe = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wsl.exe")
        wsl_path = Path(wsl_exe)
        if not wsl_path.is_file() or wsl_path.name.lower() != "wsl.exe":
            raise ValueError("System32 wsl.exe not found; WSL2 runtime unavailable")
        wsl_exe = str(wsl_path.resolve())

        # UNC anchor into the distro filesystem for read-only ELF header checks.
        anchor = f"\\\\wsl.localhost\\{distro_name}\\"
        unc_root = Path(anchor)
        src_local = Path(target_path) if not str(target_path).startswith("\\\\") else unc_root.joinpath(*[p for p in posix_target.split("/") if p])
        info = elf_metadata(src_local)
        guest_arch = info["guest_arch"]
        result["guest_arch"] = guest_arch

        distro_env = Path(anchor) / "usr" / "bin" / "env"
        distro_isa = elf_metadata(distro_env)["guest_arch"]
        result["host_arch"] = distro_isa
        result["distro"] = distro_name

        prefix = (wsl_exe, "--distribution", distro_name, "--exec")
        source = resolve_path(prefix, posix_target)
        target_ns = SimpleNamespace(path=anchor, guest_path=str(posix_target))

        chosen_backend = backend
        if guest_arch == distro_isa and chosen_backend not in ("wsl2+qemu", "wsl2+box64"):
            command = [wsl_exe, "--distribution", distro_name, "--exec", str(source), *args]
            result.update(admitted=True, backend="wsl2", command=command, sysroot=None,
                          reason=f"ELF ISA {guest_arch} matches WSL2 distro {distro_name} ({distro_isa}); library dependencies unverified")
            return result

        chosen_translator = translator or ("box64" if chosen_backend == "wsl2+box64" else "qemu")
        if chosen_translator == "box64":
            if guest_arch != "x86_64" or distro_isa != "aarch64":
                raise ValueError("Box64 WSL chain supports x86_64 ELF guests on an aarch64 WSL2 distro only")
            if info["interpreter"]:
                raise ValueError("WSL2 Box64 chain currently admits static x86_64 ELF only; dynamic guests require explicit Box64 rootfs configuration not verified here")
            box = find_distro_tool(prefix, anchor, "box64", distro_isa, static_suffix=False)
            if not box:
                raise ValueError("need native aarch64 box64 in /usr/bin or managed WSL runtime profile of distro " + distro_name)
            command = [*prefix, box, str(source), *args]
            result.update(admitted=True, backend="wsl2+box64", command=command, sysroot=None,
                          cpu_translation=True, translation_origin="external",
                          reason="Static x86_64 ELF via Box64 inside WSL2 aarch64 distro; compatibility unverified, no retry")
            return result

        # Default: QEMU user-mode inside WSL2. Delegate ELF64 standard arches to
        # plan_chain (unchanged signature and (command, sysroot) contract).
        command, sysroot = plan_chain(prefix, target_ns, info, distro_isa, args)
        result.update(admitted=True, backend="wsl2+qemu", command=list(command), sysroot=sysroot,
                      cpu_translation=True, translation_origin="external",
                      reason=f"Foreign ELF {guest_arch} via local WSL2 distro {distro_name} ({distro_isa}) and verified QEMU-user; dependencies unverified")
        return result
    except (OSError, ValueError, RuntimeError) as exc:
        result.update(admitted=False, reason=str(exc), command=None)
        return result


def run_wsl_chain(plan: dict, timeout: float, *, trust_input: bool = False, **opts) -> int:
    """Execute one admitted WSL chain plan with sanitized WSL-aware env; no retry."""
    if not trust_input:
        raise ValueError("run requires trust_input=True")
    if not plan.get("admitted") or not plan.get("command"):
        raise ValueError("refusing to run an unadmitted WSL chain plan")
    if plan.get("backend") not in ("wsl2", "wsl2+qemu", "wsl2+box64"):
        raise ValueError("unsupported WSL chain backend")
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    return _child_status(list(plan["command"]), timeout,
                         qemu=plan.get("backend") == "wsl2+qemu",
                         allow_wsl=True, sandbox="none")


def plan_windows_pe(target_or_path, host_or_ctx=None, guest_args=(), **opts) -> dict:
    """Plan native or Windows-OS-emulated local PE execution on a Windows host."""
    path = Path(getattr(target_or_path, "path", target_or_path))
    args = tuple(str(a) for a in (guest_args or ()))
    result = {"admitted": False, "backend": None, "command": None, "reason": None,
              "format": "PE", "requires_trust": True, "sandbox": "none",
              "cpu_translation": False, "translation_origin": "none"}
    system = getattr(host_or_ctx, "os", None) if host_or_ctx is not None else None
    host_arch = getattr(host_or_ctx, "isa", None) if host_or_ctx is not None else None
    if isinstance(host_or_ctx, dict):
        system = system or host_or_ctx.get("host_os") or host_or_ctx.get("os")
        host_arch = host_arch or host_or_ctx.get("host_arch") or host_or_ctx.get("isa")
    system = system or platform.system()
    host_arch = _norm_arch(host_arch or platform.machine())
    if system != "Windows":
        result["reason"] = "plan_windows_pe requires a Windows host"
        return result
    try:
        src = path.resolve(strict=True)
        info = classify_binary(src)
    except (OSError, ValueError) as exc:
        result["reason"] = str(exc)
        return result
    result["guest_arch"] = info.architectures[0] if info.architectures else None
    if info.format != "PE" or info.kind != "executable" or info.abi not in ("Windows console hint", "Windows GUI hint"):
        result["reason"] = "requires Windows GUI or console executable"
        return result
    if src.suffix.lower() != ".exe":
        result["reason"] = "requires a local .exe filename"
        return result
    guest_arch = result["guest_arch"]
    command = [str(src), *args]
    if guest_arch == host_arch:
        result.update(admitted=True, backend="native", command=command,
                      reason=f"local Windows executable native to host ISA {host_arch}; dependencies unverified")
        return result
    if host_arch == "aarch64" and guest_arch in ("x86_64", "x86"):
        caps = windows_host_capabilities()
        result.update(admitted=True, backend="native", command=command,
                      cpu_translation=True, translation_origin="windows-os-emulation",
                      os_emulation_hints={k: caps[k] for k in ("os_native_x86_emulation_hint", "os_native_x64_emulation_hint")},
                      reason=f"x86 Windows PE via Windows ARM64 built-in OS user-mode emulation ({guest_arch}->aarch64); Chimera did not translate instructions, OS runtime compatibility unverified")
        return result
    result["reason"] = f"unsupported Windows host/guest ISA pair {host_arch} -> {guest_arch}; no OS runtime selected"
    return result


def run_windows_pe(plan: dict, timeout: float, *, trust_input: bool = False, **opts) -> int:
    if not trust_input:
        raise ValueError("run requires trust_input=True")
    if not plan.get("admitted") or not plan.get("command") or plan.get("backend") != "native":
        raise ValueError("refusing to run an unadmitted native Windows PE plan")
    if platform.system() != "Windows":
        raise ValueError("native Windows PE execution requires Windows")
    return _child_status(list(plan["command"]), timeout, sandbox="none")


UNSUPPORTED_ROUTE_IDS = [
    "windows-x86_64-to-windows-aarch64-native",
    "linux-aarch64-to-windows-x86_64-wine-untranslated",
    "linux-aarch64-to-windows-aarch64-wine",
    "windows-aarch64-to-windows-x86_64-wine",
]


def get_mesh_routes() -> list[dict]:
    """Static Track 4 route descriptors (base_status never 'Verified')."""
    wine_common = {
        "track": 4, "guest_os": "windows", "formats": ["PE"], "backend": "wine",
        "sandbox": "none", "requires_trust": True,
        "module": "chimera.wine", "plan_func": "plan_wine_mesh", "run_func": "run_wine_mesh",
    }
    wsl_common = {
        "track": 4, "guest_os": "linux", "formats": ["ELF"],
        "sandbox": "none", "requires_trust": True,
        "module": "chimera.wsl_mesh", "plan_func": "plan_wsl_mesh", "run_func": "run_wsl_chain",
    }
    win_pe_common = {
        "track": 4, "host_os": "Windows", "guest_os": "windows", "formats": ["PE"],
        "backend": "native", "sandbox": "none", "requires_trust": True,
        "module": "chimera.wsl_mesh", "plan_func": "plan_windows_pe", "run_func": "run_windows_pe",
    }

    routes = [
        dict(wine_common,
             route_id="linux-x86_64-to-windows-x86_64-wine", host_os="Linux",
             host_arch=["x86_64"], guest_arch=["x86_64"], runtime="wine",
             base_status="Implemented but unverified",
             dependencies=["wine64 or wine", "wineserver"],
             graphics="console-only by default; DXVK/VKD3D/Vulkan selected from imports when provisioned",
             limitations=["Owner-private durable win64 prefix (WINEARCH=win64) or --fresh-prefix",
                          "Requires explicit --trust-input; unsandboxed external Wine process",
                          "32-bit WoW64 subcomponents inside a win64 prefix not guaranteed without new-WoW64"]),
        dict(wine_common,
             route_id="linux-x86_64-to-windows-i386-wine", host_os="Linux",
             host_arch=["x86_64"], guest_arch=["x86"], runtime="wine",
             base_status="Implemented but unverified",
             dependencies=["wine (classic win32-capable loader)", "wineserver"],
             graphics="console-only by default; x32 DXVK or x86 VKD3D candidate bridges",
             limitations=["Deterministic WINEARCH=win32 classic win32 prefix policy; never reuses win64 prefix",
                          "Refuses pre-launch if only wine64 (which rejects win32 prefixes) is available",
                          "winearch and wow64_mode are part of app_identity and state.json",
                          "wineboot initialization and guest share the same WINEARCH and win32-compatible loader"]),
        dict(wine_common,
             route_id="linux-x86_64-to-windows-x86_64-wine-dxvk", host_os="Linux",
             host_arch=["x86_64"], guest_arch=["x86_64"], runtime="wine+dxvk",
             base_status="Implemented but unverified",
             dependencies=["wine64/wine", "wineserver", "pinned dxvk-2.6.2.tar.gz x64 DLLs", "Vulkan 1.3 ICD"],
             graphics="vulkan-via-dxvk",
             limitations=["Direct3D 11 imports only; non-D3D11 plans return None from plan_d3d cleanly",
                          "Requires verified local X11/WSLg display socket and Vulkan 1.3 preflight",
                          "Fresh prefix per DXVK run; never claimed Verified without DXVK log + live output receipt"]),
        dict(wine_common,
             route_id="linux-x86_64-to-windows-x86-wine-dxvk", host_os="Linux",
             host_arch=["x86_64"], guest_arch=["x86"], runtime="wine+dxvk",
             base_status="Experimental",
             dependencies=["wine (win32 prefix loader)", "wineserver", "pinned dxvk-2.6.2.tar.gz x32 DLLs", "Vulkan 1.3 ICD"],
             graphics="vulkan-via-dxvk",
             limitations=["Extracts x32/d3d11.dll and x32/dxgi.dll from verified archive after PE machine 0x14c/PE32 checks",
                          "Staged into fresh prefix system32; SysWOW64 redirection and win32 DXVK runtime behavior unverified",
                          "Requires 'wine' loader for win32 prefix (classic wine64 refuses)"]),
        dict(wine_common,
             route_id="linux-x86_64-to-windows-x86_64-wine-vkd3d", host_os="Linux",
             host_arch=["x86_64"], guest_arch=["x86_64"], runtime="wine+vkd3d-proton",
             base_status="Experimental",
             dependencies=["wine64/wine", "wineserver", "user-located VKD3D-Proton via CHIMERA_VKD3D_PATH", "Vulkan 1.3 ICD"],
             graphics="vulkan-via-vkd3d-proton",
             limitations=["Only triggered when Direct3D 12 is in graphics_apis and CHIMERA_VKD3D_PATH is set",
                          "DLL machine/magic checked for x86_64; d3d12.dll + d3d12core.dll staged into fresh prefix system32",
                          "VKD3D-Proton provenance_verified=False unless CHIMERA_VKD3D_SHA256_D3D12/_D3D12CORE pins match",
                          "Assumes Vulkan 1.3 for VKD3D-Proton 2.x; never claimed compatible on unverified GPU"]),
        dict(wine_common,
             route_id="linux-x86_64-to-windows-x86-wine-vkd3d", host_os="Linux",
             host_arch=["x86_64"], guest_arch=["x86"], runtime="wine+vkd3d-proton",
             base_status="Experimental",
             dependencies=["wine (win32 prefix loader)", "wineserver", "32-bit VKD3D-Proton (i386-windows) via CHIMERA_VKD3D_PATH", "Vulkan 1.3 ICD"],
             graphics="vulkan-via-vkd3d-proton",
             limitations=["Requires 32-bit PE32 (0x14c, magic 0x10b) d3d12.dll/d3d12core.dll; refuses x64 DLLs in win32 prefix",
                          "Experimental; SysWOW64 placement and unpinned DLL provenance unverified"]),
        dict(wine_common,
             route_id="linux-aarch64-to-windows-x86_64-wine-box64", host_os="Linux",
             host_arch=["aarch64"], guest_arch=["x86_64"], runtime="box64+wine",
             base_status="Experimental",
             dependencies=["digest-verified aarch64 translator (CHIMERA_WINE_TRANSLATOR+_SHA256 or registered Box64 v0.4.4 DynaRec)", "x86_64 Wine and wineserver"],
             graphics="console-only; graphics bridges inherit Wine unverified GPU constraints",
             limitations=["Only admitted when a trusted aarch64-native translator binary digest is pinned and verified",
                          "cpu_translation=True, translation_origin='external'; translator path prepended to Wine argv",
                          "Transitive x86_64 dynamic libraries under Box64 are not resolved by Chimera and must be supplied in the environment/rootfs"]),

        dict(wsl_common,
             route_id="windows-x86_64-to-linux-x86_64-wsl2", host_os="Windows",
             host_arch=["x86_64"], guest_arch=["x86_64"], backend="wsl2", runtime="wsl.exe",
             base_status="Implemented but unverified",
             dependencies=["System32 wsl.exe", "registered WSL2 distribution with matching native ISA"],
             graphics="none",
             limitations=["Requires \\\\wsl.localhost\\DISTRO\\... ELF path or explicit distro= with local Windows file mapped via /mnt/<drive>/",
                          "Distribution /usr/bin/env ELF header determines distro ISA; dependencies inside distro unverified",
                          "sandbox none; allow_wsl=True required for sanitized WSL_INTEROP/WSLENV environment"]),
        dict(wsl_common,
             route_id="windows-x86_64-to-linux-aarch64-wsl2-qemu", host_os="Windows",
             host_arch=["x86_64"], guest_arch=["aarch64"], backend="wsl2+qemu", runtime="wsl.exe+qemu-aarch64",
             base_status="Implemented but unverified",
             dependencies=["System32 wsl.exe", "x86_64 WSL2 distro with native qemu-aarch64 (/usr/bin or pinned profile)", "matching aarch64 sysroot inside WSL for dynamic ELF"],
             graphics="none",
             limitations=["QEMU binary ELF header must match distro native ISA; interpreter and guest root verified via plan_chain",
                          "Host Windows QEMU is never used; all tools resolved inside the named distro",
                          "backend 'wsl2+qemu' must be in router allow_wsl tuple (already present in v1.5.0)"]),
        dict(wsl_common,
             route_id="windows-x86_64-to-linux-riscv64-wsl2-qemu", host_os="Windows",
             host_arch=["x86_64"], guest_arch=["riscv64"], backend="wsl2+qemu", runtime="wsl.exe+qemu-riscv64",
             base_status="Implemented but unverified",
             dependencies=["System32 wsl.exe", "x86_64 WSL2 distro with native qemu-riscv64", "riscv64 sysroot inside WSL for dynamic ELF"],
             graphics="none",
             limitations=["plan_chain already supports riscv64 via runner.QEMU; guest libraries inside distro unverified"]),
        dict(wsl_common,
             route_id="windows-aarch64-to-linux-x86_64-wsl2-box64", host_os="Windows",
             host_arch=["aarch64"], guest_arch=["x86_64"], backend="wsl2+box64", runtime="wsl.exe+box64",
             base_status="Experimental",
             dependencies=["System32 wsl.exe", "aarch64 WSL2 distro with native box64 (/usr/bin or managed profile)"],
             graphics="none",
             limitations=["Admits static x86_64 ELF guests only (no DT_INTERP); dynamic guests refused pre-launch",
                          "New backend id 'wsl2+box64' requires Integration allow_wsl tuple addition in router.py"]),

        dict(win_pe_common,
             route_id="windows-aarch64-to-windows-aarch64-native",
             host_arch=["aarch64"], guest_arch=["aarch64"], runtime="windows-kernel",
             base_status="Implemented but unverified",
             dependencies=["Windows ARM64 host"],
             graphics="none",
             limitations=["Native AArch64 PE execution on Windows ARM64; cpu_translation=False, translation_origin='none'"]),
        dict(win_pe_common,
             route_id="windows-aarch64-to-windows-x86_64-os-emulated",
             host_arch=["aarch64"], guest_arch=["x86_64"], runtime="windows-os-emulation",
             base_status="Implemented but unverified",
             dependencies=["Windows 11 ARM64 with built-in x64 emulation (xtajit64/Prism, OS-build dependent)"],
             graphics="none",
             limitations=["Explicitly labeled cpu_translation=True, translation_origin='windows-os-emulation' (never hidden Translation)",
                          "Chimera does not perform instruction translation; Windows OS emulation layer does",
                          "Requires router.py PE-branch Windows ARM64 admission hook documented in docs/phase2-integration/w4.md"]),
        dict(win_pe_common,
             route_id="windows-aarch64-to-windows-x86-os-emulated",
             host_arch=["aarch64"], guest_arch=["x86"], runtime="windows-os-emulation",
             base_status="Implemented but unverified",
             dependencies=["Windows ARM64 WOW64 xtajit x86 emulation"],
             graphics="none",
             limitations=["cpu_translation=True, translation_origin='windows-os-emulation'; 32-bit x86 PE32 via Windows WOW64",
                          "Requires router.py PE-branch hook; DLL/ARM64EC/ARM64X machine variants outside x86 need explicit policy"]),

        # Explicit Unsupported combinations (plan_func/run_func null by design).
        dict(route_id="windows-x86_64-to-windows-aarch64-native",
             track=4, host_os="Windows", host_arch=["x86_64"], guest_os="windows",
             guest_arch=["aarch64"], formats=["PE"], backend="native", runtime="none",
             base_status="Unsupported", sandbox="none", requires_trust=True,
             dependencies=[], graphics="none",
             limitations=["x86_64 Windows does not provide built-in ARM64 PE user-mode emulation",
                          "plan_windows_pe refuses this pair pre-launch; use a cross-compiler/x64 build or separate ARM64 host"],
             module="chimera.wsl_mesh", plan_func=None, run_func=None),
        dict(route_id="linux-aarch64-to-windows-x86_64-wine-untranslated",
             track=4, host_os="Linux", host_arch=["aarch64"], guest_os="windows",
             guest_arch=["x86_64"], formats=["PE"], backend="wine", runtime="wine",
             base_status="Unsupported", sandbox="none", requires_trust=True,
             dependencies=[], graphics="none",
             limitations=["Native aarch64 Linux Wine cannot execute x86_64 PE without CPU translation (Hangover/Box64/FEX)",
                          "plan_wine refuses Linux aarch64 unless a digest-pinned native translator is explicitly verified; see box64+wine route"],
             module="chimera.wsl_mesh", plan_func=None, run_func=None),
        dict(route_id="linux-aarch64-to-windows-aarch64-wine",
             track=4, host_os="Linux", host_arch=["aarch64"], guest_os="windows",
             guest_arch=["aarch64"], formats=["PE"], backend="wine", runtime="wine",
             base_status="Unsupported", sandbox="none", requires_trust=True,
             dependencies=[], graphics="none",
             limitations=["plan_wine supports x86_64 and x86 PE guests only; native AArch64 Windows PE on Linux ARM64 (e.g. Hangover) is not admitted"],
             module="chimera.wsl_mesh", plan_func=None, run_func=None),
        dict(route_id="windows-aarch64-to-windows-x86_64-wine",
             track=4, host_os="Windows", host_arch=["aarch64"], guest_os="windows",
             guest_arch=["x86_64"], formats=["PE"], backend="wine", runtime="wine",
             base_status="Unsupported", sandbox="none", requires_trust=True,
             dependencies=[], graphics="none",
             limitations=["plan_wine refuses system == 'Windows'; on Windows ARM64 use Windows built-in OS-emulated native route instead"],
             module="chimera.wsl_mesh", plan_func=None, run_func=None),
    ]
    return routes
