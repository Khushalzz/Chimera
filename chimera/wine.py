"""Explicit external Wine route for trusted x64 and x86-32 Windows executables."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from .metadata import classify_binary
from .wine_prefix import managed_wine_runtime, app_identity, prefix_session, seed_zlib

PE_WINE_TARGETS = {("x86_64", 64): "win64", ("x86", 32): "win32"}


def _tool(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return os.path.abspath(path)
    return None


def _elf_class(path):
    """Return 32/64 for an ELF image, or None when the file is not an ELF binary."""
    try:
        with open(path, "rb") as handle:
            ident = handle.read(5)
    except OSError:
        return None
    if len(ident) < 5 or ident[:4] != b"\x7fELF":
        return None
    return {1: 32, 2: 64}.get(ident[4])


def _win32_prefix_support(loader):
    """Static, pre-launch check for classic WINEARCH=win32 prefix support.

    New "WoW64" Wine builds ship a single 64-bit loader that refuses WINEARCH=win32
    ("WINEARCH is set to 'win32' but this is not supported in wow64 mode") and run
    32-bit guests inside a win64 prefix instead. Classic multi-arch builds ship a
    32-bit ``wine`` loader. Deciding this from the loader's ELF class keeps prefix
    selection deterministic, side-effect free and recorded in the plan before any
    guest launch.
    """
    if not loader:
        return False, "no Wine loader on PATH"
    klass = _elf_class(loader)
    if klass is None:
        return True, "loader is not an ELF image (wrapper script); classic win32 prefix policy retained"
    if klass == 64:
        return False, "loader is a 64-bit ELF (new WoW64 build); WINEARCH=win32 prefixes are unsupported"
    return True, "loader is a 32-bit ELF; classic win32 prefix supported"


def _linux_translator() -> dict | None:
    """Verified CPU translator for Linux aarch64 Wine (never PATH-unpinned).

    Accepts either explicit CHIMERA_WINE_TRANSLATOR + CHIMERA_WINE_TRANSLATOR_SHA256
    or the digest-pinned Box64 entry in accelerated.py's user registry.
    No subprocess/version launch is performed here.
    """
    from .accelerated import RELEASES, _registry, _sha256
    from .runner import elf_metadata

    def check(path_str, expected_sha, name):
        p = Path(path_str)
        if not p.is_absolute() or not expected_sha:
            return None
        resolved = p.resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise ValueError(f"configured Wine translator is not executable: {resolved}")
        if elf_metadata(resolved)["guest_arch"] != "aarch64":
            raise ValueError("configured Wine translator is not native to aarch64 Linux")
        digest = _sha256(resolved)
        if digest != expected_sha.lower():
            raise ValueError("configured Wine translator SHA-256 mismatch")
        return {"path": str(resolved), "sha256": digest, "name": name}

    explicit = os.environ.get("CHIMERA_WINE_TRANSLATOR")
    explicit_sha = os.environ.get("CHIMERA_WINE_TRANSLATOR_SHA256")
    if explicit or explicit_sha:
        if not (explicit and explicit_sha):
            raise ValueError("both CHIMERA_WINE_TRANSLATOR and CHIMERA_WINE_TRANSLATOR_SHA256 are required")
        found = check(explicit, explicit_sha, "configured-translator")
        if found:
            return found
    registry_path = Path.home() / ".chimera" / "runtimes" / "accelerated.json"
    entries = _registry(registry_path)
    box = entries.get("box64")
    if isinstance(box, dict) and box.get("version") == RELEASES["box64"] and box.get("dynarec") is True:
        found = check(box.get("path", ""), box.get("sha256", ""), "box64")
        if found:
            return found
    return None


def _bridge_graphics(report, src, args, artifact, apis, gui):
    """Select DXVK / VKD3D / vulkan-native / diagnostic-only before launch (no retry)."""
    from .d3d_bridge import local_display, plan_d3d
    from .gpu_capabilities import automatic_preflight
    from .vkd3d_bridge import plan_vkd3d

    report["graphics_apis"] = list(apis)
    report["bridge_selected"] = "none"
    bridge = None
    dxvk_reason = None
    try:
        bridge = plan_d3d(src, args, artifact, guest_arch=report["guest_arch"])
    except ValueError as exc:
        dxvk_reason = str(exc)
        bridge = None
    if bridge:
        report.update(d3d_bridge=bridge, bridge_selected="dxvk",
                      graphics="DXVK D3D11 to Vulkan external compatibility",
                      child_env_overrides=bridge["child_env_overrides"],
                      display_environment=bridge["display_environment"],
                      prefix="distinct owner-private disposable Wine prefix for this D3D bridge run")
        return

    if "Direct3D 12" in apis:
        vkd3d = None
        vkd3d_reason = None
        try:
            vkd3d = plan_vkd3d(src, args, artifact, guest_arch=report["guest_arch"])
        except ValueError as exc:
            vkd3d_reason = str(exc)
        if vkd3d:
            report.update(vkd3d_bridge=vkd3d, bridge_selected="vkd3d",
                          graphics="VKD3D-Proton D3D12 to Vulkan external compatibility (Experimental)",
                          child_env_overrides=vkd3d["child_env_overrides"],
                          prefix="distinct owner-private disposable Wine prefix for this VKD3D bridge run")
            if vkd3d.get("display_environment"):
                report["display_environment"] = vkd3d["display_environment"]
            return
        report.update(bridge_selected="diagnostic-only",
                      graphics="Direct3D 12 import; diagnostic-only Wine builtin DLLs, no VKD3D bridge selected",
                      vkd3d_unavailable_reason=(vkd3d_reason or
                          "CHIMERA_VKD3D_PATH is not set to a matching-arch VKD3D-Proton directory"))
        if dxvk_reason:
            report["d3d_bridge_unavailable_reason"] = dxvk_reason
        gpu = automatic_preflight()
        gpu["target_fingerprint"] = "direct graphics library imports: " + ", ".join(apis)
        gpu["diagnostic_only"] = True
        gpu["preflight"]["child_env_overrides"] = {}
        gpu["preflight"]["reason"] += " Diagnostic only: VKD3D-Proton bridge not selected; Wine builtin D3D12 compatibility unverified."
        report["graphics_preflight"] = gpu
        return

    if dxvk_reason:
        report["d3d_bridge_unavailable_reason"] = dxvk_reason

    unbridged_d3d = sorted(a for a in apis if a in ("Direct3D 8", "Direct3D 9", "Direct3D 10"))
    if unbridged_d3d and not gui:
        report.update(bridge_selected="diagnostic-only",
                      graphics="unbridged " + "/".join(unbridged_d3d) + " imports; Wine builtin DLLs diagnostic only, no DXVK/VKD3D injection")
        return

    if gui or set(apis) & {"Vulkan", "OpenGL", "OpenGL ES", "EGL", "DXGI", "Direct2D"}:
        gpu = automatic_preflight()
        gpu["target_fingerprint"] = ("GUI subsystem hint" if gui else
                                     "direct graphics library imports: " + ", ".join(apis))
        if "Vulkan" in apis and not unbridged_d3d:
            if gpu["preflight"]["selection"] == "undetermined":
                report["graphics_preflight"] = gpu
                raise ValueError("direct Vulkan PE preflight unavailable: " + gpu["preflight"]["reason"])
            report["child_env_overrides"] = gpu["preflight"]["child_env_overrides"]
            report["bridge_selected"] = "vulkan-native"
            report["graphics"] = "direct Vulkan PE import; WineVulkan compatibility unverified"
        else:
            gpu["preflight"]["child_env_overrides"] = {}
            gpu["preflight"]["reason"] += " Diagnostic only: no graphics bridge selected."
            report["bridge_selected"] = "diagnostic-only"
            report["graphics"] = "graphics/GUI hint; GPU preflight diagnostic only, no DXVK/VKD3D injected"
        report["graphics_preflight"] = gpu
    else:
        report["graphics"] = "console-only; Wine builtin DLLs and dependencies unverified"


def plan_wine(report, src, args, system):
    """Inspect only. Discover tools on PATH without spawning them.

    Mutates ``report`` in place and raises ValueError on refusal; on success sets
    admitted=True and command=[...]. Every value stored is JSON-serializable.
    """
    src = Path(src)
    report.update(execution_kind="external-compatibility", format=None,
                  requires_trust=True, sandboxed=False, fallback=False,
                  cwd=os.getcwd(), graphics="console-only; GPU support unverified",
                  cpu_translation=False, translation_origin="none",
                  bridge_selected="none",
                  prefix="owner-private per-app/runtime durable prefix; --fresh-prefix for disposable isolation",
                  default_timeout=120)
    info = classify_binary(src)
    report["format"] = info.format
    if info.format != "PE":
        raise ValueError("wine requires a Windows PE executable")
    if info.architectures:
        report["guest_arch"] = info.architectures[0]
    if info.kind != "executable" or info.abi not in ("Windows console hint", "Windows GUI hint"):
        raise ValueError("wine requires a Windows console or GUI executable, excluding DLL and driver images")
    gui = info.abi == "Windows GUI hint"
    winearch = PE_WINE_TARGETS.get((info.architectures[0] if info.architectures else None, info.bits))
    if winearch is None:
        raise ValueError("wine requires x86_64 PE32+ or x86 PE32 guest architecture")
    report["winearch"] = winearch
    from .runner import host_architecture
    host_arch = report.get("host_arch") or host_architecture()
    translator = None
    if system != "Linux":
        raise ValueError("wine requires a Linux host; on Windows use native or Windows OS-emulation routes")
    if host_arch == "x86_64":
        pass
    elif host_arch == "aarch64":
        try:
            translator = _linux_translator()
        except (OSError, ValueError) as exc:
            report["availability_status"] = "Runtime unavailable"
            raise ValueError("Runtime unavailable: Linux aarch64 Wine translator verification failed: " + str(exc)) from exc
        if not translator:
            report["availability_status"] = "Runtime unavailable"
            raise ValueError("Runtime unavailable: Linux aarch64 Wine requires a verified CPU translator "
                             "(CHIMERA_WINE_TRANSLATOR + CHIMERA_WINE_TRANSLATOR_SHA256 or registered Box64); "
                             "native ARM64 Wine cannot execute x86 Windows PE without CPU translation")
        report["cpu_translation"] = True
        report["translation_origin"] = "external"
        report["backend_chain"] = f"{translator['name']}+wine"
    else:
        raise ValueError(f"wine host architecture {host_arch} unsupported")

    if src.suffix.lower() != ".exe":
        raise ValueError("wine requires an explicit .exe filename")

    managed = managed_wine_runtime()
    if winearch == "win64":
        loader = managed["loader"] if managed else _tool("wine64", "wine")
        server = managed["server"] if managed else _tool("wineserver64", "wineserver")
        wow64_mode = "unknown"
        report["wow64_note"] = "64-bit PE runs natively in a win64 prefix; 32-bit WoW64 mode not required by guest image"
    else:
        # Deterministic pre-launch policy for 32-bit PE guests. Classic builds use a
        # win32 prefix; new WoW64 builds ship a 64-bit `wine` loader that refuses
        # WINEARCH=win32 and runs 32-bit guests inside a win64 prefix instead. The
        # choice is made here from the loader's ELF class, before any guest launch,
        # and is recorded in the plan. A wine64-only host is still refused, because
        # Chimera cannot prove that loader supports 32-bit guests at all.
        loader = _tool("wine")
        server = managed["server"] if managed else _tool("wineserver64", "wineserver")
        supported, why = _win32_prefix_support(loader)
        if supported:
            wow64_mode = "win32-prefix"
            report["wow64_note"] = "win32 prefix selected deterministically for 32-bit PE; " + why
        elif loader is not None:
            winearch = "win64"
            report["winearch"] = "win64"
            report["guest_bits"] = 32
            wow64_mode = "new-wow64"
            report["wow64_note"] = ("32-bit PE runs inside a win64 prefix through Wine's new WoW64 support; "
                                    + why)
        else:
            wow64_mode = "win32-prefix"
            report["wow64_note"] = "win32 prefix requires a 'wine' loader supporting win32 prefixes"
    report["wow64_mode"] = wow64_mode
    report["managed_runtime"] = managed
    report["translator"] = translator
    report["app_path"] = str(src.resolve(strict=True))
    report["tools"] = {"wine": loader, "wineserver": server}
    if not loader or not server:
        raise ValueError("wine requires wine64/wine (win32 prefix requires 'wine') and matching wineserver on PATH")
    if winearch == "win32" and os.path.basename(loader).lower().startswith("wine64"):
        raise ValueError("wine64 loader cannot be assumed to support a win32 prefix; provide a classic 'wine' binary")

    from .artifact_inspection import inspect_artifact
    from .d3d_bridge import local_display
    artifact = inspect_artifact(src)
    apis = sorted(set(artifact.graphics_apis or ()))
    deps = [str(d) for d in (artifact.dependencies or ())]
    report["direct_dll_imports_count"] = len(deps)
    report["dll_names"] = deps[:64]
    report["dependencies_unverified"] = True
    report["imports_note"] = ("Bounded PE normal and delay-load import descriptors only (DT_NEEDED does not apply to PE); "
                              "LoadLibrary-loaded DLLs and transitive DLL dependencies can be absent")

    _bridge_graphics(report, src, args, artifact, apis, gui)
    if gui:
        display = local_display()
        if not display:
            raise ValueError("GUI executable requires a local display socket; display unavailable")
        report["display_environment"] = display
        report["gui_scope"] = "display socket detected; GUI rendering unverified"

    inner_command = [loader, str(src), *args]
    inner_init = [loader, r"C:\windows\system32\wineboot.exe", "-i"]
    if translator:
        command = [translator["path"], *inner_command]
        initialize = [translator["path"], *inner_init]
    else:
        command = inner_command
        initialize = inner_init
    report.update(command=command, initialize=initialize,
                  admitted=True, reason=("Wine tools and selected graphics bridge preflight recorded; runtime compatibility unverified"
                                         if report["bridge_selected"] in ("dxvk", "vkd3d")
                                         else "Wine tools found; runtime, graphics bridges and DLLs unverified"))
    report["wine_identity"] = app_identity(report)


def run_wine(plan, timeout, *, fresh_prefix=False):
    """One deadline covers lock, optional initialization and a single app launch."""
    deadline = time.monotonic() + timeout
    bridge = plan.get("d3d_bridge")
    vkd3d = plan.get("vkd3d_bridge")
    winearch = plan.get("winearch", "win64")
    if winearch not in ("win64", "win32"):
        raise ValueError("plan winearch must be win64 or win32")
    try:
        with prefix_session(plan, deadline, fresh=fresh_prefix or bool(bridge) or bool(vkd3d)) as session:
            prefix = str(session.path)
            managed = plan.get("managed_runtime")
            # Do not forward arbitrary caller credentials or loader overrides.
            # Preserve GUI transport for trusted local Wine/WSLg, then inject
            # only the managed runtime's validated overrides and detected display.
            from .sandbox import sanitized_env
            env = sanitized_env(allow_gui=True)
            if managed:
                env.update(managed["child_env_overrides"])
            if bridge or vkd3d or plan.get("child_env_overrides"):
                env.update(VK_LOADER_LAYERS_DISABLE="~implicit~", **plan.get("child_env_overrides", {}))
            if plan.get("display_environment"):
                env.update(plan["display_environment"])
            env.update(WINEPREFIX=prefix, WINEARCH=winearch, WINEDEBUG="-all",
                       WINEDLLOVERRIDES="mscoree,mshtml=", WINESERVER=plan["tools"]["wineserver"])
            server = plan["tools"]["wineserver"]
            quiet = dict(env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
            def remaining():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(plan["command"], timeout)
                return left
            initialized = not session.cold
            was_cold = session.cold
            cleanup_ok = True
            try:
                if session.cold:
                    if winearch == "win64":
                        seed_zlib(session.path, managed)
                    with tempfile.TemporaryFile() as log:
                        setup = subprocess.run(plan["initialize"], cwd=prefix, timeout=remaining(),
                                               **{**quiet, "stderr": log})
                        if setup.returncode:
                            log.seek(max(0, log.seek(0, os.SEEK_END) - 2048))
                            detail = log.read(2048).decode(errors="replace").strip()
                            raise RuntimeError(f"Wine prefix initialization failed ({setup.returncode}); "
                                               f"guest not launched. {detail!r}")
                    initialized = True
                logs = None
                log_kind = "DXVK"
                if bridge or vkd3d:
                    if not session.cold:
                        raise RuntimeError("Graphics bridge requires a distinct fresh Wine prefix")
                    if bridge:
                        from .d3d_bridge import stage_d3d
                        logs = stage_d3d(session.path, bridge, env)
                    else:
                        from .vkd3d_bridge import stage_vkd3d
                        logs = stage_vkd3d(session.path, vkd3d, env)
                        log_kind = "VKD3D-Proton"
                child = subprocess.run(plan["command"], cwd=plan["cwd"], env=env, timeout=remaining())
                if logs is not None:
                    from .d3d_bridge import bridge_log
                    text = bridge_log(logs)
                    if log_kind != "DXVK" and "absent" in text:
                        text = f"chimera: {log_kind} staged into fresh prefix; bridge runtime use unverified without log proof"
                    print(text, file=sys.stderr)
                return child.returncode if child.returncode >= 0 else 128 - child.returncode
            finally:
                # Lock remains held while stopping only this prefix's server.
                for option in ("-k", "-w"):
                    try:
                        subprocess.run([server, option], timeout=5, check=True, **quiet)
                    except (OSError, subprocess.SubprocessError) as exc:
                        cleanup_ok = False
                        print(f"chimera: wineserver {option} cleanup failed ({exc})", file=sys.stderr)
                if not cleanup_ok:
                    session.invalidate()
                elif was_cold and initialized:
                    # Registry files are flushed by the Wine server at shutdown.
                    session.mark_ready()
    except subprocess.TimeoutExpired:
        print("chimera: Wine timed out; no retry or fallback", file=sys.stderr)
        return 124


def plan_wine_mesh(target_or_path, host_or_ctx=None, guest_args=(), **opts) -> dict:
    """Mesh-schema adapter: (target_or_path, host_or_ctx, ...) -> plan dict."""
    import platform
    from .runner import host_architecture
    path = Path(getattr(target_or_path, "path", target_or_path))
    system = platform.system()
    arch = host_architecture()
    if host_or_ctx is not None:
        system = getattr(host_or_ctx, "os", None) or (host_or_ctx.get("host_os") if isinstance(host_or_ctx, dict) else None) or system
        arch = getattr(host_or_ctx, "isa", None) or (host_or_ctx.get("host_arch") if isinstance(host_or_ctx, dict) else None) or arch
        if isinstance(arch, list):
            arch = arch[0] if arch else host_architecture()
    report = {"input": str(path), "backend": "wine", "host_arch": arch, "guest_arch": None,
              "interpreter": None, "admitted": False, "reason": None, "command": None}
    try:
        src = path.resolve(strict=True)
        report["input"] = str(src)
        plan_wine(report, src, tuple(guest_args), system)
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        report.update(admitted=False, reason=str(exc), command=None)
    return report


def run_wine_mesh(plan: dict, timeout: float, *, trust_input: bool = False, fresh_prefix: bool = False, **opts) -> int:
    if not trust_input:
        raise ValueError("run requires trust_input=True")
    if not plan.get("admitted") or not plan.get("command"):
        raise ValueError("refusing to run an unadmitted Wine plan")
    return run_wine(plan, timeout, fresh_prefix=fresh_prefix)
