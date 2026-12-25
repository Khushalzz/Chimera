"""Explicit external Wine route for trusted x64 Windows executables."""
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


def _tool(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return os.path.abspath(path)
    return None


def plan_wine(report, src, args, system):
    """Inspect only. Discover tools on PATH without spawning them."""
    report.update(execution_kind="external-compatibility", format=None,
                  requires_trust=True, sandboxed=False, fallback=False,
                  cwd=os.getcwd(), graphics="console-only; GPU support unverified",
                  cpu_translation=False, prefix="owner-private per-app/runtime durable prefix; --fresh-prefix for disposable isolation", default_timeout=120)
    info = classify_binary(src)
    report["format"] = info.format
    if info.format != "PE":
        raise ValueError("wine requires a Windows PE executable")
    report["guest_arch"] = info.architectures[0]
    if info.kind != "executable" or info.abi not in ("Windows console hint", "Windows GUI hint"):
        raise ValueError("wine requires a Windows console or GUI executable, excluding DLL and driver images")
    gui = info.abi == "Windows GUI hint"
    if info.bits != 64 or report["guest_arch"] != "x86_64":
        raise ValueError("wine requires x86_64 PE32+")
    if system != "Linux" or report["host_arch"] != "x86_64":
        raise ValueError("wine requires an x86_64 Linux host; CPU translation unavailable")
    if src.suffix.lower() != ".exe":
        raise ValueError("wine requires an explicit .exe filename")
    managed = managed_wine_runtime()
    loader = managed['loader'] if managed else _tool("wine64", "wine")
    server = managed['server'] if managed else _tool("wineserver64", "wineserver")
    report['managed_runtime'] = managed
    report["tools"] = {"wine": loader, "wineserver": server}
    if not loader or not server:
        raise ValueError("wine requires wine64 or wine and matching wineserver on PATH")
    from .artifact_inspection import inspect_artifact
    from .d3d_bridge import local_display, plan_d3d
    from .gpu_capabilities import automatic_preflight
    artifact = inspect_artifact(src)
    apis = set(artifact.graphics_apis or ())
    bridge = plan_d3d(src, args, artifact)
    if bridge:
        report.update(d3d_bridge=bridge, graphics="DXVK D3D11 to Vulkan external compatibility",
                      child_env_overrides=bridge["child_env_overrides"],
                      display_environment=bridge["display_environment"],
                      prefix="distinct owner-private disposable Wine prefix for this D3D bridge run")
    elif gui or apis & {"Vulkan", "OpenGL", "OpenGL ES", "EGL", "DXGI", "Direct2D"}:
        gpu = automatic_preflight()
        gpu["target_fingerprint"] = ("GUI subsystem hint" if gui else
                                     "direct graphics library imports: " + ", ".join(sorted(apis)))
        if "Vulkan" in apis:
            if gpu["preflight"]["selection"] == "undetermined":
                report["graphics_preflight"] = gpu
                raise ValueError("direct Vulkan PE preflight unavailable: " + gpu["preflight"]["reason"])
            report["child_env_overrides"] = gpu["preflight"]["child_env_overrides"]
            report["graphics"] = "direct Vulkan PE import; WineVulkan compatibility unverified"
        else:
            gpu["preflight"]["child_env_overrides"] = {}
            gpu["preflight"]["reason"] += " Diagnostic only: no graphics bridge selected."
            report["graphics"] = "graphics/GUI hint; GPU preflight diagnostic only, no DXVK injected"
        report["graphics_preflight"] = gpu
    if gui:
        display = local_display()
        if not display:
            raise ValueError("GUI executable requires a local display socket; display unavailable")
        report["display_environment"] = display
        report["gui_scope"] = "display socket detected; GUI rendering unverified"
    report.update(command=[loader, str(src), *args],
                  initialize=[loader, r"C:\windows\system32\wineboot.exe", "-i"],
                  admitted=True, reason=("Pinned DXVK and verified Vulkan preflight; runtime compatibility unverified"
                                         if bridge else "Wine tools found; runtime and DLLs unverified"))
    report["wine_identity"] = app_identity(report)


def run_wine(plan, timeout, *, fresh_prefix=False):
    """One deadline covers lock, optional initialization and a single app launch."""
    deadline = time.monotonic() + timeout
    bridge = plan.get("d3d_bridge")
    try:
        with prefix_session(plan, deadline, fresh=fresh_prefix or bool(bridge)) as session:
            prefix = str(session.path)
            managed = plan.get("managed_runtime")
            # Do not forward arbitrary caller credentials or loader overrides.
            # Preserve GUI transport for trusted local Wine/WSLg, then inject
            # only the managed runtime's validated overrides and detected display.
            from .sandbox import sanitized_env
            env = sanitized_env(allow_gui=True)
            if managed:
                env.update(managed["child_env_overrides"])
            if bridge or plan.get("child_env_overrides"):
                env.update(VK_LOADER_LAYERS_DISABLE="~implicit~", **plan.get("child_env_overrides", {}))
            if plan.get("display_environment"):
                env.update(plan["display_environment"])
            env.update(WINEPREFIX=prefix, WINEARCH="win64", WINEDEBUG="-all",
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
                if bridge:
                    from .d3d_bridge import stage_d3d
                    if not session.cold:
                        raise RuntimeError("DXVK requires a distinct fresh Wine prefix")
                    logs = stage_d3d(session.path, bridge, env)
                child = subprocess.run(plan["command"], cwd=plan["cwd"], env=env, timeout=remaining())
                if logs is not None:
                    from .d3d_bridge import bridge_log
                    print(bridge_log(logs), file=sys.stderr)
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
