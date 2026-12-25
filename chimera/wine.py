"""Explicit external Wine route for trusted x64 Windows console programs."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from .metadata import classify_binary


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
                  cpu_translation=False, prefix="fresh temporary directory per run")
    info = classify_binary(src)
    report["format"] = info.format
    if info.format != "PE":
        raise ValueError("wine requires a Windows PE executable")
    report["guest_arch"] = info.architectures[0]
    if info.kind != "executable" or info.abi != "Windows console hint":
        raise ValueError("wine requires a console executable, excluding DLL and GUI images")
    if info.bits != 64 or report["guest_arch"] != "x86_64":
        raise ValueError("wine requires x86_64 PE32+")
    if system != "Linux" or report["host_arch"] != "x86_64":
        raise ValueError("wine requires an x86_64 Linux host; CPU translation unavailable")
    if src.suffix.lower() != ".exe":
        raise ValueError("wine requires an explicit .exe filename")
    loader = _tool("wine64", "wine")
    server = _tool("wineserver64", "wineserver")
    report["tools"] = {"wine": loader, "wineserver": server}
    if not loader or not server:
        raise ValueError("wine requires wine64 or wine and matching wineserver on PATH")
    report.update(command=[loader, str(src), *args],
                  initialize=[loader, r"C:\windows\system32\wineboot.exe", "-i"],
                  admitted=True, reason="Wine tools found; runtime and DLLs unverified")


def run_wine(plan, timeout):
    """One deadline covers setup and the sole application launch."""
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix="chimera-wine-") as prefix:
        env = {k: v for k, v in os.environ.items() if not k.startswith("WINE")}
        env.update(WINEPREFIX=prefix, WINEARCH="win64", WINEDEBUG="-all",
                   WINEDLLOVERRIDES="mscoree,mshtml=", WINESERVER=plan["tools"]["wineserver"])
        server = plan["tools"]["wineserver"]
        quiet = dict(env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)
        try:
            with tempfile.TemporaryFile() as log:
                setup = subprocess.run(plan["initialize"], cwd=prefix, timeout=timeout,
                                       **{**quiet, "stderr": log})
                if setup.returncode:
                    log.seek(max(0, log.seek(0, os.SEEK_END) - 2048))
                    detail = log.read(2048).decode(errors="replace").strip()
                    raise RuntimeError(f"Wine prefix initialization failed ({setup.returncode}); "
                                       f"guest not launched. {detail!r}")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(plan["initialize"], timeout)
            child = subprocess.run(plan["command"], cwd=plan["cwd"], env=env, timeout=remaining)
            return child.returncode if child.returncode >= 0 else 128 - child.returncode
        except subprocess.TimeoutExpired:
            print("chimera: Wine timed out; no retry or fallback", file=sys.stderr)
            return 124
        finally:
            # Only the fresh prefix's server. The user's default prefix is never selected.
            for option in ("-k", "-w"):
                try:
                    subprocess.run([server, option], timeout=5, check=True, **quiet)
                except (OSError, subprocess.SubprocessError) as exc:
                    print(f"chimera: wineserver {option} cleanup failed ({exc})", file=sys.stderr)
