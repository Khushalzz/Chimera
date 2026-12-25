"""Passive, capability-honest operating-system and backend inventory.

This module reports host observations, not guest compatibility. No discovery
command runs unless the caller explicitly opts into probing an exact trusted
executable; no guests, installers, services or containers are started.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import mmap
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import threading
import time

SCHEMA = 1
VERSION_TIMEOUT_SECONDS = 3.0
VERSION_OUTPUT_LIMIT = 4096

# (candidate command name, reported role, optional version arguments)
# Roles distinguish a named helper/service or system VM from a user-mode
# translator. A listed command is only a candidate; PATH resolves aliases,
# wrappers and unrelated programs too. None means no version invocation here.
BACKEND_COMMANDS = {
    "fex": (("FEX", "user_translator", ("--version",)),
            ("FEXInterpreter", "user_translator_alias", ("--version",)),
            ("FEXLoader", "loader", None), ("FEXServer", "helper", None),
            ("FEXConfig", "configuration", None)),
    "box64": (("box64", "user_translator", ("--version",)),
              ("box32", "related_user_translator", ("--version",))),
    "box86": (("box86", "user_translator", ("--version",)),),
    "felix86": (("felix86", "user_translator", ("--version",)),),
    "qemu": tuple((f"qemu-{isa}{suffix}", "user_emulator", ("--version",))
                  for isa in ("x86_64", "i386", "aarch64", "arm", "riscv64",
                              "ppc", "ppc64", "ppc64le",
                              "mips64", "mips64el", "mips", "mipsel",
                              "s390x", "loongarch64")
                  for suffix in ("", "-static")) +
            tuple((f"qemu-system-{isa}", "system_emulator", ("--version",))
                  for isa in ("x86_64", "i386", "aarch64", "arm", "riscv64")),
    "wine": (("wine", "windows_compatibility", ("--version",)),
             ("wine64", "windows_compatibility", ("--version",)),
             ("wineserver", "helper", ("--version",))),
    "umu": (("umu-run", "launcher", None),),
    "hangover": (("hangover", "named_candidate", None),
                 ("hangover-wine", "named_candidate", ("--version",)),
                 ("wine-hangover", "named_candidate", ("--version",))),
    "darling": (("darling", "macos_compatibility", None),
                ("darlingserver", "helper", None)),
    "atl": (("android-translation-layer", "named_candidate", None),),
    "waydroid": (("waydroid", "android_container", ("--version",)),),
    "bwrap": (("bwrap", "namespace_sandbox", ("--version",)),),
    "proot": (("proot", "userspace_rootfs", ("--version",)),),
    "libkrun": (("krunvm", "related_vm_launcher", ("--version",)),
                ("krun", "named_candidate", None)),
    "muvm": (("muvm", "micro_vm_launcher", ("--version",)),),
}
NOTES = {
    "fex": "A helper or configuration command is not evidence that a translator can execute guests.",
    "box64": "Box32 is identified as related tooling, not as Box64 capability.",
    "box86": "Box86 runs 32-bit x86 guests on 32-bit ARM hosts; its presence does not establish a usable armhf rootfs.",
    "qemu": "User-mode and system-mode executable names are distinct; neither implies a guest ISO, kernel, or supported ABI.",
    "wine": "Wine presence does not identify a particular CPU translation layer.",
    "umu": "A launcher name does not prove Proton, a runtime image, or a working prefix.",
    "hangover": "Ordinary Wine cannot identify Hangover; unprefixed installations may not be detected.",
    "darling": "A named command does not establish macOS application or framework compatibility.",
    "waydroid": "A named command does not establish kernel/container support, Android image or APK ABI.",
    "bwrap": "A named command does not establish permission to create namespaces.",
    "proot": "A named command does not establish availability of a usable root filesystem.",
    "libkrun": "Only related PATH commands are observed, not an installed or loaded libkrun library.",
    "muvm": "A named command does not establish a virtualization device or guest image.",
}


def normalize_isa(machine: str) -> str:
    key = machine.lower().strip()
    if key in ("amd64", "x86_64", "x64"):
        return "x86_64"
    if key in ("arm64", "aarch64"):
        return "aarch64"
    if key in ("x86", "i386", "i486", "i586", "i686"):
        return "x86"
    if key.startswith("armv7"):
        return "armv7"
    if key in ("riscv64", "ppc64le", "ppc64", "s390x", "mips64", "mips",
               "loongarch64", "loong64", "armv6l", "armv8l"):
        return "loongarch64" if key == "loong64" else key
    return "unknown"


def _sysctl_int(name: str) -> int | None:
    """Read a Darwin sysctl through libc, never invoke an external command."""
    try:
        fn = ctypes.CDLL(None, use_errno=True).sysctlbyname
        fn.argtypes = (ctypes.c_char_p, ctypes.c_void_p,
                       ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p,
                       ctypes.c_size_t)
        fn.restype = ctypes.c_int
        value, size = ctypes.c_int(), ctypes.c_size_t(ctypes.sizeof(ctypes.c_int))
        if fn(name.encode("ascii"), ctypes.byref(value), ctypes.byref(size), None, 0) == 0 and size.value == ctypes.sizeof(value):
            return value.value
    except (AttributeError, OSError, ValueError):
        pass
    return None


def _which(name: str) -> str | None:
    try:
        from .runtime_registry import runtime_tool
        path = runtime_tool(name)
        return os.path.abspath(path) if path else None
    except (OSError, ValueError):
        return None


def _wsl_indications(system: str, release: str) -> dict:
    text = release.lower()
    if system == "Linux":
        try:
            with open("/proc/sys/kernel/osrelease", "r", encoding="utf-8") as stream:
                text += " " + stream.read(4096).lower()
        except (OSError, UnicodeError):
            pass
    kernel_hint = system == "Linux" and ("microsoft" in text or "wsl" in text)
    env_hints = {key: bool(os.environ.get(key)) for key in ("WSL_DISTRO_NAME", "WSL_INTEROP")}
    return {
        "linux_kernel_indication": kernel_hint,
        "wsl2_kernel_indication": kernel_hint and ("wsl2" in text or "microsoft-standard" in text),
        "environment_indications": env_hints,
        "windows_wsl_command_path": _which("wsl.exe") if system == "Windows" else None,
        "note": "Command availability does not prove an installed distro; no WSL session is started."
    }


def _rosetta_indications(system: str) -> dict:
    translated = _sysctl_int("sysctl.proc_translated") if system == "Darwin" else None
    arm64 = _sysctl_int("hw.optional.arm64") if system == "Darwin" else None
    return {
        "process_translated": bool(translated) if translated in (0, 1) else None,
        "hardware_arm64_indication": bool(arm64) if arm64 in (0, 1) else None,
        "note": "A missing sysctl is unknown, not a claim that Rosetta is absent."
    }


def _canonical_executable(path: str | os.PathLike) -> tuple[str, str] | None:
    p = Path(path)
    if not p.is_absolute():
        return None
    try:
        p = p.resolve(strict=True)
        if not p.is_file():
            return None
        # Windows can launch a BAT/CMD through a command shell even when
        # subprocess shell=False. Only trust explicit native .exe files.
        if os.name == "nt" and p.suffix.lower() != ".exe":
            return None
        return os.path.normcase(str(p)), str(p)
    except (OSError, ValueError, RuntimeError):
        return None


def _run_version(path: str, args: tuple[str, ...]) -> dict:
    """Run one explicitly trusted version invocation, cap bytes and time.

    A trusted program may still have its own startup behavior. This is not a
    sandbox or a guarantee that the program actually supports this option.
    """
    try:
        proc = subprocess.Popen([path, *args], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                shell=False)
    except (OSError, ValueError) as exc:
        return {"status": "error", "error": str(exc)}
    buf = bytearray()
    limit = threading.Event()
    reader_done = threading.Event()

    def drain():
        try:
            fd = proc.stdout.fileno()
            while True:
                chunk = os.read(fd, min(1024, VERSION_OUTPUT_LIMIT + 1 - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > VERSION_OUTPUT_LIMIT:
                    limit.set()
                    break
        except OSError:
            pass
        finally:
            reader_done.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    deadline = time.monotonic() + VERSION_TIMEOUT_SECONDS
    status = None
    try:
        while proc.poll() is None:
            if limit.is_set():
                status = "output_limit"
                proc.kill()
                break
            if time.monotonic() >= deadline:
                status = "timeout"
                proc.kill()
                break
            time.sleep(0.01)
        try:
            code = proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            code = None
            status = status or "error"
        reader_done.wait(timeout=0.2)
        if limit.is_set():
            status = status or "output_limit"
        status = status or ("ok" if code == 0 and reader_done.is_set() else "error")
        return {"status": status, "returncode": code,
                "output": bytes(buf[:VERSION_OUTPUT_LIMIT]).decode("utf-8", errors="replace"),
                "output_truncated": len(buf) > VERSION_OUTPUT_LIMIT or not reader_done.is_set()}
    finally:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        if proc.stdout is not None:
            proc.stdout.close()


def probe_host_capabilities(*, probe_versions: bool = False,
                            trusted_executables=(), command_names=None) -> dict:
    """JSON-serializable inventory. No subprocess unless explicitly allowlisted.

    Trusted paths must be absolute existing files; on Windows only .exe is
    eligible. A PATH candidate is version-probed only if its current resolved
    path equals one explicitly trusted resolved path. Discovery never trusts
    an arbitrary PATH entry.
    """
    system, release, machine = platform.system(), platform.release(), platform.machine()
    trusted = set()
    if probe_versions:
        for p in trusted_executables:
            canonical = _canonical_executable(p)
            if canonical is None:
                raise ValueError("trusted executable must be an absolute existing executable path")
            trusted.add(canonical[0])
    backends = {}
    # Cache aliases resolving to the same executable/args within this probe.
    version_cache = {}
    for backend, candidates in BACKEND_COMMANDS.items():
        commands = []
        for name, role, args in candidates:
            if command_names is not None and name not in command_names:
                continue
            path = _which(name)
            if path is None:
                continue
            version = {"status": "not_requested"}
            if probe_versions:
                canonical = _canonical_executable(path)
                if args is None:
                    version = {"status": "not_supported_by_probe"}
                elif canonical is None or canonical[0] not in trusted:
                    version = {"status": "not_trusted"}
                else:
                    cachekey = (canonical[0], args)
                    if cachekey not in version_cache:
                        version_cache[cachekey] = _run_version(canonical[1], args)
                    version = version_cache[cachekey]
            commands.append({"name": name, "role": role, "path": path, "version_probe": version})
        backends[backend] = {"status": "commands_found" if commands else "not_found_on_path",
                             "commands": commands}
        if backend in NOTES:
            backends[backend]["note"] = NOTES[backend]
    return {
        "schema": SCHEMA,
        "host": {"os": system, "release": release, "reported_machine": machine,
                 "reported_isa": normalize_isa(machine),
                 "python_pointer_bits": struct.calcsize("P") * 8,
                 "page_size": mmap.PAGESIZE},
        "environment": {"wsl": _wsl_indications(system, release),
                        "rosetta": _rosetta_indications(system),
                        "windows_wow64_indication": bool(os.environ.get("PROCESSOR_ARCHITEW6432")) if system == "Windows" else None},
        "backends": backends,
        "limitations": [
            "PATH observations are candidate command names, not verified installation, functionality, or compatibility.",
            "Reported ISA is the platform machine report; process bit width and translation indications are separate.",
            "No guest was executed and no dependencies were installed, configured, enabled, or modified.",
            "A version probe executes only a caller-allowlisted executable, and that program's startup behavior is not sandboxed.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-versions", action="store_true",
                        help="opt in to version probes on explicitly trusted paths only")
    parser.add_argument("--trust-executable", action="append", default=[], metavar="ABSOLUTE_PATH",
                        help="trust an exact existing executable for this invocation; repeat as needed")
    options = parser.parse_args(argv)
    if options.probe_versions != bool(options.trust_executable):
        parser.error("--probe-versions and one or more --trust-executable paths must be used together")
    try:
        report = probe_host_capabilities(probe_versions=options.probe_versions,
                                         trusted_executables=options.trust_executable)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
