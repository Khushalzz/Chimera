"""Offline Mach-O planning and explicit trusted CLI execution on Mac or Darling.

No Rosetta install, GUI/bundle launching, downloads, VM creation or remote host.
The adapter handles known macOS executable slices, not arbitrary Darwin code.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import platform
import stat
import struct
import subprocess
import shutil
import sys
import time

from .metadata import classify_binary, THIN, FAT, MACH_CPUS


def _version(value):
    return (value >> 16, (value >> 8) & 255, value & 255)


def _version_string(value):
    return ".".join(map(str, value))


def _mac_slice(f, offset, extent):
    """Called only after bounded structural checks by classify_binary."""
    f.seek(offset)
    magic = f.read(4)
    p, bits = THIN[magic]
    n = 32 if bits == 64 else 28
    header = f.read(n - 4)
    if len(header) != n - 4:
        raise ValueError("truncated Mach-O slice")
    cpu, subtype, kind, ncmd, cmdbytes, _ = struct.unpack_from(p + "6I", header)
    if cmdbytes > extent - n or cmdbytes > 4 * 1024 * 1024 or ncmd > 16384:
        raise ValueError("invalid Mach-O commands")
    table = f.read(cmdbytes)
    if len(table) != cmdbytes:
        raise ValueError("truncated Mach-O commands")
    platform_versions = []
    pos = 0
    for _ in range(ncmd):
        if pos + 8 > len(table):
            raise ValueError("truncated Mach-O command")
        cmd, length = struct.unpack_from(p + "2I", table, pos)
        if length < 8 or length % 4 or length > len(table) - pos:
            raise ValueError("invalid Mach-O command length")
        if cmd == 0x32:  # LC_BUILD_VERSION
            if length < 24:
                raise ValueError("invalid Mach-O build version")
            os_id, minos, _, tools = struct.unpack_from(p + "4I", table, pos + 8)
            if length != 24 + 8 * tools:
                raise ValueError("invalid Mach-O build tools")
            platform_versions.append((os_id, minos))
        elif cmd in (0x24, 0x25, 0x2f, 0x30):  # LC_VERSION_MIN_*
            if length != 16:
                raise ValueError("invalid minimum OS version")
            os_id = {0x24: 1, 0x25: 2, 0x2f: 3, 0x30: 4}[cmd]
            platform_versions.append((os_id, struct.unpack_from(p + "I", table, pos + 8)[0]))
        pos += length
    if pos != len(table):
        raise ValueError("Mach-O command size mismatch")
    arch = MACH_CPUS.get(cpu, (f"unknown-mach-{cpu}", None))[0]
    platform_id = minos = None
    if platform_versions:
        unique = set(platform_versions)
        if len(unique) != 1:
            raise ValueError("ambiguous Mach-O target platform/minimum OS")
        platform_id, minver = unique.pop()
        minos = _version(minver)
    subtype_generic = ((arch == "x86_64" and subtype == 3) or
                       (arch == "aarch64" and subtype in (0, 1)))
    return dict(architecture=arch, cpu_type=cpu, cpu_subtype=subtype,
                generic_cpu=subtype_generic, bits=bits,
                file_type=kind, platform_id=platform_id, minimum_os=minos)


def inspect_macho(path: Path) -> list[dict]:
    """Static load-command metadata. Not a loader or signature validator."""
    if classify_binary(path).format != "Mach-O":
        raise ValueError("requires a Mach-O binary, not an app bundle directory")
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        magic = f.read(4)
        if magic in THIN:
            return [_mac_slice(f, 0, size)]
        if magic not in FAT:
            raise ValueError("input changed during Mach-O inspection")
        p, bits = FAT[magic]
        count = struct.unpack(p + "I", f.read(4))[0]
        if not 1 <= count <= 32:
            raise ValueError("invalid Mach-O slice count")
        fmt = struct.Struct(p + ("IIQQII" if bits == 64 else "IIIII"))
        table = f.read(count * fmt.size)
        if len(table) != count * fmt.size:
            raise ValueError("truncated universal header")
        result = []
        for i in range(count):
            cpu, subtype, offset, extent, _, *_ = fmt.unpack_from(table, i * fmt.size)
            if offset < 8 + len(table) or extent < 28 or offset + extent > size:
                raise ValueError("invalid Mach-O slice extent")
            slice_ = _mac_slice(f, offset, extent)
            if (slice_["cpu_type"], slice_["cpu_subtype"]) != (cpu, subtype):
                raise ValueError("universal CPU/subtype mismatch")
            result.append(slice_)
        return result


def _host_arch():
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(),
                                                      platform.machine().lower())


def _host_mac_version():
    # mac_ver reads the Apple's SystemVersion plist, not a process.
    value = platform.mac_ver()[0].split(".")
    if not value or len(value) > 3 or not all(v.isdecimal() for v in value):
        raise ValueError("macOS version could not be determined")
    return tuple(int(v) for v in value) + (0,) * (3 - len(value))


def make_macho_plan(path: Path, backend: str, *, darling_prefix: Path | None = None,
                    darling: str | None = None, guest_args: tuple[str, ...] = ()) -> dict:
    host_os, host = platform.system(), _host_arch()
    report = dict(input=str(path), format=None, backend=backend, host_os=host_os,
                  host_arch=host, guest_arch=None, slices=[], selected_slice=None,
                  command=None, admitted=False, executes_guest=False, translation=False,
                  runtime_verified=False, reason=None)
    try:
        if backend not in ("mac-native", "darling"):
            raise ValueError("choose mac-native or darling explicitly")
        if backend != "darling" and (darling_prefix is not None or darling is not None):
            raise ValueError("Darling settings are only for the darling backend")
        src = Path(path).resolve(strict=True)
        if not src.is_file():
            raise ValueError("input must be a regular Mach-O executable file")
        slices = inspect_macho(src)
        report.update(input=str(src), format="Mach-O", slices=slices)
        selected = [s for s in slices if s["architecture"] == host]
        if host not in ("x86_64", "aarch64") or len(selected) != 1:
            raise ValueError("requires exactly one matching x86_64/arm64 slice; foreign ISA not implemented")
        chosen = selected[0]
        report.update(guest_arch=host, selected_slice=chosen)
        if chosen["file_type"] != 2 or not chosen["generic_cpu"] or chosen["bits"] != 64:
            raise ValueError("requires a generic 64-bit MH_EXECUTE slice")
        if chosen["platform_id"] != 1 or chosen["minimum_os"] is None:
            raise ValueError("requires explicit macOS platform version; iOS/Catalyst/unknown unsupported")
        if not os.access(src, os.X_OK):
            raise ValueError("input must already have executable permission")
        if backend == "mac-native":
            if host_os != "Darwin":
                raise ValueError("mac-native requires a real macOS host")
            release = _host_mac_version()
            if release < chosen["minimum_os"]:
                raise ValueError("host macOS older than executable's declared minimum")
            # Fat binaries can include incompatible ARM64e/x86_64h variants.
            # Select exact host ISA explicitly and let the native loader validate.
            command = [str(src), *guest_args]
            report["host_macos_version"] = _version_string(release)
            reason = "matching macOS executable slice; code signing, loader, dependencies and behavior unverified"
        else:
            if host_os != "Linux":
                raise ValueError("darling requires Linux; WSL/VM capability must be tested separately")
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                raise ValueError("darling adapter refuses privileged caller")
            if darling_prefix is None:
                raise ValueError("darling requires explicit pre-provisioned --darling-prefix")
            prefix = Path(darling_prefix).resolve(strict=True)
            if not prefix.is_dir():
                raise ValueError("darling prefix must already be a directory")
            executable = shutil.which(darling or "darling")
            if not executable:
                raise ValueError("darling not installed; provision manually")
            exe = Path(executable).resolve(strict=True)
            if exe.stat().st_mode & (stat.S_ISUID | stat.S_ISGID):
                raise ValueError("darling adapter refuses set-ID launcher; use rootless installation")
            command = [str(exe), "exec", str(src), *guest_args]
            report.update(darling_prefix=str(prefix), darling=str(exe),
                          status_command=[str(exe), "status", "--json"])
            reason = "matching Mach-O and installed Darling launcher; read-only runtime status, prefix and dependencies unverified"
        report.update(admitted=True, command=command, reason=reason)
    except (OSError, ValueError, RuntimeError, KeyError, struct.error) as exc:
        report.update(admitted=False, command=None, reason=str(exc))
    return report


def _darling_env(prefix):
    # Never inherit loader overrides, API tokens or unrelated application
    # configuration. This is not a sandbox; Darling exposes host filesystem.
    keys = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR")
    env = {k: os.environ[k] for k in keys if k in os.environ}
    env.update(DPREFIX=prefix, DARLING_ROOTLESS="1")
    return env


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired("Mach-O backend", 0)
    return remaining


def _verify_darling(plan, env, deadline):
    probe = subprocess.run(plan["status_command"], check=False, timeout=_remaining(deadline),
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env=env, shell=False)
    if probe.returncode:
        raise RuntimeError("Darling status failed: " + probe.stderr.strip()[:500])
    try:
        status = json.loads(probe.stdout)
        mode, prefix, image, container = (status[k] for k in ("mode", "prefix", "image", "container"))
        arch = {"aarch64": "arm64", "x86_64": "x86_64"}[plan["guest_arch"]]
        if (status["schema"] != 1 or status["darling"]["setuid"] is not False or
            mode["selected"] != "rootless" or mode["privilege"] != "unprivileged"):
            raise ValueError("Darling status must report current non-set-ID rootless mode")
        if (prefix["state"] != "initialized" or prefix["owned_by_user"] is not True or
            Path(prefix["path"]).resolve() != Path(plan["darling_prefix"])):
            raise ValueError("Darling prefix is not a matching initialized user-owned prefix")
        if image["exists"] is not True or arch not in image["slices"]:
            raise ValueError("Darling system image missing matching architecture")
        if container["running"] is not False:
            raise ValueError("Darling prefix already running; select a dedicated idle prefix")
        if status["host"]["userns_allowed"] is not True:
            raise ValueError("Darling requires allowed user namespaces")
    except (ValueError, KeyError, TypeError) as exc:
        raise RuntimeError(f"Darling capabilities rejected: {exc}") from exc


def execute_macho(path: Path, backend: str, *, trust_input=False, timeout=120.0,
                  darling_prefix=None, darling=None, guest_args=()) -> int:
    if trust_input is not True:
        raise ValueError("run requires --trust-input; execution is not sandboxed")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    plan = make_macho_plan(path, backend, darling_prefix=darling_prefix,
                           darling=darling, guest_args=guest_args)
    if not plan["admitted"]:
        raise ValueError(plan["reason"])
    deadline = time.monotonic() + timeout
    env = None
    try:
        if backend == "darling":
            env = _darling_env(plan["darling_prefix"])
            _verify_darling(plan, env, deadline)
        result = subprocess.run(plan["command"], check=False, timeout=_remaining(deadline),
                                env=env, shell=False)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except subprocess.TimeoutExpired:
        print("chimera: backend process timed out; guest/container may remain; no retry or fallback",
              file=sys.stderr)
        return 124



def _router_darling_env(prefix, executable):
    env = _darling_env(prefix)
    # Only this configured runtime's bin directory plus system tools.
    env["PATH"] = str(Path(executable).parent) + ":/usr/bin:/bin"
    return env


def make_router_macho_plan(path, backend, *, guest_args=(), runtime_hint=None, translated_process=None):
    """Read-only router adapter. Darling status is the documented non-starting query.

    Local user-installed runtime must be pinned once; system non-set-ID launcher
    may be discovered passively. Never initialize or shut down a user's prefix.
    """
    if backend == "mac-native":
        plan = make_macho_plan(path, backend, guest_args=guest_args)
        if plan.get("admitted") and translated_process is True:
            plan["reason"] += "; calling process already runs under Rosetta, no installation or foreign-ISA substitution"
        return plan
    report = {"backend": backend, "input": str(path), "admitted": False, "command": None,
              "reason": None, "executes_guest": False}
    try:
        if backend != "darling" or platform.system() != "Linux":
            raise ValueError("Darling adapter requires Linux")
        if os.geteuid() == 0:
            raise ValueError("Darling adapter refuses privileged caller")
        runtime = os.environ.get("CHIMERA_DARLING_EXECUTABLE") or runtime_hint
        if not runtime:
            raise ValueError("Darling not installed/detected; provision a rootless local build manually")
        from .microvm_backend import trusted_runtime_file
        digest = os.environ.get("CHIMERA_DARLING_SHA256")
        exe = trusted_runtime_file(runtime, arch=_host_arch(), digest=digest)
        raw_prefix = os.environ.get("CHIMERA_DARLING_PREFIX")
        if not raw_prefix:
            raise ValueError("configure CHIMERA_DARLING_PREFIX to a dedicated, initialized idle rootless prefix")
        original = Path(raw_prefix)
        if not original.is_absolute() or original.is_symlink():
            raise ValueError("Darling prefix must be an absolute real directory")
        prefix = original.resolve(strict=True)
        st = prefix.stat()
        if (not prefix.is_dir() or st.st_uid != os.geteuid() or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or prefix in (Path("/"), Path.home()) or Path.home().is_relative_to(prefix)):
            raise ValueError("Darling prefix must be a dedicated user-owned directory")
        report = make_macho_plan(path, backend, darling_prefix=prefix, darling=str(exe), guest_args=guest_args)
        if not report["admitted"]:
            return report
        _verify_darling(report, _router_darling_env(str(prefix), exe), time.monotonic() + 8)
        report.update(status_verified=True, runtime_verified=False, host_filesystem_shared=True,
                      reason="matching Mach-O; actual rootless status confirmed initialized idle prefix and compatible image. Host filesystem remains visible; application compatibility unverified")
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        report.update(admitted=False, command=None, reason=str(exc))
    return report


def run_router_macho(plan, timeout, *, trust_input=False):
    if trust_input is not True:
        raise ValueError("run requires --trust-input; execution is not sandboxed")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    if not plan.get("admitted") or not plan.get("command"):
        raise ValueError(plan.get("reason") or "Mach-O plan unavailable")
    deadline = time.monotonic() + timeout
    env = None
    try:
        if plan["backend"] == "darling":
            from .microvm_backend import trusted_runtime_file
            exe = trusted_runtime_file(plan["darling"], arch=_host_arch(), digest=os.environ.get("CHIMERA_DARLING_SHA256"))
            env = _router_darling_env(plan["darling_prefix"], exe)
            _verify_darling(plan, env, deadline)  # reject if another app started meantime
        result = subprocess.run(plan["command"], check=False, timeout=_remaining(deadline), env=env, shell=False)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except subprocess.TimeoutExpired:
        print("chimera: backend timed out; container may remain; no retry or fallback", file=sys.stderr)
        return 124


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    guest_args = ()
    if "--" in argv:
        cut = argv.index("--")
        guest_args, argv = tuple(argv[cut+1:]), argv[:cut]
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("plan", "run"):
        p = sub.add_parser(action)
        p.add_argument("input", type=Path)
        p.add_argument("--backend", choices=("mac-native", "darling"), required=True)
        p.add_argument("--darling-prefix", type=Path)
        p.add_argument("--darling")
        if action == "run":
            p.add_argument("--trust-input", action="store_true")
            p.add_argument("--timeout", type=float, default=120)
    args = parser.parse_args(argv)
    kwargs = dict(darling_prefix=args.darling_prefix, darling=args.darling, guest_args=guest_args)
    try:
        if args.action == "plan":
            report = make_macho_plan(args.input, args.backend, **kwargs)
            print(json.dumps(report, indent=2))
            return 0 if report["admitted"] else 1
        return execute_macho(args.input, args.backend, trust_input=args.trust_input,
                             timeout=args.timeout, **kwargs)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
