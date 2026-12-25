"""Local Android readiness and conservative ATL direct-launch adapter.

Never ADB, remote devices, kernel changes, session/container starts or installs.
Waydroid cannot atomically refuse package replacement through its user CLI,
so this adapter reports its readiness but deliberately does not install.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from .android_manifest import read_manifest
from .runner import elf_metadata

_NATIVE = {"x86_64": "x86_64", "aarch64": "arm64-v8a", "x86": "x86", "armv7": "armeabi-v7a"}
_NODES = ("/dev/binder", "/dev/anbox-binder", "/dev/binderfs/binder", "/dev/binderfs/anbox-binder",
          "/dev/hwbinder", "/dev/vndbinder", "/dev/binderfs/hwbinder", "/dev/binderfs/vndbinder")
_ALLOWED = {"waydroid", "android-translation-layer"}


def _sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for b in iter(lambda: f.read(1024*1024), b""):
            h.update(b)
    return h.hexdigest()


def _probe(cmd, timeout=8):
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, shell=False,
                              text=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        raise ValueError("Android readiness probe timed out") from exc
    if proc.returncode or proc.stderr.strip() or len(proc.stdout) > 65536:
        raise ValueError(f"read-only Android readiness probe failed: {cmd[-1]}")
    return proc.stdout.strip()


def _which(name, prefix=()):
    if name not in _ALLOWED:
        raise ValueError("unsupported local Android runtime")
    if not prefix:
        path = shutil.which(name)
        return str(Path(path).resolve(strict=True)) if path else None
    try:
        path = _probe([*prefix, "/usr/bin/which", name])
        if not path.startswith("/") or "\n" in path:
            return None
        return path
    except (OSError, ValueError):
        return None


def _binder_nodes(prefix=()):
    if prefix:
        result = []
        for node in _NODES:
            try:
                _probe([*prefix, "/usr/bin/test", "-c", node])
                result.append(node)
            except (OSError, ValueError):
                pass
        return result
    found = []
    for node in _NODES:
        try:
            if stat.S_ISCHR(Path(node).stat().st_mode):
                found.append(node)
        except OSError:
            pass
    return found


def _status(text):
    result = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            if key in ("Session", "Container", "Vendor type"):
                if key in result:
                    raise ValueError("ambiguous Waydroid status")
                result[key] = value.strip()
    return result


def _check_manifest(manifest):
    if manifest["requires_splits"]:
        raise ValueError("APK requires split dependencies; single standalone APK only")
    if manifest["test_only"]:
        raise ValueError("test-only Android package unsupported")
    if len(manifest["launchers"]) != 1:
        raise ValueError("requires one enabled exported MAIN/LAUNCHER activity")


def _sdk_gate(manifest, sdk):
    if type(sdk) is not int or not 1 <= sdk <= 999 or sdk < manifest["min_sdk"] or (
        manifest["max_sdk"] is not None and sdk > manifest["max_sdk"]
    ):
        raise ValueError("runtime SDK outside declared manifest range")


def _abi_gate(apk_abis, runtime_abis, host_isa):
    if apk_abis is None:
        raise ValueError("APK native ABI metadata unavailable")
    same = _NATIVE.get(host_isa)
    if not same or same not in runtime_abis:
        raise ValueError("runtime's matching-ISA advertised ABI unavailable")
    if apk_abis and same not in apk_abis:
        raise ValueError("APK requires different native ABI; foreign native bridge not verified")


def _local_display():
    candidates = []
    wayland = os.environ.get("WAYLAND_DISPLAY")
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if wayland:
        if wayland.startswith("/"):
            candidates.append(Path(wayland))
        elif runtime and "/" not in wayland and wayland not in (".", ".."):
            candidates.append(Path(runtime) / wayland)
    x11 = re.fullmatch(r":([0-9]+)(?:\.[0-9]+)?", os.environ.get("DISPLAY",""))
    if x11:
        candidates.append(Path("/tmp/.X11-unix") / ("X" + x11.group(1)))
    for path in candidates:
        try:
            if stat.S_ISSOCK(path.stat().st_mode):
                return True
        except OSError:
            pass
    return False


def _profile(exe, host, manifest, target):
    path = Path.home() / ".chimera" / "runtimes" / "atl.json"
    if not path.is_file():
        raise ValueError("ATL SDK/framework capabilities unknown; need operator-validated local atl.json")
    with path.open("rb") as f:
        raw = f.read(32769)
    if len(raw) > 32768:
        raise ValueError("oversized ATL capability profile")
    obj = json.loads(raw)
    if (not isinstance(obj, dict) or not isinstance(obj.get("validation"), str) or
        not obj["validation"] or obj.get("sha256") != _sha(exe) or
        obj.get("path") != exe or obj.get("abi") != _NATIVE.get(host.isa)):
        raise ValueError("ATL executable/profile mismatch or missing validation provenance")
    if elf_metadata(Path(exe))["guest_arch"] != host.isa:
        raise ValueError("ATL executable ISA differs from host")
    _sdk_gate(manifest, obj.get("sdk"))
    _abi_gate(target.native_abis, [obj["abi"]], host.isa)
    for field in ("required_features", "required_libraries"):
        offered = obj.get(field)
        if not isinstance(offered, list) or not all(isinstance(x,str) for x in offered):
            raise ValueError("invalid operator ATL capability profile")
        if set(manifest[field]) - set(offered):
            raise ValueError("ATL profile does not validate required " + field)
    return obj


def plan_android(target, host, *, guest_args=(), sysroot=None):
    """Read-only preflight; successful route only for explicitly profiled ATL."""
    report = dict(backend=None, command=None, reason=None, candidates=[],
                  manifest=None, binder_nodes=[], executes_guest=False,
                  application_behavior_verified=False, installs_package=False,
                  requires_install_consent=True, host=host.os, host_isa=host.isa)
    def decision(backend, status, reason):
        report["candidates"].append(dict(backend=backend,status=status,reason=reason))
    if guest_args or sysroot is not None:
        report["reason"] = "APK does not accept POSIX arguments or a Linux sysroot"
        return report
    try:
        manifest = getattr(target, "details", {}).get("manifest") or read_manifest(Path(target.path))
        report["manifest"] = manifest
    except (OSError, ValueError) as exc:
        report["manifest_error"] = str(exc)
        manifest = None
    prefix = ()
    if host.os == "Windows":
        if target.distro not in host.wsl2 or "wsl2" not in host.tools:
            report["reason"] = "No native Windows APK adapter; place APK in an explicitly selected registered local WSL2 distro or supported Linux runtime"
            decision("waydroid", "unverified", report["reason"])
            decision("atl", "unverified", report["reason"])
            return report
        prefix = (host.tools["wsl2"], "--distribution",target.distro,"--exec")
        report["distro"] = target.distro
        try:
            report["host_isa"] = elf_metadata(Path(Path(target.path).anchor) / "usr/bin/env")["guest_arch"]
        except (OSError, ValueError):
            report["reason"] = "Cannot verify chosen local WSL Linux architecture"
            return report
    elif host.os != "Linux":
        report["reason"] = "Local Android adapter requires Linux; no remote fallback"
        return report
    binder = _binder_nodes(prefix)
    report["binder_nodes"] = binder
    waydroid = _which("waydroid",prefix)
    atl = _which("android-translation-layer",prefix)
    report["tools"] = dict(waydroid=waydroid, atl=atl)
    if not waydroid:
        decision("waydroid","missing","Waydroid executable absent; Binder nodes: " + (", ".join(binder) or "none"))
    elif waydroid != "/usr/bin/waydroid":
        decision("waydroid","unverified","Only the system Waydroid command may run readiness probes")
    elif not any(x.endswith("/binder") or x.endswith("/anbox-binder") for x in binder):
        decision("waydroid","incompatible","No active Binder character device")
    else:
        try:
            status = _status(_probe([*prefix,waydroid,"status"]))
            report["waydroid_status"] = status
            if status.get("Session") != "RUNNING" or status.get("Container") != "RUNNING":
                raise ValueError("Waydroid session and container must already be RUNNING")
            sdk_raw = _probe([*prefix,waydroid,"prop","get","ro.build.version.sdk"])
            abi_raw = _probe([*prefix,waydroid,"prop","get","ro.product.cpu.abilist"])
            if not sdk_raw.isdecimal() or not re.fullmatch(r"[A-Za-z0-9_-]+(?:,[A-Za-z0-9_-]+)*",abi_raw):
                raise ValueError("Waydroid guest SDK/ABI unavailable")
            sdk,abis = int(sdk_raw),abi_raw.split(",")
            report["waydroid_guest"] = dict(sdk=sdk,abis=abis)
            if manifest is None:
                raise ValueError("APK manifest unavailable")
            _check_manifest(manifest)
            _sdk_gate(manifest,sdk)
            _abi_gate(target.native_abis,abis,report["host_isa"])
            output = _probe([*prefix,waydroid,"app","list"])
            exists = f"packageName: {manifest['package']}" in output.splitlines()
            report["waydroid_launchable_package_list_contains_target"] = exists
            if exists:
                raise ValueError("package already present; refusing replacement")
            raise ValueError("Waydroid app list excludes non-launchable packages and install cannot atomically refuse replacement; automatic install disabled")
        except (OSError,ValueError) as exc:
            decision("waydroid","unverified",str(exc))
    if not atl:
        decision("atl","missing","Android Translation Layer executable absent")
    elif prefix:
        decision("atl","unverified","ATL observed in chosen WSL2 distro; run Chimera inside it with a validated local capability profile")
    elif manifest is None:
        decision("atl","unverified","APK manifest unavailable")
    else:
        try:
            if os.geteuid() == 0 or Path(atl).stat().st_mode & (stat.S_ISUID|stat.S_ISGID):
                raise ValueError("ATL must run as a nonprivileged user")
            if not _local_display():
                raise ValueError("no verified local Wayland/X11 socket available")
            _check_manifest(manifest)
            profile = _profile(atl,host,manifest,target)
            activity = manifest["launchers"][0].replace(".","/")
            report.update(backend="atl",command=[atl,target.path,"-l",activity],
                          reason="ATL binary matched locally validated capability profile; app behavior unverified",
                          apk_sha256=_sha(target.path),atl_sha256=profile["sha256"],
                          atlas_capability_source="operator-validated local profile", profile_sdk=profile["sdk"])
            decision("atl","available",report["reason"])
        except (OSError,ValueError,RuntimeError) as exc:
            decision("atl","unverified",str(exc))
    if not report["backend"]:
        report["reason"] = "; ".join(f"{c['backend']}: {c['reason']}" for c in report["candidates"])
    return report


def run_android(plan, timeout, *, trust_input=False, allow_install=False):
    if not trust_input or not allow_install:
        raise ValueError("local Android run requires --trust-input and --allow-install for fresh app data")
    if plan["backend"] != "atl" or not plan["command"]:
        raise ValueError("no admitted local Android launch")
    if _sha(plan["command"][0]) != plan["atl_sha256"] or _sha(plan["command"][1]) != plan["apk_sha256"]:
        raise ValueError("runtime or APK changed since preflight")
    # Fresh private per-run data/cache; no package install, no desktop files,
    # no overwrites. Keep scratch for diagnosis; never delete caller data.
    root = Path(tempfile.mkdtemp(prefix="chimera-atl-"))
    cache = root / "cache"
    cache.mkdir()
    data = root / "data"
    data.mkdir()
    env = {k:v for k,v in os.environ.items() if not k.startswith("ANDROID_")}
    env.update(ANDROID_APP_DATA_DIR=str(data), XDG_CACHE_HOME=str(cache))
    for key in ("RUN_FROM_BUILDDIR","LD_PRELOAD","LD_LIBRARY_PATH"):
        env.pop(key,None)
    if not env.get("DBUS_SESSION_BUS_ADDRESS","unix:").startswith("unix:"):
        env.pop("DBUS_SESSION_BUS_ADDRESS",None)
    if not re.fullmatch(r":([0-9]+)(?:\.[0-9]+)?",env.get("DISPLAY","")):
        env.pop("DISPLAY",None)
    try:
        proc = subprocess.run(plan["command"], timeout=timeout, check=False, shell=False, env=env)
    except subprocess.TimeoutExpired:
        return 124
    return proc.returncode if proc.returncode >= 0 else 128-proc.returncode
