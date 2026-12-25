"""Local Android routing: ADB/emulator adapter, conservative Waydroid, and ATL.

Safety invariants:
- Never auto-start emulators, containers, or Waydroid sessions.
- Never connect to remote network ADB endpoints or TCP/IP serials.
- Never retry a failed install or `am start`.
- Never replace an existing package without explicit opt-in (`allow_replace` plus
  `allow_install` on ADB; non-atomic Waydroid checks documented).
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

from .android_adb import ADB_BACKENDS, plan_adb, run_adb
from .android_adb import get_mesh_routes as _adb_mesh_routes
from .android_manifest import _NAME, read_manifest
from .runner import elf_metadata

_NATIVE = {"x86_64": "x86_64", "aarch64": "arm64-v8a", "x86": "x86", "armv7": "armeabi-v7a"}
_NODES = ("/dev/binder", "/dev/anbox-binder", "/dev/binderfs/binder", "/dev/binderfs/anbox-binder",
          "/dev/hwbinder", "/dev/vndbinder", "/dev/binderfs/hwbinder", "/dev/binderfs/vndbinder")
_ALLOWED = {"waydroid", "android-translation-layer"}

UNSUPPORTED_ROUTE_IDS = (
    "unsupported-arm-only-native-apk-on-x86-emulator",
    "unsupported-remote-network-adb-endpoint",
    "unsupported-waydroid-on-non-linux-host",
    "unsupported-ai-studio-hosted-android-runtime",
)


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


def _probe_rc(cmd, timeout=8):
    """Bounded probe allowing nonzero exit codes (e.g. `pm path` on absent pkg)."""
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, shell=False,
                              text=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        raise ValueError("Android package-presence probe timed out") from exc
    if len(proc.stdout or "") > 65536:
        raise ValueError("Android package-presence probe output too large")
    return proc.returncode, (proc.stdout or "").strip()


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


def _plan_adb_route(target, host, *, guest_args=(), sysroot=None, device_serial=None,
                    allow_replace=False, launch_existing=True, install=True):
    return plan_adb(target, host, guest_args=guest_args, sysroot=sysroot,
                    device_serial=device_serial, allow_replace=allow_replace,
                    launch_existing=launch_existing, install=install)


def plan_android(target, host, *, guest_args=(), sysroot=None, device_serial=None,
                 allow_replace=False, launch_existing=None, allow_install=False,
                 backend=None, install=True):
    """Read-only preflight for local Android routes.

    Admits an already-booted ADB device/emulator (including macOS), explicitly
    opted-in Waydroid launch/install plans, or operator-profiled ATL. Without
    opt-in flags Waydroid retains v1.5.0's refusal to install.
    """
    report = dict(backend=None, command=None, reason=None, candidates=[],
                  admitted=False, manifest=None, binder_nodes=[], executes_guest=False,
                  application_behavior_verified=False, installs_package=False,
                  requires_install_consent=True, host=host.os, host_isa=host.isa)
    def decision(b, status, reason):
        report["candidates"].append(dict(backend=b,status=status,reason=reason))
    if guest_args or sysroot is not None:
        report["reason"] = "APK does not accept POSIX arguments or a Linux sysroot"
        return report
    try:
        manifest = getattr(target, "details", {}).get("manifest") or read_manifest(Path(target.path))
        report["manifest"] = manifest
    except (OSError, ValueError) as exc:
        report["manifest_error"] = str(exc)
        manifest = None

    # Track 2 ADB route: native Windows, native Linux, and native macOS.
    want_adb = backend in (None, *ADB_BACKENDS)
    if want_adb and host.os in ("Windows", "Linux", "Darwin") and not getattr(target, "distro", None):
        try:
            adb_plan = _plan_adb_route(
                target, host, guest_args=guest_args, sysroot=sysroot,
                device_serial=device_serial, allow_replace=allow_replace,
                launch_existing=True if launch_existing is None else launch_existing,
                install=install,
            )
        except (OSError, ValueError) as exc:
            adb_plan = None
            report["adb_reason"] = str(exc)
        if adb_plan:
            if adb_plan.get("backend") and adb_plan.get("command"):
                adb_plan["admitted"] = True
                report_adb = dict(adb_plan)
                report_adb["host"] = host.os
                report_adb["host_isa"] = host.isa
                if manifest is not None and not report_adb.get("manifest"):
                    report_adb["manifest"] = manifest
                return report_adb
            report["adb_reason"] = adb_plan.get("reason")
            if adb_plan.get("candidates"):
                for c in adb_plan["candidates"][:1]:
                    decision(c.get("backend", "android-emulator"), c.get("status", "unverified"), c.get("reason", ""))
    elif backend in ADB_BACKENDS:
        report["reason"] = f"ADB route requested but not applicable to host {host.os} with WSL target"
        return report

    if host.os == "Darwin":
        report["reason"] = report.get("adb_reason") or "No ready local ADB device/emulator admitted on macOS"
        if not report["candidates"]:
            decision("android-emulator", "missing", report["reason"])
        return report

    prefix = ()
    if host.os == "Windows":
        if backend == "waydroid" or (device_serial is not None and not target.distro):
            report["reason"] = report.get("adb_reason") or "Windows ADB route unavailable"
            if not report["candidates"]:
                decision("android-emulator", "missing", report["reason"])
            return report
        if target.distro not in host.wsl2 or "wsl2" not in host.tools:
            report["reason"] = "No native Windows APK adapter; place APK in an explicitly selected registered local WSL2 distro or supported Linux runtime"
            if report.get("adb_reason"):
                report["reason"] += f" (local ADB: {report['adb_reason']})"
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
        report["reason"] = "Local Android adapter requires Linux, Windows or macOS"
        return report
    binder = _binder_nodes(prefix)
    report["binder_nodes"] = binder
    waydroid = _which("waydroid",prefix)
    atl = _which("android-translation-layer",prefix)
    report["tools"] = dict(waydroid=waydroid, atl=atl)
    if backend not in (None, "waydroid"):
        waydroid = None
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
            pkg = manifest["package"]
            wd_launch_existing = bool(launch_existing)
            if exists and not wd_launch_existing:
                raise ValueError("package already present; refusing replacement")
            if not exists and not allow_install:
                raise ValueError("Waydroid app list excludes non-launchable packages and install cannot atomically refuse replacement; automatic install disabled")

            # Explicit opt-in path only: enforce non-root native Linux execution
            # and cross-check container package manager (`pm path`).
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                raise ValueError("Waydroid install/launch requires a non-root user")
            if prefix:
                raise ValueError("Waydroid install/launch via WSL prefix is not admitted; run Chimera natively inside Linux")
            rc, pm_out = _probe_rc([waydroid,"shell","--","pm","path",shlex.quote(pkg)])
            container_present = rc == 0 and "package:" in pm_out
            present = exists or container_present
            apk_abs = str(Path(target.path).absolute())
            apk_sha = _sha(target.path)
            limitations = [
                "Waydroid package-presence check and `waydroid app install` are NOT atomic in the Waydroid CLI; a concurrent install could race in the check-to-install window",
                "Waydroid session and container must already be RUNNING; Chimera never starts them",
                "unsandboxed external Android container runtime (bwrap not applied)",
            ]
            if present:
                if not wd_launch_existing:
                    raise ValueError("package already present; refusing replacement")
                reason = "Waydroid package already present; launching existing package without replacement (launch_existing=True)"
                report.update(backend="waydroid", admitted=True, command=[waydroid,"app","launch",pkg],
                              reason=reason, waydroid=waydroid, package=pkg,
                              activity=manifest["launchers"][0], waydroid_action="launch-existing",
                              install=False, launch_existing=True, apk_path=apk_abs,
                              apk_sha256=apk_sha, waydroid_sdk=sdk, waydroid_abis=abis,
                              limitations=limitations)
                decision("waydroid","available",reason)
            else:
                reason = "Waydroid fresh install admitted with allow_install=True; non-atomic package-presence window documented"
                report.update(backend="waydroid", admitted=True, command=[waydroid,"app","install",apk_abs],
                              reason=reason, waydroid=waydroid, package=pkg,
                              activity=manifest["launchers"][0], waydroid_action="install-and-launch",
                              install=True, apk_path=apk_abs, apk_sha256=apk_sha,
                              waydroid_sdk=sdk, waydroid_abis=abis, limitations=limitations)
                decision("waydroid","available",reason)
            report["waydroid_container_pm_present"] = container_present
            return report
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
            if (hasattr(os, "geteuid") and os.geteuid() == 0) or Path(atl).stat().st_mode & (stat.S_ISUID|stat.S_ISGID):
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
        report["admitted"] = False
        report["reason"] = "; ".join(f"{c['backend']}: {c['reason']}" for c in report["candidates"])
        if report.get("adb_reason") and not want_adb:
            report["reason"] += f"; adb: {report['adb_reason']}"
    return report


def _wd_exec(cmd, timeout):
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, shell=False,
                              text=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", True
    except OSError as exc:
        return 1, str(exc), False
    out = (proc.stdout or "")[:65536]
    if proc.stderr:
        out += "\n" + proc.stderr[:2048]
    return proc.returncode, out, False


def _run_waydroid(plan, timeout, *, trust_input=False, allow_install=False,
                  allow_replace=False, launch_existing=None):
    if not trust_input:
        raise ValueError("local Android run requires --trust-input")
    if plan.get("backend") != "waydroid" or not plan.get("command"):
        raise ValueError("no admitted Waydroid launch")
    waydroid = plan.get("waydroid") or "/usr/bin/waydroid"
    if waydroid != "/usr/bin/waydroid":
        raise ValueError("only /usr/bin/waydroid is admitted")
    pkg = plan.get("package") or ""
    if not _NAME.fullmatch(pkg):
        raise ValueError("invalid Waydroid package identifier")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise ValueError("Waydroid runs as non-root user talking to system session daemon")
    if plan.get("apk_path") and plan.get("apk_sha256"):
        if _sha(plan["apk_path"]) != plan["apk_sha256"]:
            raise ValueError("APK changed since preflight")

    report = dict(backend="waydroid", package=pkg, action="pending",
                  installed=False, timed_out=False, reason=None)
    plan["execution_report"] = report

    rc, st_out, to = _wd_exec([waydroid, "status"], 8)
    if to:
        report.update(action="status-timeout", timed_out=True, reason="waydroid status timed out")
        return 124
    st = _status(st_out)
    report["session"] = st.get("Session")
    report["container"] = st.get("Container")
    if st.get("Session") != "RUNNING" or st.get("Container") != "RUNNING":
        report["reason"] = "Waydroid session/container not RUNNING (Chimera never auto-starts them)"
        return 1

    def pm_present():
        rc, out, t = _wd_exec([waydroid, "shell", "--", "pm", "path", shlex.quote(pkg)], 15)
        return (not t and rc == 0 and "package:" in out), t

    exists, to = pm_present()
    if to:
        report.update(action="pm-path-timeout", timed_out=True)
        return 124

    non_install = plan.get("waydroid_action") == "launch-existing" or plan.get("install") is False
    if non_install:
        if not exists:
            report.update(action="absent-non-install", reason="package not installed in Waydroid container")
            return 1
    else:
        if not allow_install:
            report.update(action="install-not-authorized", reason="fresh Waydroid install requires --allow-install")
            return 1
        if not exists:
            # Final pre-install re-check narrows (cannot close) Waydroid CLI race.
            recheck, to = pm_present()
            if to:
                report.update(action="pre-install-check-timeout", timed_out=True)
                return 124
            if recheck and not allow_replace:
                report.update(action="race-package-appeared", reason="package appeared before Waydroid install; refusing replacement without allow_replace")
                return 1
        elif not allow_replace:
            report.update(action="already-present-refused", reason="package already present in container; refusing replacement")
            return 1

        install_cmd = [waydroid, "app", "install", plan["apk_path"]]
        irc, iout, to = _wd_exec(install_cmd, min(timeout, 180))
        report["install_returncode"] = irc
        report["install_output"] = iout[:4096]
        if to:
            report.update(action="install-timeout", timed_out=True)
            return 124
        if irc != 0:
            report.update(action="install-failed", reason=iout.strip()[:300])
            return irc if irc > 0 else 1
        ok, to = pm_present()
        if to or not ok:
            report.update(action="post-install-verify-failed", timed_out=to)
            return 124 if to else 1
        report["installed"] = True

    launch_cmd = [waydroid, "app", "launch", pkg]
    lrc, lout, to = _wd_exec(launch_cmd, min(timeout, 60))
    report["launch_returncode"] = lrc
    report["launch_output"] = lout[:4096]
    report["action"] = "launched" if lrc == 0 else "launch-failed"
    if to:
        report["timed_out"] = True
        report["reason"] = "Waydroid launch timed out (never retried)"
        return 124
    return lrc if lrc >= 0 else 128 - lrc


def run_waydroid(plan, timeout, *, trust_input=False, allow_install=False, **opts):
    return _run_waydroid(plan, timeout, trust_input=trust_input,
                         allow_install=allow_install, **opts)


def plan_waydroid(target, host, **opts):
    opts["backend"] = "waydroid"
    return plan_android(target, host, **opts)


def run_atl(plan, timeout, *, trust_input=False, allow_install=False):
    return run_android(plan, timeout, trust_input=trust_input, allow_install=allow_install)


def plan_atl(target, host, **opts):
    opts["backend"] = "atl"
    return plan_android(target, host, **opts)


def run_android(plan, timeout, *, trust_input=False, allow_install=False,
                allow_replace=None, launch_existing=None, device_serial=None):
    backend = plan.get("backend")
    if backend in ADB_BACKENDS:
        return run_adb(plan, timeout, trust_input=trust_input, allow_install=allow_install,
                       allow_replace=allow_replace, launch_existing=launch_existing,
                       device_serial=device_serial)
    if backend == "waydroid":
        return _run_waydroid(
            plan, timeout, trust_input=trust_input, allow_install=allow_install,
            allow_replace=bool(plan.get("allow_replace", False)) if allow_replace is None else bool(allow_replace),
            launch_existing=launch_existing,
        )
    if not trust_input or not allow_install:
        raise ValueError("local Android run requires --trust-input and --allow-install for fresh app data")
    if backend != "atl" or not plan["command"]:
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


def get_mesh_routes() -> list[dict]:
    """Aggregate static route descriptors for Android Track 2 backends."""
    routes = list(_adb_mesh_routes())
    routes.extend([
        dict(
            route_id="linux-to-android-waydroid", track=2, host_os="Linux",
            host_arch=["x86_64", "aarch64"], guest_os="android",
            guest_arch=["x86_64", "aarch64", "arm"], formats=["APK"],
            backend="waydroid", runtime="waydroid", base_status="Experimental",
            sandbox="none", requires_trust=True,
            dependencies=["/usr/bin/waydroid system binary", "running Waydroid session and container (RUNNING)", "/dev/binder character device"],
            graphics="Waydroid host window (Wayland/X11 via host compositor)",
            limitations=[
                "non-atomic Waydroid install: package-presence check and `waydroid app install` can race with concurrent package changes",
                "default planning never installs; fresh install requires allow_install=True at plan AND --allow-install at run",
                "replacement of an existing package is refused by default; launching an existing package requires launch_existing=True",
                "requires non-root user, /usr/bin/waydroid, pre-RUNNING session/container, no split APKs, single exported MAIN/LAUNCHER activity, strict host-ISA ABI match",
            ],
            module="chimera.android_local", plan_func="plan_waydroid", run_func="run_waydroid",
        ),
        dict(
            route_id="linux-to-android-atl", track=2, host_os="Linux",
            host_arch=["x86_64", "aarch64"], guest_os="android",
            guest_arch=["x86_64", "aarch64", "arm"], formats=["APK"],
            backend="atl", runtime="android-translation-layer", base_status="Experimental",
            sandbox="none", requires_trust=True,
            dependencies=["android-translation-layer executable", "operator-validated ~/.chimera/runtimes/atl.json", "local Wayland or X11 socket", "Binder char device availability where applicable"],
            graphics="host Wayland/X11 display through ATL translation layer",
            limitations=[
                "narrow compatibility envelope: operator-validated ATL profile matching exact binary sha256, SDK and ABI, required features/libraries",
                "requires non-root non-setuid executable and verified local display socket",
                "uses fresh private temp data/cache dirs per run; does not verify APK manifest native behavior beyond profile",
                "runs unsandboxed with respect to host process environment (fresh private Android data dirs only)",
            ],
            module="chimera.android_local", plan_func="plan_atl", run_func="run_atl",
        ),
        dict(
            route_id=UNSUPPORTED_ROUTE_IDS[2], track=2, host_os="*", host_arch=["*"],
            guest_os="android", guest_arch=["arm"], formats=["APK"], backend="waydroid",
            runtime="waydroid", base_status="Unsupported", sandbox="none", requires_trust=True,
            dependencies=["Linux kernel Binder driver and Waydroid container image"],
            graphics="none",
            limitations=["Waydroid requires the Linux kernel Binder driver and a Linux container; not supported on native Windows or macOS (use Android Emulator + ADB there)"],
            module="chimera.android_local", plan_func=None, run_func=None,
        ),
        dict(
            route_id=UNSUPPORTED_ROUTE_IDS[3], track=2, host_os="*", host_arch=["*"],
            guest_os="android", guest_arch=["arm", "x86_64"], formats=["APK"],
            backend="ai-studio-hosted", runtime="google-ai-studio-build-mode",
            base_status="Unsupported", sandbox="none", requires_trust=True,
            dependencies=["Google account (interactive browser session)"], graphics="browser-based preview only",
            limitations=[
                "Google AI Studio Build mode is an interactive browser IDE, not a documented programmatic APK build or remote Android execution API",
                "its ADB capability is in-browser (WebADB) to a user's locally attached physical device, not a remote ADB endpoint Chimera could attach to",
                "see docs/phase2-integration/w2-ai-studio.md for cited findings",
            ],
            module="chimera.android_local", plan_func=None, run_func=None,
        ),
    ])
    return routes
