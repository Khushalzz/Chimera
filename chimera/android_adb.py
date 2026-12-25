"""ADB + Android Emulator / physical Android device adapter (Track 2).

Talks only to an already-running local ADB server and already-booted devices
(emulators or physical devices). Never auto-starts emulators, never runs
`adb connect` to network endpoints, never retries failed installs or launches,
and never replaces an installed package without explicit `allow_replace` and
`allow_install` authorization.

Child processes run unsandboxed (`sandbox: "none"`) because Android apps execute
on the external Android device/emulator runtime, not on the host filesystem.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

from .android_manifest import _CLASS, _NAME, read_manifest
from .metadata import APK_ARCHES
from .sandbox import sanitized_env

SERIAL_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_ABI_LIST_RE = re.compile(r"[A-Za-z0-9_-]+(?:,[A-Za-z0-9_-]+)*")
_DEVICE_PATH_RE = re.compile(r"/[A-Za-z0-9_./~+=,@-]+")
SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_LOGCAT_BYTES = 256 * 1024
MAX_SCREENSHOT_BYTES = 32 * 1024 * 1024
MAX_PROBE_BYTES = 64 * 1024
VERSION_TIMEOUT = 4
VERSION_LIMIT = 4096

ADB_BACKENDS = ("android-emulator", "android-adb", "adb")
UNSUPPORTED_ROUTE_IDS = (
    "unsupported-arm-only-native-apk-on-x86-emulator",
    "unsupported-remote-network-adb-endpoint",
)


def _sha(path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _adb_env() -> dict[str, str]:
    """Sanitized child env plus explicit Android SDK/user-profile allowlist.

    Remote ADB server socket overrides are stripped so `adb` cannot be silently
    redirected to a non-local server.
    """
    env = sanitized_env()
    for key in ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA",
                "APPDATA", "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_AVD_HOME",
                "ANDROID_USER_HOME"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_ADB_SERVER_PORT"):
        env.pop(key, None)
    return env


def _invoke(cmd, timeout=8, max_bytes=MAX_PROBE_BYTES, binary=False):
    """Bounded subprocess call (argv list, shell=False, DEVNULL stdin).

    Never retries. Returns dict with returncode/stdout/stderr/timed_out.
    """
    try:
        proc = subprocess.run(
            list(cmd), check=False, shell=False, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout, env=_adb_env(),
        )
    except subprocess.TimeoutExpired:
        return dict(returncode=124, stdout=b"" if binary else "",
                    stderr=f"command timed out after {timeout}s", timed_out=True)
    except OSError as exc:
        return dict(returncode=1, stdout=b"" if binary else "",
                    stderr=str(exc)[:2048], timed_out=False)
    out = proc.stdout or b""
    err = proc.stderr or b""
    if isinstance(out, bytes):
        out = out[:max_bytes]
        err = err[:4096]
    if binary:
        return dict(returncode=proc.returncode, stdout=out, stderr=err, timed_out=False)
    text = out.decode("utf-8", errors="replace") if isinstance(out, bytes) else str(out)
    etext = err.decode("utf-8", errors="replace") if isinstance(err, bytes) else str(err)
    return dict(returncode=proc.returncode, stdout=text[:max_bytes],
                stderr=etext[:4096], timed_out=False)


def validate_serial(serial: str) -> str:
    if not isinstance(serial, str) or len(serial) > 128 or not SERIAL_RE.fullmatch(serial) or serial.startswith("-"):
        raise ValueError("invalid ADB device serial")
    if ":" in serial:
        raise ValueError("remote network ADB endpoints not admitted (TCP/IP serials disabled)")
    return serial


def shell_cmd(adb: str, serial: str, *remote_args: str) -> list[str]:
    """Build an adb shell argv with POSIX quoting for the device shell string."""
    serial = validate_serial(serial)
    parts = []
    for arg in remote_args:
        s = str(arg)
        if "\x00" in s or "\n" in s:
            raise ValueError("control character in remote shell argument")
        parts.append(shlex.quote(s))
    return [adb, "-s", serial, "shell", " ".join(parts)]


def _sdk_dirs() -> list[Path]:
    roots = []
    for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(key)
        if val:
            roots.append(Path(val))
    home = Path.home()
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        roots.append(Path(local) / "Android" / "Sdk" if local else home / "AppData" / "Local" / "Android" / "Sdk")
    elif sys.platform == "darwin":
        roots.append(home / "Library" / "Android" / "sdk")
    else:
        roots.append(home / "Android" / "Sdk")
    seen, out = set(), []
    for r in roots:
        s = str(r)
        if s and s not in seen:
            seen.add(s)
            out.append(r)
    return out


def find_adb() -> str | None:
    names = ("adb.exe", "adb") if os.name == "nt" else ("adb",)
    candidates = []
    for sdk in _sdk_dirs():
        for name in names:
            candidates.append(sdk / "platform-tools" / name)
    which = shutil.which("adb")
    if which:
        candidates.append(Path(which))
    for sdk in _sdk_dirs():
        for name in names:
            candidates.append(sdk / "platform-tools" / name)
    for path in candidates:
        try:
            if path.is_file():
                return str(path.resolve())
        except OSError:
            continue
    return None


def find_emulator() -> str | None:
    names = ("emulator.exe", "emulator") if os.name == "nt" else ("emulator",)
    candidates = []
    which = shutil.which("emulator")
    if which:
        candidates.append(Path(which))
    for sdk in _sdk_dirs():
        for name in names:
            candidates.append(sdk / "emulator" / name)
    for path in candidates:
        try:
            if path.is_file():
                return str(path.resolve())
        except OSError:
            continue
    return None


def _version_key(path: Path):
    nums = re.findall(r"\d+", path.parent.name)
    return tuple(int(n) for n in nums) if nums else (0,)


def find_build_tool(name: str) -> str | None:
    if name not in ("aapt2", "aapt"):
        raise ValueError("unsupported build tool")
    exe = name + (".exe" if os.name == "nt" else "")
    which = shutil.which(name)
    if which and Path(which).is_file():
        return str(Path(which).resolve())
    candidates = []
    for sdk in _sdk_dirs():
        bt = sdk / "build-tools"
        try:
            for entry in bt.iterdir():
                p = entry / exe
                if p.is_file():
                    candidates.append(p)
        except OSError:
            continue
    if candidates:
        best = sorted(candidates, key=_version_key, reverse=True)[0]
        return str(best.resolve())
    return None


def list_devices(adb: str, timeout: int = 8) -> list[dict]:
    r = _invoke([adb, "devices", "-l"], timeout=timeout)
    if r["timed_out"]:
        raise ValueError("adb devices timed out")
    if r["returncode"] != 0:
        raise ValueError(f"adb devices failed ({r['returncode']}): {(r['stderr'] or r['stdout']).strip()[:300]}")
    devices = []
    for line in r["stdout"].splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        if not SERIAL_RE.fullmatch(serial):
            continue
        model = ""
        for tok in parts[2:]:
            if tok.startswith("model:"):
                model = tok.split(":", 1)[1]
        devices.append(dict(serial=serial, state=state, model=model,
                            network=":" in serial))
    return devices


def device_info(adb: str, serial: str) -> dict:
    serial = validate_serial(serial)
    state_r = _invoke([adb, "-s", serial, "get-state"], timeout=8)
    state = (state_r["stdout"] or "").strip()
    if state_r["timed_out"] or state != "device":
        label = "timed out" if state_r["timed_out"] else (state or f"exit {state_r['returncode']}")
        raise ValueError(f"device state {label!r} is not 'device' (authorize USB debugging / bring device online)")

    def prop(name: str) -> str:
        p = _invoke(shell_cmd(adb, serial, "getprop", name), timeout=8)
        if p["timed_out"] or p["returncode"] != 0:
            return ""
        return p["stdout"].strip()[:256]

    if prop("sys.boot_completed") != "1":
        raise ValueError("device boot not completed (sys.boot_completed != 1)")
    sdk_raw = prop("ro.build.version.sdk")
    if not sdk_raw.isdecimal():
        raise ValueError("device SDK property ro.build.version.sdk unavailable")
    sdk = int(sdk_raw)
    abilist = prop("ro.product.cpu.abilist")
    if not _ABI_LIST_RE.fullmatch(abilist):
        abilist = prop("ro.product.cpu.abi")
    if not _ABI_LIST_RE.fullmatch(abilist):
        raise ValueError("device ABI properties unavailable")
    abis = abilist.split(",")
    qemu = prop("ro.kernel.qemu") == "1" or serial.startswith("emulator-")
    return dict(serial=serial, device_kind="emulator" if qemu else "physical",
                sdk=sdk, abis=abis, abi=abilist and abis[0], ro_kernel_qemu=qemu)


def _sdk_gate(manifest: dict, sdk: int) -> None:
    if type(sdk) is not int or not 1 <= sdk <= 999 or sdk < manifest["min_sdk"] or (
        manifest["max_sdk"] is not None and sdk > manifest["max_sdk"]
    ):
        raise ValueError("runtime SDK outside declared manifest range")


def _adb_abi_gate(apk_abis, device_abis):
    if apk_abis is None:
        raise ValueError("APK native ABI metadata unavailable")
    apk_set = {a for a in apk_abis if a in APK_ARCHES}
    if apk_abis and not apk_set:
        raise ValueError(f"APK has unrecognized native ABI directories: {list(apk_abis)}")
    if not apk_set:
        return device_abis[0], "DEX-only APK (no native .so libraries); runs on ART of any device ABI"
    matched = next((a for a in device_abis if a in apk_set), None)
    if not matched:
        raise ValueError(
            f"native ABI mismatch: APK requires native ABI(s) {sorted(apk_set)} but device supports {list(device_abis)}; "
            "native-ABI mismatch on emulator without verified native bridge"
        )
    return matched, f"matched native ABI {matched}"


def _manifest_from_aapt(apk_path: Path) -> dict:
    tool = find_build_tool("aapt2") or find_build_tool("aapt")
    if not tool:
        raise ValueError(
            'APK manifest parser unavailable; run pip install -e ".[android]" '
            "or install Android SDK build-tools aapt2 (package names are never guessed)"
        )
    r = _invoke([tool, "dump", "badging", str(apk_path)], timeout=20)
    if r["timed_out"] or r["returncode"] != 0:
        raise ValueError("aapt badging fallback failed to read APK manifest")
    pkg = None
    min_sdk = target_sdk = max_sdk = 1
    max_seen = False
    launchers = []
    features = []
    for line in r["stdout"].splitlines():
        m = re.match(r"package: name='([^']+)'", line)
        if m:
            pkg = m.group(1)
        m = re.fullmatch(r"sdkVersion:'([0-9]{1,3})'", line)
        if m:
            min_sdk = int(m.group(1))
        m = re.fullmatch(r"targetSdkVersion:'([0-9]{1,3})'", line)
        if m:
            target_sdk = int(m.group(1))
        m = re.fullmatch(r"maxSdkVersion:'([0-9]{1,3})'", line)
        if m:
            max_sdk = int(m.group(1))
            max_seen = True
        m = re.match(r"launchable-activity: name='([^']+)'", line)
        if m and _CLASS.fullmatch(m.group(1)):
            launchers.append(m.group(1))
        m = re.match(r"uses-feature: name='([^']+)'", line)
        if m:
            features.append(m.group(1))
    if not pkg or not _NAME.fullmatch(pkg):
        raise ValueError("aapt badging fallback did not yield a valid package identifier")
    if target_sdk < min_sdk:
        target_sdk = min_sdk
    return dict(package=pkg, min_sdk=min_sdk, target_sdk=target_sdk,
                max_sdk=max_sdk if max_seen else None, requires_splits=False,
                required_features=sorted(set(features)), required_libraries=[],
                launchers=sorted(set(launchers)), test_only=False,
                source="aapt2/aapt dump badging (fallback; not signature verification)")


def load_manifest(target) -> dict:
    details = getattr(target, "details", None) or {}
    cached = details.get("manifest") if isinstance(details, dict) else None
    if cached:
        return cached
    try:
        return read_manifest(Path(target.path))
    except ValueError as exc:
        if "parser unavailable" not in str(exc):
            raise
        return _manifest_from_aapt(Path(target.path))


def _apk_abis(target, apk_path: Path):
    native = getattr(target, "native_abis", None)
    if native is not None:
        return tuple(sorted(set(native)))
    try:
        with zipfile.ZipFile(apk_path) as z:
            abis = {n.split("/")[1] for n in z.namelist()
                    if n.startswith("lib/") and n.endswith(".so") and len(n.split("/")) == 3}
        return tuple(sorted(abis))
    except (OSError, zipfile.BadZipFile):
        return None


def _check_basic_manifest(manifest: dict) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("APK manifest metadata missing")
    if manifest.get("requires_splits"):
        raise ValueError("APK requires split dependencies; single standalone APK only")
    if manifest.get("test_only"):
        raise ValueError("test-only Android package unsupported")
    if len(manifest.get("launchers") or []) != 1:
        raise ValueError("requires one enabled exported MAIN/LAUNCHER activity")
    if not _NAME.fullmatch(manifest.get("package") or ""):
        raise ValueError("invalid Android package identifier")
    if not _CLASS.fullmatch(manifest["launchers"][0]):
        raise ValueError("invalid Android launcher activity name")


def plan_adb(target, host, *, guest_args=(), sysroot=None, device_serial=None,
             allow_replace=False, launch_existing=True, install=True) -> dict:
    """Read-only ADB preflight. Never installs, starts emulators, or connects over TCP."""
    report = dict(backend=None, command=None, reason=None, candidates=[],
                  admitted=False, manifest=None, binder_nodes=[], executes_guest=False,
                  application_behavior_verified=False, installs_package=False,
                  requires_install_consent=True, host=host.os, host_isa=host.isa,
                  sandbox="none", device_serial=None, device_kind=None)

    def reject(reason, status="incompatible"):
        report["reason"] = reason
        report["candidates"].append(dict(backend="android-emulator", status=status, reason=reason))
        return report

    if guest_args or sysroot is not None:
        return reject("APK does not accept POSIX arguments or a Linux sysroot")
    if host.os not in ("Windows", "Linux", "Darwin"):
        return reject(f"ADB Android route unsupported on host OS {host.os!r}")
    if getattr(target, "distro", None):
        return reject("APK on WSL UNC path is not admitted by native ADB adapter; use a local host path or run inside Linux")

    apk_path = Path(target.path)
    try:
        manifest = load_manifest(target)
        _check_basic_manifest(manifest)
        report["manifest"] = manifest
        apk_sha = _sha(apk_path)
    except (OSError, ValueError) as exc:
        return reject(str(exc))

    if device_serial is not None:
        try:
            validate_serial(device_serial)
        except ValueError as exc:
            return reject(str(exc))

    adb = find_adb()
    report["adb"] = adb
    if not adb:
        return reject("adb executable not found; install Android SDK platform-tools or add adb to PATH", status="missing")

    ver = _invoke([adb, "version"], timeout=VERSION_TIMEOUT, max_bytes=VERSION_LIMIT)
    if not ver["timed_out"] and ver["stdout"]:
        report["adb_version"] = ver["stdout"].strip().splitlines()[0][:200]

    try:
        devices = list_devices(adb)
    except ValueError as exc:
        return reject(str(exc), status="unverified")

    report["adb_devices"] = devices
    non_local = [d for d in devices if d["network"]]
    if device_serial is None and non_local and not [d for d in devices if not d["network"] and d["state"] == "device"]:
        return reject("remote network ADB endpoints not admitted", status="incompatible")

    serial = None
    if device_serial is not None:
        match = next((d for d in devices if d["serial"] == device_serial), None)
        if match is None:
            return reject(f"requested device_serial {device_serial!r} not present in adb devices (refusing adb connect)")
        if match["state"] != "device":
            return reject(f"selected device {device_serial} state is {match['state']!r}, not 'device'")
        serial = match["serial"]
    else:
        ready = [d for d in devices if d["state"] == "device" and not d["network"]]
        if not ready:
            if devices:
                summary = ", ".join(f"{d['serial']}={d['state']}" for d in devices[:10])
                return reject(f"no ready ADB devices (states: {summary}); offline/unauthorized/bootloader devices cannot run apps")
            return reject("no ADB devices attached (start a local Android Emulator or connect a physical device)", status="missing")
        if len(ready) > 1:
            serials = ", ".join(d["serial"] for d in ready)
            return reject(f"multiple ready ADB devices attached ({serials}); specify device_serial (--device-serial)")
        serial = ready[0]["serial"]

    try:
        info = device_info(adb, serial)
        _sdk_gate(manifest, info["sdk"])
        apk_abis = _apk_abis(target, apk_path)
        matched_abi, abi_note = _adb_abi_gate(apk_abis, info["abis"])
    except ValueError as exc:
        return reject(str(exc))

    pm = _invoke(shell_cmd(adb, serial, "pm", "path", manifest["package"]), timeout=10)
    present_at_plan = (not pm["timed_out"] and pm["returncode"] == 0 and "package:" in pm["stdout"])

    package = manifest["package"]
    activity = manifest["launchers"][0]
    component = f"{package}/{activity}"
    remote_start = " ".join(shlex.quote(x) for x in ("am", "start", "-W", "-n", component))
    backend = "android-adb" if info["device_kind"] == "physical" else "android-emulator"

    report.update(
        backend=backend, admitted=True, command=[adb, "-s", serial, "shell", remote_start],
        reason=f"admitted {backend} launch on {info['device_kind']} {serial} (sdk={info['sdk']}); {abi_note}",
        serial=serial, device_serial=serial, device_kind=info["device_kind"],
        device_sdk=info["sdk"], device_abis=info["abis"], matched_abi=matched_abi,
        apk_abis=list(apk_abis or ()), package=package, activity=activity,
        apk_path=str(apk_path.absolute()), apk_sha256=apk_sha,
        install=bool(install), allow_replace=bool(allow_replace),
        launch_existing=bool(launch_existing), package_present_at_plan=present_at_plan,
        emulator_binary=find_emulator(), waydroid_status=None,
        limitations=[
            "unsandboxed external Android runtime (Chimera bwrap does not isolate Android guest apps)",
            "emulator must already be booted; Chimera never auto-starts emulators or auto-connects TCP devices",
            "non-install launch of an already-installed package requires matching sha256 (or unreadable on-device hash recorded as null)",
        ],
    )
    report["candidates"].append(dict(backend=backend, status="available", reason=report["reason"]))
    return report


def _classify_install_error(text: str) -> str:
    mapping = (
        ("INSTALL_FAILED_UPDATE_INCOMPATIBLE", "APK signature differs from installed package (refusing replace/uninstall without authorization)"),
        ("INSTALL_FAILED_OLDER_SDK", "device Android SDK is lower than APK minSdkVersion"),
        ("INSTALL_FAILED_NO_MATCHING_ABIS", "APK native libraries do not match any device ABI"),
        ("INSTALL_FAILED_VERSION_DOWNGRADE", "APK versionCode is lower than installed version (downgrade never auto-attempted)"),
        ("INSTALL_FAILED_TEST_ONLY", "APK is marked testOnly"),
        ("INSTALL_FAILED_INSUFFICIENT_STORAGE", "device has insufficient storage for APK"),
        ("INSTALL_FAILED_INVALID_APK", "APK failed Android package validation"),
    )
    for code, desc in mapping:
        if code in text:
            return f"{code}: {desc}"
    m = re.search(r"Failure\s*\[([^\]]+)\]", text)
    return f"adb install failed: {m.group(1) if m else text.strip()[:200] or 'unknown error'}"


def _redact(text: str) -> str:
    out = []
    for line in text.splitlines():
        line = re.sub(r"(?i)\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:\s*[^\n]+",
                      r"\1: <redacted>", line)
        line = re.sub(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]+", r"\1 <redacted>", line)
        line = re.sub(r"(?i)\b(access_token|token|api_key|apikey|password|secret)\b\s*[=:]\s*[^\s,;]+",
                      r"\1=<redacted>", line)
        out.append(line)
    return "\n".join(out)


def _tail_bytes(text: str, limit: int) -> bytes:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= limit:
        return raw
    return raw[-limit:].decode("utf-8", errors="replace").encode("utf-8")


def _write_exclusive(directory: Path, filename: str, data: bytes) -> Path | None:
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    stem, dot, suffix = filename.rpartition(".")
    for idx in range(50):
        name = filename if idx == 0 else (f"{stem}-{idx}.{suffix}" if dot else f"{filename}-{idx}")
        target = directory / name
        try:
            with target.open("xb") as f:
                f.write(data)
            return target
        except FileExistsError:
            continue
        except OSError:
            return None
    return None


def _pm_path(adb: str, serial: str, package: str):
    r = _invoke(shell_cmd(adb, serial, "pm", "path", package), timeout=15)
    present = (not r["timed_out"] and r["returncode"] == 0 and "package:" in r["stdout"])
    device_apk = None
    for line in r["stdout"].splitlines():
        line = line.strip()
        if line.startswith("package:"):
            cand = line.split(":", 1)[1].strip()
            if _DEVICE_PATH_RE.fullmatch(cand):
                device_apk = cand
                break
    return present, device_apk, r


def run_adb(plan, timeout, *, trust_input=False, allow_install=False,
            allow_replace=None, launch_existing=None, device_serial=None) -> int:
    """Execute an admitted ADB plan. Never retries install or launch."""
    if not trust_input:
        raise ValueError("ADB Android run requires --trust-input")
    if plan.get("backend") not in ADB_BACKENDS or not plan.get("command"):
        raise ValueError("no admitted ADB Android launch")
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")

    adb = plan.get("adb") or find_adb()
    if not adb:
        raise ValueError("adb executable unavailable")
    serial = validate_serial(device_serial or plan.get("device_serial") or plan.get("serial") or "")
    manifest = plan.get("manifest") or {}
    package = plan.get("package") or manifest.get("package") or ""
    activity = plan.get("activity") or (manifest.get("launchers") or [""])[0]
    if not _NAME.fullmatch(package) or not _CLASS.fullmatch(activity):
        raise ValueError("plan package/activity failed strict identifier validation")

    replace_ok = plan.get("allow_replace", False) if allow_replace is None else bool(allow_replace)
    non_install_plan = plan.get("install") is False
    if launch_existing is None:
        launch_existing_ok = bool(plan.get("launch_existing", True)) or non_install_plan
    else:
        launch_existing_ok = bool(launch_existing) or non_install_plan

    apk_path = Path(plan.get("apk_path") or Path.cwd() / "missing.apk")
    try:
        current_sha = _sha(apk_path)
    except OSError as exc:
        raise ValueError(f"APK unreadable at run time: {exc}") from exc
    if current_sha != plan.get("apk_sha256"):
        raise ValueError("APK changed since preflight (sha256 mismatch)")

    artifacts_dir = Path(plan["artifacts_dir"]) if plan.get("artifacts_dir") else Path(tempfile.mkdtemp(prefix="chimera-android-"))
    t0 = time.monotonic()
    diag = dict(
        schema=1, route_backend=plan["backend"], backend=plan["backend"],
        device_serial=serial, device_kind=plan.get("device_kind"),
        device_sdk=plan.get("device_sdk"), device_abis=plan.get("device_abis"),
        package=package, activity=activity, apk_sha256=current_sha,
        sandbox="none", trust_input=True, allow_install=bool(allow_install),
        allow_replace=replace_ok, installed=False, installed_by_chimera=False,
        installed_sha256=None, installed_hash_match=None, action="pending",
        timed_out=False, crash_detected=False, crash_excerpt=None,
        observable_marker=None, install=None, launch=None,
        logcat_path=None, screenshot_path=None, screenshot_error=None,
        report_path=None, reason=None, limitations=list(plan.get("limitations") or []),
        software_emulation=None,
    )

    def finalize(code: int, reason: str | None = None) -> int:
        diag["reason"] = reason or diag.get("reason")
        diag["duration_seconds"] = round(time.monotonic() - t0, 4)
        # Drop internal heavy keys if any before serializing; all fields are bounded.
        payload = json.dumps(diag, indent=2, ensure_ascii=False).encode("utf-8", errors="replace")
        rpath = _write_exclusive(artifacts_dir, "execution-report.json", payload)
        rpath_str = str(rpath) if rpath else str(artifacts_dir / "execution-report.json")
        diag["report_path"] = rpath_str
        plan["execution_report"] = diag
        plan["diagnostics_path"] = rpath_str
        print(f"chimera: Android execution report: {rpath_str}", file=sys.stderr)
        return int(code)

    def collect_logcat(short_timeout=10):
        lr = _invoke([adb, "-s", serial, "logcat", "-d", "-t", "300"], timeout=short_timeout, max_bytes=MAX_LOGCAT_BYTES * 2)
        raw_text = lr["stdout"] if not lr["timed_out"] else ""
        # Scan unredacted text for crash/marker, store redacted tail.
        crash_excerpt = None
        crash = False
        lines = raw_text.splitlines()
        for idx, line in enumerate(lines):
            if "FATAL EXCEPTION" in line:
                window = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 25)])
                if package in window:
                    crash = True
                    crash_excerpt = window[:4096]
                    break
        marker = None
        mm = re.search(r"CHIMERA_ANDROID_OK[^\n\r]{0,160}", raw_text)
        if mm:
            marker = mm.group(0)[:180]
        redacted_tail = _tail_bytes(_redact(raw_text), MAX_LOGCAT_BYTES)
        lpath = _write_exclusive(artifacts_dir, "logcat.txt", redacted_tail)
        diag["crash_detected"] = crash
        diag["crash_excerpt"] = crash_excerpt
        diag["observable_marker"] = marker
        diag["logcat_path"] = str(lpath) if lpath else None
        diag["logcat_bytes"] = len(redacted_tail)

    def take_screenshot():
        sr = _invoke([adb, "-s", serial, "exec-out", "screencap", "-p"],
                     timeout=15, max_bytes=MAX_SCREENSHOT_BYTES + 1, binary=True)
        data = sr["stdout"] if isinstance(sr["stdout"], bytes) else b""
        if sr["timed_out"]:
            diag["screenshot_error"] = "screencap timed out"
            return
        if sr["returncode"] != 0 or not data.startswith(PNG_MAGIC):
            diag["screenshot_error"] = "screencap did not return a valid PNG"
            return
        if len(data) > MAX_SCREENSHOT_BYTES:
            diag["screenshot_error"] = "screenshot exceeds 32 MiB size bound"
            return
        spath = _write_exclusive(artifacts_dir, "screenshot.png", data)
        diag["screenshot_path"] = str(spath) if spath else None
        diag["screenshot_bytes"] = len(data) if spath else 0

    # 1. Device readiness re-check (never trust plan-time state).
    gr = _invoke([adb, "-s", serial, "get-state"], timeout=min(10, timeout))
    if gr["timed_out"]:
        diag["timed_out"] = True
        diag["action"] = "device-state-timeout"
        return finalize(124, "device readiness check timed out")
    if gr["stdout"].strip() != "device":
        diag["action"] = "device-not-ready"
        return finalize(1, f"device state {gr['stdout'].strip() or gr['returncode']!r} not 'device' at run time")
    boot = _invoke(shell_cmd(adb, serial, "getprop", "sys.boot_completed"), timeout=min(10, timeout))
    if boot["timed_out"] or boot["stdout"].strip() != "1":
        diag["timed_out"] = bool(boot["timed_out"])
        diag["action"] = "device-boot-incomplete"
        return finalize(124 if boot["timed_out"] else 1, "device sys.boot_completed is not 1 at run time")

    # 2. Package presence + optional install (never replace unless explicitly allowed).
    exists, device_apk, pmr = _pm_path(adb, serial, package)
    if pmr["timed_out"]:
        diag["timed_out"] = True
        diag["action"] = "pm-path-timeout"
        return finalize(124, "pm path check timed out")

    do_install = False
    install_replace_flag = False
    if not exists:
        if non_install_plan or not allow_install:
            diag["action"] = "install-refused-not-authorized"
            return finalize(1, f"package {package} is not installed; pass --allow-install to authorize fresh install (no install attempted)")
        do_install = True
    else:
        if device_apk:
            sr = _invoke(shell_cmd(adb, serial, "sha256sum", device_apk), timeout=10, max_bytes=4096)
            m = SHA256_RE.search(sr["stdout"] or "") if not sr["timed_out"] else None
            if m:
                diag["installed_sha256"] = m.group(0).lower()
                diag["installed_hash_match"] = diag["installed_sha256"] == current_sha

        hash_match = diag["installed_hash_match"]
        if hash_match is not True and replace_ok and allow_install and not non_install_plan:
            do_install = True
            install_replace_flag = True
        else:
            if hash_match is False:
                diag["action"] = "existing-hash-mismatch-refused"
                return finalize(1, "installed package hash differs from target APK; refusing replacement without allow_replace=True (and --allow-install)")
            if not launch_existing_ok:
                diag["action"] = "existing-refused-no-launch-consent"
                return finalize(1, "package already installed and launch_existing not authorized")
            diag["action"] = "launch-existing"
            diag["reason"] = ("launched already-installed package with matching sha256" if hash_match is True
                              else "launched already-installed package (on-device sha256sum unavailable; hash unverified)")

    if do_install:
        argv = [adb, "-s", serial, "install"] + (["-r"] if install_replace_flag else []) + [str(apk_path)]
        ir = _invoke(argv, timeout=min(timeout, 180))
        diag["install"] = dict(command=argv, returncode=ir["returncode"],
                               output_excerpt=((ir["stdout"] or "") + (ir["stderr"] or ""))[:4096])
        if ir["timed_out"]:
            diag["timed_out"] = True
            diag["action"] = "install-timeout"
            return finalize(124, "adb install timed out (never retried)")
        if ir["returncode"] != 0 or "Success" not in (ir["stdout"] or ""):
            diag["action"] = "install-failed"
            return finalize(ir["returncode"] if ir["returncode"] and ir["returncode"] > 0 else 1,
                            _classify_install_error((ir["stdout"] or "") + "\n" + (ir["stderr"] or "")))
        verified, _, vpm = _pm_path(adb, serial, package)
        if vpm["timed_out"] or not verified:
            diag["action"] = "post-install-verify-failed"
            diag["timed_out"] = bool(vpm["timed_out"])
            return finalize(124 if vpm["timed_out"] else 1, "adb install reported Success but package not verified via pm path")
        diag["installed"] = True
        diag["installed_by_chimera"] = True
        diag["installed_sha256"] = current_sha
        diag["installed_hash_match"] = True
        diag["action"] = "installed-and-launched" if not install_replace_flag else "replaced-and-launched"

    # 3. Explicit component launch via remote shell with quoted arguments.
    component = f"{package}/{activity}"
    largv = shell_cmd(adb, serial, "am", "start", "-W", "-n", component)
    lres = _invoke(largv, timeout=min(timeout, 60))
    lout = (lres["stdout"] or "") + ("\n" + lres["stderr"] if lres["stderr"] else "")
    if lres["timed_out"]:
        diag["timed_out"] = True
        diag["action"] = "launch-timeout"
        diag["launch"] = dict(command=largv, returncode=124, status_ok=False, output_excerpt=lout[:4096],
                              error="am start timed out (never re-launched)")
        collect_logcat(short_timeout=6)
        return finalize(124, "am start -W timed out (not retried)")

    err_match = re.search(r"(?m)^Error:.*$", lout)
    status_ok = bool(re.search(r"(?m)^Status:\s*ok\b", lout)) and lres["returncode"] == 0 and not err_match
    err_msg = err_match.group(0) if err_match else (None if status_ok else lout.strip()[:300] or f"exit {lres['returncode']}")
    diag["launch"] = dict(command=largv, returncode=lres["returncode"], status_ok=status_ok,
                          output_excerpt=lout[:4096], error=err_msg)

    collect_logcat(short_timeout=10)
    take_screenshot()

    if not status_ok:
        return finalize(1, f"am start failed: {err_msg}")
    if diag["crash_detected"]:
        return finalize(1, "am start reported ok but FATAL EXCEPTION for package observed in logcat window")
    return finalize(0, diag.get("reason") or "launched activity with Status: ok and no matching fatal crash in bounded logcat window")


def get_mesh_routes() -> list[dict]:
    common = dict(
        track=2, guest_os="android", formats=["APK"],
        sandbox="none", requires_trust=True, module="chimera.android_adb",
        plan_func="plan_adb", run_func="run_adb",
        dependencies=["adb (Android SDK platform-tools)", "already-running local Android Emulator or physical Android device"],
        graphics="device/emulator native display (screenshots via exec-out screencap)",
    )
    routes = [
        dict(common,
             route_id="windows-to-android-emulator-adb", host_os="Windows", host_arch=["x86_64", "aarch64"],
             guest_arch=["x86_64", "x86", "aarch64", "arm"], backend="android-emulator", runtime="adb+emulator",
             base_status="Implemented but unverified",
             limitations=["requires local Windows adb and an already-booted ADB-visible emulator (WHPX/HVF acceleration configured by user)",
                          "ARM-only native APKs refused on x86_64-only devices without verified bridge", "unsandboxed Android runtime"]),
        dict(common,
             route_id="linux-to-android-emulator-adb", host_os="Linux", host_arch=["x86_64", "aarch64"],
             guest_arch=["x86_64", "x86", "aarch64", "arm"], backend="android-emulator", runtime="adb+emulator",
             base_status="Implemented but unverified",
             limitations=["requires local adb and already-booted emulator (KVM acceleration configured by user, e.g. on Linux CI)",
                          "ARM-only native APKs refused on x86_64-only emulators without verified native bridge", "unsandboxed Android runtime"]),
        dict(common,
             route_id="darwin-to-android-emulator-adb", host_os="Darwin", host_arch=["aarch64", "x86_64"],
             guest_arch=["aarch64", "x86_64", "x86"], backend="android-emulator", runtime="adb+emulator",
             base_status="Implemented but unverified",
             limitations=["queries actual emulator ABI list (Apple Silicon arm64-v8a or Intel x86_64 images); never assumes host ISA equals guest ABI",
                          "ARM-only native APK refused on x86-only image without verified bridge", "unsandboxed Android runtime"]),
        dict(common,
             route_id="cross-to-android-physical-adb", host_os="*", host_arch=["x86_64", "aarch64"],
             guest_arch=["aarch64", "x86_64", "arm"], backend="android-adb", runtime="adb",
             base_status="Implemented but unverified",
             limitations=["physical USB/local ADB device only (serial must be state 'device' and boot_completed=1); non-emulator serial / ro.kernel.qemu != 1",
                          "device_kind='physical' reported in plan and diagnostics; never replaced without allow_replace"]),
        dict(common,
             route_id=UNSUPPORTED_ROUTE_IDS[0], host_os="*", host_arch=["*"], guest_arch=["x86_64", "x86"],
             backend="android-emulator", runtime="adb+emulator", base_status="Unsupported",
             plan_func=None, run_func=None,
             dependencies=["adb"],
             limitations=["APK containing only ARM native .so libraries (e.g. arm64-v8a) is explicitly refused on an x86_64-only emulator/device unless a matching ABI is advertised; Chimera does not assume an unverified native translation bridge"]),
        dict(common,
             route_id=UNSUPPORTED_ROUTE_IDS[1], host_os="*", host_arch=["*"], guest_arch=["aarch64", "x86_64"],
             backend="adb-remote-tcp", runtime="adb", base_status="Unsupported",
             plan_func=None, run_func=None, dependencies=["adb"],
             limitations=["remote network ADB endpoints not admitted: host:port TCP serials are refused and remote ADB server socket env overrides are stripped"]),
    ]
    return routes
