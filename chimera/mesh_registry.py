"""Phase 2 unified mesh registry: route descriptors, receipt validation, compatibility matrix.

Status taxonomy (exactly five labels):
  Verified | Implemented but unverified | Experimental | Runtime unavailable | Unsupported

Historical execution verification is kept strictly separate from current-host
runtime availability: a receipt recorded on another host never marks a route
Verified on the evaluating host, and release-document records never do either.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

from . import __version__

SCHEMA = 1
CHIMERA_VERSION = __version__
STATUSES = ("Verified", "Implemented but unverified", "Experimental", "Runtime unavailable", "Unsupported")
STATIC_STATUSES = ("Implemented but unverified", "Experimental", "Unsupported")
ROUTE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,120}$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

PROVIDERS = (
    "chimera.qemu_multiarch",
    "chimera.android_local",
    "chimera.apple_runtimes",
    "chimera.wsl_mesh",
    "chimera.system_vm",
    "chimera.accelerated",
    "chimera.ios_backend",
    "chimera.wasm_backend",
    "chimera.dos_backend",
    "chimera.os_mesh",
    "chimera.core_mesh_entries",
)

ROUTE_REQUIRED_KEYS = (
    "route_id", "track", "host_os", "host_arch", "guest_os", "guest_arch", "formats",
    "backend", "runtime", "base_status", "sandbox", "requires_trust", "dependencies",
    "graphics", "limitations", "module", "plan_func", "run_func",
)

RECEIPT_REQUIRED_KEYS = (
    "schema", "route_id", "host_os", "host_arch", "guest_os", "guest_arch", "backend",
    "runtime_name", "runtime_version", "artifact_sha256", "command", "expected_exit_status",
    "exit_status", "observable_output_match", "duration_seconds", "commit_sha",
    "timestamp_utc", "limitations",
)

QEMU_USER_NAMES = tuple(
    f"qemu-{isa}{suffix}"
    for isa in ("x86_64", "i386", "aarch64", "arm", "riscv64", "ppc", "ppc64", "ppc64le",
                "mips64", "mips64el", "mips", "mipsel", "s390x", "loongarch64")
    for suffix in ("", "-static")
)
QEMU_SYSTEM_NAMES = tuple(
    f"qemu-system-{isa}"
    for isa in ("x86_64", "i386", "aarch64", "arm", "riscv64", "ppc", "ppc64", "ppc64le",
                "mips64", "mips64el", "mips", "mipsel", "s390x", "loongarch64")
)

# Known external runtime command tokens -> lookup names (first found wins).
TOOL_TOKENS = {
    "adb": ("adb",),
    "emulator": ("emulator",),
    "waydroid": ("waydroid",),
    "atl": ("android-translation-layer",),
    "android-translation-layer": ("android-translation-layer",),
    "wine": ("wine64", "wine"),
    "wine64": ("wine64", "wine"),
    "wineserver": ("wineserver64", "wineserver"),
    "box64": ("box64",),
    "box86": ("box86",),
    "fex": ("FEXInterpreter", "FEX"),
    "felix86": ("felix86",),
    "darling": ("darling",),
    "muvm": ("muvm",),
    "libkrun": ("krunvm", "krun"),
    "krunvm": ("krunvm",),
    "lima": ("limactl",),
    "limactl": ("limactl",),
    "orbstack": ("orb",),
    "orb": ("orb",),
    "xcrun": ("xcrun",),
    "simctl": ("xcrun",),
    "devicectl": ("xcrun",),
    "vulkaninfo": ("vulkaninfo",),
    "bwrap": ("bwrap",),
    "powershell": ("powershell.exe", "powershell", "pwsh"),
    "wasmtime": ("wasmtime",),
    "wasmer": ("wasmer",),
    "dosbox": ("dosbox", "dosbox-x"),
}


def normalize_host_isa(machine: str) -> str:
    key = (machine or "").lower().strip()
    return {"amd64": "x86_64", "x86_64": "x86_64", "x64": "x86_64",
            "arm64": "aarch64", "aarch64": "aarch64",
            "x86": "x86", "i386": "i386", "i686": "i386"}.get(key, key)


# --------------------------------------------------------------------------- descriptors

def validate_route_descriptor(d) -> list[str]:
    errs: list[str] = []
    if not isinstance(d, dict):
        return ["descriptor must be a dict"]
    missing = [k for k in ROUTE_REQUIRED_KEYS if k not in d]
    if missing:
        return [f"missing keys: {', '.join(missing)}"]
    try:
        json.dumps(d, allow_nan=False)
    except (TypeError, ValueError) as exc:
        errs.append(f"not JSON-serializable: {exc}")
    if not isinstance(d["route_id"], str) or not ROUTE_ID_RE.fullmatch(d["route_id"]):
        errs.append("invalid route_id")
    if type(d["track"]) is not int or not 1 <= d["track"] <= 8:
        errs.append("track must be int 1..8")
    if not isinstance(d["host_os"], str) or not d["host_os"]:
        errs.append("host_os must be non-empty string")
    for key in ("host_arch", "guest_arch", "formats", "dependencies", "limitations"):
        val = d[key]
        if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
            errs.append(f"{key} must be a list of non-empty strings")
    if isinstance(d.get("host_arch"), list) and not d["host_arch"]:
        errs.append("host_arch must not be empty")
    if isinstance(d.get("guest_arch"), list) and not d["guest_arch"]:
        errs.append("guest_arch must not be empty")
    if isinstance(d.get("formats"), list) and not d["formats"]:
        errs.append("formats must not be empty")
    if not isinstance(d["guest_os"], str) or not d["guest_os"]:
        errs.append("guest_os must be non-empty string")
    for key in ("backend", "runtime", "graphics"):
        if not isinstance(d[key], str) or not d[key]:
            errs.append(f"{key} must be non-empty string")
    if d["base_status"] not in STATIC_STATUSES:
        errs.append(f"base_status must be one of {STATIC_STATUSES} (static code cannot claim Verified/Runtime unavailable)")
    if d["sandbox"] not in ("bwrap", "none"):
        errs.append("sandbox must be 'bwrap' or 'none'")
    if not isinstance(d["requires_trust"], bool):
        errs.append("requires_trust must be boolean")
    if not isinstance(d["module"], str) or not d["module"].startswith("chimera."):
        errs.append("module must start with 'chimera.'")
    for key in ("plan_func", "run_func"):
        val = d[key]
        if val is not None and (not isinstance(val, str) or not IDENT_RE.fullmatch(val)):
            errs.append(f"{key} must be null or identifier")
    return errs


def collect_routes(providers=PROVIDERS):
    """Load all provider modules gracefully. Returns (routes, providers_status, invalid, conflicts)."""
    routes: list[dict] = []
    seen: dict[str, str] = {}
    provider_status: dict[str, dict] = {}
    invalid: list[dict] = []
    conflicts: list[dict] = []
    for module_name in providers:
        info = {"loaded": False, "count": 0, "error": None}
        try:
            import importlib
            module = importlib.import_module(module_name)
            getter = getattr(module, "get_mesh_routes", None)
            if not callable(getter):
                info["error"] = "get_mesh_routes not exported"
                provider_status[module_name] = info
                continue
            items = getter()
            if not isinstance(items, list):
                raise TypeError("get_mesh_routes() did not return a list")
            info["loaded"] = True
            for item in items:
                errs = validate_route_descriptor(item)
                if errs:
                    invalid.append({"provider": module_name,
                                    "route_id": item.get("route_id") if isinstance(item, dict) else None,
                                    "errors": errs})
                    continue
                rid = item["route_id"]
                if rid in seen:
                    existing = next(r for r in routes if r["route_id"] == rid)
                    if existing != item:
                        conflicts.append({"route_id": rid, "kept": seen[rid], "dropped": module_name})
                    continue
                seen[rid] = module_name
                routes.append(dict(item))
                info["count"] += 1
        except Exception as exc:  # noqa: BLE001 - one bad provider must not crash matrix
            info["error"] = f"{type(exc).__name__}: {exc}"
        provider_status[module_name] = info
    return routes, provider_status, invalid, conflicts


# --------------------------------------------------------------------------- receipts

def validate_receipt(r) -> list[str]:
    errs: list[str] = []
    if not isinstance(r, dict):
        return ["receipt must be a dict"]
    missing = [k for k in RECEIPT_REQUIRED_KEYS if k not in r]
    if missing:
        return [f"missing keys: {', '.join(missing)}"]
    if r["schema"] != SCHEMA:
        errs.append("schema must be 1")
    if not isinstance(r["route_id"], str) or not ROUTE_ID_RE.fullmatch(r["route_id"]):
        errs.append("invalid route_id")
    for key in ("host_os", "host_arch", "guest_os", "guest_arch", "backend", "runtime_name", "runtime_version"):
        if not isinstance(r[key], str) or not r[key]:
            errs.append(f"{key} must be non-empty string")
    if not isinstance(r["artifact_sha256"], str) or not SHA256_RE.fullmatch(r["artifact_sha256"]):
        errs.append("artifact_sha256 must be 64 lowercase hex")
    if (not isinstance(r["command"], list) or not r["command"]
            or not all(isinstance(x, str) and x for x in r["command"])):
        errs.append("command must be non-empty list of strings")
    if type(r["expected_exit_status"]) is not int:
        errs.append("expected_exit_status must be int")
    if r["exit_status"] is not None and type(r["exit_status"]) is not int:
        errs.append("exit_status must be int or null")
    if not isinstance(r["observable_output_match"], bool):
        errs.append("observable_output_match must be bool")
    if r.get("mocked") or r.get("simulated"):
        errs.append("mocked/simulated receipts never count as execution evidence")
    if (not isinstance(r["duration_seconds"], (int, float)) or isinstance(r["duration_seconds"], bool)
            or not math.isfinite(r["duration_seconds"]) or r["duration_seconds"] < 0):
        errs.append("duration_seconds must be finite non-negative number")
    if not isinstance(r["commit_sha"], str) or not COMMIT_RE.fullmatch(r["commit_sha"]):
        errs.append("commit_sha must be 40 lowercase hex")
    try:
        ts = r["timestamp_utc"]
        if not isinstance(ts, str):
            raise ValueError
        datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        errs.append("timestamp_utc must be ISO-8601 string")
    if not isinstance(r["limitations"], list) or not all(isinstance(x, str) for x in r["limitations"]):
        errs.append("limitations must be list of strings")
    if r["observable_output_match"]:
        if r["exit_status"] != r["expected_exit_status"]:
            errs.append("observable_output_match=true requires exit_status == expected_exit_status")
        proof = any(isinstance(r.get(k), str) and r.get(k).strip()
                    for k in ("stdout_excerpt", "stderr_excerpt", "serial_excerpt", "log_excerpt", "output_excerpt"))
        if not proof:
            errs.append("observable_output_match=true requires non-empty captured output excerpt")
    return errs


def iter_receipt_files(dirs) -> list[Path]:
    files: list[Path] = []
    for base in dirs:
        root = Path(base)
        if not root.is_dir():
            continue
        for p in sorted(root.rglob("*.json")):
            if p.is_file():
                files.append(p)
    return files


def load_receipts(dirs):
    """Return (valid_receipts, invalid_entries). Each valid entry has '_path'."""
    valid: list[dict] = []
    invalid: list[dict] = []
    for path in iter_receipt_files(dirs):
        try:
            raw = path.read_text(encoding="utf-8")
            obj = json.loads(raw)
        except (OSError, ValueError) as exc:
            # Ignore unrelated non-receipt json files silently only when not receipt-shaped.
            invalid.append({"path": str(path), "errors": [f"unreadable json: {exc}"]})
            continue
        if not isinstance(obj, dict):
            continue
        if "$schema" in obj and "route_id" not in obj:
            continue  # JSON schema documents are not receipts
        if "route_id" not in obj and "schema" not in obj:
            continue  # unrelated json artifact
        errs = validate_receipt(obj)
        if errs:
            invalid.append({"path": str(path), "errors": errs})
            continue
        entry = dict(obj)
        entry["_path"] = str(path).replace("\\", "/")
        valid.append(entry)
    return valid, invalid


def _git_ancestor_cache(repo_root: Path | None):
    cache: dict[str, bool | None] = {}

    def check(commit: str) -> bool | None:
        if repo_root is None:
            return None
        if commit in cache:
            return cache[commit]
        try:
            inside = subprocess.run(["git", "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
                                    capture_output=True, text=True, timeout=8, check=False)
            if inside.returncode != 0 or inside.stdout.strip() != "true":
                cache[commit] = None
                return None
            r = subprocess.run(["git", "-C", str(repo_root), "merge-base", "--is-ancestor", commit, "HEAD"],
                               capture_output=True, timeout=8, check=False)
            cache[commit] = (r.returncode == 0)
            return cache[commit]
        except (OSError, subprocess.SubprocessError):
            cache[commit] = None
            return None

    return check


# --------------------------------------------------------------------------- host probe

def probe_host_runtimes() -> dict:
    """Pure local inventory (shutil.which / os checks); never launches any guest or tool."""
    system = platform.system()
    isa = normalize_host_isa(platform.machine())
    tools: dict[str, str] = {}
    for name in (*QEMU_USER_NAMES, *QEMU_SYSTEM_NAMES,
                 *sorted({n for names in TOOL_TOKENS.values() for n in names})):
        found = shutil.which(name)
        if found:
            tools[name] = found
    wsl_exe = None
    if system == "Windows":
        candidate = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wsl.exe"
        if candidate.is_file():
            wsl_exe = str(candidate)
    rosetta_hint = False
    if system == "Darwin":
        rosetta_hint = (Path("/Library/Apple/usr/share/rosetta").exists()
                        or Path("/Library/Apple/usr/libexec/oah").is_dir())
    return {
        "os": system, "isa": isa, "tools": tools, "wsl_exe": wsl_exe,
        "rosetta_installed_hint": rosetta_hint,
        "kvm_device": Path("/dev/kvm").exists(),
        "env": {k: bool(os.environ.get(k)) for k in ("CHIMERA_LIBKRUN_LIBRARY", "CHIMERA_AVF_HELPER")},
    }


def _runtime_tokens(desc: dict) -> list[str]:
    text = f"{desc.get('runtime', '')} {desc.get('backend', '')}".lower()
    return [t for t in re.split(r"[^a-z0-9_.-]+", text) if t]


def runtime_availability(desc: dict, host: dict) -> tuple[bool, list[str]]:
    """Return (detected, missing_requirements). Only known runtime tokens gate availability."""
    missing: list[str] = []
    checked = False
    tokens = set(_runtime_tokens(desc))
    backend = str(desc.get("backend", "")).lower()
    runtime = str(desc.get("runtime", "")).lower()

    if backend in ("native",) and "windows" in runtime:
        if host["os"] != "Windows":
            missing.append("Windows host")
        checked = True
    if "wsl2" in tokens or "wsl.exe" in tokens or "wsl2" in runtime:
        if host["os"] != "Windows":
            missing.append("Windows host with WSL2")
        elif not host.get("wsl_exe"):
            missing.append("wsl.exe")
        # Inner distro tools (qemu/box64) live inside the selected WSL distribution and are
        # checked by plan_wsl_mesh at plan time; availability here depends only on wsl.exe.
        missing = list(dict.fromkeys(missing))
        return (not missing), missing
    if "rosetta2" in tokens or "rosetta" in tokens:
        if host["os"] != "Darwin":
            missing.append("Darwin host (Rosetta 2)")
        elif not host.get("rosetta_installed_hint"):
            missing.append("Rosetta 2 (/Library/Apple/usr/share/rosetta)")
        checked = True
    if (backend.startswith("qemu") or backend == "kvm-vm"
            or any(t.startswith("qemu-") or t == "qemu" for t in tokens)):
        qemu_names = [t for t in tokens if t.startswith("qemu-") and t in QEMU_USER_NAMES]
        qemu_system_names = sorted({t for t in tokens
                                    if t.startswith("qemu-system-") and t in QEMU_SYSTEM_NAMES})
        if qemu_names:
            ok = all((n in host["tools"]) or (n + "-static") in host["tools"] for n in qemu_names)
            if not ok:
                missing.append(" or ".join(qemu_names))
        elif qemu_system_names:
            if not any(n in host["tools"] for n in qemu_system_names):
                missing.append(" or ".join(qemu_system_names))
        elif any(t == "qemu" for t in tokens):
            if not any(n in host["tools"] for n in QEMU_USER_NAMES):
                missing.append("qemu-user (qemu-<arch>)")
        if backend == "kvm-vm" and host["os"] == "Linux" and host.get("kvm_device") is False:
            missing.append("/dev/kvm")
        checked = True
    if backend == "hyperv" and host["os"] != "Windows":
        missing.append("Windows host")
        checked = True
    for token in sorted(tokens):
        lookup = "powershell" if token == "powershell.exe" else token
        if lookup in TOOL_TOKENS and token not in ("bwrap",):
            names = TOOL_TOKENS[lookup]
            if token in ("wine", "wine64", "wineserver"):
                if host["os"] != "Linux" and not any(n in host["tools"] for n in names):
                    missing.append("/".join(names))
                elif not any(n in host["tools"] for n in names):
                    missing.append("/".join(names))
            elif token in ("lima", "limactl", "orbstack", "orb", "xcrun", "simctl", "devicectl"):
                if not any(n in host["tools"] for n in names):
                    missing.append("/".join(names))
            elif not any(n in host["tools"] for n in names):
                if token == "libkrun" and host["env"].get("CHIMERA_LIBKRUN_LIBRARY"):
                    pass
                else:
                    missing.append("/".join(names))
            checked = True
    if "avf" in backend or "apple-avf" in backend:
        if host["os"] != "Darwin" or not host["env"].get("CHIMERA_AVF_HELPER"):
            missing.append("macOS host + CHIMERA_AVF_HELPER")
        checked = True
    # Deduplicate while preserving order.
    missing = list(dict.fromkeys(missing))
    if not checked:
        return True, []
    return (not missing), missing


# --------------------------------------------------------------------------- status logic

def receipt_matches_context(r: dict, desc: dict, host: dict) -> bool:
    if r["route_id"] != desc["route_id"]:
        return False
    if r["backend"] != desc["backend"]:
        return False
    if r["host_os"].lower() != host["os"].lower():
        return False
    if normalize_host_isa(r["host_arch"]) != normalize_host_isa(host["isa"]):
        return False
    if r["guest_os"].lower() != str(desc["guest_os"]).lower():
        return False
    if r["guest_arch"] not in desc["guest_arch"]:
        return False
    return True


def _receipt_summary(r: dict) -> dict:
    return {k: r.get(k) for k in ("route_id", "host_os", "host_arch", "guest_os", "guest_arch",
                                  "backend", "runtime_name", "runtime_version", "artifact_sha256",
                                  "exit_status", "expected_exit_status", "observable_output_match",
                                  "timestamp_utc", "commit_sha", "runner")} | {"path": r.get("_path")}


def _historical(desc: dict, receipts: list[dict], anchor) -> dict:
    envs = []
    for r in receipts:
        if r["route_id"] != desc["route_id"] or r["backend"] != desc["backend"]:
            continue
        env = _receipt_summary(r)
        env["source"] = f"receipt:{r.get('_path')}"
        env["commit_ancestor"] = anchor(r["commit_sha"]) if anchor else None
        envs.append(env)
    try:
        from .release_history import release_records_for_route
        for rec in release_records_for_route(desc["route_id"]):
            envs.append({**rec, "source": "release-doc", "evidence_file": None})
    except ImportError:
        pass
    if any(e["source"].startswith("receipt:") for e in envs):
        status = "Verified on recorded hosts"
    elif envs:
        status = "Release-documented (no receipt file)"
    else:
        status = "None recorded"
    return {
        "status": status,
        "verified_environments": envs,
        "note": "Historical execution records never imply runtime availability on the evaluating machine.",
    }


def compute_status(desc: dict, host: dict, receipts: list[dict], *, include_receipts: bool = True, anchor=None) -> dict:
    host_os, host_arch = host["os"], host["isa"]
    if desc["host_os"] not in ("*", host_os):
        return {"status": "Unsupported", "available": False, "runtime_detected": False,
                "reason": f"route requires host OS {desc['host_os']}; evaluated host is {host_os}", "evidence": []}
    if "*" not in desc["host_arch"] and host_arch not in desc["host_arch"]:
        return {"status": "Unsupported", "available": False, "runtime_detected": False,
                "reason": f"route requires host ISA {'/'.join(desc['host_arch'])}; evaluated host is {host_arch}", "evidence": []}
    if desc["base_status"] == "Unsupported":
        return {"status": "Unsupported", "available": False, "runtime_detected": False,
                "reason": "; ".join(desc["limitations"]) or "explicitly unsupported", "evidence": []}
    matched = []
    for r in receipts:
        if not receipt_matches_context(r, desc, host):
            continue
        if anchor is not None:
            anc = anchor(r["commit_sha"])
            if anc is False:
                continue  # receipt commit not in history: not accepted as Verified evidence
        matched.append(r)
    if include_receipts and matched:
        return {"status": "Verified", "available": True, "runtime_detected": True,
                "reason": f"{len(matched)} live-execution receipt(s) for {host_os}/{host_arch}",
                "evidence": [_receipt_summary(r) for r in matched]}
    detected, missing = runtime_availability(desc, host)
    if not detected:
        return {"status": "Runtime unavailable", "available": False, "runtime_detected": False,
                "reason": "runtime unavailable on this host: " + ", ".join(missing), "evidence": []}
    return {"status": desc["base_status"], "available": True, "runtime_detected": True,
            "reason": "adapter implemented and local runtime detected; no live-execution receipt for this host",
            "evidence": []}


def build_matrix(evidence_dirs=None, *, all_hosts=False, host_os=None, host_arch=None,
                 include_receipts=True, repo_root=None) -> dict:
    repo_root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[1]
    host = probe_host_runtimes()
    if host_os:
        host["os"] = host_os
    if host_arch:
        host["isa"] = normalize_host_isa(host_arch)
    dirs = [repo_root / "evidence"]
    for d in (evidence_dirs or ()):
        p = Path(d)
        if p.resolve() != (repo_root / "evidence").resolve():
            dirs.append(p)
    receipts, invalid_receipts = load_receipts(dirs)
    anchor = _git_ancestor_cache(repo_root)
    routes, provider_status, invalid_descriptors, conflicts = collect_routes()

    enriched_routes = []
    for desc in routes:
        entry = dict(desc)
        if all_hosts and (desc["host_os"] not in ("*", host["os"])
                          or ("*" not in desc["host_arch"] and host["isa"] not in desc["host_arch"])):
            if desc["base_status"] == "Unsupported":
                cur = {"status": "Unsupported", "available": False, "runtime_detected": False,
                       "reason": "; ".join(desc["limitations"]) or "explicitly unsupported", "evidence": []}
            else:
                cur = {"status": desc["base_status"], "available": None, "runtime_detected": None,
                       "reason": f"static base status for host context {desc['host_os']}/{'/'.join(desc['host_arch'])} (--all-hosts; not evaluated on this machine)",
                       "evidence": []}
        else:
            cur = compute_status(desc, host, receipts, include_receipts=include_receipts, anchor=anchor)
        entry["current_host"] = cur
        entry["status"] = cur["status"]
        entry["available"] = cur["available"]
        entry["status_reason"] = cur["reason"]
        entry["historical_verification"] = _historical(desc, receipts, anchor)
        enriched_routes.append(entry)

    summary = {"total": len(enriched_routes), **{s: 0 for s in STATUSES}}
    for e in enriched_routes:
        summary[e["status"]] += 1
    summary["historically_verified_route_count"] = sum(
        1 for e in enriched_routes if e["historical_verification"]["status"] != "None recorded")
    return {
        "schema": SCHEMA,
        "chimera_version": CHIMERA_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "context": {"host_os": host["os"], "host_arch": host["isa"], "all_hosts": bool(all_hosts),
                    "include_receipts": bool(include_receipts)},
        "summary": summary,
        "routes": enriched_routes,
        "unsupported_or_blocked": [
            {"route_id": e["route_id"], "status": e["status"], "backend": e["backend"],
             "host_os": e["host_os"], "guest_os": e["guest_os"], "reason": e["status_reason"]}
            for e in enriched_routes if e["status"] in ("Unsupported", "Runtime unavailable")
        ],
        "providers": provider_status,
        "invalid_descriptors": invalid_descriptors,
        "registry_errors": conflicts,
        "receipts": {"valid": len(receipts), "invalid": invalid_receipts,
                     "dirs": [str(d) for d in dirs]},
    }


# --------------------------------------------------------------------------- rendering

def _md_cell(value) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", "<br>").replace("|", "\\|")
    return text.strip() or "-"


def render_markdown(matrix: dict) -> str:
    s = matrix["summary"]
    lines = [
        "# Chimera Phase 2 — Runtime Compatibility Matrix",
        "",
        f"Generated: `{matrix['generated_at_utc']}` · Chimera v{matrix['chimera_version']} · "
        f"evaluated host: `{matrix['context']['host_os']}/{matrix['context']['host_arch']}`"
        + (" · `--all-hosts`" if matrix["context"]["all_hosts"] else ""),
        "",
        "| Status | Routes |",
        "|---|---|",
    ]
    for st in STATUSES:
        lines.append(f"| {st} | {s[st]} |")
    lines += [f"| **Total** | **{s['total']}** |", "",
              f"Routes with historical verification records (separate from current-host status): {s['historically_verified_route_count']}", ""]
    header = ("Host OS", "Host ISA", "Guest OS", "Guest ISA", "Formats", "Backend", "Runtime",
              "Status", "Historical", "Sandbox", "Reason")
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + "---|" * len(header))
    for e in matrix["routes"]:
        row = (
            e["host_os"], "/".join(e["host_arch"]), e["guest_os"], "/".join(e["guest_arch"]),
            "/".join(e["formats"]), e["backend"], e["runtime"], e["status"],
            e["historical_verification"]["status"], e["sandbox"], e["status_reason"],
        )
        lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
    blocked = matrix.get("unsupported_or_blocked", [])
    if blocked:
        lines += ["", "## Unsupported or runtime-unavailable routes", "",
                  "| Route | Status | Reason |", "|---|---|---|"]
        for b in blocked:
            lines.append("| " + " | ".join(_md_cell(x) for x in (b["route_id"], b["status"], b["reason"])) + " |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- CLI

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="chimera capabilities", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--matrix", action="store_true", help="print the machine-readable compatibility matrix (default)")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--evidence-dir", action="append", default=[], help="extra directory of evidence receipts (repeatable)")
    parser.add_argument("--all-hosts", action="store_true", help="show static status for routes targeting other hosts instead of marking them Unsupported here")
    parser.add_argument("--host-os", default=None)
    parser.add_argument("--host-arch", default=None)
    parser.add_argument("--no-evidence", action="store_true", help="ignore receipts (preview implementation status)")
    parser.add_argument("--validate-receipts", action="store_true", help="validate evidence receipts and exit")
    parser.add_argument("--strict", action="store_true", help="exit 1 on invalid descriptors, provider errors or invalid receipts")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[1]
    if args.validate_receipts:
        valid, invalid = load_receipts([repo_root / "evidence", *map(Path, args.evidence_dir)])
        print(json.dumps({"valid_receipts": len(valid), "invalid_receipts": invalid,
                          "receipt_paths": [r["_path"] for r in valid]}, indent=2))
        return 1 if invalid else 0

    matrix = build_matrix(args.evidence_dir, all_hosts=args.all_hosts, host_os=args.host_os,
                          host_arch=args.host_arch, include_receipts=not args.no_evidence,
                          repo_root=repo_root)
    if args.format == "markdown":
        sys.stdout.write(render_markdown(matrix))
    else:
        print(json.dumps(matrix, indent=2, allow_nan=False))
    if args.strict:
        bad = bool(matrix["invalid_descriptors"] or matrix["registry_errors"]
                   or matrix["receipts"]["invalid"]
                   or any(p.get("error") for p in matrix["providers"].values()))
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
