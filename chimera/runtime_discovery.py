"""Unified runtime discovery, deterministic ranking and recommendations (spec §8).

Flow: inspect -> identify OS/format/arch/app class -> discover host runtimes ->
evaluate compatibility, security and performance -> select best eligible route ->
explain selection -> (router executes with security policy) -> report observable results.

This module is read-only with respect to guests: it never launches a guest, installs a
runtime, modifies OS configuration, enables virtualization or downloads binaries.
Missing-runtime recommendations give explicit manual installation actions; a separate
``recheck_runtime`` verifies availability after the user performs the action.
"""
from __future__ import annotations

from pathlib import Path
import platform
import shutil
import subprocess

from .mesh_registry import (
    collect_routes, compute_status, load_receipts, probe_host_runtimes,
    runtime_availability,
)
from .sandbox import sanitized_env

POLICIES = ("balanced", "security", "performance", "compatibility")
STATUS_PRIORITY = {
    "Verified": 3,
    "Implemented but unverified": 2,
    "Experimental": 1,
    "Runtime unavailable": 0,
    "Unsupported": -1,
}
PERFORMANCE_TIER = {
    "native": 5,
    "fex": 4, "box64": 4, "box86": 4, "felix86": 4, "rosetta-macos": 4,
    "wine": 3, "wsl2": 3, "darling": 3, "wasmtime": 3, "wasmer": 3,
    "qemu": 2, "android": 2, "adb+emulator": 2, "waydroid": 2,
    "qemu-system": 1, "kvm-vm": 1, "hyperv": 1, "apple-avf": 1,
    "muvm": 1, "libkrun": 1, "dosbox": 1,
}
# Curated, non-automatic installation guidance (verified 2026-12-25).
INSTALL_METHODS = {
    "qemu-user": {"command": ["sudo", "apt-get", "install", "qemu-user-static"],
                  "url": "https://www.qemu.org/download/", "privileged": True,
                  "notes": "Debian/Ubuntu example; use your distribution's QEMU user-static package"},
    "qemu-system": {"command": ["sudo", "apt-get", "install", "qemu-system-x86"],
                    "url": "https://www.qemu.org/download/", "privileged": True,
                    "notes": "Install the system emulator matching the guest architecture"},
    "wine": {"command": ["sudo", "apt-get", "install", "wine"],
             "url": "https://www.winehq.org/download/", "privileged": True,
             "notes": "Wine 9+ new-WoW64 builds run 32-bit PE inside a win64 prefix"},
    "box64": {"command": ["git", "clone", "--depth", "1", "--branch", "v0.4.4",
                          "https://github.com/ptitSeb/box64.git"],
              "url": "https://github.com/ptitSeb/box64/releases/tag/v0.4.4", "privileged": False,
              "notes": "ARM64/RISC-V64/LoongArch64 hosts only; build from pinned tag"},
    "box86": {"command": ["git", "clone", "--depth", "1", "--branch", "v0.3.8",
                          "https://github.com/ptitSeb/box86.git"],
              "url": "https://github.com/ptitSeb/box86/releases/tag/v0.3.8", "privileged": False,
              "notes": "32-bit ARM host only; requires an armhf rootfs"},
    "fex": {"command": ["git", "clone", "--depth", "1", "--branch", "FEX-2612.1",
                        "https://github.com/FEX-Emu/FEX.git"],
            "url": "https://github.com/FEX-Emu/FEX/releases/tag/FEX-2612.1", "privileged": False,
            "notes": "AArch64 host with FEAT_FP + FEAT_CRC32"},
    "felix86": {"command": ["git", "clone", "--depth", "1", "--branch", "26.12",
                            "https://github.com/felix86-emu/felix86.git"],
                "url": "https://github.com/felix86-emu/felix86/releases/tag/26.12", "privileged": False,
                "notes": "RISC-V 64 host only"},
    "wasmtime": {"command": ["sudo", "apt-get", "install", "wasmtime"],
                 "url": "https://github.com/bytecodealliance/wasmtime/releases", "privileged": True,
                 "notes": "Verify pinned release checksum before installation"},
    "wasmer": {"command": ["curl", "https://get.wasmer.io", "-sSfL", "sh"],
               "url": "https://wasmer.io/", "privileged": False,
               "notes": "Prefer a pinned checksum-verified release over a shell installer"},
    "dosbox": {"command": ["sudo", "apt-get", "install", "dosbox"],
               "url": "https://www.dosbox.com/", "privileged": True,
               "notes": "DOSBox 0.74-3; positional program mounts parent directory as C:"},
    "darling": {"command": ["git", "clone", "https://github.com/darlinghq/darling.git"],
                "url": "https://darlinghq.org/", "privileged": False,
                "notes": "Linux macOS compatibility layer; Experimental"},
    "xcrun": {"command": ["xcode-select", "--install"],
              "url": "https://developer.apple.com/xcode/", "privileged": True,
              "notes": "macOS Xcode command line tools; iOS Simulator runtime installed via Xcode"},
    "adb": {"command": ["sudo", "apt-get", "install", "adb"],
            "url": "https://developer.android.com/studio/command-line/adb", "privileged": True,
            "notes": "Android Debug Bridge for emulator/device routes"},
}


def _host_fields(host) -> dict:
    if isinstance(host, dict):
        info = dict(host)
        info.setdefault("tools", {})
        info.setdefault("env", {})
        info.setdefault("wsl_exe", None)
        info.setdefault("kvm_device", False)
        info.setdefault("rosetta_installed_hint", False)
        return info
    return probe_host_runtimes()


def _evidence():
    return load_receipts([Path(__file__).resolve().parents[1] / "evidence"])


def discover_runtimes(host=None, *, include_history=False) -> dict:
    """Read-only inventory of host runtimes and computed route statuses."""
    host_info = _host_fields(host)
    routes, providers, invalid, conflicts = collect_routes()
    receipts, _invalid_receipts = _evidence()
    enriched = []
    for desc in routes:
        status = compute_status(desc, host_info, receipts, anchor=None)
        entry = {
            "route_id": desc["route_id"],
            "host_os": desc["host_os"],
            "host_arch": desc["host_arch"],
            "guest_os": desc["guest_os"],
            "guest_arch": desc["guest_arch"],
            "formats": desc["formats"],
            "backend": desc["backend"],
            "runtime": desc["runtime"],
            "sandbox": desc["sandbox"],
            "base_status": desc["base_status"],
            "status": status["status"],
            "available": status["available"],
            "runtime_detected": status["runtime_detected"],
            "status_reason": status["reason"],
            "limitations": desc["limitations"],
        }
        if include_history:
            entry["evidence"] = status["evidence"]
        enriched.append(entry)
    counts: dict[str, int] = {}
    for row in enriched:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {
        "schema": 1,
        "host": {k: host_info.get(k) for k in ("os", "isa", "tools", "wsl_exe",
                                              "kvm_device", "rosetta_installed_hint")},
        "providers": providers,
        "invalid_descriptors": invalid,
        "conflicts": conflicts,
        "summary": counts,
        "routes": enriched,
    }


def _matches(row: dict, target: dict) -> bool:
    for key in ("host_os", "guest_os"):
        want = target.get(key)
        if want and row.get(key) not in ("*", want):
            return False
    for key in ("host_arch", "guest_arch"):
        want = target.get(key)
        if want and "*" not in row.get(key, []) and want not in row.get(key, []):
            return False
    fmt = target.get("format")
    if fmt and fmt not in row.get("formats", []):
        return False
    return True


def _performance_tier(row: dict) -> int:
    backend = str(row.get("backend") or "").lower()
    runtime = str(row.get("runtime") or "").lower()
    if backend in PERFORMANCE_TIER:
        return PERFORMANCE_TIER[backend]
    for key, tier in PERFORMANCE_TIER.items():
        if key in runtime:
            return tier
    return 0


def rank_routes(target: dict, host=None, *, policy="balanced") -> list[dict]:
    """Deterministically rank eligible routes; never includes Unsupported/unavailable."""
    if policy not in POLICIES:
        raise ValueError(f"policy must be one of {', '.join(POLICIES)}")
    inventory = discover_runtimes(host)
    scored = []
    for row in inventory["routes"]:
        if not _matches(row, target):
            continue
        if row["status"] in ("Unsupported", "Runtime unavailable"):
            continue
        security = 2 if row["sandbox"] == "bwrap" else 0
        compatibility = STATUS_PRIORITY.get(row["status"], 0)
        performance = _performance_tier(row)
        if policy == "security":
            key = (security, compatibility, performance)
        elif policy == "performance":
            key = (performance, security, compatibility)
        elif policy == "compatibility":
            key = (compatibility, security, performance)
        else:
            key = (compatibility + security, performance, security)
        # Higher score first, then deterministic route_id ascending.
        ranked = (-key[0], -key[1], -key[2], row["route_id"])
        scored.append({
            "route_id": row["route_id"],
            "backend": row["backend"],
            "runtime": row["runtime"],
            "status": row["status"],
            "sandbox": row["sandbox"],
            "security_score": security,
            "compatibility_score": compatibility,
            "performance_tier": performance,
            "_rank": ranked,
            "explanation": (f"status={row['status']}; sandbox={row['sandbox']}; "
                            f"performance_tier={performance}; {row['status_reason']}"),
            "limitations": row["limitations"],
        })
    scored.sort(key=lambda item: item["_rank"])
    for item in scored:
        item.pop("_rank")
    return scored


def install_action(runtime: str) -> dict:
    """Return an explicit manual installation action; Chimera never executes it."""
    method = INSTALL_METHODS.get(runtime)
    if not method:
        raise ValueError(f"no documented installation method for runtime {runtime!r}")
    return {
        "runtime": runtime,
        "requires_user_approval": True,
        "executed_by_chimera": False,
        "privileged": method["privileged"],
        "command": list(method["command"]),
        "manual_command": " ".join(method["command"]),
        "url": method["url"],
        "notes": method["notes"],
        "recheck": f"python -m chimera capabilities --all-hosts  # or call runtime_discovery.recheck_runtime({runtime!r})",
    }


def recheck_runtime(runtime: str, host=None) -> dict:
    """Re-probe PATH after the user performs a manual installation (no guest launch)."""
    method = INSTALL_METHODS.get(runtime)
    tokens = [runtime]
    if method:
        tokens.extend(method["command"][:1])
    host_info = _host_fields(host)
    tools = host_info.get("tools") or {}
    found = None
    for token in tokens:
        found = tools.get(token) or shutil.which(token)
        if found:
            break
    version = None
    if found:
        try:
            proc = subprocess.run([found, "--version"], stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=5, check=False,
                                  shell=False, env=sanitized_env())
            version = ((proc.stdout or proc.stderr).strip().splitlines() or [None])[0]
        except (OSError, subprocess.SubprocessError):
            version = None
    return {"runtime": runtime, "detected": bool(found), "path": found,
            "version": (version or "")[:200] or None,
            "note": "PATH/--version recheck only; not guest execution evidence"}


def detect_dependencies(path, host=None) -> dict:
    """Detect missing host dependencies for one artifact without executing it."""
    from .app_support import classify_application
    profile = classify_application(path, host)
    host_info = _host_fields(host)
    tools = host_info.get("tools") or {}
    missing = []
    for req in profile["runtime_requirements"]:
        backend = req["backend"]
        if backend in ("native", "display-stack") or backend.startswith("unsupported"):
            continue
        tokens = [backend]
        if backend == "wine":
            tokens = ["wine64", "wine"]
        elif backend == "qemu":
            tokens = ["qemu-x86_64"]
        elif backend == "adb+emulator":
            tokens = ["adb", "emulator"]
        elif backend == "ios-simulator" or backend == "ios-device":
            tokens = ["xcrun"]
        elif backend == "qemu-system":
            tokens = ["qemu-system-x86_64", "qemu-system-aarch64"]
        found = any(tools.get(t) or shutil.which(t) for t in tokens)
        if not found:
            key = next((k for k in INSTALL_METHODS if k in backend or backend in k), None)
            missing.append({
                "backend": backend,
                "requirement": req["requirement"],
                "install_action": install_action(key) if key else None,
            })
    return {"input": str(path), "app_class": profile["app_class"],
            "format": profile["format"], "missing": missing,
            "note": "dependency detection only; no runtime installed and no guest launched"}


def plan_runtime(target: dict, host=None, *, policy="balanced") -> dict:
    """Select and explain the best eligible route; offer explicit actions when missing."""
    ranked = rank_routes(target, host, policy=policy)
    best = ranked[0] if ranked else None
    result = {
        "schema": 1,
        "target": dict(target),
        "policy": policy,
        "host": {k: v for k, v in _host_fields(host).items()
                 if k in ("os", "isa", "tools", "kvm_device", "rosetta_installed_hint")},
        "selected": best,
        "alternatives": ranked[1:5],
        "admitted": best is not None,
        "explanation": None,
        "install_actions": [],
        "limitations": [
            "selection is deterministic and based on read-only discovery; it is not execution evidence",
            "the router performs final admission under the active security policy",
        ],
    }
    if best:
        result["explanation"] = (
            f"Selected {best['route_id']} ({best['backend']}, {best['runtime']}) under the "
            f"'{policy}' policy: {best['explanation']}. "
            f"{len(ranked) - 1} lower-ranked eligible route(s) remain available.")
    else:
        missing = []
        for desc in collect_routes()[0]:
            if _matches(desc, target) and desc["base_status"] != "Unsupported":
                detected, reasons = runtime_availability(desc, _host_fields(host))
                if not detected:
                    for reason in reasons:
                        key = next((k for k in INSTALL_METHODS if k in reason.lower()), None)
                        if key:
                            missing.append(install_action(key))
        # Deduplicate by runtime while preserving deterministic order.
        seen = set()
        unique = []
        for action in missing:
            if action["runtime"] not in seen:
                seen.add(action["runtime"])
                unique.append(action)
        result["install_actions"] = unique
        result["explanation"] = (
            "No eligible route on this host. " +
            ("Recommended manual installation actions: " +
             ", ".join(a["runtime"] for a in unique) + ". " if unique else "") +
            "Chimera never installs runtimes or enables virtualization automatically.")
    return result


def main(argv=None) -> int:
    """Read-only CLI: show discovered runtime counts and optional route ranking."""
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--policy", choices=POLICIES, default="balanced")
    parser.add_argument("--target-format")
    parser.add_argument("--guest-os")
    parser.add_argument("--guest-arch")
    args = parser.parse_args(argv)
    if args.target_format or args.guest_os or args.guest_arch:
        from .host import probe_host
        host = probe_host()
        target = {
            "host_os": host.os, "host_arch": host.isa,
            "format": args.target_format, "guest_os": args.guest_os,
            "guest_arch": args.guest_arch,
        }
        out = plan_runtime(target, host, policy=args.policy)
    else:
        out = discover_runtimes()
    if args.format == "markdown":
        if "routes" in out:
            print("| Status | Count |")
            print("|---|---:|")
            for status, count in sorted(out["summary"].items()):
                print(f"| {status} | {count} |")
        else:
            print(out["explanation"])
    else:
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
