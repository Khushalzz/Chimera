#!/usr/bin/env python3
"""Launch built lab artifacts through the real Chimera CLI and emit schema-1 evidence receipts.

Every receipt records a real `python -m chimera run <artifact> --trust-input ...` launch with
captured stdout/stderr, exit status, duration, artifact SHA-256 and expected-output comparison.
Nothing is fabricated: skipped/unsupported combinations produce no receipt.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PROBE_ARG = "w8-probe"
QEMU_GUEST = {"x86": "i386"}
# Registry route ids for Windows guests use the PE machine slug, not the ELF-style ISA name.
WINE_ROUTE_ARCH = {"x86": "i386"}
_UNSET = object()
_REGISTRY_ROUTE_IDS: set[str] | None | object = _UNSET


def registry_route_ids() -> set[str] | None:
    """Route ids currently published by the mesh registry (None when unavailable)."""
    global _REGISTRY_ROUTE_IDS
    if _REGISTRY_ROUTE_IDS is not _UNSET:
        return _REGISTRY_ROUTE_IDS
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from chimera.mesh_registry import collect_routes
        _REGISTRY_ROUTE_IDS = {route["route_id"] for route in collect_routes()}
    except Exception:  # noqa: BLE001 - diagnostic guard only; never fabricates evidence
        _REGISTRY_ROUTE_IDS = None
    return _REGISTRY_ROUTE_IDS


def fnv_args(args) -> int:
    h = 1469598103934665603
    for a in args:
        for b in str(a).encode("utf-8"):
            h ^= b
            h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


def expected_output(arch_label: str, args) -> str:
    return f"CHIMERA_LAB_OK arch={arch_label} args={len(args)} hash={fnv_args(args):016x}"


def norm_isa(raw: str) -> str:
    return {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64"}.get((raw or "").lower(), (raw or "").lower())


def runtime_info(backend: str, guest_arch: str) -> tuple[str, str, bool]:
    """Return (runtime_name, runtime_version, software_emulation)."""
    system = platform.system()
    try:
        if backend == "qemu":
            qname = "qemu-" + QEMU_GUEST.get(guest_arch, guest_arch)
            exe = shutil.which(qname) or shutil.which(qname + "-static")
            ver = "unknown"
            if exe:
                p = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=5, check=False)
                ver = (p.stdout or p.stderr).splitlines()[0].strip()[:120] if (p.stdout or p.stderr) else "unknown"
                return Path(exe).name, ver, True
            return qname, "unknown", True
        if backend == "wine":
            exe = shutil.which("wine64") or shutil.which("wine")
            ver = "unknown"
            if exe:
                p = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=8, check=False)
                ver = (p.stdout or "").strip()[:80] or "unknown"
            return "wine", ver, False
        if backend == "rosetta-macos":
            return "rosetta2", platform.mac_ver()[0] or platform.release(), True
        if system == "Windows":
            return "windows-native", platform.version(), False
        if system == "Darwin":
            return "macos-native", platform.mac_ver()[0] or platform.release(), False
        return "linux-native", platform.release(), False
    except (OSError, subprocess.SubprocessError):
        return backend, "unknown", backend in ("qemu", "rosetta-macos")


def route_for(host_os: str, host_isa: str, entry: dict) -> tuple[str, str, str, str] | None:
    """Map (host, artifact) -> (route_id, backend, guest_os, guest_arch)."""
    fmt, garch = entry["format"], entry["guest_arch"]
    if fmt == "ELF" and host_os == "Linux":
        if garch == host_isa:
            return f"linux-{host_isa}-to-linux-{host_isa}-native", "native", "linux", garch
        qguest = QEMU_GUEST.get(garch, garch)
        return f"linux-to-linux-{qguest}-qemu", "qemu", "linux", garch
    if fmt == "PE" and host_os == "Linux" and host_isa == "x86_64":
        return f"linux-x86_64-to-windows-{WINE_ROUTE_ARCH.get(garch, garch)}-wine", "wine", "windows", garch
    if fmt == "PE" and host_os == "Windows" and garch == host_isa:
        return f"windows-{host_isa}-to-windows-{garch}-native", "native", "windows", garch
    if fmt == "Mach-O" and host_os == "Darwin":
        if garch == host_isa:
            return f"darwin-{host_isa}-to-macos-{garch}-mac-native", "mac-native", "macos", garch
        if host_isa == "aarch64" and garch == "x86_64":
            return "darwin-aarch64-to-macos-x86_64-rosetta-macos", "rosetta-macos", "macos", garch
    return None


def write_receipt(evidence_dir: Path, entry: dict, *, route_id: str, backend: str, guest_os: str,
                  guest_arch: str, host_os: str, host_isa: str, cmd: list[str], rc: int,
                  stdout: str, stderr: str, duration: float, matched: bool, commit: str,
                  limitations: list[str], track: int, artifact_sha: str, expected: int = 0) -> Path:
    rname, rver, sw_emul = runtime_info(backend, guest_arch)
    runner = "github-actions" if os.environ.get("GITHUB_ACTIONS") == "true" else f"local-{host_os.lower()}"
    receipt = {
        "schema": 1, "track": track, "route_id": route_id,
        "host_os": host_os, "host_arch": host_isa, "guest_os": guest_os, "guest_arch": guest_arch,
        "backend": backend, "runtime_name": rname, "runtime_version": rver, "sandbox": "bwrap" if "--sandbox" in cmd else "none",
        "artifact_path_hint": entry["name"], "artifact_sha256": artifact_sha,
        "command": cmd, "expected_exit_status": expected, "exit_status": rc,
        "stdout_excerpt": stdout[:4096], "stderr_excerpt": stderr[:4096],
        "observable_output_match": bool(matched), "duration_seconds": round(duration, 3),
        "software_emulation": sw_emul,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit_sha": commit, "runner": runner, "limitations": limitations,
        "commands_that_reproduce": [" ".join(cmd)],
    }
    evidence_dir.mkdir(parents=True, exist_ok=True)
    out = evidence_dir / f"{route_id}__{entry['name'].replace('/', '_')}.json"
    out.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    return out


def run_artifact(entry: dict, *, evidence_dir: Path, sandbox: str, timeout: float, commit: str,
                 dry: bool = False) -> dict:
    system, host_isa = platform.system(), norm_isa(platform.machine())
    mapping = route_for(system, host_isa, entry)
    if mapping is None:
        return {"name": entry["name"], "skipped": f"no route for {system}/{host_isa} -> {entry['guest_os']}/{entry['guest_arch']} {entry['format']}"}
    route_id, backend, guest_os, guest_arch = mapping
    known = registry_route_ids()
    if known is not None and route_id not in known:
        return {"name": entry["name"], "route_id": route_id,
                "error": f"route_id {route_id!r} is not published by the mesh registry; "
                         "a receipt for it could never match a route"}
    if backend == "wine" and not (shutil.which("wine64") or shutil.which("wine")):
        return {"name": entry["name"], "skipped": "wine/wine64 not installed on this host"}
    if backend == "qemu":
        qn = "qemu-" + QEMU_GUEST.get(guest_arch, guest_arch)
        if not (shutil.which(qn) or shutil.which(qn + "-static")):
            return {"name": entry["name"], "skipped": f"{qn} / {qn}-static not installed on this host"}
    args = [PROBE_ARG]
    expected = expected_output(entry["arch_label"], args)
    cmd = [sys.executable, "-m", "chimera", "run", entry["path"], "--trust-input", "--timeout", str(timeout)]
    # bwrap is only admissible for non-graphics Linux native/QEMU ELF routes; Wine/PE, Mach-O and
    # Windows-native routes are explicitly unsandboxed by design (router refuses bwrap for them).
    use_bwrap = (sandbox == "bwrap" and entry["format"] == "ELF" and backend in ("native", "qemu"))
    if use_bwrap:
        cmd += ["--sandbox", "bwrap"]
    cmd += ["--", *args]
    if dry:
        return {"name": entry["name"], "route_id": route_id, "cmd": cmd, "expected": expected}
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True,
                              errors="replace", timeout=timeout + 40, check=False)
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc, out, err = 124, (exc.stdout or "") if isinstance(exc.stdout, str) else "", "host-side timeout"
    duration = time.monotonic() - t0
    matched = (rc == 0 and expected in out)
    track = 1 if entry["format"] == "ELF" else (3 if entry["format"] == "Mach-O" else 4)
    limitations = ["self-authored lab probe binary; proves CLI routing + real process launch + output; dependencies beyond static libc unverified"]
    if backend == "qemu":
        limitations.append("CPU emulated by QEMU-user (software_emulation=true)")
    if backend == "rosetta-macos":
        limitations.append("CPU translated by Apple Rosetta 2 via /usr/bin/arch -x86_64")
    if backend == "wine":
        limitations.append("Windows PE via Wine API compatibility (no CPU translation)")
    if sandbox == "bwrap":
        limitations.append("executed inside bubblewrap (--unshare-all --clearenv)")
    receipt_path = write_receipt(evidence_dir, entry, route_id=route_id, backend=backend, guest_os=guest_os,
                                 guest_arch=guest_arch, host_os=system, host_isa=host_isa, cmd=cmd, rc=rc,
                                 stdout=out, stderr=err, duration=duration, matched=matched, commit=commit,
                                 limitations=limitations, track=track, artifact_sha=entry["sha256"])
    return {"name": entry["name"], "route_id": route_id, "exit": rc, "matched": matched, "receipt": str(receipt_path)}


def system_probes(evidence_dir: Path, sandbox: str, timeout: float, commit: str) -> list[dict]:
    """Native OS-provided console probes (Windows only; harmless read-only commands)."""
    results = []
    system, host_isa = platform.system(), norm_isa(platform.machine())
    if system != "Windows":
        return results
    for exe_name, args in (("whoami.exe", []), ("hostname.exe", [])):
        exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / exe_name
        if not exe.is_file():
            continue
        entry = {"name": exe_name, "path": str(exe), "format": "PE", "guest_os": "windows",
                 "guest_arch": host_isa, "arch_label": host_isa,
                 "sha256": hashlib.sha256(exe.read_bytes()).hexdigest()}
        route_id = f"windows-{host_isa}-to-windows-{host_isa}-native"
        oracle = subprocess.run([str(exe), *args], capture_output=True, timeout=15, check=False)
        expected_text = oracle.stdout.decode("utf-8", "replace").strip()
        cmd = [sys.executable, "-m", "chimera", "run", str(exe), "--trust-input", "--timeout", str(timeout)]
        if sandbox == "bwrap":
            cmd += ["--sandbox", "bwrap"]
        cmd += ["--", *args]
        t0 = time.monotonic()
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, timeout=timeout + 40, check=False)
        duration = time.monotonic() - t0
        out, err = proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")
        matched = proc.returncode == 0 and out.strip() == expected_text and bool(expected_text)
        path = write_receipt(evidence_dir, entry, route_id=route_id, backend="native", guest_os="windows",
                             guest_arch=host_isa, host_os=system, host_isa=host_isa, cmd=cmd, rc=proc.returncode,
                             stdout=out, stderr=err, duration=duration, matched=matched, commit=commit,
                             limitations=["Windows OS-provided console binary; oracle is direct execution of the same binary; unsandboxed"],
                             track=4, artifact_sha=entry["sha256"])
        results.append({"name": exe_name, "route_id": route_id, "exit": proc.returncode, "matched": matched, "receipt": str(path)})
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, help="directory containing manifest.json from build_artifacts.py")
    parser.add_argument("--manifest", type=Path, help="explicit manifest.json path")
    parser.add_argument("--evidence-dir", type=Path, default=REPO_ROOT / "evidence" / "w8")
    parser.add_argument("--sandbox", choices=("none", "bwrap"), default="none")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--commit-sha", default=None)
    parser.add_argument("--system-probes", action="store_true", help="also record native OS console probes (Windows)")
    parser.add_argument("--dry", action="store_true")
    args = parser.parse_args(argv)

    commit = args.commit_sha
    if not commit:
        try:
            commit = subprocess.check_output(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], text=True).strip()
        except (OSError, subprocess.SubprocessError):
            commit = "0" * 40
    manifest_path = args.manifest or ((args.dir or Path(".")) / "manifest.json")
    results: list[dict] = []
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest.get("artifacts", []):
            results.append(run_artifact(entry, evidence_dir=args.evidence_dir, sandbox=args.sandbox,
                                        timeout=args.timeout, commit=commit, dry=args.dry))
    if args.system_probes and not args.dry:
        results += system_probes(args.evidence_dir, args.sandbox, args.timeout, commit)
    print(json.dumps(results, indent=2))
    failed = [r for r in results
              if r.get("error")
              or r.get("matched") is False
              or (r.get("exit") not in (None, 0) and "skipped" not in r)]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
