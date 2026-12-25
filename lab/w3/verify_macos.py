#!/usr/bin/env python3
"""Run Chimera W3 routes on a REAL macOS host and write receipts only on match.

Refuses to run anywhere except Darwin. Never installs Rosetta, never runs sudo,
and writes evidence/w3/<slug>.json ONLY when the child process really ran via the
planned command, exited with the expected status, and printed the expected marker.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from chimera.macho_backend import make_router_macho_plan, run_router_macho, rosetta_installed_hint  # noqa: E402


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    if platform.system() != "Darwin":
        print("verify_macos.py: refuses non-Darwin host; no live macOS execution possible", file=sys.stderr)
        return 2

    out_dir = Path(os.environ.get("CHIMERA_W3_OUT_DIR") or tempfile.mkdtemp(prefix="chimera-w3-bin-"))
    build = subprocess.run(["bash", str(REPO / "lab" / "w3" / "build_macos.sh"), str(out_dir)],
                           check=False, capture_output=True, text=True, timeout=120)
    if build.returncode != 0:
        print("build_macos.sh failed:\n" + build.stderr, file=sys.stderr)
        return build.returncode or 1

    sw_ver = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True,
                            check=False, timeout=10).stdout.strip()
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(REPO), capture_output=True,
                            text=True, check=False, timeout=10).stdout.strip()
    runner = "github-actions" if os.environ.get("GITHUB_ACTIONS") == "true" else "local-macos"
    host_arch = "aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64"
    evidence_dir = REPO / "evidence" / "w3"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    attempts = []
    # (slug, binary, router backend arg, expected slice arch, expected marker, must_use_backend)
    candidates = [
        ("darwin-arm64-to-macos-arm64-native", out_dir / "hello-arm64", "mac-native",
         "aarch64", "CHIMERA_MAC_OK arch=arm64", "mac-native"),
        ("darwin-universal-to-macos-slice-native", out_dir / "hello-universal", "mac-native",
         "aarch64" if host_arch == "aarch64" else "x86_64",
         "CHIMERA_MAC_OK arch=arm64" if host_arch == "aarch64" else "CHIMERA_MAC_OK arch=x86_64",
         "mac-native"),
        ("darwin-to-macos-x86_64-rosetta-macos", out_dir / "hello-x86_64", "mac-native",
         "x86_64", "CHIMERA_MAC_OK arch=x86_64", "rosetta-macos"),
        ("darwin-universal-x64-rosetta-macos", out_dir / "hello-universal", "rosetta-macos",
         "x86_64", "CHIMERA_MAC_OK arch=x86_64", "rosetta-macos"),
    ]

    failures = 0
    for slug, binary, req_backend, want_arch, marker, must_backend in candidates:
        if must_backend == "rosetta-macos" and not rosetta_installed_hint():
            print(f"[skip] {slug}: Rosetta 2 not installed on host (never auto-installed)")
            continue
        plan = make_router_macho_plan(binary, req_backend, guest_args=())
        if not plan["admitted"] or plan["backend"] != must_backend or plan["guest_arch"] != want_arch:
            print(f"[fail] {slug}: plan not admitted or unexpected backend: {plan.get('reason')}", file=sys.stderr)
            failures += 1
            continue

        # Execute exact planned command to capture stdout/stderr for receipt verification.
        t0 = time.monotonic()
        proc = subprocess.run(plan["command"], capture_output=True, text=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ.get("HOME", "/tmp"),
                                   "TMPDIR": os.environ.get("TMPDIR", "/tmp")})
        duration = time.monotonic() - t0
        # Also verify Chimera's run adapter returns exact child status with no retry.
        adapter_rc = run_router_macho(plan, 60, trust_input=True)
        matched = (proc.returncode == 0 and adapter_rc == 0 and marker in proc.stdout)
        if not matched:
            print(f"[fail] {slug}: rc={proc.returncode} adapter_rc={adapter_rc} stdout={proc.stdout!r}",
                  file=sys.stderr)
            failures += 1
            continue

        receipt = {
            "schema": 1,
            "track": 3 if plan["backend"] == "mac-native" else 1,
            "route_id": ("darwin-aarch64-to-macos-aarch64-mac-native" if plan["backend"] == "mac-native" and want_arch == "aarch64"
                         else "darwin-x86_64-to-macos-x86_64-mac-native" if plan["backend"] == "mac-native"
                         else "darwin-aarch64-to-macos-x86_64-rosetta-macos"),
            "host_os": "Darwin",
            "host_arch": host_arch,
            "guest_os": "macos",
            "guest_arch": want_arch,
            "backend": plan["backend"],
            "runtime_name": "macOS-native" if plan["backend"] == "mac-native" else "rosetta2",
            "runtime_version": f"macOS {sw_ver}; rosetta_fs_hint={rosetta_installed_hint()}",
            "sandbox": "none",
            "artifact_path_hint": f"lab/w3/hello_mac.c ({binary.name})",
            "artifact_sha256": sha256_file(binary),
            "command": plan["command"],
            "expected_exit_status": 0,
            "exit_status": proc.returncode,
            "stdout_excerpt": proc.stdout[:4096],
            "stderr_excerpt": proc.stderr[:4096],
            "observable_output_match": matched,
            "duration_seconds": round(duration, 6),
            "software_emulation": False,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "commit_sha": commit,
            "runner": runner,
            "limitations": [
                "self-authored hello_mac workload only; code signing/notarization and general third-party GUI/CLI compatibility unverified",
            ] + (["executed under Rosetta 2 translation (translation_origin=" + str(plan.get("translation_origin")) + ")",
                  "not native CPU execution"] if plan["backend"] == "rosetta-macos" else []),
            "commands_that_reproduce": [
                f"bash lab/w3/build_macos.sh /tmp/chimera-w3-out",
                f"python3 -c \"from chimera.macho_backend import make_router_macho_plan as m; p=m('/tmp/chimera-w3-out/{binary.name}', '{req_backend}'); assert p['admitted']; print(p['command'])\"",
                " ".join(plan["command"]),
            ],
        }
        # Sanity: never allow a Rosetta run to be recorded as native.
        if plan["backend"] == "rosetta-macos":
            assert plan["translation_origin"] == "external-rosetta2" and plan["cpu_translation"] is True
        dest = evidence_dir / f"{slug}.json"
        dest.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"[receipt] wrote {dest} (exit=0, marker matched)")
        attempts.append(str(dest))

    print(json.dumps({"receipts_written": len(attempts), "failures": failures, "sw_vers": sw_ver}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
