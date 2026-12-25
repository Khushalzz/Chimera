#!/usr/bin/env python3
"""Execute the W7 iOS Simulator lab app through chimera.ios_backend and emit a receipt.

Only writes a receipt when a real simulator launch produced CHIMERA_IOS_SIM_OK and
exited with status 0. Otherwise emits zero receipts and exits non-zero.
"""
from __future__ import annotations

import argparse
import datetime
import json
import platform
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MARKER = "CHIMERA_IOS_SIM_OK"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--app", required=True, type=Path, help="Built ChimeraLab.app directory")
    parser.add_argument("--expect-marker", default=MARKER)
    parser.add_argument("--timeout", type=float, default=420.0,
                        help="bounded end-to-end run budget in seconds (default 420)")
    parser.add_argument("--evidence-dir", type=Path, default=REPO_ROOT / "evidence" / "w7")
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from chimera.host import probe_host
    from chimera.ios_backend import plan_ios, run_ios_detailed

    plan = plan_ios(args.app, probe_host(), expect_exit=True, expect_marker=args.expect_marker)
    if not plan["admitted"]:
        print(f"chimera-w7: plan refused: {plan['reason']}; zero receipts emitted", file=sys.stderr)
        return 1
    obs = run_ios_detailed(plan, args.timeout, trust_input=True)
    if not obs.get("observable_output_match") or obs.get("exit_status") != 0:
        stages = {k: obs.get(k) for k in
                  ("device_state_at_start", "boot", "bootstatus", "install", "launch",
                   "exit_status", "duration_seconds", "booted_by_chimera", "marker_found")}
        print(json.dumps({"chimera-w7": "no genuine simulator execution observed; zero receipts emitted",
                          "stages": stages}, indent=2, default=str), file=sys.stderr)
        return 1
    commit = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
                            capture_output=True, text=True, timeout=10, check=False).stdout.strip()
    launch = obs.get("launch") or {}
    receipt = {
        "schema": 1,
        "track": 6,
        "route_id": plan["route_id"],
        "host_os": platform.system(),
        "host_arch": plan["host_arch"],
        "guest_os": "ios",
        "guest_arch": plan["guest_arch"],
        "backend": plan["backend"],
        "runtime_name": "xcrun simctl",
        "runtime_version": plan.get("runtime_version") or "unknown",
        "sandbox": "none",
        "artifact_path_hint": str(args.app),
        "artifact_sha256": plan.get("bundle_tree_sha256") or plan.get("artifact_sha256"),
        "command": plan["command"],
        "expected_exit_status": 0,
        "exit_status": obs["exit_status"],
        "stdout_excerpt": launch.get("stdout_excerpt", ""),
        "stderr_excerpt": launch.get("stderr_excerpt", ""),
        "observable_output_match": True,
        "duration_seconds": obs.get("duration_seconds") or 0.0,
        "software_emulation": False,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit_sha": commit,
        "runner": "github-actions",
        "limitations": [
            "self-authored command-line-style iOS Simulator executable; proves simctl install/launch and clean exit, not UIKit app behavior",
        ],
    }
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    out = args.evidence_dir / f"{plan['route_id']}__chimera-ios-sim.json"
    out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"chimera-w7: wrote verified receipt {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
