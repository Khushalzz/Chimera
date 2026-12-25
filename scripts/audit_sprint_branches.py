"""Read-only GitHub audit of exact sprint branches; never deletes any branch."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ORIGIN = "https://github.com/Khushalzz/Chimera.git"
MAIN = "refs/heads/main"
SPRINT = "refs/heads/sprint/"
CONFIRMATION = "REVIEWED-MERGED-SPRINT-BRANCHES"
OID = re.compile(r"^[0-9a-f]{40}$")
SAFE_NAME = re.compile(r"^sprint/[A-Za-z0-9][A-Za-z0-9._/-]*$")
TIMEOUT = 180


def git(*args, cwd=None, allow=(0,)):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    p = subprocess.run(["git", *args], cwd=cwd, text=True, encoding="utf-8",
                       errors="strict", input="", stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, check=False, shell=False,
                       env=env, timeout=TIMEOUT)
    if p.returncode not in allow:
        raise RuntimeError(f"git {args[0]} failed ({p.returncode}): {p.stderr.strip()}")
    return p


def heads():
    result = {}
    for line in git("ls-remote", "--heads", ORIGIN).stdout.splitlines():
        fields = line.split("\t")
        if (len(fields) != 2 or not OID.fullmatch(fields[0])
                or not fields[1].startswith("refs/heads/")
                or fields[1] in result):
            raise ValueError("unexpected/duplicate GitHub branch ref")
        result[fields[1]] = fields[0]
    if MAIN not in result:
        raise ValueError("remote main is absent")
    return result


def valid_sprint(ref):
    if not ref.startswith(SPRINT):
        return False
    name = ref.removeprefix("refs/heads/")
    if not SAFE_NAME.fullmatch(name):
        return False
    return git("check-ref-format", ref, allow=(0, 1)).returncode == 0


def audit():
    before = heads()
    sprint = {ref: oid for ref, oid in before.items() if ref.startswith(SPRINT)}
    rows = []
    fetchable = {ref: oid for ref, oid in sprint.items() if valid_sprint(ref)}
    # A newly initialized disposable bare repo; do not touch working checkout,
    # remotes, refs, git configuration, or the GitHub repository. No wildcard
    # fetch or push is used; all fetched refs are spelled out.
    with tempfile.TemporaryDirectory(prefix="chimera-sprint-audit-") as folder:
        git("init", "--bare", "--quiet", cwd=folder)
        refs = [MAIN, *sorted(fetchable)]
        dests = {ref: "refs/audit/" + ref.removeprefix("refs/heads/") for ref in refs}
        specs = [f"{ref}:{dests[ref]}" for ref in refs]
        git("fetch", "--no-tags", "--no-recurse-submodules", "--quiet",
            "--no-write-fetch-head", ORIGIN, *specs, cwd=folder)
        if git("rev-parse", "--is-shallow-repository", cwd=folder).stdout.strip() != "false":
            raise RuntimeError("cannot audit incomplete history")
        # Re-read the official remote. If anything changed between listing/fetch,
        # do not classify that branch as a safe deletion candidate.
        after = heads()
        main_local = git("rev-parse", dests[MAIN], cwd=folder).stdout.strip()
        main_stable = main_local == before[MAIN] == after[MAIN]
        for ref, tip in sorted(sprint.items()):
            row = {"branch": ref.removeprefix("refs/heads/"), "tip": tip,
                   "ancestor_of_main": None, "unique_commits": None,
                   "status": "retain", "reason": ""}
            if ref not in fetchable:
                row["reason"] = "branch name outside conservative audit syntax"
            elif not main_stable:
                row["reason"] = "main moved during audit; rerun"
            elif after.get(ref) != tip:
                row["reason"] = "branch moved/deleted during audit; rerun"
            elif git("rev-parse", dests[ref], cwd=folder).stdout.strip() != tip:
                row["reason"] = "fetched branch did not match remote snapshot; rerun"
            else:
                result = git("merge-base", "--is-ancestor", tip, main_local,
                             cwd=folder, allow=(0, 1)).returncode
                unique = int(git("rev-list", "--count", f"{main_local}..{tip}",
                                 cwd=folder).stdout.strip())
                row.update(ancestor_of_main=result == 0, unique_commits=unique)
                if result == 0 and unique == 0:
                    row.update(status="eligible-for-manual-review",
                               reason="exact tip reachable from unchanged remote main")
                else:
                    row["reason"] = "non-ancestor or unique commits; never prune"
            rows.append(row)
    candidates = [dict(branch=r["branch"], tip=r["tip"]) for r in rows
                  if r["status"] == "eligible-for-manual-review"]
    return {"origin": ORIGIN, "checked_utc": datetime.now(timezone.utc).isoformat(),
            "remote_main": before[MAIN], "main_stable": main_stable,
            "remote_head_count": len(before), "sprint_head_count": len(sprint),
            "scope_excluded_count": len(before)-len(sprint), "branches": rows,
            "eligible_review_template": {"main": before[MAIN], "branches": candidates},
            "remote_deletion_performed": False}


def print_report(report):
    print(f"Remote: {report['origin']}")
    print(f"Current main: {report['remote_main']} (stable={report['main_stable']})")
    print(f"All remote heads: {report['remote_head_count']}; "
          f"sprint heads: {report['sprint_head_count']}; "
          f"other heads excluded: {report['scope_excluded_count']}")
    for row in report["branches"]:
        print(f"{row['branch']}  {row['tip']}  ancestor={row['ancestor_of_main']}  "
              f"unique={row['unique_commits']}  {row['status']}: {row['reason']}")
    print("Eligible for manual review:", len(report["eligible_review_template"]["branches"]))
    print("No remote deletion performed. All non-sprint and non-ancestor branches retained.")


def validate_review(report, path, confirmation):
    if confirmation != CONFIRMATION:
        raise ValueError("explicit review confirmation required")
    with Path(path).open("rb") as f:
        raw = f.read(65537)
    if len(raw) > 65536:
        raise ValueError("oversized review file")
    def unique(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise ValueError("duplicate review key")
            obj[k] = v
        return obj
    reviewed = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(reviewed, dict) or not report["main_stable"]
            or reviewed.get("main") != report["remote_main"]
            or not isinstance(reviewed.get("branches"), list)):
        raise ValueError("review is not bound to current stable main")
    eligible = {r["branch"]: r["tip"] for r in report["eligible_review_template"]["branches"]}
    seen = set()
    for r in reviewed["branches"]:
        if not isinstance(r, dict) or set(r) != {"branch", "tip"}:
            raise ValueError("review must list exact branch/tip objects")
        branch, tip = r["branch"], r["tip"]
        if (not isinstance(branch, str) or branch in seen or not isinstance(tip, str)
                or eligible.get(branch) != tip):
            raise ValueError("review contains stale, unique, excluded, or unapproved branch")
        seen.add(branch)
    print("Explicit reviewed, still-merged candidates:")
    for branch in sorted(seen):
        print(f"{branch}  {eligible[branch]}")
    print("This program never deletes branches or submits push commands.")
    print("Recheck GitHub branch protection and live tips before any separately approved deletion.")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--json-out", type=Path, help="new local report file (never overwrite)")
    p.add_argument("--review-list", type=Path,
                   help="explicit, manually reviewed subset of exact current branch tips; validate only")
    p.add_argument("--confirm-reviewed", help="required exact acknowledgement for review-list")
    a = p.parse_args(argv)
    if (a.review_list is None) != (a.confirm_reviewed is None):
        p.error("--review-list and --confirm-reviewed must be supplied together")
    if a.review_list and a.confirm_reviewed != CONFIRMATION:
        p.error(f"confirmation must be exactly {CONFIRMATION}")
    if a.json_out and a.json_out.exists():
        p.error("use a new JSON report path")
    try:
        report = audit()
        print_report(report)
        if a.review_list:
            validate_review(report, a.review_list, a.confirm_reviewed)
        if a.json_out:
            with a.json_out.open("x", encoding="utf-8", newline="\n") as f:
                json.dump(report, f, indent=2)
                f.write("\n")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        p.exit(1, f"Audit stopped: {exc}\nNo remote deletion performed.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
