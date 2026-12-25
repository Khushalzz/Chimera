"""Real 7-Zip archive verification; no downloads, installs or arbitrary inputs."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
import zlib

FIXTURE = {
    "hello world.txt": b"Chimera 7-Zip verification\nhello\n",
    "binary.dat": bytes(range(256)) * 4 + b"\x00\xff",
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pin(path: Path, expected: str) -> str:
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("expected a vetted SHA-256 digest")
    if not path.is_file():
        raise ValueError(f"missing artifact: {path}")
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    actual = h.hexdigest()
    if actual != expected.lower():
        raise ValueError(f"digest mismatch: {path}")
    return actual


def entries(text: str) -> list[dict]:
    sections = text.replace("\r\n", "\n").partition("\n----------\n")
    if not sections[1]:
        raise ValueError("7-Zip technical listing delimiter not found")
    parsed = []
    for block in sections[2].strip().split("\n\n"):
        fields = dict(line.split(" = ", 1) for line in block.splitlines()
                      if " = " in line)
        if "Path" not in fields:
            continue
        if fields.get("Folder") != "-":
            raise ValueError("unexpected folder entry")
        parsed.append({"name": fields["Path"], "size": int(fields["Size"]),
                       "crc32": fields["CRC"].upper()})
    return sorted(parsed, key=lambda item: item["name"])


def expected_entries() -> list[dict]:
    return sorted([{"name": name, "size": len(data),
                    "crc32": f"{zlib.crc32(data):08X}"}
                   for name, data in FIXTURE.items()], key=lambda item: item["name"])


def compare_zip(path: Path) -> None:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if sorted(names) != sorted(FIXTURE) or archive.testzip() is not None:
            raise ValueError("independent ZIP validation failed")
        for name, data in FIXTURE.items():
            if archive.read(name) != data:
                raise ValueError(f"ZIP content mismatch: {name}")


def run_suite(args, report: dict) -> None:
    exe = args.exe.resolve(strict=True)
    report["artifact"] = {"path": str(exe), "sha256": pin(exe, args.sha256),
                          "provenance": args.provenance}
    dll = exe.with_name("7z.dll")
    if dll.exists() or args.dll_sha256:
        if not args.dll_sha256:
            raise ValueError("7z.dll present: supply its vetted SHA-256")
        report["artifact"]["dll_sha256"] = pin(dll, args.dll_sha256)
    if args.route == "wine":
        if not args.reference:
            raise ValueError("Wine verification requires a vetted native reference report")
        reference = json.loads(args.reference.read_text(encoding="utf-8"))
        for key in ("sha256", "dll_sha256"):
            if reference.get("artifact", {}).get(key) != report["artifact"].get(key):
                raise ValueError(f"native reference {key} mismatch")
        if sys.platform != "linux" or not (shutil.which("wine") or shutil.which("wine64")):
            report.update(status="skipped", reason="Wine unavailable on this host")
            return
        if not args.repo:
            raise ValueError("--repo is required for the Chimera Wine route")
        repo = args.repo.resolve(strict=True)
        if not (repo / "chimera" / "__main__.py").is_file():
            raise ValueError("--repo is not a Chimera checkout")
    else:
        repo = None
    actions = [
        ("create", ["a", "-tzip", "-mx=5", "archive.zip", *FIXTURE]),
        ("list", ["l", "-slt", "archive.zip"]),
        ("test", ["t", "archive.zip"]),
        ("extract", ["x", "-y", "-oextracted", "archive.zip"]),
    ]
    normalized = {"version": args.expect_version, "actions": {}, "entries": None,
                  "files": None}
    with tempfile.TemporaryDirectory(prefix="chimera-7zip-") as td:
        work = Path(td)
        for name, data in FIXTURE.items():
            (work / name).write_bytes(data)
        for action, argv in actions:
            argv = [*argv, "-sccUTF-8"]
            env = os.environ.copy()
            if repo:
                # Use the explicitly selected checkout while retaining the fixture cwd.
                env["PYTHONPATH"] = str(repo)
                prefix = [sys.executable, "-m", "chimera", "run", str(exe),
                          "--backend", "wine", "--trust-input", "--timeout", str(args.timeout)]
                command = [*prefix, "--", *argv]
            else:
                command = [str(exe), *argv]
            result = subprocess.run(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, check=False, timeout=args.timeout + 30)
            out = result.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
            err = result.stderr.decode("utf-8", "replace").replace("\r\n", "\n")
            report["commands"].append({"action": action, "argv": command, "cwd": str(work),
                                       "exit": result.returncode, "stdout": out, "stderr": err})
            if result.returncode != 0:
                raise ValueError(f"{action} failed with status {result.returncode}")
            version = re.search(r"^7-Zip(?:\s+\([^\n)]*\))?\s+(\d+\.\d+)\b", out, re.M)
            if not version or version.group(1) != args.expect_version:
                raise ValueError(f"{action}: unexpected or missing 7-Zip version")
            if action == "list":
                normalized["entries"] = entries(out)
                if normalized["entries"] != expected_entries():
                    raise ValueError("unexpected archive listing")
                normalized["actions"][action] = {"exit": 0, "entries": len(normalized["entries"])}
            else:
                if "Everything is Ok" not in out:
                    raise ValueError(f"{action}: success marker missing")
                norm = {"exit": 0, "ok": True}
                if action in ("test", "extract"):
                    count = re.search(r"^Files:\s*(\d+)\s*$", out, re.M)
                    size = re.search(r"^Size:\s*(\d+)\s*$", out, re.M)
                    if not count or not size or int(count[1]) != len(FIXTURE) or int(size[1]) != sum(map(len, FIXTURE.values())):
                        raise ValueError(f"{action}: incorrect file count/size")
                    norm.update(files=int(count[1]), size=int(size[1]))
                normalized["actions"][action] = norm
            if action == "create":
                compare_zip(work / "archive.zip")
        extracted = work / "extracted"
        if not extracted.is_dir() or sorted(p.name for p in extracted.iterdir()) != sorted(FIXTURE):
            raise ValueError("unexpected extracted paths")
        hashes = {}
        for name, expected in FIXTURE.items():
            candidate = extracted / name
            if candidate.is_symlink() or not candidate.is_file():
                raise ValueError(f"invalid extracted file: {name}")
            data = candidate.read_bytes()
            if data != expected:
                raise ValueError(f"extraction mismatch: {name}")
            hashes[name] = {"size": len(data), "sha256": digest(data)}
        normalized["files"] = hashes
        report["archive_sha256"] = digest((work / "archive.zip").read_bytes())
    report["normalized"] = normalized
    if args.reference:
        native = json.loads(args.reference.read_text(encoding="utf-8"))
        if native.get("route") != "native" or native.get("status") != "passed":
            raise ValueError("reference is not a passing native report")
        if native.get("normalized") != normalized:
            raise ValueError("normalized output/exit/file hashes differ from native reference")
        report["native_reference"] = str(args.reference.resolve())
    report["status"] = "passed"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", choices=("native", "wine"), required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--sha256", required=True, help="vetted digest; no unknown binaries")
    parser.add_argument("--dll-sha256")
    parser.add_argument("--provenance", required=True, help="official release/source and license")
    parser.add_argument("--expect-version", required=True)
    parser.add_argument("--reference", type=Path, help="passing matching native JSON report")
    parser.add_argument("--repo", type=Path, help="trusted Chimera checkout (Wine route)")
    parser.add_argument("--timeout", type=float, default=90)
    args = parser.parse_args()
    import math
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive and finite")
    report = {"schema": 1, "route": args.route, "status": "failed", "commands": []}
    try:
        run_suite(args, report)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, subprocess.TimeoutExpired) as exc:
        report["error"] = str(exc)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return {"passed": 0, "skipped": 77, "failed": 1}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
