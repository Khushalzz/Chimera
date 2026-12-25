"""Reproduce automatic routing on installed applications and capture byte-exact results."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WSL_PYTHON = r"\\wsl.localhost\Ubuntu\usr\bin\python3.12"
PYTHON_SHA = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def command(*args):
    return subprocess.run([str(x) for x in args], stdin=subprocess.DEVNULL,
                          cwd=ROOT, capture_output=True, timeout=45)


def check(target, digest, backend, guest, expected):
    if sha(target) != digest:
        raise ValueError(f"unrecognized application hash for {target}")
    cli = (sys.executable, "-m", "chimera")
    explanation = command(*cli, "explain", target, "--", *guest)
    if explanation.returncode or explanation.stderr:
        raise RuntimeError(explanation.stderr or explanation.stdout)
    plan = json.loads(explanation.stdout)
    if plan["backend"] != backend or plan["executes_guest"]:
        raise ValueError(f"unexpected preflight {plan}")
    if plan["command"][-len(guest):] != list(guest):
        raise ValueError("preflight changed guest arguments")
    rejected = command(*cli, "run", target, "--", *guest)
    if rejected.returncode == 0 or rejected.stdout or b"--trust-input" not in rejected.stderr:
        raise ValueError("untrusted invocation was not rejected")
    child = command(*cli, "run", target, "--trust-input", "--", *guest)
    result = (child.returncode, child.stdout, child.stderr)
    if result != expected:
        raise ValueError(f"{target} result {result!r} differs from {expected!r}")
    return dict(sha256=digest, explain=plan, status=child.returncode,
                stdout_hex=child.stdout.hex(), stderr_hex=child.stderr.hex(),
                untrusted_status=rejected.returncode, exact=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox-root", type=Path)
    parser.add_argument("--trust-input", required=True, action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("use a new output filename")
    cases = []
    if platform.system() == "Windows":
        guest = ("-I", "-c", "import sys;print(sys.argv[1]);print(sys.version.split()[0],file=sys.stderr);sys.exit(37)", "a b")
        cases.append(check(WSL_PYTHON, PYTHON_SHA, "wsl2", guest, (37, b"a b\n", b"3.12.3\n")))
    else:
        if not args.busybox_root:
            parser.error("supply the directory containing extracted signed Ubuntu packages")
        for name, digest in BUSYBOX.items():
            target = args.busybox_root / name / "usr/bin/busybox"
            expected = (sha(ROOT / "README.md") + "  README.md\n").encode()
            cases.append(check(target, digest, "qemu", ("sha256sum", "README.md"),
                               (0, expected, b"")))
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(cases, f, indent=2)
        f.write("\n")
    for case in cases:
        print(case["explain"]["backend"], case["status"], case["stdout_hex"], case["stderr_hex"])


BUSYBOX = {
    "arm64": "c162688974b9c56ecc9cfaaba2310f545a0bccca75752f5d84b79b6420f1d70b",
    "riscv64": "16ea13b947fbc81e0393ea9f40e7743d6774cab8f8913ef99684d24511a98802",
}


if __name__ == "__main__":
    main()
