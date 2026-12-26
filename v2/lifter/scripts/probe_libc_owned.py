#!/usr/bin/env python3
"""Probe fixed repo-owned static musl fixtures; never lift/execute external input."""
import argparse
import hashlib
import importlib.util
import inspect
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "argv_stdio.c"
ARGS = ("hello world", "--literal")
EXPECTED = (b"argc=3|hello world|--literal\n", b"fixture stderr\n", 37)
ALLOC_EXPECTED = (b"sum=10480 argc=2\n", b"", 37)
FIXTURES = {
    "argv": (FIXTURE, ARGS, EXPECTED, ()),
    "alloc": (ROOT / "tests" / "fixtures" / "libc_alloc.c", ("x",), ALLOC_EXPECTED,
              ("-fno-builtin-malloc", "-fno-builtin-free")),
}
TRACE_LINE = re.compile(r"(?m)^[ \t]*(\d+)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\(")
TRACE_UNKNOWN = re.compile(r"(?m)^[ \t]*(\d+)[ \t]+Unknown syscall[ \t]+(\d+)\b")


def parse_trace_records(raw):
    """Extract QEMU's observed syscall lines; do not infer native behavior."""
    trace = raw.decode("utf-8", errors="replace")
    events = []
    for regex, unknown in ((TRACE_LINE, False), (TRACE_UNKNOWN, True)):
        for match in regex.finditer(trace):
            end = trace.find("\n", match.start())
            line = trace[match.start():len(trace) if end < 0 else end]
            name = ("unknown:" if unknown else "") + match.group(2)
            events.append((match.start(), {
                "pid": int(match.group(1)), "name": name, "qemu_line": line,
            }))
    return [event for _, event in sorted(events)]


def parse_trace(raw):
    """Extract QEMU's reported syscall names in observed order, not kernel traces."""
    return [event["name"] for event in parse_trace_records(raw)]


def run(command, *, env=None):
    return subprocess.run([str(x) for x in command], capture_output=True,
                          stdin=subprocess.DEVNULL, env=env, timeout=120)


def observed(result, expected=EXPECTED):
    actual = (result.stdout, result.stderr, result.returncode)
    return {
        "stdout_hex": result.stdout.hex(),
        "stderr_hex": result.stderr.hex(),
        "exit_status": result.returncode,
        "exact_fixture_parity": actual == expected,
    }


def zig_command():
    if shutil.which("zig"):
        return [shutil.which("zig")]
    if importlib.util.find_spec("ziglang") is not None:
        return [sys.executable, "-m", "ziglang"]
    raise RuntimeError("Install Zig or ziglang before running; this probe never downloads tools.")


def lift_profiles(binary, args=ARGS):
    # Static admission only: no lowerer, DBT execution, host syscall bridge or
    # fallback. Each profile can independently report its first failure.
    sys.path.insert(0, str(ROOT))
    from chimera.elf import load_supported_elf
    from chimera.x86_lifter import Unsupported
    from chimera.linux_guest_abi import lift_x86_process
    argv = (os.fsencode(binary), *(a.encode("ascii") for a in args))
    outcomes = []
    profiles = [
        ("linux_entry", {"allow_vector": False}),
        ("linux_entry+vector", {"allow_vector": True}),
    ]
    parameters = inspect.signature(lift_x86_process).parameters
    runtime_available = "allow_linux_runtime" in parameters
    if runtime_available:
        profiles.append(("linux_entry+vector+runtime",
                         {"allow_vector": True, "allow_linux_runtime": True}))

    def check(image, name, options, record=None):
        if record is None:
            record = {"profile": name, "options": options}
        try:
            lift_x86_process(image, argv, **options)
        except Unsupported as exc:
            record.update(status="unsupported", first_reason=str(exc))
        except ValueError as exc:
            record.update(status="rejected", first_reason=str(exc))
        else:
            record["status"] = "admitted_not_executed"
        outcomes.append(record)

    # Preserve the legacy loader result even when the optional TLS profile
    # can parse the fixture. Never replace a rejection with an admission.
    try:
        image = load_supported_elf(binary)
    except (Unsupported, ValueError) as exc:
        outcomes.append({"profile": "loader", "status": "rejected",
                         "first_reason": str(exc)})
    else:
        for name, options in profiles:
            check(image, name, options)

    # The separate opt-in is only available when both public APIs advertise
    # it. It still performs static lifting only, never compilation/run.
    if runtime_available and "allow_tls_metadata" in inspect.signature(load_supported_elf).parameters:
        name = "linux_entry+vector+runtime+tls_metadata"
        options = {"allow_vector": True, "allow_linux_runtime": True}
        loader_options = {"allow_tls_metadata": True}
        result = {"profile": name, "options": options, "loader_options": loader_options}
        try:
            image = load_supported_elf(binary, **loader_options)
        except (Unsupported, ValueError) as exc:
            result.update(status="rejected", first_reason=str(exc))
            outcomes.append(result)
        else:
            check(image, name, options, result)
    return outcomes


def probe(report, key="argv"):
    fixture, args, expected, extra_flags = FIXTURES[key]
    fixture = fixture.resolve(strict=True)
    if not fixture.is_relative_to(ROOT) or not fixture.is_file():
        raise RuntimeError("Owned fixture is outside the repository or not a file.")
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise RuntimeError("Owned native reference execution needs x86-64 Linux.")
    zig = zig_command()
    report["fixture_sha256"] = hashlib.sha256(fixture.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="chimera-owned-libc-") as directory:
        out = Path(directory)
        binary = out / ("argv-stdio" if key == "argv" else "libc-alloc")
        env = dict(os.environ)
        env["ZIG_LOCAL_CACHE_DIR"] = str(out / "zig-local")
        env["ZIG_GLOBAL_CACHE_DIR"] = str(out / "zig-global")
        version = run([*zig, "version"], env=env)
        if version.returncode:
            raise RuntimeError("Installed Zig version command failed: " +
                               version.stderr.decode("utf-8", errors="replace"))
        report["zig_version"] = version.stdout.decode("ascii", errors="replace").strip()
        flags = ["cc", "-target", "x86_64-linux-musl", "-static",
                 "-fno-pie", "-no-pie", "-O2", "-s", *extra_flags]
        report["compiler_flags"] = flags
        built = run([*zig, *flags, fixture, "-o", binary], env=env)
        if built.returncode:
            raise RuntimeError("Owned musl build failed: " + built.stderr.decode("utf-8", errors="replace"))
        sys.path.insert(0, str(ROOT))
        from chimera.__main__ import verify_target
        verify_target(binary, "x86_64")
        report["owned_elf_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
        report["owned_elf_size_bytes"] = binary.stat().st_size
        # Executable came from the fixed owned fixture compiled just above.
        report["native"] = observed(run([binary, *args]), expected)
        if not report["native"]["exact_fixture_parity"]:
            raise RuntimeError("Owned native fixture output/status mismatch")
        qemu = shutil.which("qemu-x86_64")
        if qemu is None:
            report["qemu"] = {"status": "not_installed"}
        else:
            try:
                plain = run([qemu, binary, *args])
                trace = run([qemu, "-strace", binary, *args])
                records = parse_trace_records(trace.stderr)
                names = [event["name"] for event in records]
                report["qemu"] = {
                    "status": "observed" if names else "no_trace_events",
                    "plain": observed(plain, expected),
                    "strace_exit_status": trace.returncode,
                    "strace_stdout_hex": trace.stdout.hex(),
                    "strace_stderr_hex": trace.stderr.hex(),
                    "syscalls_in_order": names,
                    "syscall_records": records,
                    "syscall_names": sorted(set(names)),
                    "caveat": "QEMU user-mode trace, not native kernel observation; "
                              "trace stderr includes guest stderr; syscall observations "
                              "do not establish static reachability or native OS behavior.",
                }
            except (OSError, subprocess.SubprocessError) as exc:
                report["qemu"] = {"status": "oracle_error", "reason": str(exc)}
        report["chimera_static_admission"] = lift_profiles(binary, args)
    report["status"] = "completed"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", choices=tuple(FIXTURES), default="argv",
                        help="choose either fixed owned fixture (default: argv)")
    options = parser.parse_args(argv)
    fixture, args, expected, _ = FIXTURES[options.fixture]
    report = {
        "schema": 1, "status": "incomplete",
        "fixture": fixture.relative_to(ROOT).as_posix(),
        "fixture_key": options.fixture,
        "argv": list(args),
        "expected": {
            "stdout_hex": expected[0].hex(), "stderr_hex": expected[1].hex(),
            "exit_status": expected[2],
        },
        "scope": "Owned original native reference; optional QEMU observation; "
                 "CHIMERA static admission only, never translated execution.",
    }
    try:
        probe(report, options.fixture)
    except (OSError, RuntimeError, ValueError, ImportError, subprocess.SubprocessError) as exc:
        report["status"] = "error"
        report["error"] = str(exc)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
