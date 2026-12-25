"""Deterministic preflight. Only an explicitly trusted run can launch a child."""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import sys

from .host import HostSpec, probe_host
from .inspector import TargetSpec, inspect_target
from .runner import _child_status, make_plan


@dataclass(frozen=True)
class ExecutionPlan:
    target: TargetSpec
    host: HostSpec
    backend: str | None
    command: tuple[str, ...] | None
    reason: str
    executes_guest: bool = False


def route(target: TargetSpec, host: HostSpec, *, guest_args=(), sysroot=None):
    def reject(reason):
        return ExecutionPlan(target, host, None, None, reason)

    if target.format == "ELF":
        if host.os == "Windows":
            if sysroot:
                return reject("WSL uses the distribution's own loader and libraries")
            if not target.distro or target.distro not in host.wsl2 or "wsl2" not in host.tools:
                return reject(r"use \\wsl.localhost\DISTRO\path in a registered WSL2 distribution")
            if host.isa not in target.architectures:
                return reject("foreign ISA inside WSL2 needs a separate Linux runtime")
            command = (host.tools["wsl2"], "--distribution", target.distro,
                       "--exec", target.guest_path, *guest_args)
            return ExecutionPlan(target, host, "wsl2", command,
                                 "matching ISA in local WSL2 distribution, dependencies unverified")
        if host.os == "Linux":
            backend = "native" if host.isa in target.architectures else "qemu"
            plan = make_plan(Path(target.path), backend, sysroot=sysroot, guest_args=guest_args)
            if not plan["admitted"]:
                return reject(plan["reason"])
            return ExecutionPlan(target, host, backend, tuple(plan["command"]), plan["reason"])
    return reject(f"no verified {target.format} route on {host.os}")


def plan_execution(path, *, guest_args=(), sysroot=None):
    return route(inspect_target(path), probe_host(), guest_args=guest_args, sysroot=sysroot)


def main(argv):
    argv = list(argv)
    args = ()
    if "--" in argv:
        cut = argv.index("--")
        args = tuple(argv[cut + 1:])
        argv = argv[:cut]
    parser = argparse.ArgumentParser(prog="chimera " + argv[0])
    parser.add_argument("input", type=Path)
    parser.add_argument("--sysroot", type=Path)
    if argv[0] == "run":
        parser.add_argument("--trust-input", action="store_true", required=True,
                            help="Trust the target, runtime and libraries. Execution is unsandboxed.")
        parser.add_argument("--timeout", type=float, default=30)
    opt = parser.parse_args(argv[1:])
    try:
        plan = plan_execution(opt.input, guest_args=args, sysroot=opt.sysroot)
        if argv[0] == "explain":
            print(json.dumps(asdict(plan), indent=2))
            return 0 if plan.backend else 1
        if not plan.command:
            raise ValueError(plan.reason)
        if not math.isfinite(opt.timeout) or opt.timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        return _child_status(list(plan.command), opt.timeout, qemu=plan.backend == "qemu")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1
