"""Deterministic preflight. Only an explicitly trusted run can launch a child."""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, replace
import json
import math
import os
from pathlib import Path
import sys

from .host import HostSpec, probe_host
from .inspector import TargetSpec, inspect_target
from .runner import _child_status, elf_metadata, make_plan
from .rootfs_discovery import discover_sysroot


@dataclass(frozen=True)
class Candidate:
    backend: str
    status: str
    reason: str


@dataclass(frozen=True)
class ExecutionPlan:
    target: TargetSpec
    host: HostSpec
    backend: str | None
    command: tuple[str, ...] | None
    reason: str
    candidates: tuple[Candidate, ...]
    sysroot: str | None = None
    executes_guest: bool = False
    wine: dict | None = None
    gpu: dict | None = None
    android: dict | None = None
    cpu: dict | None = None
    platform_adapter: dict | None = None

    def to_dict(self):
        report = asdict(self)
        wine = report.pop("wine")
        cpu = report.pop("cpu")
        if cpu:
            report.update(cpu=cpu, translation_origin="external",
                          child_env_overrides=cpu["child_env_overrides"])
        if wine:
            report.update(wine)
        report.update(admitted=self.backend is not None, requires_trust=True)
        if not self.platform_adapter:
            report.pop("platform_adapter")
        if not self.android:
            report.pop("android")
        if self.gpu:
            report["child_env_overrides"] = self.gpu["preflight"]["child_env_overrides"]
        else:
            report.pop("gpu")
        return report


def route(target: TargetSpec, host: HostSpec, *, guest_args=(), sysroot=None):
    """Select one launch, keeping rejected candidates in deterministic order."""
    decisions = []
    matching = host.isa in target.architectures
    src = Path(target.path)

    def reject(name, reason, status="incompatible"):
        decisions.append(Candidate(name, status, reason))
        return ExecutionPlan(target, host, None, None, reason, tuple(decisions))

    def choose(name, command, reason):
        decisions.append(Candidate(name, "available", reason))
        return ExecutionPlan(target, host, name, tuple(command), reason, tuple(decisions),
                             str(sysroot) if sysroot is not None else None)

    def pending(name, *commands):
        found = next((cmd for cmd in commands if cmd in host.tools), None)
        if found:
            decisions.append(Candidate(name, "unverified",
                                       f"{found} found, no validated launch adapter"))
        else:
            decisions.append(Candidate(name, "missing", "need " + " or ".join(commands)))

    if target.format == "ELF":
        if target.target_os not in (None, "linux"):
            return reject("linux", f"ELF OS hint is {target.target_os}")
        if target.kind not in ("executable", "shared object or PIE"):
            return reject("linux", f"cannot run {target.kind}")
        if host.os == "Windows":
            if sysroot:
                return reject("wsl2", "WSL uses the distribution's own loader and libraries")
            if "wsl2" not in host.tools:
                return reject("wsl2", "need Windows System32 wsl.exe", "missing")
            if target.distro not in host.wsl2 and host.wsl2_registry in ("partial", "unavailable"):
                return reject("wsl2", "cannot verify WSL2 distribution registry", "unverified")
            if not target.distro or target.distro not in host.wsl2:
                return reject("wsl2", r"use \\\\wsl.localhost\DISTRO\path in a registered WSL2 distribution")
            # Apply the same executable-entry and program-header checks as on Linux.
            try:
                guest = elf_metadata(src)
                distro_bin = Path(src.anchor) / "usr" / "bin" / "env"
                distro_isa = elf_metadata(distro_bin)["guest_arch"]
                if distro_isa != guest["guest_arch"]:
                    from .wsl_chain import plan_chain
                    prefix = (host.tools["wsl2"], "--distribution", target.distro, "--exec")
                    command, sysroot = plan_chain(prefix, target, guest, distro_isa, guest_args)
                    return choose("wsl2+qemu", command,
                                  "Foreign ELF via local WSL2 and QEMU-user. Distribution tools checked paths before launch.")
            except (OSError, ValueError) as exc:
                return reject("wsl2", str(exc))
            command = (host.tools["wsl2"], "--distribution", target.distro,
                       "--exec", target.guest_path, *guest_args)
            return choose("wsl2", command, "ISA matches distribution /usr/bin/env. UNC inspection may start WSL2. Dependencies unverified")
        if host.os == "Linux":
            profile = os.environ.get("CHIMERA_MICROVM")
            if profile:
                from .microvm_backend import make_microvm_plan
                if sysroot is not None:
                    return reject(profile, "microVM profiles use their dedicated filesystem; no QEMU sysroot")
                plan = make_microvm_plan(src, profile, guest_args=guest_args)
                if not plan["admitted"]:
                    return replace(reject(profile, plan["reason"], "unverified"), platform_adapter=plan)
                return replace(choose(profile, plan["command"], plan["reason"]), platform_adapter=plan)
            guest = target.architectures[0]
            if matching:
                backend = "native"
            else:
                decisions.append(Candidate("native", "incompatible", "different CPU architectures"))
                from .accelerated import preflight_translators
                for attempt in preflight_translators(host, target, guest_args=guest_args, sysroot=sysroot):
                    if attempt.command:
                        sysroot = attempt.rootfs
                        return replace(choose(attempt.backend, attempt.command, attempt.reason), cpu=attempt.to_dict())
                    decisions.append(Candidate(attempt.backend, attempt.status, attempt.reason))
                backend = "qemu"
                qemu = "qemu-" + guest
                if guest not in ("x86_64", "aarch64", "riscv64"):
                    return reject(backend, f"Linux runner has no {guest} adapter")
                if not any(name in host.tools for name in (qemu, qemu + "-static")):
                    return reject(backend, f"need {qemu} or {qemu}-static", "missing")
                if sysroot is None:
                    try:
                        sysroot = discover_sysroot(src)
                    except FileNotFoundError as exc:
                        return reject(backend, str(exc), "missing")
                    except (ValueError, OSError, RuntimeError) as exc:
                        return reject(backend, str(exc))
            plan = make_plan(src, backend, sysroot=sysroot, guest_args=guest_args)
            if not plan["admitted"]:
                return reject(backend, plan["reason"],
                              "missing" if target.interpreter and not matching and not sysroot
                              else "incompatible")
            if backend == "native":
                from .gpu_capabilities import automatic_preflight, vulkan_fingerprint
                fingerprint = vulkan_fingerprint(src, target.graphics_apis)
                other_graphics = set(target.graphics_apis or ()) & {"OpenGL", "OpenGL ES", "EGL"}
                if fingerprint or other_graphics:
                    gpu = automatic_preflight()
                    gpu["target_fingerprint"] = fingerprint or "direct graphics library imports: " + ", ".join(sorted(other_graphics))
                    policy = gpu["preflight"]
                    if not fingerprint:
                        # An OpenGL import is a hint, not evidence that a Vulkan
                        # Zink/ANGLE bridge is installed or needed. Diagnose only.
                        policy["child_env_overrides"] = {}
                        policy["reason"] += " Diagnostic only: no Vulkan bridge selected for OpenGL."
                        gpu["diagnostic_only"] = True
                        return replace(choose(backend, plan["command"], plan["reason"]), gpu=gpu)
                    if policy["selection"] == "undetermined":
                        return replace(reject(backend, policy["reason"], "unverified"), gpu=gpu)
                    reason = plan["reason"] + ". " + policy["reason"]
                    return replace(choose(backend, plan["command"], reason), gpu=gpu)
            return choose(backend, plan["command"], plan["reason"])
        if host.os == "Darwin":
            pending("muvm", "muvm")
            pending("libkrun", "krunvm")
    elif target.format == "PE":
        if target.kind != "executable" or target.abi not in ("Windows GUI hint", "Windows console hint"):
            return reject("windows", "requires Windows GUI or console executable")
        if host.os == "Windows":
            if not matching or src.suffix.lower() != ".exe" or target.distro or sysroot:
                return reject("native", "need a local matching-ISA .exe without a sysroot")
            return choose("native", (str(src), *guest_args), "local Windows executable, dependencies unverified")
        if host.os == "Linux" and matching and host.isa == "x86_64":
            plan = make_plan(src, "wine", sysroot=sysroot, guest_args=guest_args)
            if not plan["admitted"]:
                rejected = reject("wine", plan["reason"], "missing" if "on PATH" in plan["reason"] else "incompatible")
                return replace(rejected, gpu=plan.get("graphics_preflight"))
            return replace(choose("wine", plan["command"], plan["reason"]), wine=plan)
        if host.os in ("Linux", "Darwin"):
            if host.isa == "aarch64" and "x86_64" in target.architectures:
                pending("hangover", "hangover-wine", "wine-hangover")
            if matching:
                pending("wine", "wine", "wine64")
                pending("umu", "umu-run")
    elif target.format == "Mach-O":
        if target.target_os != "macos" or target.kind not in ("executable", "universal"):
            return reject("macos", "requires an executable with macOS platform metadata")
        if host.os in ("Linux", "Darwin"):
            from .macho_backend import make_router_macho_plan
            backend = "mac-native" if host.os == "Darwin" else "darling"
            if sysroot is not None:
                return reject(backend, "Mach-O route does not accept QEMU sysroot")
            plan = make_router_macho_plan(src, backend, guest_args=guest_args,
                                          runtime_hint=host.tools.get("darling"),
                                          translated_process=host.translated_process)
            if not plan["admitted"]:
                return replace(reject(backend, plan["reason"], "unverified"), platform_adapter=plan)
            return replace(choose(backend, plan["command"], plan["reason"]), platform_adapter=plan)
    elif target.format == "APK":
        from .android_local import plan_android
        android = plan_android(target, host, guest_args=guest_args, sysroot=sysroot)
        return ExecutionPlan(target, host, android["backend"],
                             tuple(android["command"]) if android["command"] else None,
                             android["reason"],
                             tuple(Candidate(**candidate) for candidate in android["candidates"]),
                             android=android)
    return reject("auto", f"no verified {target.format} route on {host.os}/{host.isa}")


def plan_execution(path, *, guest_args=(), sysroot=None):
    target = inspect_target(path)
    return route(target, probe_host(target), guest_args=guest_args, sysroot=sysroot)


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
        parser.add_argument("--trust-input", action="store_true",
                            help="Trust the target, runtime and libraries. Without --sandbox=bwrap execution is unsandboxed.")
        parser.add_argument("--timeout", type=float, default=None)
        parser.add_argument("--fresh-prefix", action="store_true", help="Use a disposable owner-private Wine prefix")
        parser.add_argument("--allow-install", action="store_true",
                            help="Authorize fresh local Android app data; no global install")
        parser.add_argument("--sandbox", choices=("none", "bwrap"), default="none",
                            help="Run Linux guest inside Bubblewrap (--unshare-all --clearenv)")
        parser.add_argument("--unsandboxed", action="store_true",
                            help="Explicitly disable sandboxing")
    opt = parser.parse_args(argv[1:])
    try:
        if argv[0] == "run" and not opt.trust_input:
            raise ValueError("run requires --trust-input")
        plan = plan_execution(opt.input, guest_args=args, sysroot=opt.sysroot)
        if argv[0] == "explain":
            print(json.dumps(plan.to_dict(), indent=2))
            return 0 if plan.backend else 1
        if not plan.command:
            raise ValueError(plan.reason)
        if opt.fresh_prefix and not plan.wine:
            raise ValueError("--fresh-prefix is only for Wine")
        if opt.timeout is None:
            opt.timeout = 120 if plan.wine else 30
        if not math.isfinite(opt.timeout) or opt.timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        if opt.allow_install and not plan.android:
            raise ValueError("--allow-install is only for local Android")
        if opt.unsandboxed and opt.sandbox != "none":
            raise ValueError("--unsandboxed conflicts with --sandbox=bwrap")
        sandbox = opt.sandbox
        if sandbox == "bwrap" and (
            plan.host.os != "Linux" or plan.backend not in ("native", "qemu")
            or plan.wine or plan.cpu or plan.android or plan.platform_adapter or plan.gpu
        ):
            raise ValueError("bwrap sandbox supports non-graphics native Linux ELF and QEMU-user routes only; select --unsandboxed explicitly to run without isolation")
        if plan.android:
            from .android_local import run_android
            return run_android(plan.android, opt.timeout, trust_input=opt.trust_input,
                               allow_install=opt.allow_install)
        if plan.platform_adapter:
            if plan.backend in ("darling", "mac-native"):
                from .macho_backend import run_router_macho
                return run_router_macho(plan.platform_adapter, opt.timeout, trust_input=opt.trust_input)
            if plan.backend in ("muvm", "libkrun"):
                from .microvm_backend import run_microvm
                return run_microvm(plan.platform_adapter, opt.timeout, trust_input=opt.trust_input)
        if plan.wine:
            from .wine import run_wine
            return run_wine(plan.wine, opt.timeout, fresh_prefix=opt.fresh_prefix)
        if plan.cpu:
            from .accelerated import run_accelerated
            return run_accelerated(plan.cpu, opt.timeout)
        return _child_status(list(plan.command), opt.timeout, qemu=plan.backend in ("qemu", "wsl2+qemu"),
                             gpu=bool(plan.gpu and not plan.gpu.get("diagnostic_only")),
                             child_env_overrides=plan.gpu["preflight"]["child_env_overrides"] if plan.gpu else None,
                             sandbox=sandbox, target_path=Path(plan.target.path),
                             sysroot=Path(plan.sysroot) if plan.sysroot else None,
                             allow_wsl=plan.backend in ("wsl2", "wsl2+qemu"))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1
