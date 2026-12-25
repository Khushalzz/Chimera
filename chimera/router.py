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


def _wasm_or_dos_kind(path: Path) -> str | None:
    """Bound WASM/DOS early routing; real Windows PEs stay on the PE/Wine route."""
    try:
        if not path.is_file():
            return None
        suffix = path.suffix.lower()
        if suffix == ".wasm":
            return "wasm"
        if suffix == ".com":
            return "dos"
        with path.open("rb") as handle:
            head = handle.read(0x40)
        if head.startswith(b"\x00asm"):
            return "wasm"
        if head.startswith(b"MZ"):
            from .dos_backend import inspect_dos
            try:
                inspect_dos(path)
                return "dos"
            except ValueError:
                return None  # Windows PE: keep the normal PE/Wine path
    except (OSError, ValueError):
        return None
    return None


def _is_ios_target(path: Path) -> bool:
    """Bound the iOS adapter to .ipa files and genuine iOS .app bundles."""
    text = str(path).lower()
    try:
        if text.endswith(".ipa"):
            return path.is_file()
        if text.endswith(".app") and path.is_dir():
            from .ios_backend import inspect_ios_artifact
            summary = inspect_ios_artifact(path)
            return bool({"ios-simulator", "ios-device"} & set(summary["platform_kinds"]))
    except (OSError, ValueError):
        return False
    return False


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
        adapter = report.get("platform_adapter")
        if isinstance(adapter, dict) and "translation_origin" in adapter:
            report["translation_origin"] = adapter["translation_origin"]
            report["cpu_translation"] = adapter.get("cpu_translation", False)
        if not self.platform_adapter:
            report.pop("platform_adapter")
        if not self.android:
            report.pop("android")
        if self.gpu:
            report["child_env_overrides"] = self.gpu["preflight"]["child_env_overrides"]
        else:
            report.pop("gpu")
        return report


def route(target: TargetSpec, host: HostSpec, *, guest_args=(), sysroot=None,
          device_serial=None, allow_install=False, allow_replace=False, launch_existing=None):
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
            if target.target_os in ("freebsd", "openbsd", "netbsd", "dragonfly", "illumos", "solaris"):
                from .os_mesh import plan_os_route
                try:
                    oplan = plan_os_route(src, host, guest_args=guest_args)
                except (OSError, ValueError) as exc:
                    oplan = {"admitted": False, "reason": str(exc)}
                if oplan.get("admitted"):
                    return replace(choose(oplan.get("backend") or "qemu-system",
                                          oplan["command"], oplan["reason"]),
                                   platform_adapter=oplan)
                return replace(reject(oplan.get("backend") or target.target_os,
                                      oplan.get("reason") or "no expanded-OS route admitted",
                                      "unverified"), platform_adapter=oplan)
            return reject("linux", f"ELF OS hint is {target.target_os}")
        if target.kind not in ("executable", "shared object or PIE"):
            return reject("linux", f"cannot run {target.kind}")
        if host.os == "Windows":
            if sysroot:
                return reject("wsl2", "WSL uses the distribution's own loader and libraries")
            try:
                from .wsl_mesh import plan_wsl_mesh
                wplan = plan_wsl_mesh(target, host, guest_args=guest_args, distro=target.distro)
            except (OSError, ValueError, RuntimeError) as exc:
                return reject("wsl2", str(exc), "unverified")
            if not wplan.get("admitted"):
                reason_text = wplan.get("reason") or "WSL2 route unavailable"
                status = "missing" if "wsl" in reason_text.lower() else "unverified"
                return replace(reject(wplan.get("backend") or "wsl2", reason_text, status),
                               platform_adapter=wplan)
            return replace(choose(wplan["backend"], wplan["command"], wplan["reason"]),
                           sysroot=wplan.get("sysroot"), platform_adapter=wplan)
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
                from .qemu_multiarch import plan_qemu_linux
                qplan = plan_qemu_linux(src, host, guest_args=guest_args, sysroot=sysroot)
                if not qplan["admitted"]:
                    reason_text = qplan["reason"] or ""
                    runtime_missing = ("QEMU runtime unavailable" in reason_text
                                       or reason_text.startswith("need "))
                    if runtime_missing:
                        # v1.5.0 compatibility shim, intentionally narrow: only when the new
                        # multi-arch planner failed *because no QEMU binary was resolved* AND the
                        # host inventory already advertised a legacy qemu-<guest> candidate do we
                        # consult the original v1.5 make_plan admission path. Validation/security
                        # refusals from plan_qemu_linux (bad ELF, same-ISA, sysroot escape, pin
                        # mismatch) never reach this branch, and make_plan still re-runs its own
                        # v1.5 ELF structural checks and runtime_tool lookup.
                        legacy_names = ("qemu-" + guest, "qemu-" + guest + "-static")
                        if any(name in host.tools for name in legacy_names):
                            legacy_plan = make_plan(src, "qemu", sysroot=sysroot, guest_args=guest_args)
                            if legacy_plan["admitted"]:
                                return replace(choose("qemu", legacy_plan["command"], legacy_plan["reason"]),
                                               sysroot=legacy_plan.get("sysroot"))
                    return reject("qemu", reason_text, "missing" if runtime_missing else "incompatible")
                return replace(choose("qemu", qplan["command"], qplan["reason"]),
                               sysroot=qplan.get("sysroot"))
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
            from .apple_runtimes import plan_macos_linux_auto
            plan = plan_macos_linux_auto(src, host=host, guest_args=guest_args)
            if plan.get("admitted"):
                return replace(choose(plan["backend"], plan["command"], plan["reason"]), platform_adapter=plan)
            return replace(reject(plan.get("backend") or "macos-lima",
                                  plan.get("reason") or "no macOS->Linux runtime admitted", "unverified"),
                           platform_adapter=plan)
    elif target.format == "PE":
        if target.kind != "executable" or target.abi not in ("Windows GUI hint", "Windows console hint"):
            return reject("windows", "requires Windows GUI or console executable")
        if host.os == "Windows":
            if src.suffix.lower() != ".exe" or target.distro or sysroot:
                return reject("native", "need a local matching-ISA .exe without a sysroot")
            from .wsl_mesh import plan_windows_pe
            wplan = plan_windows_pe(src, host, guest_args=guest_args)
            if not wplan.get("admitted"):
                return reject("native", wplan.get("reason") or "unsupported Windows PE")
            return replace(choose("native", wplan["command"], wplan["reason"]), platform_adapter=wplan)
        if host.os == "Linux" and host.isa == "x86_64" and (matching or target.architectures == ("x86",)):
            if sysroot is not None:
                return reject("wine", "wine cannot use --sysroot")
            from .wine import plan_wine_mesh
            wplan = plan_wine_mesh(src, host, guest_args=guest_args)
            if not wplan.get("admitted"):
                reason_text = wplan.get("reason") or "wine unavailable"
                rejected = reject("wine", reason_text, "missing" if "on PATH" in reason_text else "incompatible")
                return replace(rejected, gpu=wplan.get("graphics_preflight"))
            return replace(choose("wine", wplan["command"], wplan["reason"]), wine=wplan)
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
            from .apple_runtimes import plan_macos_path
            mplan = plan_macos_path(src, backend="auto", guest_args=guest_args, host=host,
                                    runtime_hint=host.tools.get("darling"),
                                    translated_process=host.translated_process)
            if not mplan.get("admitted"):
                return replace(reject(mplan.get("backend") or "macos", mplan.get("reason") or "macOS route unavailable", "unverified"),
                               platform_adapter=mplan)
            return replace(choose(mplan["backend"], mplan["command"], mplan["reason"]), platform_adapter=mplan)
    elif target.format == "APK":
        from .android_local import plan_android
        android = plan_android(target, host, guest_args=guest_args, sysroot=sysroot,
                               device_serial=device_serial, allow_install=allow_install,
                               allow_replace=allow_replace, launch_existing=launch_existing)
        return ExecutionPlan(target, host, android["backend"],
                             tuple(android["command"]) if android["command"] else None,
                             android["reason"],
                             tuple(Candidate(**candidate) for candidate in android["candidates"]),
                             android=android)
    return reject("auto", f"no verified {target.format} route on {host.os}/{host.isa}")


def plan_execution(path, *, guest_args=(), sysroot=None, device_serial=None,
                   allow_install=False, allow_replace=False, launch_existing=None):
    target = inspect_target(path)
    return route(target, probe_host(target), guest_args=guest_args, sysroot=sysroot,
                 device_serial=device_serial, allow_install=allow_install,
                 allow_replace=allow_replace, launch_existing=launch_existing)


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
    if argv[0] in ("explain", "run"):
        parser.add_argument("--ios-device-udid", default=None,
                            help="Explicit UDID of a paired/connected physical iOS device")
        parser.add_argument("--ios-expect-exit", action="store_true",
                            help="Attach to the iOS app console and wait for a clean exit")
        parser.add_argument("--ios-expect-marker", default=None,
                            help="Expected marker in captured iOS console output")
        parser.add_argument("--ios-uninstall-after", action="store_true",
                            help="Uninstall the iOS app after the run")
    if argv[0] == "run":
        parser.add_argument("--trust-input", action="store_true",
                            help="Trust the target, runtime and libraries. Without --sandbox=bwrap execution is unsandboxed.")
        parser.add_argument("--timeout", type=float, default=None)
        parser.add_argument("--fresh-prefix", action="store_true", help="Use a disposable owner-private Wine prefix")
        parser.add_argument("--allow-install", action="store_true",
                            help="Authorize fresh local Android app data; no global install")
        parser.add_argument("--device-serial", default=None,
                            help="ADB serial of the target Android device/emulator")
        parser.add_argument("--allow-replace", action="store_true",
                            help="Authorize replacing an existing Android package (ADB/Waydroid)")
        parser.add_argument("--launch-existing", action="store_true", default=None,
                            help="Launch an already-installed Android package without installing")
        parser.add_argument("--sandbox", choices=("none", "bwrap"), default="none",
                            help="Run Linux guest inside Bubblewrap (--unshare-all --clearenv)")
        parser.add_argument("--unsandboxed", action="store_true",
                            help="Explicitly disable sandboxing")
    opt = parser.parse_args(argv[1:])
    try:
        if argv[0] == "run" and not opt.trust_input:
            raise ValueError("run requires --trust-input")
        if argv[0] in ("explain", "run") and _is_ios_target(opt.input):
            from .ios_backend import plan_ios, run_ios
            from .inspector import TargetSpec
            ios_host = probe_host()
            ios_plan = plan_ios(opt.input, ios_host, guest_args=args,
                                device_udid=getattr(opt, "ios_device_udid", None),
                                expect_exit=getattr(opt, "ios_expect_exit", False),
                                expect_marker=getattr(opt, "ios_expect_marker", None),
                                uninstall_after=getattr(opt, "ios_uninstall_after", False))
            summary = ios_plan.get("artifact_summary") or {}
            ios_target = TargetSpec(
                format=ios_plan.get("format") or "IOS_APP",
                architectures=tuple(summary.get("arches") or ("aarch64",)),
                abi="iOS " + ", ".join(summary.get("platform_names") or []),
                kind="executable", bits=64, endian="little", target_os="ios",
                path=str(opt.input))
            plan_obj = ExecutionPlan(
                ios_target, ios_host,
                ios_plan.get("backend") if ios_plan.get("admitted") else None,
                tuple(ios_plan["command"]) if ios_plan.get("command") else None,
                ios_plan.get("reason") or "", (), platform_adapter=ios_plan)
            if argv[0] == "explain":
                print(json.dumps(plan_obj.to_dict(), indent=2))
                return 0 if plan_obj.backend else 1
            if not plan_obj.command:
                raise ValueError(plan_obj.reason)
            if opt.timeout is None:
                opt.timeout = 60
            return run_ios(ios_plan, opt.timeout, trust_input=opt.trust_input)
        wasm_or_dos = _wasm_or_dos_kind(opt.input) if argv[0] in ("explain", "run") else None
        if wasm_or_dos == "wasm":
            from .wasm_backend import plan_wasm, run_wasm
            from .inspector import TargetSpec
            wasm_host = probe_host()
            wasm_plan = plan_wasm(opt.input, wasm_host, guest_args=args)
            wasm_target = TargetSpec(
                format="WASM", architectures=("wasm32",), abi="WASI preview1",
                kind="executable", bits=32, endian="little", target_os="wasi",
                path=str(opt.input))
            plan_obj = ExecutionPlan(
                wasm_target, wasm_host,
                wasm_plan.get("backend") if wasm_plan.get("admitted") else None,
                tuple(wasm_plan["command"]) if wasm_plan.get("command") else None,
                wasm_plan.get("reason") or "", (), platform_adapter=wasm_plan)
            if argv[0] == "explain":
                print(json.dumps(plan_obj.to_dict(), indent=2))
                return 0 if plan_obj.backend else 1
            if not plan_obj.command:
                raise ValueError(plan_obj.reason)
            return run_wasm(wasm_plan, getattr(opt, "timeout", None) or 30,
                            trust_input=opt.trust_input)
        if wasm_or_dos == "dos":
            from .dos_backend import plan_dos, run_dos
            from .inspector import TargetSpec
            dos_host = probe_host()
            dos_plan = plan_dos(opt.input, dos_host, guest_args=args)
            dos_target = TargetSpec(
                format="COM", architectures=("x86",), abi="DOS",
                kind="executable", bits=16, endian="little", target_os="dos",
                path=str(opt.input))
            plan_obj = ExecutionPlan(
                dos_target, dos_host,
                dos_plan.get("backend") if dos_plan.get("admitted") else None,
                tuple(dos_plan["command"]) if dos_plan.get("command") else None,
                dos_plan.get("reason") or "", (), platform_adapter=dos_plan)
            if argv[0] == "explain":
                print(json.dumps(plan_obj.to_dict(), indent=2))
                return 0 if plan_obj.backend else 1
            if not plan_obj.command:
                raise ValueError(plan_obj.reason)
            return run_dos(dos_plan, getattr(opt, "timeout", None) or 30,
                           trust_input=opt.trust_input)
        if argv[0] in ("explain", "run") and Path(opt.input).is_dir() and str(opt.input).lower().endswith(".app"):
            from .apple_runtimes import plan_macos_path, run_macos_plan
            from .inspector import TargetSpec
            app_host = probe_host()
            app_plan = plan_macos_path(opt.input, backend="auto", guest_args=args, host=app_host)
            target_spec = TargetSpec(format="Mach-O", architectures=("aarch64",), abi="Darwin family (OS unspecified)",
                                     kind="executable", bits=64, endian="little", target_os="macos", path=str(opt.input))
            plan_obj = ExecutionPlan(target_spec, app_host,
                                     app_plan.get("backend") if app_plan.get("admitted") else None,
                                     tuple(app_plan["command"]) if app_plan.get("command") else None,
                                     app_plan.get("reason") or "", (), platform_adapter=app_plan)
            if argv[0] == "explain":
                print(json.dumps(plan_obj.to_dict(), indent=2))
                return 0 if plan_obj.backend else 1
            if not plan_obj.command:
                raise ValueError(plan_obj.reason)
            return run_macos_plan(plan_obj.platform_adapter, getattr(opt, "timeout", None) or 30.0,
                                  trust_input=opt.trust_input)
        plan = plan_execution(opt.input, guest_args=args, sysroot=opt.sysroot,
                              device_serial=getattr(opt, "device_serial", None),
                              allow_install=getattr(opt, "allow_install", False),
                              allow_replace=getattr(opt, "allow_replace", False),
                              launch_existing=getattr(opt, "launch_existing", None))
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
                               allow_install=opt.allow_install,
                               allow_replace=getattr(opt, "allow_replace", None),
                               launch_existing=getattr(opt, "launch_existing", None),
                               device_serial=getattr(opt, "device_serial", None))
        if plan.platform_adapter:
            adapter = plan.platform_adapter
            if adapter.get("format") == "PE" and adapter.get("backend") == "native":
                from .wsl_mesh import run_windows_pe
                return run_windows_pe(adapter, opt.timeout, trust_input=opt.trust_input)
            if plan.backend in ("wsl2", "wsl2+qemu", "wsl2+box64"):
                from .wsl_mesh import run_wsl_chain
                return run_wsl_chain(adapter, opt.timeout, trust_input=opt.trust_input)
            if plan.backend in ("darling", "mac-native", "rosetta-macos", "macos-lima", "macos-orbstack"):
                from .apple_runtimes import run_macos_plan
                return run_macos_plan(adapter, opt.timeout, trust_input=opt.trust_input)
            if plan.backend in ("wasmtime", "wasmer"):
                from .wasm_backend import run_wasm
                return run_wasm(adapter, opt.timeout, trust_input=opt.trust_input)
            if plan.backend == "dosbox":
                from .dos_backend import run_dos
                return run_dos(adapter, opt.timeout, trust_input=opt.trust_input)
            if plan.backend in ("qemu-system", "kvm-vm", "hyperv", "apple-avf", "muvm", "libkrun"):
                from .system_vm import dispatch_system_vm
                return dispatch_system_vm(adapter, opt.timeout, trust_input=opt.trust_input)
        if plan.wine:
            from .wine import run_wine_mesh
            return run_wine_mesh(plan.wine, opt.timeout, trust_input=opt.trust_input, fresh_prefix=opt.fresh_prefix)
        if plan.cpu:
            from .accelerated import run_accelerated
            return run_accelerated(plan.cpu, opt.timeout)
        return _child_status(list(plan.command), opt.timeout, qemu=plan.backend in ("qemu", "wsl2+qemu"),
                             gpu=bool(plan.gpu and not plan.gpu.get("diagnostic_only")),
                             child_env_overrides=plan.gpu["preflight"]["child_env_overrides"] if plan.gpu else None,
                             sandbox=sandbox, target_path=Path(plan.target.path),
                             sysroot=Path(plan.sysroot) if plan.sysroot else None,
                             allow_wsl=plan.backend in ("wsl2", "wsl2+qemu", "wsl2+box64"))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1
