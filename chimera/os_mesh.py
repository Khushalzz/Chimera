"""Truthful expanded-OS compatibility model (W9).

Hard rule: a FreeBSD ELF executable is **not** runnable through Linux QEMU-user simply
because both use ELF. ``qemu-user`` emulates the CPU, not the guest kernel syscall ABI
or libc. Foreign-OS binaries therefore route only through full-system virtualization
(delegated to ``chimera.system_vm``) or are explicitly labelled ``Unsupported``.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import platform
import sys

from .sandbox import sanitized_env

ELF_OSABI = {
    0: ("SYSV", None),
    1: ("HPUX", None),
    2: ("NetBSD", "netbsd"),
    3: ("GNU/Linux", "linux"),
    6: ("Solaris", "solaris"),
    7: ("AIX", None),
    8: ("IRIX", None),
    9: ("FreeBSD", "freebsd"),
    10: ("Tru64", None),
    11: ("Novell Modesto", None),
    12: ("OpenBSD", "openbsd"),
    13: ("OpenVMS", None),
    14: ("NonStop Kernel", None),
    15: ("AROS", None),
    16: ("FenixOS", None),
    17: ("CloudABI", None),
    18: ("OpenVOS", None),
    64: ("ARM AEABI", None),
    97: ("ARM AEABI", None),
    255: ("Standalone", None),
}
OS_VM_GUESTS = ("freebsd", "openbsd", "netbsd", "dragonfly", "illumos", "solaris")
HOST_OSES = ("Linux", "Windows", "Darwin")
VM_HOST_ARCHES = ("x86_64", "aarch64")


def _elf_osabi(path: Path) -> tuple[int, str, str | None]:
    with path.open("rb") as handle:
        head = handle.read(64)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    osabi = head[7]
    name, target_os = ELF_OSABI.get(osabi, (f"unknown-{osabi}", None))
    return osabi, name, target_os


def inspect_os_artifact(path) -> dict:
    """Read-only supplemental OS/ABI inspection. Never executes."""
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"OS artifact not found: {target}")
    from .artifact_inspection import inspect_artifact
    spec = inspect_artifact(target)
    notes = []
    osabi = osabi_name = None
    target_os = spec.target_os
    if spec.format == "ELF":
        osabi, osabi_name, mapped = _elf_osabi(target)
        if mapped and spec.target_os in (None, "linux"):
            # EI_OSABI is authoritative over the loose System-V default.
            if mapped != "linux" or "FreeBSD" in (spec.abi or ""):
                target_os = mapped
        notes.append(
            "ELF identifies a CPU ISA and an OSABI; Linux qemu-user emulates the CPU only and "
            "cannot satisfy a foreign OS syscall ABI or libc")
    elif spec.format == "PE":
        notes.append("PE is a Windows/DOS family format; OS/2 and Windows 9x variants are not admitted")
    return {
        "format": spec.format,
        "osabi": osabi,
        "osabi_name": osabi_name,
        "target_os": target_os,
        "architectures": list(spec.architectures),
        "bits": spec.bits,
        "endian": spec.endian,
        "kind": spec.kind,
        "abi_compat_notes": notes,
        "abi": spec.abi,
        "warnings": list(spec.warnings),
    }


def _base_plan(path, host) -> dict:
    return {
        "schema": 1,
        "input": str(path),
        "format": None,
        "guest_os": None,
        "guest_arch": [],
        "host_os": getattr(host, "os", None) or platform.system(),
        "host_arch": getattr(host, "isa", None) or platform.machine(),
        "backend": None,
        "runtime": None,
        "route_id": None,
        "command": None,
        "admitted": False,
        "executes_guest": False,
        "sandbox": "none",
        "trust_input_required": True,
        "requires_trust": True,
        "software_emulation": None,
        "runtime_version": None,
        "artifact_summary": None,
        "reason": None,
        "limitations": [],
    }


def _linuxulator_prereqs() -> dict:
    """Strictly read-only prerequisite checks; never loads modules or changes sysctl."""
    checks = {
        "compat_linux_root": Path("/compat/linux/etc").is_dir(),
        "linux_kmod_present": Path("/boot/kernel/linux.ko").is_file(),
        "brand_elf_present": Path("/sbin/sysctl").is_file(),
    }
    return checks


def plan_os_route(path, host, *, guest_args=(), image=None, kernel=None,
                  backend="auto") -> dict:
    """Plan a BSD/illumos/Solaris VM launch or a FreeBSD Linuxulator launch.

    Guest-OS boot and application-level compatibility are distinct: a successful plan
    never claims that an application runs inside the guest.
    """
    report = _base_plan(path, host)
    try:
        summary = inspect_os_artifact(path)
        report["artifact_summary"] = summary
        report["format"] = summary["format"]
        report["guest_os"] = summary["target_os"]
        report["guest_arch"] = summary["architectures"]
        target_os = summary["target_os"]
        if target_os in OS_VM_GUESTS:
            if backend not in ("auto", "qemu-system", "kvm-vm"):
                raise ValueError(f"backend {backend!r} is not an OS virtualization backend")
            try:
                from .system_vm import plan_system_vm
            except ImportError as exc:
                raise ValueError("requires chimera.system_vm (W5) — full-system guest boot not available") from exc
            if image is None and kernel is None:
                raise ValueError(
                    f"{target_os} guest requires a user-supplied image or kernel; "
                    "Chimera never downloads or bundles OS images")
            vm_plan = plan_system_vm(
                image or path, host=host, backend="qemu-system" if backend == "auto" else backend,
                guest_args=guest_args, image=image, kernel=kernel)
            report.update({
                "backend": vm_plan.get("backend"),
                "runtime": vm_plan.get("runtime"),
                "route_id": (f"{report['host_os'].lower()}-{report['host_arch'].lower()}"
                             f"-to-{target_os}-{summary['architectures'][0] if summary['architectures'] else 'x86_64'}-qemu-system"),
                "command": vm_plan.get("command"),
                "admitted": vm_plan.get("admitted", False),
                "reason": vm_plan.get("reason"),
                "vm_plan": vm_plan,
                "limitations": [
                    "guest OS boot does not establish application-level compatibility inside the guest",
                    "requires a user-supplied OS image; no image is downloaded or bundled",
                    "qemu-user is explicitly refused for foreign OS ELF (syscall ABI and libc mismatch)",
                    "requires --trust-input; unsandboxed",
                ],
            })
            return report
        if backend == "linuxulator":
            if report["host_os"] != "FreeBSD":
                raise ValueError("the FreeBSD Linuxulator route requires a FreeBSD host")
            if target_os != "linux" or summary["format"] != "ELF":
                raise ValueError("Linuxulator route admits only Linux ELF executables")
            checks = _linuxulator_prereqs()
            report["prerequisites"] = checks
            if not checks["compat_linux_root"]:
                raise ValueError("FreeBSD Linuxulator prerequisite missing: /compat/linux/etc "
                                 "(Chimera performs read-only checks; never loads linux.ko or changes sysctl)")
            raise ValueError(
                "FreeBSD Linuxulator is plan-only: no application launch is admitted without "
                "explicit brand-elf verification and a FreeBSD host receipt; prerequisites checked read-only")
        raise ValueError(
            f"no expanded-OS backend for guest_os={target_os!r}, format={summary['format']!r}; "
            "foreign-OS ELF is not runnable via Linux qemu-user")
    except (OSError, ValueError) as exc:
        report.update(admitted=False, command=None, reason=str(exc))
        return report


def run_os_route(plan, timeout, *, trust_input=False) -> int:
    """Execute an admitted expanded-OS VM plan through W5's dispatcher."""
    if trust_input is not True:
        raise ValueError("run requires --trust-input")
    if not isinstance(plan, dict) or not plan.get("admitted"):
        raise ValueError((plan or {}).get("reason") if isinstance(plan, dict) else "invalid OS plan")
    vm_plan = plan.get("vm_plan")
    if not isinstance(vm_plan, dict):
        raise ValueError("plan-only OS route has no execution backend")
    from .system_vm import dispatch_system_vm
    return dispatch_system_vm(vm_plan, timeout, trust_input=trust_input)


def _route(route_id, *, track, host_os, host_arch, guest_os, guest_arch, formats,
           backend, runtime, base_status, dependencies, limitations,
           module="chimera.os_mesh", plan_func="plan_os_route", run_func="run_os_route"):
    return {
        "route_id": route_id, "track": track, "host_os": host_os,
        "host_arch": list(host_arch), "guest_os": guest_os,
        "guest_arch": list(guest_arch), "formats": list(formats),
        "backend": backend, "runtime": runtime, "base_status": base_status,
        "sandbox": "none", "requires_trust": True, "dependencies": list(dependencies),
        "graphics": "none", "limitations": list(limitations),
        "module": module, "plan_func": plan_func, "run_func": run_func,
    }


def get_mesh_routes() -> list[dict]:
    routes = []
    # VM-backed BSD / illumos / Solaris guest OS boot (distinct from app compatibility).
    for guest in OS_VM_GUESTS:
        for host_os in HOST_OSES:
            routes.append(_route(
                f"{host_os.lower()}-x86_64-to-{guest}-x86_64-qemu-system",
                track=8, host_os=host_os, host_arch=VM_HOST_ARCHES,
                guest_os=guest, guest_arch=["x86_64", "aarch64"], formats=["ELF", "DISK"],
                backend="qemu-system", runtime="qemu-system-x86_64",
                base_status="Implemented but unverified",
                dependencies=["qemu-system-*", "user-supplied guest OS image"],
                limitations=[
                    "guest OS boot via W5 system_vm; does NOT claim application-level compatibility",
                    "requires an explicit user-supplied image or kernel; no OS images are bundled",
                    "qemu-user is never used for foreign OS ABI",
                ]))
    # FreeBSD Linuxulator (plan-only, Experimental).
    routes.append(_route(
        "freebsd-x86_64-to-linux-x86_64-linuxulator",
        track=8, host_os="FreeBSD", host_arch=["x86_64"],
        guest_os="linux", guest_arch=["x86_64"], formats=["ELF"],
        backend="linuxulator", runtime="freebsd-linuxulator",
        base_status="Experimental",
        dependencies=["FreeBSD linux.ko", "/compat/linux", "brandelf"],
        limitations=[
            "plan-only: read-only prerequisite checks; Chimera never loads kernel modules or changes sysctl",
            "unverified without a FreeBSD host and a real Linux ELF launch receipt",
        ]))
    # Explicit Unsupported: foreign OS ELF through Linux qemu-user.
    for guest in ("freebsd", "openbsd", "netbsd", "dragonfly", "illumos", "solaris"):
        routes.append(_route(
            f"any-host-to-{guest}-x86_64-qemu-user",
            track=8, host_os="*", host_arch=VM_HOST_ARCHES,
            guest_os=guest, guest_arch=["x86_64", "i386", "aarch64"], formats=["ELF"],
            backend=f"unsupported-{guest}-qemu-user", runtime="none",
            base_status="Unsupported", dependencies=[],
            limitations=[
                f"a {guest} ELF executable is not runnable through Linux qemu-user: CPU emulation "
                "does not provide the foreign kernel syscall ABI or libc",
                "use full-system virtualization with a user-supplied guest OS image instead",
            ],
            plan_func=None, run_func=None))
    # Explicit Unsupported: zones / lxrun / legacy OSes.
    extra_unsupported = [
        ("any-host-to-illumos-lxbrand-zone-unsupported", "illumos",
         "Linux-branded zones are a global-zone administration operation, not a per-process runtime Chimera can broker"),
        ("any-host-to-solaris-lxrun-unsupported", "solaris",
         "Solaris 10 lxrun requires privileged zone setup and a Solaris-specific Linux userspace; not a brokable per-process runtime"),
        ("any-host-to-os2-native-unsupported", "os2",
         "OS/2 and WIN-OS/2 binaries have no viable license-clean external runtime in Chimera's mesh"),
        ("any-host-to-beos-haiku-native-unsupported", "haiku",
         "BeOS/Haiku native binaries have no viable license-clean external runtime in Chimera's mesh"),
        ("any-host-to-windows-9x-native-unsupported", "windows9x",
         "Windows 9x kernel/DRM semantics are not provided by Wine or DOSBox; not admitted"),
        ("any-host-to-reactos-native-unsupported", "reactos",
         "ReactOS is an OS implementation, not a per-process runtime Chimera can broker"),
    ]
    for rid, guest, reason in extra_unsupported:
        routes.append(_route(rid, track=8, host_os="*", host_arch=VM_HOST_ARCHES,
                             guest_os=guest, guest_arch=["x86_64", "i386"], formats=["ELF", "PE"],
                             backend="unsupported-" + guest, runtime="none",
                             base_status="Unsupported", dependencies=[],
                             limitations=[reason], plan_func=None, run_func=None))
    return routes


UNSUPPORTED_ROUTE_IDS = tuple(r["route_id"] for r in get_mesh_routes()
                              if r["base_status"] == "Unsupported")


def main(argv=None) -> int:
    """Read-only CLI: inspect an ELF artifact's OSABI. Never executes."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", type=Path)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(inspect_os_artifact(args.input), indent=2))
        return 0
    except (OSError, ValueError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
