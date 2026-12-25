"""Full-system virtualization adapters: QEMU-system, KVM, Hyper-V, Apple AVF.

Planning never launches a guest, never probes a runtime version and never
creates or mutates a virtual machine. Acceleration (``kvm``/``whpx``/``hvf``/
``tcg``) is selected **before** launch and recorded in the plan; once a guest
process may have started there is no fallback, retry or backend switch.

Security posture (never weakened for convenience):
- ``-nic none`` always: no host networking is attached to a guest.
- ``-display none -monitor none`` and guest serial redirected to a bounded log
  file in a run-scoped temporary directory; QEMU never reads host stdin.
- ``-no-reboot``: a guest reset/panic terminates QEMU instead of looping.
- bounded ``-m`` (64..4096 MiB) and ``-smp`` (1..4).
- every ``-drive`` carries an explicit ``format=``; images are opened with
  ``snapshot=on`` by default so a guest can never modify the operator image.
- no VFIO / host device passthrough, no host filesystem sharing.
- A VM is **not** a sandbox: the hypervisor isolates guest CPU and memory, but
  QEMU/Hyper-V device emulation remains a large attack surface for an untrusted
  guest. ``sandbox`` is always ``"none"`` for these routes.
- Hyper-V is bounded and read-mostly: it can only start an existing VM that is
  currently ``Off``. It never creates VMs, never modifies VHDs, never attaches
  host disks or switches and never stops a VM (``Stop-VM`` is not used at all).
- The Apple Virtualization Framework adapter requires an explicitly
  user-provisioned helper binary whose SHA-256 must match
  ``CHIMERA_AVF_HELPER_SHA256``; the complete helper source ships in
  ``lab/w5/avf_helper.swift``.

A host-terminated VM is never recorded as a clean guest exit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

from .runtime_registry import runtime_tool

SCHEMA = 1
TRACK = 5

# --------------------------------------------------------------------- bounds
MAX_DIGEST_BYTES = 64 * 1024 * 1024
MAX_SERIAL_BYTES = 256 * 1024
MAX_STREAM_BYTES = 64 * 1024
MAX_APPEND_CHARS = 4096
MAX_MARKER_CHARS = 256
MIN_MEMORY_MIB = 64
MAX_MEMORY_MIB = 4096
DEFAULT_MEMORY_MIB = 512
MAX_CPUS = 4
DEFAULT_CPUS = 1
MAX_MARKER_GRACE = 30.0
DEFAULT_MARKER_GRACE = 5.0
VERSION_PROBE_TIMEOUT = 5.0
VERSION_OUTPUT_LIMIT = 4096
HYPERV_TIMEOUT = 15.0
HYPERV_OUTPUT_LIMIT = 64 * 1024
POLL_INTERVAL = 0.05
TERMINATE_GRACE_SECONDS = 2.0

ACCELERATIONS = ("kvm", "whpx", "hvf", "tcg")
HARDWARE_ACCELERATIONS = ("kvm", "whpx", "hvf")
QEMU_BACKENDS = ("qemu-system", "kvm-vm")
ALL_BACKENDS = ("qemu-system", "kvm-vm", "hyperv", "apple-avf")

AVF_ENV = ("CHIMERA_AVF_HELPER", "CHIMERA_AVF_HELPER_SHA256")
HYPERV_NAME_ENV = "CHIMERA_HYPERV_VM_NAME"

# guest ISA label -> candidate qemu-system binary names (first found wins)
QEMU_SYSTEM_TARGETS: dict[str, tuple[str, ...]] = {
    "x86_64": ("qemu-system-x86_64",),
    "i386": ("qemu-system-i386",),
    "aarch64": ("qemu-system-aarch64",),
    "arm": ("qemu-system-arm",),
    "riscv64": ("qemu-system-riscv64",),
    "ppc64": ("qemu-system-ppc64",),
    "ppc64le": ("qemu-system-ppc64le", "qemu-system-ppc64"),
    "ppc": ("qemu-system-ppc",),
    "mips64": ("qemu-system-mips64",),
    "mips64el": ("qemu-system-mips64el",),
    "mips": ("qemu-system-mips",),
    "mipsel": ("qemu-system-mipsel",),
    "s390x": ("qemu-system-s390x",),
    "loongarch64": ("qemu-system-loongarch64",),
}

# ISA-correct machine models (default first)
MACHINE_MODELS: dict[str, tuple[str, ...]] = {
    "x86_64": ("pc", "q35"),
    "i386": ("pc", "q35"),
    "aarch64": ("virt",),
    "arm": ("virt",),
    "riscv64": ("virt",),
    "ppc64": ("pseries",),
    "ppc64le": ("pseries",),
    "ppc": ("g3beige",),
    "mips64": ("malta",),
    "mips64el": ("malta",),
    "mips": ("malta",),
    "mipsel": ("malta",),
    "s390x": ("s390-ccw-virtio",),
    "loongarch64": ("virt",),
}

# disk attachment style per guest ISA (machine-model correct)
DRIVE_ATTACH: dict[str, str] = {
    "x86_64": "ide",
    "i386": "ide",
    "aarch64": "virtio-blk-device",
    "arm": "virtio-blk-device",
    "riscv64": "virtio-blk-device",
    "ppc64": "virtio-blk-pci",
    "ppc64le": "virtio-blk-pci",
    "ppc": "ide",
    "mips64": "ide",
    "mips64el": "ide",
    "mips": "ide",
    "mipsel": "ide",
    "s390x": "virtio-blk-ccw",
    "loongarch64": "virtio-blk-device",
}

X86_TARGETS = ("x86_64", "i386")
ISA_ALIASES = {
    "amd64": "x86_64", "x64": "x86_64", "x86-64": "x86_64",
    "x86": "i386", "i486": "i386", "i586": "i386", "i686": "i386",
    "arm64": "aarch64", "armv7": "arm", "armv7l": "arm",
    "ppc64el": "ppc64le", "mips64le": "mips64el", "mipsle": "mipsel",
}
MACHINE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
HYPERV_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
UNSAFE_PATH_CHARS = (",", '"', "\n", "\r", "\0")


# ------------------------------------------------------------------- utilities
def _host_fields(host):
    """Accept a HostSpec-like object, a mapping or None for the local host."""
    if host is None:
        return platform.system(), normalize_isa(platform.machine())
    if isinstance(host, dict):
        os_name = host.get("os") or platform.system()
        isa = host.get("isa") or host.get("host_arch") or platform.machine()
    else:
        os_name = getattr(host, "os", None) or platform.system()
        isa = getattr(host, "isa", None) or getattr(host, "host_arch", None) or platform.machine()
    return os_name, normalize_isa(isa)


def normalize_isa(name) -> str:
    key = str(name or "").lower().strip()
    return ISA_ALIASES.get(key, key)


def _check_int(value, low, high, what):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{what} must be an integer in [{low}, {high}]")
    return value


def _check_finite(value, low, high, what):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{what} must be a number")
    value = float(value)
    if not math.isfinite(value) or not low <= value <= high:
        raise ValueError(f"{what} must be finite and in [{low}, {high}]")
    return value


def _require_positive_timeout(timeout):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    return float(timeout)


def _check_path_text(path, what):
    text = str(path)
    for bad in UNSAFE_PATH_CHARS:
        if bad in text:
            raise ValueError(f"{what} path must not contain {bad!r} (QEMU option parsing is comma separated)")
    return text


def _regular_file(path, what, *, allow_empty=False):
    raw = Path(path)
    if not str(raw):
        raise ValueError(f"{what} path is required")
    resolved = raw.resolve(strict=True)
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{what} must be a regular file (host devices and directories are never admitted)")
    if info.st_size <= 0 and not allow_empty:
        raise ValueError(f"{what} is empty")
    return resolved


def sha256_file(path, *, limit=MAX_DIGEST_BYTES) -> str:
    """Bounded SHA-256 of an operator-supplied artifact."""
    resolved = Path(path)
    if resolved.stat().st_size > limit:
        raise ValueError("artifact exceeds bounded hashing limit")
    digest = hashlib.sha256()
    extent = 0
    with resolved.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            extent += len(chunk)
            if extent > limit:
                raise ValueError("artifact exceeds bounded hashing limit")
            digest.update(chunk)
    return digest.hexdigest()


def _safe_digest(path) -> str | None:
    try:
        return sha256_file(path)
    except (OSError, ValueError):
        return None


# -------------------------------------------------------------- image formats
def detect_image_format(path) -> str:
    """Conservatively classify a disk image as ``qcow2``, ``iso`` or ``raw``.

    Only bounded header reads are used; an unrecognised image is treated as
    ``raw`` and must therefore be passed with an explicit ``format=raw``.
    """
    resolved = _regular_file(path, "image")
    with resolved.open("rb") as stream:
        head = stream.read(104)
        if len(head) >= 8 and head[:4] == b"QFI\xfb":
            version = struct.unpack_from(">I", head, 4)[0]
            if version not in (2, 3):
                raise ValueError(f"unsupported qcow2 header version {version}")
            return "qcow2"
        if resolved.stat().st_size >= 32774:
            stream.seek(32769)
            if stream.read(5) == b"CD001":
                return "iso"
    return "raw"


# ---------------------------------------------------------- acceleration probe
def kvm_readiness() -> dict:
    """Hardware readiness only (KVM API query); never creates or boots a VM."""
    from .microvm_backend import kvm_readiness as _probe
    return _probe()


def whpx_readiness(host_os=None) -> dict:
    """Read-only Windows Hypervisor Platform probe (file presence only).

    No subprocess is started here; ``winhvplatform.dll`` presence is a
    necessary-but-not-sufficient indication that ``-accel whpx`` can work.
    """
    report = {"status": "unavailable", "basis": None, "reason": None}
    if (host_os or platform.system()) != "Windows":
        report["reason"] = "Windows Hypervisor Platform requires a Windows host"
        return report
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    dll = root / "System32" / "winhvplatform.dll"
    try:
        present = dll.is_file()
    except OSError as exc:
        report["reason"] = f"cannot inspect {dll}: {exc}"
        return report
    if not present:
        report["reason"] = f"{dll} not found; Windows Hypervisor Platform is not installed"
        return report
    report.update(status="present-unverified",
                  basis=str(dll),
                  reason="winhvplatform.dll present; WHPX enablement and QEMU -accel whpx support are unverified")
    return report


def hvf_readiness(host_os=None, host_arch=None, guest_arch=None) -> dict:
    """No plan-time probe exists for HVF; the ISA matrix is the only basis."""
    host_os = host_os or platform.system()
    host_arch = host_arch or normalize_isa(platform.machine())
    if host_os != "Darwin":
        return {"status": "unavailable", "reason": "Apple Hypervisor.framework requires a macOS host"}
    if guest_arch is not None and guest_arch != host_arch:
        return {"status": "unavailable", "reason": f"HVF requires guest ISA == host ISA ({host_arch})"}
    return {"status": "assumed-unverified",
            "reason": "HVF selected from the host/guest ISA matrix; QEMU hvf build support is unverified at plan time"}


def accel_supported(kind, *, host_os, host_arch, guest_arch) -> tuple[bool, str]:
    """Static host-OS/ISA support matrix for hardware acceleration."""
    same = guest_arch == host_arch or (host_arch == "x86_64" and guest_arch == "i386")
    if kind == "kvm":
        if host_os != "Linux":
            return False, "KVM is a Linux kernel interface"
        if not same:
            return False, f"KVM requires guest ISA == host ISA ({host_arch})"
        return True, "Linux host with matching ISA"
    if kind == "whpx":
        if host_os != "Windows":
            return False, "WHPX requires a Windows host"
        if not same:
            return False, f"WHPX requires guest ISA == host ISA ({host_arch})"
        return True, "Windows host with matching ISA"
    if kind == "hvf":
        if host_os != "Darwin":
            return False, "HVF requires a macOS host"
        if guest_arch != host_arch:
            return False, f"HVF requires guest ISA == host ISA ({host_arch})"
        return True, "macOS host with matching ISA"
    return False, f"unknown acceleration {kind!r}"


def select_acceleration(*, host_os, host_arch, guest_arch, requested="auto", backend="qemu-system"):
    """Choose the acceleration **before** launch and explain the basis.

    Returns ``(acceleration, basis)``. Raises ``ValueError`` when an explicitly
    requested acceleration is impossible; the ``kvm-vm`` backend never falls
    back to TCG.
    """
    if requested not in ("auto", *ACCELERATIONS):
        raise ValueError(f"accel must be one of auto, {', '.join(ACCELERATIONS)}")
    if backend == "kvm-vm":
        if requested not in ("auto", "kvm"):
            raise ValueError("kvm-vm requires KVM acceleration and never falls back to software emulation")
        ok, why = accel_supported("kvm", host_os=host_os, host_arch=host_arch, guest_arch=guest_arch)
        if not ok:
            raise ValueError(f"kvm-vm unavailable: {why}")
        probe = kvm_readiness()
        if probe.get("status") != "ready":
            raise ValueError("kvm-vm unavailable: " + str(probe.get("reason") or "KVM not ready"))
        return "kvm", "explicit kvm-vm backend; /dev/kvm answered KVM_GET_API_VERSION=12"
    if requested == "tcg":
        return "tcg", "software emulation explicitly selected before launch"
    if requested in HARDWARE_ACCELERATIONS:
        ok, why = accel_supported(requested, host_os=host_os, host_arch=host_arch, guest_arch=guest_arch)
        if not ok:
            raise ValueError(f"acceleration {requested} unavailable: {why}")
        if requested == "kvm":
            probe = kvm_readiness()
            if probe.get("status") != "ready":
                raise ValueError("acceleration kvm unavailable: " + str(probe.get("reason") or "KVM not ready"))
            return "kvm", "explicitly requested; /dev/kvm answered KVM_GET_API_VERSION=12"
        if requested == "whpx":
            probe = whpx_readiness(host_os)
            if probe.get("status") != "present-unverified":
                raise ValueError("acceleration whpx unavailable: " + str(probe.get("reason")))
            return "whpx", "explicitly requested; " + str(probe.get("reason"))
        return "hvf", "explicitly requested; " + hvf_readiness(host_os, host_arch, guest_arch)["reason"]
    # auto: hardware acceleration only when the matrix and the probe allow it.
    for kind in HARDWARE_ACCELERATIONS:
        ok, _why = accel_supported(kind, host_os=host_os, host_arch=host_arch, guest_arch=guest_arch)
        if not ok:
            continue
        if kind == "kvm":
            probe = kvm_readiness()
            if probe.get("status") == "ready":
                return "kvm", "auto: /dev/kvm answered KVM_GET_API_VERSION=12"
        elif kind == "whpx":
            # winhvplatform.dll presence does not prove WHPX is enabled. Auto mode never
            # selects WHPX; the operator must request accel="whpx" explicitly.
            continue
        else:
            return "hvf", "auto: " + hvf_readiness(host_os, host_arch, guest_arch)["reason"]
    detail = ""
    if host_os == "Windows" and host_arch == guest_arch:
        detail = "; WHPX enablement is unverified, request accel='whpx' explicitly to use it"
    return "tcg", ("auto: no verified hardware acceleration available for this host/guest pair; "
                   "software emulation planned before launch" + detail)


# ------------------------------------------------------------- command render
def _drive_args(plan) -> list[str]:
    fmt = plan["image_format"]
    drive_format = "raw" if fmt == "iso" else fmt
    media = "cdrom" if fmt == "iso" else "disk"
    opts = [f"file={plan['image']}", f"format={drive_format}", f"media={media}"]
    if media == "disk" and plan.get("snapshot"):
        opts.append("snapshot=on")
    attach = plan["attach"]
    if attach == "ide":
        return ["-drive", ",".join([*opts, "if=ide"])]
    return ["-drive", ",".join([*opts, "if=none", "id=hd0"]),
            "-device", f"{attach},drive=hd0"]


def _validate_qemu_plan_fields(plan):
    """Re-validate plan fields at render/run time; never trust a mutated plan dict."""
    if plan.get("backend") not in QEMU_BACKENDS:
        raise ValueError("not a QEMU-system plan")
    if plan.get("backend") == "kvm-vm" and plan.get("acceleration") != "kvm":
        raise ValueError("kvm-vm plan must record acceleration 'kvm'")
    if plan.get("acceleration") not in ACCELERATIONS:
        raise ValueError("plan acceleration is invalid")
    machine = plan.get("machine")
    if not isinstance(machine, str) or not MACHINE_RE.fullmatch(machine):
        raise ValueError("plan machine is invalid")
    _check_int(plan.get("memory_mib"), MIN_MEMORY_MIB, MAX_MEMORY_MIB, "memory_mib")
    _check_int(plan.get("cpus"), 1, MAX_CPUS, "cpus")
    runtime_path = plan.get("runtime_path")
    if not isinstance(runtime_path, str) or not runtime_path or "\0" in runtime_path:
        raise ValueError("plan runtime_path is invalid")
    _validate_append(plan.get("append"))
    for key in ("image", "kernel", "initrd"):
        value = plan.get(key)
        if value is not None:
            if not isinstance(value, str) or not value:
                raise ValueError(f"plan {key} path is invalid")
            _check_path_text(value, key)
    if plan.get("image") is not None:
        if plan.get("image_format") not in ("raw", "qcow2", "iso"):
            raise ValueError("plan image_format is invalid")
        if plan.get("attach") not in DRIVE_ATTACH.values():
            raise ValueError("plan disk attachment is invalid")
    if plan.get("debug_exit") and plan.get("guest_arch") not in X86_TARGETS:
        raise ValueError("isa-debug-exit is an x86-only device")


def render_qemu_command(plan, serial_log=None) -> list[str]:
    """Render the QEMU argv for an admitted plan.

    ``serial_log=None`` renders the safe non-capturing form (``-serial null``)
    used inside a plan; ``run``/``execute`` pass a run-scoped log path so guest
    serial output is captured to a bounded file and never touches host stdio.
    """
    _validate_qemu_plan_fields(plan)
    command = [
        plan["runtime_path"],
        "-machine", plan["machine"],
        "-accel", plan["acceleration"],
        "-m", str(plan["memory_mib"]),
        "-smp", str(plan["cpus"]),
        "-nic", "none",
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
    ]
    if plan.get("nodefaults"):
        command.append("-nodefaults")
    if serial_log:
        _check_path_text(serial_log, "serial log")
        command += ["-chardev", f"file,id=ser0,path={serial_log}", "-serial", "chardev:ser0"]
    else:
        command += ["-serial", "null"]
    if plan.get("kernel"):
        command += ["-kernel", plan["kernel"]]
    if plan.get("initrd"):
        command += ["-initrd", plan["initrd"]]
    if plan.get("append"):
        command += ["-append", plan["append"]]
    if plan.get("image"):
        command += _drive_args(plan)
    if plan.get("debug_exit"):
        command += ["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]
    return command


# ------------------------------------------------------------------- planning
def _base_plan(backend, host_os, host_arch):
    return {
        "schema": SCHEMA,
        "track": TRACK,
        "admitted": False,
        "backend": backend,
        "command": None,
        "reason": None,
        "executes_guest": False,
        "runtime_verified": False,
        "requires_trust": True,
        "sandbox": "none",
        "host_os": host_os,
        "host_arch": host_arch,
        "guest_os": None,
        "guest_arch": None,
        "route_id": None,
        "runtime": None,
        "runtime_path": None,
        "version": "unprobed-in-plan",
        "acceleration": None,
        "acceleration_basis": None,
        "software_emulation": None,
        "machine": None,
        "memory_mib": None,
        "cpus": None,
        "image": None,
        "image_format": None,
        "image_sha256": None,
        "attach": None,
        "kernel": None,
        "initrd": None,
        "append": None,
        "nic": "none",
        "display": "none",
        "monitor": "none",
        "no_reboot": True,
        "serial_capture": "chardev-file",
        "debug_exit": False,
        "debug_exit_value": None,
        "expected_exit_status": None,
        "expect_guest_shutdown": False,
        "expected_marker": None,
        "marker_grace_seconds": DEFAULT_MARKER_GRACE,
        "nodefaults": False,
        "snapshot": True,
        "guest_args": [],
        "vm_name": None,
        "allow_dvd_attach": False,
        "helper": None,
        "helper_sha256": None,
        "limitations": [],
    }


def _validate_append(append):
    if append is None:
        return None
    if not isinstance(append, str) or not append.strip():
        raise ValueError("append must be a non-empty string")
    if len(append) > MAX_APPEND_CHARS or "\0" in append or "\n" in append or "\r" in append:
        raise ValueError("append must be a single line without NUL and at most 4096 characters")
    return append


def _validate_marker(marker):
    if marker is None:
        return None
    if not isinstance(marker, str) or not marker.strip():
        raise ValueError("expected_marker must be a non-empty string")
    if len(marker) > MAX_MARKER_CHARS or "\0" in marker:
        raise ValueError("expected_marker must be at most 256 characters without NUL")
    return marker


def _resolve_qemu_runtime(guest_arch):
    names = QEMU_SYSTEM_TARGETS.get(guest_arch)
    if not names:
        raise ValueError(f"unsupported full-system guest ISA {guest_arch!r}; "
                         f"supported: {', '.join(sorted(QEMU_SYSTEM_TARGETS))}")
    for name in names:
        found = runtime_tool(name)
        if found:
            path = Path(found).resolve()
            if not path.is_file():
                raise ValueError(f"{name} does not resolve to a regular file")
            return name, str(path), names
    raise ValueError(f"QEMU-system runtime unavailable: need one of {', '.join(names)} on PATH "
                     "or pinned in ~/.chimera/runtimes/profile.json")


def qemu_route_id(host_os, host_arch, guest_arch) -> str:
    if guest_arch == host_arch or (host_arch == "x86_64" and guest_arch == "i386"):
        return f"{host_os.lower()}-{host_arch}-to-linux-{guest_arch}-qemu-system"
    return f"cross-host-to-linux-{guest_arch}-qemu-system-tcg"


def _plan_qemu(target_or_image, host, *, backend, image, kernel, initrd, append, guest_args,
               accel, machine, memory_mib, cpus, guest_arch, debug_exit, debug_exit_value,
               expected_marker, marker_grace_seconds, nodefaults, snapshot):
    host_os, host_arch = _host_fields(host)
    plan = _base_plan(backend, host_os, host_arch)
    try:
        if guest_args:
            raise ValueError("full-system VMs take guest arguments through the guest kernel command line; "
                             "pass append=... explicitly instead of guest_args")
        if guest_arch is None:
            raise ValueError("guest_arch is required for full-system planning (it is never guessed from an image)")
        guest_arch = normalize_isa(guest_arch)
        if guest_arch not in QEMU_SYSTEM_TARGETS:
            raise ValueError(f"unsupported full-system guest ISA {guest_arch!r}; "
                             f"supported: {', '.join(sorted(QEMU_SYSTEM_TARGETS))}")
        plan["guest_arch"] = guest_arch
        plan["guest_os"] = "linux"
        plan["memory_mib"] = _check_int(memory_mib, MIN_MEMORY_MIB, MAX_MEMORY_MIB, "memory_mib")
        plan["cpus"] = _check_int(cpus, 1, MAX_CPUS, "cpus")
        plan["marker_grace_seconds"] = _check_finite(marker_grace_seconds, 0.0, MAX_MARKER_GRACE,
                                                     "marker_grace_seconds")
        plan["nodefaults"] = bool(nodefaults)
        plan["snapshot"] = bool(snapshot)
        plan["expected_marker"] = _validate_marker(expected_marker)
        plan["append"] = _validate_append(append)
        if not isinstance(debug_exit, bool):
            raise ValueError("debug_exit must be a boolean")
        if debug_exit:
            if guest_arch not in X86_TARGETS:
                raise ValueError("isa-debug-exit is an x86-only device; use guest-initiated shutdown instead")
            value = _check_int(debug_exit_value, 0, 255, "debug_exit_value")
            plan["debug_exit"] = True
            plan["debug_exit_value"] = value
            plan["expected_exit_status"] = (value << 1) | 1
        else:
            plan["expect_guest_shutdown"] = True

        if image is None and kernel is None and target_or_image is not None:
            image = target_or_image
        if image is None and kernel is None:
            raise ValueError("an explicit image or kernel path is required; Chimera never guesses or downloads one")
        if image is not None:
            resolved = _regular_file(image, "image")
            _check_path_text(resolved, "image")
            plan["image"] = str(resolved)
            plan["image_format"] = detect_image_format(resolved)
            plan["image_sha256"] = _safe_digest(resolved)
        if kernel is not None:
            resolved = _regular_file(kernel, "kernel")
            _check_path_text(resolved, "kernel")
            plan["kernel"] = str(resolved)
            if plan["append"] is None:
                raise ValueError("direct kernel boot requires an explicit append command line")
        if initrd is not None:
            if kernel is None:
                raise ValueError("initrd requires kernel")
            resolved = _regular_file(initrd, "initrd")
            _check_path_text(resolved, "initrd")
            plan["initrd"] = str(resolved)

        models = MACHINE_MODELS[guest_arch]
        chosen = machine if machine is not None else models[0]
        if not isinstance(chosen, str) or not MACHINE_RE.fullmatch(chosen):
            raise ValueError("machine must be a short lowercase QEMU machine name")
        plan["machine"] = chosen
        plan["attach"] = DRIVE_ATTACH[guest_arch]

        acceleration, basis = select_acceleration(host_os=host_os, host_arch=host_arch,
                                                   guest_arch=guest_arch, requested=accel, backend=backend)
        plan["acceleration"] = acceleration
        plan["acceleration_basis"] = basis
        plan["software_emulation"] = acceleration == "tcg"

        name, path, _tried = _resolve_qemu_runtime(guest_arch)
        plan["runtime"] = name
        plan["runtime_path"] = path
        plan["route_id"] = (f"linux-{host_arch}-to-linux-{guest_arch}-kvm-vm" if backend == "kvm-vm"
                            else qemu_route_id(host_os, host_arch, guest_arch))
        plan["command"] = render_qemu_command(plan, None)
        plan["limitations"] = _qemu_limitations(plan, chosen, models)
        plan["admitted"] = True
        plan["reason"] = (
            f"QEMU-system {guest_arch} guest planned with {acceleration} acceleration selected before launch; "
            "no guest started, no runtime version probed, no network device, VM is not a sandbox"
        )
    except (OSError, ValueError, RuntimeError) as exc:
        plan.update(admitted=False, command=None, reason=str(exc))
    return plan


def _qemu_limitations(plan, chosen, models):
    items = [
        "A VM isolates guest CPU and memory only; QEMU device emulation is not a sandbox for untrusted guests.",
        "No host networking (-nic none), no host filesystem sharing, no VFIO or host device passthrough.",
        "Acceleration is fixed before launch; there is no post-launch fallback or retry.",
        "Runtime version is not probed during planning; only an explicit run probes it.",
    ]
    if plan["software_emulation"]:
        items.append("Software emulation (TCG) is slow and its guest compatibility envelope is unverified.")
    if plan["guest_arch"] not in X86_TARGETS and plan["image_format"] == "iso":
        items.append("ISO boot on a non-x86 machine model depends on firmware support and is unverified.")
    if chosen not in models:
        items.append(f"Machine model {chosen} is an operator override; the ISA default is {models[0]}.")
    if plan["nodefaults"]:
        items.append("-nodefaults is enabled; every device the guest needs must be added explicitly.")
    return items


def _powershell_executable():
    for name in ("powershell.exe", "pwsh.exe"):
        found = shutil.which(name)
        if found:
            resolved = Path(found)
            if resolved.is_file():
                return str(resolved)
    return None


_HYPERV_STATE_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "$n=$env:" + HYPERV_NAME_ENV + ";"
    "Import-Module Hyper-V -ErrorAction Stop;"
    "$vm=Get-VM -Name $n -ErrorAction Stop;"
    "[pscustomobject]@{Name=$vm.Name;State=$vm.State.ToString();Id=$vm.Id.ToString()}"
    "|ConvertTo-Json -Compress"
)
_HYPERV_START_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "$n=$env:" + HYPERV_NAME_ENV + ";"
    "Import-Module Hyper-V -ErrorAction Stop;"
    "Start-VM -Name $n -ErrorAction Stop;"
    "$vm=Get-VM -Name $n -ErrorAction Stop;"
    "Write-Output ('CHIMERA_HYPERV_STARTED '+$vm.Name+' '+$vm.State.ToString())"
)


def hyperv_capabilities(*, probe=False, timeout=HYPERV_TIMEOUT) -> dict:
    """Read-only Hyper-V capability report.

    ``probe=False`` (default, and the only mode used while planning) performs
    PATH inspection only. ``probe=True`` runs one bounded read-only PowerShell
    query and never starts, creates, modifies or stops a VM.
    """
    report = {"host_os": platform.system(), "powershell": None, "probed": False,
              "vmms": None, "reason": None, "executes_guest": False}
    if report["host_os"] != "Windows":
        report["reason"] = "Hyper-V adapter requires a Windows host"
        return report
    exe = _powershell_executable()
    report["powershell"] = exe
    if exe is None:
        report["reason"] = "powershell.exe not found on PATH"
        return report
    if not probe:
        report["reason"] = "powershell present; Hyper-V module, vmms service and caller rights are unprobed"
        return report
    result = _bounded_run([exe, "-NoProfile", "-NonInteractive", "-Command",
                           "(Get-Service -Name vmms -ErrorAction Stop).Status.ToString()"],
                          timeout=timeout, env=_sanitized_env(), output_limit=HYPERV_OUTPUT_LIMIT)
    report["probed"] = True
    report["vmms"] = result
    if result["timed_out"]:
        report["reason"] = "vmms service query timed out"
    elif result["returncode"] != 0:
        report["reason"] = "vmms service query failed: " + (result["stderr"].strip() or "unknown error")
    else:
        report["reason"] = "vmms service state: " + result["stdout"].strip()
    return report


def _plan_hyperv(target_or_image, host, *, vm_name, allow_dvd_attach, image, guest_args):
    host_os, host_arch = _host_fields(host)
    plan = _base_plan("hyperv", host_os, host_arch)
    try:
        if guest_args:
            raise ValueError("Hyper-V adapter cannot pass guest arguments; it only starts an existing VM")
        if host_os != "Windows":
            raise ValueError("Hyper-V adapter requires a Windows host")
        name = vm_name if vm_name is not None else target_or_image
        if not isinstance(name, str) or not HYPERV_NAME_RE.fullmatch(name):
            raise ValueError("vm_name must be 1..64 characters of letters, digits, space, dot, dash or underscore")
        if image is not None or allow_dvd_attach:
            raise ValueError("attaching an ISO/DVD to an existing operator VM is not admitted by this adapter")
        exe = _powershell_executable()
        if exe is None:
            raise ValueError("powershell.exe not found on PATH; Hyper-V adapter unavailable")
        plan.update(
            vm_name=name,
            guest_os="windows",
            guest_arch=host_arch,
            runtime="powershell.exe Start-VM",
            runtime_path=exe,
            route_id="windows-x86_64-to-windows-x86_64-hyperv",
            command=[exe, "-NoProfile", "-NonInteractive", "-Command", _HYPERV_START_SCRIPT],
            allow_dvd_attach=False,
            software_emulation=False,
            acceleration="hyperv",
            acceleration_basis="Hyper-V hypervisor; no acceleration choice is exposed by this adapter",
            limitations=[
                "Only starts an existing VM that is currently Off; never creates VMs, never modifies VHDs, "
                "never attaches host disks, DVDs or network switches.",
                "Stop-VM is never used: Chimera cannot stop or force-stop an operator VM.",
                "Requires Hyper-V Administrators/Administrators membership and the Hyper-V PowerShell module.",
                "A VM that is already Running is refused instead of being hijacked.",
                "No guest output is observable through this adapter; it cannot produce execution evidence.",
            ],
            admitted=True,
            reason="bounded read-mostly Hyper-V adapter planned: start an existing Off VM by exact name; "
                   "state is re-checked at run time and no VM was created or started while planning",
        )
    except (OSError, ValueError, RuntimeError) as exc:
        plan.update(admitted=False, command=None, reason=str(exc))
    return plan


def verified_helper_binary(path, *, digest, system=None):
    """Verify an explicitly user-provisioned helper binary by SHA-256.

    ``microvm_backend.trusted_runtime_file`` intentionally only accepts
    little-endian ELF64, which cannot describe a macOS Mach-O helper; this
    function keeps the same identity rules (absolute, regular, non-set-ID,
    not group/world-writable on POSIX, executable) and additionally requires an
    exact SHA-256 pin plus a Mach-O 64 header on Darwin.
    """
    system = system or platform.system()
    if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
        raise ValueError("helper requires an explicit 64-hex SHA-256 pin")
    raw = Path(path)
    if not raw.is_absolute():
        raise ValueError("helper path must be absolute")
    resolved = raw.resolve(strict=True)
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("helper must be a regular file")
    if os.name == "posix" and info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("helper must be a regular non-set-ID file, not group/world writable")
    if not os.access(resolved, os.X_OK):
        raise ValueError("helper is not executable")
    if sha256_file(resolved) != digest.lower():
        raise ValueError("helper checksum does not match provisioned SHA256")
    if system == "Darwin":
        with resolved.open("rb") as stream:
            magic = stream.read(4)
        if magic not in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
            raise ValueError("helper must be a 64-bit Mach-O executable")
    return resolved


def _plan_avf(target_or_image, host, *, image, kernel, initrd, append, guest_args,
              memory_mib, cpus, expected_marker, marker_grace_seconds, config):
    host_os, host_arch = _host_fields(host)
    plan = _base_plan("apple-avf", host_os, host_arch)
    config = os.environ if config is None else config
    try:
        if guest_args:
            raise ValueError("AVF adapter cannot pass guest arguments; use the guest kernel command line")
        if host_os != "Darwin":
            raise ValueError("Apple Virtualization Framework adapter requires a macOS host")
        helper = config.get(AVF_ENV[0])
        digest = config.get(AVF_ENV[1])
        if not helper or not digest:
            raise ValueError(f"set {AVF_ENV[0]} and {AVF_ENV[1]} to an explicitly provisioned, "
                             "SHA-256 verified Virtualization.framework helper binary")
        resolved_helper = verified_helper_binary(helper, digest=digest, system=host_os)
        plan["helper"] = str(resolved_helper)
        plan["helper_sha256"] = str(digest).lower()
        plan["memory_mib"] = _check_int(memory_mib, MIN_MEMORY_MIB, MAX_MEMORY_MIB, "memory_mib")
        plan["cpus"] = _check_int(cpus, 1, MAX_CPUS, "cpus")
        plan["marker_grace_seconds"] = _check_finite(marker_grace_seconds, 0.0, MAX_MARKER_GRACE,
                                                     "marker_grace_seconds")
        plan["expected_marker"] = _validate_marker(expected_marker)
        plan["append"] = _validate_append(append)
        if image is None and kernel is None and target_or_image is not None:
            image = target_or_image
        if (image is None) == (kernel is None):
            raise ValueError("provide exactly one of image (UEFI boot) or kernel (VZLinuxBootLoader)")
        if kernel is not None:
            resolved = _regular_file(kernel, "kernel")
            _check_path_text(resolved, "kernel")
            plan["kernel"] = str(resolved)
            if plan["append"] is None:
                raise ValueError("VZLinuxBootLoader requires an explicit kernel command line")
            if initrd is not None:
                resolved_initrd = _regular_file(initrd, "initrd")
                _check_path_text(resolved_initrd, "initrd")
                plan["initrd"] = str(resolved_initrd)
        else:
            resolved = _regular_file(image, "image")
            _check_path_text(resolved, "image")
            plan["image"] = str(resolved)
            plan["image_format"] = detect_image_format(resolved)
            plan["image_sha256"] = _safe_digest(resolved)
        plan.update(
            guest_os="linux",
            guest_arch=host_arch,
            runtime="avf-helper (Virtualization.framework)",
            runtime_path=str(resolved_helper),
            route_id=f"darwin-{host_arch}-to-linux-{host_arch}-apple-avf",
            acceleration="avf",
            acceleration_basis="Apple Virtualization.framework; helper pinned by SHA-256",
            software_emulation=False,
            machine="VZVirtualMachineConfiguration",
            serial_capture="helper-file",
            expect_guest_shutdown=True,
            limitations=[
                "Requires a macOS host, a locally compiled helper signed with the "
                "com.apple.security.virtualization entitlement, and operator-supplied kernel/initrd or image.",
                "No network device is attached and no host directory is shared by default.",
                "Guest shutdown is requested through a stop file after the expected serial marker is observed; "
                "a host-terminated VM is never recorded as a clean guest exit.",
                "Chimera never compiles, downloads or signs the helper.",
            ],
            admitted=True,
            reason="Apple Virtualization Framework launch planned with a SHA-256 verified helper; "
                   "no VM was created or started while planning",
        )
        plan["command"] = render_avf_command(plan, None, None)
    except (OSError, ValueError, RuntimeError) as exc:
        plan.update(admitted=False, command=None, reason=str(exc))
    return plan


def render_avf_command(plan, serial_log=None, stop_file=None) -> list[str]:
    """Render the AVF helper argv (run-scoped paths are added by the runner)."""
    if plan.get("backend") != "apple-avf":
        raise ValueError("not an apple-avf plan")
    helper = plan.get("runtime_path")
    if not isinstance(helper, str) or not helper or "\0" in helper:
        raise ValueError("apple-avf plan has no verified helper path")
    _check_int(plan.get("memory_mib"), MIN_MEMORY_MIB, MAX_MEMORY_MIB, "memory_mib")
    _check_int(plan.get("cpus"), 1, MAX_CPUS, "cpus")
    _validate_append(plan.get("append"))
    if (plan.get("kernel") is None) == (plan.get("image") is None):
        raise ValueError("apple-avf plan requires exactly one of kernel or image")
    for key in ("kernel", "initrd", "image"):
        value = plan.get(key)
        if value is not None:
            if not isinstance(value, str) or not value:
                raise ValueError(f"apple-avf plan {key} path is invalid")
            _check_path_text(value, key)
    command = [helper, "--memory-mib", str(plan["memory_mib"]), "--cpus", str(plan["cpus"])]
    if plan.get("kernel"):
        command += ["--kernel", plan["kernel"]]
        if plan.get("initrd"):
            command += ["--initrd", plan["initrd"]]
        if plan.get("append"):
            command += ["--cmdline", plan["append"]]
    elif plan.get("image"):
        command += ["--disk", plan["image"]]
    if serial_log:
        _check_path_text(serial_log, "serial log")
        command += ["--serial-log", serial_log]
    if stop_file:
        _check_path_text(stop_file, "stop file")
        command += ["--stop-file", stop_file]
    return command


def plan_system_vm(target_or_image=None, host=None, *, backend="qemu-system", image=None,
                   kernel=None, initrd=None, append=None, guest_args=(), accel="auto",
                   machine=None, memory_mib=DEFAULT_MEMORY_MIB, cpus=DEFAULT_CPUS,
                   guest_arch=None, debug_exit=False, debug_exit_value=0,
                   expected_marker=None, marker_grace_seconds=DEFAULT_MARKER_GRACE,
                   nodefaults=False, snapshot=True, vm_name=None, allow_dvd_attach=False,
                   config=None) -> dict:
    """Plan one full-system VM launch. Never launches, probes or creates anything.

    Returns a JSON-serializable plan dict (strings/lists/ints/bools/None only)
    with ``admitted``, ``backend``, ``command`` and ``reason``. Refusals return
    ``admitted=False`` and ``command=None`` with a concrete reason.
    """
    if backend not in ALL_BACKENDS:
        plan = _base_plan(str(backend), *_host_fields(host))
        plan["reason"] = f"backend must be one of {', '.join(ALL_BACKENDS)}"
        return plan
    if backend in QEMU_BACKENDS:
        return _plan_qemu(target_or_image, host, backend=backend, image=image, kernel=kernel,
                          initrd=initrd, append=append, guest_args=tuple(guest_args or ()),
                          accel=accel, machine=machine, memory_mib=memory_mib, cpus=cpus,
                          guest_arch=guest_arch, debug_exit=debug_exit,
                          debug_exit_value=debug_exit_value, expected_marker=expected_marker,
                          marker_grace_seconds=marker_grace_seconds, nodefaults=nodefaults,
                          snapshot=snapshot)
    if backend == "hyperv":
        return _plan_hyperv(target_or_image, host, vm_name=vm_name,
                            allow_dvd_attach=allow_dvd_attach, image=image,
                            guest_args=tuple(guest_args or ()))
    return _plan_avf(target_or_image, host, image=image, kernel=kernel, initrd=initrd,
                     append=append, guest_args=tuple(guest_args or ()), memory_mib=memory_mib,
                     cpus=cpus, expected_marker=expected_marker,
                     marker_grace_seconds=marker_grace_seconds, config=config)


# ------------------------------------------------------------------ execution
def _drain(stream, buffer, limit):
    read = getattr(stream, "read1", stream.read)
    try:
        while True:
            chunk = read(1024)
            if not chunk:
                break
            if len(buffer) < limit:
                buffer.extend(chunk[: limit - len(buffer)])
    except (OSError, ValueError):
        pass


def _popen_extra():
    """Start children in their own session on POSIX so the whole process group can be killed."""
    return {"start_new_session": True} if os.name == "posix" else {}


def _bounded_run(argv, *, timeout, env=None, cwd=None, output_limit=MAX_STREAM_BYTES) -> dict:
    """Run one bounded, non-interactive child with ``shell=False``."""
    if not isinstance(argv, (list, tuple)) or not argv or any(
            not isinstance(x, str) or not x or "\0" in x for x in argv):
        raise ValueError("command must be a non-empty argv list of strings")
    proc = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, shell=False, env=env, cwd=cwd,
                            **_popen_extra())
    out, err = bytearray(), bytearray()
    threads = [threading.Thread(target=_drain, args=(proc.stdout, out, output_limit), daemon=True),
               threading.Thread(target=_drain, args=(proc.stderr, err, output_limit), daemon=True)]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            code = _terminate(proc)
    finally:
        for thread in threads:
            thread.join(timeout=1.0)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    return {
        "returncode": code,
        "stdout": bytes(out).decode("utf-8", errors="replace"),
        "stderr": bytes(err).decode("utf-8", errors="replace"),
        "timed_out": timed_out,
    }


def probe_runtime_version(exe, *, timeout=VERSION_PROBE_TIMEOUT) -> str:
    """Bounded ``--version`` probe. This is discovery, never execution evidence."""
    try:
        result = _bounded_run([str(exe), "--version"], timeout=timeout, env=_sanitized_env(),
                              output_limit=VERSION_OUTPUT_LIMIT)
    except (OSError, ValueError) as exc:
        return f"unprobed ({exc})"
    if result["timed_out"] or result["returncode"] != 0:
        return "unprobed"
    return result["stdout"].strip().splitlines()[0][:200] if result["stdout"].strip() else "unprobed"


def _sanitized_env(extra=None):
    from .sandbox import sanitized_env
    env = sanitized_env(qemu=True)
    if extra:
        env.update(extra)
    return env


def _child_status(code):
    return code if code is not None and code >= 0 else 128 - (code or 0)


def _kill_group(pid, sig):
    if os.name == "posix" and isinstance(pid, int) and pid > 0 and hasattr(os, "killpg"):
        try:
            os.killpg(pid, sig)
        except OSError:
            pass


def _terminate(proc):
    """Terminate the child and its whole process group, escalating to SIGKILL after a grace period."""
    pid = getattr(proc, "pid", None)
    _kill_group(pid, signal.SIGTERM)
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        return proc.wait(timeout=TERMINATE_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        _kill_group(pid, signal.SIGKILL)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            return proc.wait(timeout=TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            return None


def _read_serial_chunk(serial_log, run_dir, offset, limit):
    """Read a bounded serial-log chunk, refusing symlinks or paths outside the run directory."""
    if limit <= 0:
        return b""
    path = Path(serial_log)
    try:
        info = path.lstat()
    except OSError:
        return b""
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return b""
    try:
        resolved = path.resolve(strict=True)
        root = Path(run_dir).resolve()
    except OSError:
        return b""
    if resolved.parent != root:
        return b""
    try:
        with resolved.open("rb") as stream:
            stream.seek(offset)
            return stream.read(min(limit, MAX_SERIAL_BYTES))
    except OSError:
        return b""


def execute_system_vm(plan, timeout, *, trust_input=False, keep_run_dir=False) -> dict:
    """Launch one admitted QEMU-system plan exactly once and observe it.

    The returned observation dict records what actually happened: whether the
    guest exited by itself, whether the expected serial marker was observed,
    and how the VM was terminated. A host-terminated VM is never reported as a
    clean guest exit.
    """
    if trust_input is not True:
        raise ValueError("full-system VM execution requires --trust-input")
    _require_positive_timeout(timeout)
    if not isinstance(plan, dict) or not plan.get("admitted") or not plan.get("command"):
        raise ValueError((plan or {}).get("reason") if isinstance(plan, dict) else None
                         or "system VM plan unavailable")
    if plan.get("backend") not in QEMU_BACKENDS:
        raise ValueError(f"execute_system_vm handles {', '.join(QEMU_BACKENDS)} only")
    if plan.get("acceleration") == "kvm":
        probe = kvm_readiness()
        if probe.get("status") != "ready":
            raise ValueError("KVM unavailable at run boundary: " + str(probe.get("reason"))
                             + "; no fallback to software emulation")
    elif plan.get("backend") == "kvm-vm":
        raise ValueError("kvm-vm plan must record acceleration 'kvm'")

    run_dir = Path(tempfile.mkdtemp(prefix="chimera-w5-"))
    serial_log = run_dir / "serial.log"
    try:
        argv = render_qemu_command(plan, str(serial_log))
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise
    env = _sanitized_env()
    started = time.monotonic()
    deadline = started + float(timeout)
    marker = plan.get("expected_marker")
    marker_bytes = marker.encode("utf-8") if marker else None
    grace_deadline = None
    serial = bytearray()
    serial_offset = 0
    observed = {
        "backend": plan["backend"],
        "route_id": plan.get("route_id"),
        "command": argv,
        "runtime": plan.get("runtime"),
        "runtime_version": probe_runtime_version(plan["runtime_path"]),
        "acceleration": plan.get("acceleration"),
        "software_emulation": plan.get("software_emulation"),
        "host_os": plan.get("host_os"),
        "host_arch": plan.get("host_arch"),
        "guest_arch": plan.get("guest_arch"),
        "exit_status": None,
        "guest_exit_observed": False,
        "guest_initiated_exit": False,
        "marker_observed": False,
        "termination_reason": None,
        "serial_excerpt": "",
        "serial_bytes": 0,
        "stdout_excerpt": "",
        "stderr_excerpt": "",
        "duration_seconds": 0.0,
        "expected_exit_status": plan.get("expected_exit_status"),
        "observable_output_match": False,
        "serial_log_path": str(serial_log),
        "run_dir": str(run_dir),
    }
    proc = None
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, shell=False, env=env, cwd=str(run_dir),
                                **_popen_extra())
        out, err = bytearray(), bytearray()
        threads = [threading.Thread(target=_drain, args=(proc.stdout, out, MAX_STREAM_BYTES), daemon=True),
                   threading.Thread(target=_drain, args=(proc.stderr, err, MAX_STREAM_BYTES), daemon=True)]
        for thread in threads:
            thread.start()
        terminated_by_host = False
        while True:
            code = proc.poll()
            if serial_offset < MAX_SERIAL_BYTES:
                chunk = _read_serial_chunk(serial_log, run_dir, serial_offset,
                                           MAX_SERIAL_BYTES - serial_offset)
                if chunk:
                    serial.extend(chunk)
                    serial_offset += len(chunk)
            if marker_bytes and not observed["marker_observed"] and marker_bytes in bytes(serial):
                observed["marker_observed"] = True
                grace_deadline = time.monotonic() + float(plan.get("marker_grace_seconds") or 0.0)
            if code is not None:
                break
            now = time.monotonic()
            if grace_deadline is not None and now >= grace_deadline:
                terminated_by_host = True
                observed["termination_reason"] = "marker-observed-terminated-by-host"
                code = _terminate(proc)
                break
            if now >= deadline:
                terminated_by_host = True
                observed["termination_reason"] = "deadline-terminated-by-host"
                code = _terminate(proc)
                break
            time.sleep(POLL_INTERVAL)
        for thread in threads:
            thread.join(timeout=1.0)
        observed["exit_status"] = _child_status(code)
        observed["guest_exit_observed"] = not terminated_by_host
        if not terminated_by_host:
            observed["termination_reason"] = "guest-exit"
        if not terminated_by_host:
            if plan.get("debug_exit"):
                observed["guest_initiated_exit"] = observed["exit_status"] == plan.get("expected_exit_status")
            elif plan.get("expect_guest_shutdown"):
                observed["guest_initiated_exit"] = observed["exit_status"] == 0
        observed["stdout_excerpt"] = bytes(out).decode("utf-8", errors="replace")[:4096]
        observed["stderr_excerpt"] = bytes(err).decode("utf-8", errors="replace")[:4096]
    finally:
        if proc is not None:
            if proc.poll() is None:
                _terminate(proc)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        rest = _read_serial_chunk(serial_log, run_dir, serial_offset, MAX_SERIAL_BYTES - serial_offset)
        if rest:
            serial.extend(rest)
        observed["serial_excerpt"] = bytes(serial).decode("utf-8", errors="replace")[:4096]
        observed["serial_bytes"] = len(serial)
        observed["duration_seconds"] = round(time.monotonic() - started, 3)
        expected = plan.get("expected_exit_status")
        observed["observable_output_match"] = bool(
            observed["marker_observed"]
            and (expected is None or observed["exit_status"] == expected)
        )
        if not keep_run_dir:
            shutil.rmtree(run_dir, ignore_errors=True)
            observed["serial_log_path"] = None
            observed["run_dir"] = None
    return observed


def run_system_vm(plan, timeout, *, trust_input=False) -> int:
    """Execute one admitted VM plan once and return its exit status."""
    observed = execute_system_vm(plan, timeout, trust_input=trust_input)
    if observed["termination_reason"] == "deadline-terminated-by-host":
        print("chimera: system VM deadline reached; VM terminated by host; no retry or fallback",
              file=sys.stderr)
    return observed["exit_status"]


def run_hyperv_vm(plan, timeout, *, trust_input=False) -> int:
    """Start an existing Hyper-V VM that is currently Off. Never stops a VM."""
    if trust_input is not True:
        raise ValueError("Hyper-V execution requires --trust-input")
    _require_positive_timeout(timeout)
    if not isinstance(plan, dict) or not plan.get("admitted") or plan.get("backend") != "hyperv":
        raise ValueError((plan or {}).get("reason") if isinstance(plan, dict) else None
                         or "Hyper-V plan unavailable")
    name = plan.get("vm_name")
    if not isinstance(name, str) or not HYPERV_NAME_RE.fullmatch(name):
        raise ValueError("Hyper-V plan vm_name is invalid")
    exe = _powershell_executable()
    if exe is None:
        raise ValueError("powershell.exe not found on PATH; Hyper-V adapter unavailable")
    env = _sanitized_env({HYPERV_NAME_ENV: name})
    state = _bounded_run([exe, "-NoProfile", "-NonInteractive", "-Command", _HYPERV_STATE_SCRIPT],
                         timeout=min(float(timeout), HYPERV_TIMEOUT), env=env,
                         output_limit=HYPERV_OUTPUT_LIMIT)
    if state["timed_out"]:
        raise ValueError("Hyper-V state query timed out; nothing was started")
    if state["returncode"] != 0:
        raise ValueError("Hyper-V state query failed (permissions or missing Hyper-V module): "
                         + (state["stderr"].strip() or "unknown error"))
    payload = state["stdout"].strip()
    try:
        info = json.loads(payload)
    except ValueError as exc:
        raise ValueError(f"unparsable Hyper-V state response: {exc}") from exc
    if not isinstance(info, dict) or str(info.get("State", "")).lower() != "off":
        raise ValueError(f"VM {name!r} is not Off (state={info.get('State')!r}); "
                         "Chimera never starts or stops a VM that is not currently Off")
    if str(info.get("Name", name)) != name:
        raise ValueError("Hyper-V state response did not match the planned VM name")
    start_argv = [exe, "-NoProfile", "-NonInteractive", "-Command", _HYPERV_START_SCRIPT]
    started = _bounded_run(start_argv, timeout=min(float(timeout), HYPERV_TIMEOUT), env=env,
                           output_limit=HYPERV_OUTPUT_LIMIT)
    if started["timed_out"]:
        print("chimera: Start-VM timed out; VM state is unknown and is never force-stopped", file=sys.stderr)
        return 124
    if started["returncode"] != 0:
        raise ValueError("Start-VM failed: " + (started["stderr"].strip() or "unknown error"))
    print(started["stdout"].strip() or f"CHIMERA_HYPERV_STARTED {name}")
    return 0


def run_avf_vm(plan, timeout, *, trust_input=False, keep_run_dir=False) -> int:
    """Launch the SHA-256 verified AVF helper once and observe its serial log."""
    if trust_input is not True:
        raise ValueError("AVF execution requires --trust-input")
    _require_positive_timeout(timeout)
    if not isinstance(plan, dict) or not plan.get("admitted") or plan.get("backend") != "apple-avf":
        raise ValueError((plan or {}).get("reason") if isinstance(plan, dict) else None
                         or "apple-avf plan unavailable")
    # Re-verify the provisioned helper at the run boundary; never trust the plan alone.
    verified_helper_binary(plan["runtime_path"], digest=plan.get("helper_sha256"),
                           system=plan.get("host_os"))
    run_dir = Path(tempfile.mkdtemp(prefix="chimera-w5-avf-"))
    serial_log = run_dir / "serial.log"
    stop_file = run_dir / "stop"
    try:
        argv = render_avf_command(plan, str(serial_log), str(stop_file))
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise
    env = _sanitized_env()
    started = time.monotonic()
    deadline = started + float(timeout)
    marker = plan.get("expected_marker")
    marker_bytes = marker.encode("utf-8") if marker else None
    serial = bytearray()
    offset = 0
    grace_deadline = None
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, shell=False, env=env, cwd=str(run_dir),
                                **_popen_extra())
        out, err = bytearray(), bytearray()
        threads = [threading.Thread(target=_drain, args=(proc.stdout, out, MAX_STREAM_BYTES), daemon=True),
                   threading.Thread(target=_drain, args=(proc.stderr, err, MAX_STREAM_BYTES), daemon=True)]
        for thread in threads:
            thread.start()
        terminated_by_host = False
        while True:
            code = proc.poll()
            if offset < MAX_SERIAL_BYTES:
                chunk = _read_serial_chunk(serial_log, run_dir, offset, MAX_SERIAL_BYTES - offset)
                if chunk:
                    serial.extend(chunk)
                    offset += len(chunk)
            if marker_bytes and grace_deadline is None and marker_bytes in bytes(serial):
                grace_deadline = time.monotonic() + float(plan.get("marker_grace_seconds") or 0.0)
            if code is not None:
                break
            now = time.monotonic()
            if grace_deadline is not None and now >= grace_deadline:
                # Ask the helper to stop the VM gracefully; never claim a guest exit.
                try:
                    with stop_file.open("x", encoding="utf-8") as handle:
                        handle.write("stop\n")
                except OSError:
                    pass
                terminated_by_host = True
                try:
                    code = proc.wait(timeout=TERMINATE_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    code = _terminate(proc)
                break
            if now >= deadline:
                terminated_by_host = True
                code = _terminate(proc)
                break
            time.sleep(POLL_INTERVAL)
        for thread in threads:
            thread.join(timeout=1.0)
        if terminated_by_host:
            print("chimera: AVF VM was terminated by the host after marker/deadline; "
                  "this is not a clean guest exit", file=sys.stderr)
        return _child_status(code)
    finally:
        if not keep_run_dir:
            shutil.rmtree(run_dir, ignore_errors=True)


def dispatch_system_vm(plan, timeout, *, trust_input=False) -> int:
    """Single entry point for Integration: dispatch on ``plan['backend']``."""
    if not isinstance(plan, dict):
        raise ValueError("plan must be a dict")
    backend = plan.get("backend")
    if backend in ("muvm", "libkrun"):
        from .microvm_backend import run_microvm
        return run_microvm(plan, timeout, trust_input=trust_input)
    if backend in QEMU_BACKENDS:
        return run_system_vm(plan, timeout, trust_input=trust_input)
    if backend == "hyperv":
        return run_hyperv_vm(plan, timeout, trust_input=trust_input)
    if backend == "apple-avf":
        return run_avf_vm(plan, timeout, trust_input=trust_input)
    raise ValueError(f"unsupported system VM backend: {backend!r}")


# ------------------------------------------------------------- route registry
UNSUPPORTED_ROUTE_IDS: list[str] = [
    "windows-x86_64-to-linux-x86_64-kvm-vm",
    "darwin-aarch64-to-linux-aarch64-kvm-vm",
    "any-host-to-any-guest-qemu-system-vfio-passthrough",
    "any-host-to-macos-x86_64-qemu-system",
    "windows-x86_64-to-windows-x86_64-hyperv-create-vm",
    "linux-x86_64-to-windows-x86_64-hyperv",
    "any-host-to-any-guest-qemu-system-host-network",
]

_VM_LIMITATIONS = [
    "A VM isolates guest CPU and memory only; QEMU/Hyper-V device emulation is not a sandbox for untrusted guests.",
    "No host networking (-nic none), no host filesystem sharing, no VFIO or host device passthrough.",
    "Operator-supplied image/kernel only; Chimera never downloads or bundles OS images.",
    "Acceleration is selected before launch and never changed afterwards.",
]


def _descriptor(route_id, *, host_os, host_arch, guest_os, guest_arch, formats, backend, runtime,
                base_status, dependencies, graphics, limitations, module="chimera.system_vm",
                plan_func="plan_system_vm", run_func="run_system_vm"):
    return {
        "route_id": route_id,
        "track": TRACK,
        "host_os": host_os,
        "host_arch": list(host_arch),
        "guest_os": guest_os,
        "guest_arch": list(guest_arch),
        "formats": list(formats),
        "backend": backend,
        "runtime": runtime,
        "base_status": base_status,
        "sandbox": "none",
        "requires_trust": True,
        "dependencies": list(dependencies),
        "graphics": graphics,
        "limitations": list(limitations),
        "module": module,
        "plan_func": plan_func,
        "run_func": run_func,
    }


def _qemu_routes() -> list[dict]:
    routes = []
    same_isa = [
        ("Linux", "x86_64", "x86_64"),
        ("Linux", "aarch64", "aarch64"),
        ("Windows", "x86_64", "x86_64"),
        ("Darwin", "aarch64", "aarch64"),
        ("Darwin", "x86_64", "x86_64"),
    ]
    for host_os, host_arch, guest_arch in same_isa:
        routes.append(_descriptor(
            f"{host_os.lower()}-{host_arch}-to-linux-{guest_arch}-qemu-system",
            host_os=host_os, host_arch=[host_arch], guest_os="linux", guest_arch=[guest_arch],
            formats=["DISK"], backend="qemu-system", runtime=f"qemu-system-{guest_arch}",
            base_status="Implemented but unverified",
            dependencies=[f"qemu-system-{guest_arch}", "operator-supplied disk image or kernel"],
            graphics="none (serial console only)",
            limitations=_VM_LIMITATIONS + [
                "Hardware acceleration (kvm/whpx/hvf) is used only when the host ISA matches and the "
                "readiness probe succeeds; otherwise TCG software emulation is planned explicitly.",
                "No live execution receipt exists for this route on any host yet.",
            ],
        ))
    for guest_arch in sorted(QEMU_SYSTEM_TARGETS):
        routes.append(_descriptor(
            f"cross-host-to-linux-{guest_arch}-qemu-system-tcg",
            host_os="*", host_arch=["x86_64", "aarch64"], guest_os="linux", guest_arch=[guest_arch],
            formats=["DISK"], backend="qemu-system", runtime=f"qemu-system-{guest_arch}",
            base_status="Experimental",
            dependencies=[f"qemu-system-{guest_arch}", "operator-supplied disk image or kernel"],
            graphics="none (serial console only)",
            limitations=_VM_LIMITATIONS + [
                "Cross-ISA full-system emulation always runs under TCG (software_emulation: true); "
                "speed and guest compatibility are unverified.",
                "Machine model and disk attachment are ISA defaults and were not executed on this host.",
            ],
        ))
    for host_arch in ("x86_64", "aarch64"):
        routes.append(_descriptor(
            f"linux-{host_arch}-to-linux-{host_arch}-kvm-vm",
            host_os="Linux", host_arch=[host_arch], guest_os="linux", guest_arch=[host_arch],
            formats=["DISK"], backend="kvm-vm", runtime=f"qemu-system-{host_arch} -accel kvm",
            base_status="Implemented but unverified",
            dependencies=[f"qemu-system-{host_arch}", "readable+writable /dev/kvm",
                          "operator-supplied disk image or kernel"],
            graphics="none (serial console only)",
            limitations=_VM_LIMITATIONS + [
                "Refuses to start when /dev/kvm is not ready; it never falls back to TCG.",
            ],
        ))
    return routes


def _hyperv_routes() -> list[dict]:
    return [_descriptor(
        "windows-x86_64-to-windows-x86_64-hyperv",
        host_os="Windows", host_arch=["x86_64"], guest_os="windows", guest_arch=["x86_64"],
        formats=["DISK"], backend="hyperv", runtime="powershell.exe Start-VM",
        base_status="Experimental",
        dependencies=["Hyper-V role and Hyper-V PowerShell module", "powershell.exe",
                      "Hyper-V Administrators or Administrators membership",
                      "an existing VM that is currently Off"],
        graphics="none (no guest console access through this adapter)",
        limitations=[
            "Starts an existing Off VM by exact name only; never creates VMs, never modifies VHDs, "
            "never attaches host disks, DVDs or network switches.",
            "Never stops a VM: Stop-VM and Stop-VM -Force are not used at all.",
            "A VM that is already Running is refused instead of being hijacked.",
            "No guest output is observable, so this route can never produce execution evidence.",
        ],
    )]


def _avf_routes() -> list[dict]:
    routes = []
    for host_arch in ("aarch64", "x86_64"):
        routes.append(_descriptor(
            f"darwin-{host_arch}-to-linux-{host_arch}-apple-avf",
            host_os="Darwin", host_arch=[host_arch], guest_os="linux", guest_arch=[host_arch],
            formats=["DISK"], backend="apple-avf", runtime="avf-helper (Virtualization.framework)",
            base_status="Experimental",
            dependencies=["macOS with Virtualization.framework",
                          "helper built from lab/w5/avf_helper.swift and ad-hoc signed with the "
                          "com.apple.security.virtualization entitlement",
                          "CHIMERA_AVF_HELPER and CHIMERA_AVF_HELPER_SHA256",
                          "operator-supplied kernel+initrd or disk image"],
            graphics="none (serial console redirected to a log file)",
            limitations=[
                "Requires an explicitly provisioned, SHA-256 verified helper binary; Chimera never "
                "compiles, downloads or signs it.",
                "VZLinuxBootLoader needs macOS 12+ and VZEFIBootLoader needs macOS 13+.",
                "No network device and no host directory sharing are attached by default.",
                "Never executed on a Mac in this branch: no live-execution evidence exists.",
            ],
        ))
    routes.append(_descriptor(
        "darwin-aarch64-to-macos-aarch64-apple-avf",
        host_os="Darwin", host_arch=["aarch64"], guest_os="macos", guest_arch=["aarch64"],
        formats=["DISK"], backend="apple-avf", runtime="avf-helper (Virtualization.framework)",
        base_status="Experimental",
        dependencies=["macOS on Apple silicon", "signed helper with com.apple.security.virtualization",
                      "operator-supplied macOS disk image"],
        graphics="none (serial console redirected to a log file)",
        limitations=[
            "Apple's EULA permits at most two macOS virtual machines on Apple hardware for development "
            "and testing; Chimera never bypasses licensing or activation.",
            "Requires an explicitly provisioned helper binary whose SHA-256 must match "
            "CHIMERA_AVF_HELPER_SHA256; Chimera never compiles, downloads or signs it.",
            "Requires a macOS disk image the operator already owns; Chimera never bundles one.",
            "Never executed in this branch: no live-execution evidence exists.",
        ],
    ))
    return routes


def _microvm_routes() -> list[dict]:
    routes = []
    for host_arch in ("x86_64", "aarch64"):
        routes.append(_descriptor(
            f"linux-{host_arch}-to-linux-{host_arch}-muvm",
            host_os="Linux", host_arch=[host_arch], guest_os="linux", guest_arch=[host_arch],
            formats=["ELF"], backend="muvm", runtime="muvm",
            base_status="Experimental",
            dependencies=["muvm and muvm-guest", "libkrun.so.* and libkrunfw.so.*",
                          "CHIMERA_MUVM_SHARED_ROOT=1", "readable+writable /dev/kvm"],
            graphics="none",
            limitations=[
                "muvm shares the host filesystem by design (host_filesystem_shared: true); "
                "it is a trusted-workload route, not a sandbox.",
                "Network isolation is not verified (network_isolation_verified: false).",
                "Only matching-ISA static ELF ET_EXEC guests without DT_NEEDED are admitted.",
                "Existing muvm sessions are refused instead of being attached to.",
            ],
            module="chimera.microvm_backend", plan_func="make_microvm_plan", run_func="run_microvm",
        ))
        routes.append(_descriptor(
            f"linux-{host_arch}-to-linux-{host_arch}-libkrun",
            host_os="Linux", host_arch=[host_arch], guest_os="linux", guest_arch=[host_arch],
            formats=["ELF"], backend="libkrun", runtime="libkrun",
            base_status="Experimental",
            dependencies=["libkrun.so.1.19 and libkrunfw.so.* with SHA-256 pins",
                          "a dedicated bounded rootfs", "readable+writable /dev/kvm"],
            graphics="none",
            limitations=[
                "Requires a dedicated owner-controlled rootfs with empty dev/proc/sys/run/tmp, no "
                "symlinks, hardlinks, mounts or set-ID entries; mounted read-only via virtiofs.",
                "Implicit vsock is disabled and no network device is requested.",
                "Only matching-ISA static ELF ET_EXEC guests without DT_NEEDED are admitted.",
            ],
            module="chimera.microvm_backend", plan_func="make_microvm_plan", run_func="run_microvm",
        ))
    return routes


def _unsupported_routes() -> list[dict]:
    rows = [
        (UNSUPPORTED_ROUTE_IDS[0], "Windows", ["x86_64"], "linux", ["x86_64"], "kvm-vm",
         "qemu-system-x86_64 -accel kvm",
         "KVM is a Linux kernel interface; a Windows host uses WHPX (-accel whpx) or Hyper-V, never kvm-vm."),
        (UNSUPPORTED_ROUTE_IDS[1], "Darwin", ["aarch64"], "linux", ["aarch64"], "kvm-vm",
         "qemu-system-aarch64 -accel kvm",
         "KVM is a Linux kernel interface; macOS uses HVF or the Apple Virtualization Framework, never kvm-vm."),
        (UNSUPPORTED_ROUTE_IDS[2], "*", ["*"], "linux", ["x86_64", "aarch64"], "qemu-system",
         "qemu-system-<arch> -device vfio-pci",
         "VFIO and any host device passthrough are never admitted: a guest must never reach host hardware."),
        (UNSUPPORTED_ROUTE_IDS[3], "*", ["*"], "macos", ["x86_64", "aarch64"], "qemu-system",
         "qemu-system-x86_64",
         "macOS guests require Apple hardware and Apple's EULA; QEMU has no supported macOS guest and "
         "Chimera never bypasses licensing or activation."),
        (UNSUPPORTED_ROUTE_IDS[4], "Windows", ["x86_64"], "windows", ["x86_64"], "hyperv",
         "powershell.exe New-VM",
         "The Hyper-V adapter never creates virtual machines, never modifies VHDs and never attaches "
         "host disks or switches; it can only start an existing Off VM."),
        (UNSUPPORTED_ROUTE_IDS[5], "Linux", ["x86_64"], "windows", ["x86_64"], "hyperv",
         "powershell.exe Start-VM",
         "Hyper-V is a Windows-host hypervisor; Linux hosts use QEMU-system/KVM instead."),
        (UNSUPPORTED_ROUTE_IDS[6], "*", ["*"], "linux", ["x86_64", "aarch64"], "qemu-system",
         "qemu-system-<arch> -nic user",
         "Host networking is never attached (-nic none); a guest that needs a network must be run by an "
         "operator-managed VM outside Chimera."),
    ]
    return [_descriptor(rid, host_os=hos, host_arch=harch, guest_os=gos, guest_arch=garch,
                        formats=["DISK"], backend=backend, runtime=runtime,
                        base_status="Unsupported", dependencies=[], graphics="none",
                        limitations=[reason], plan_func=None, run_func=None)
            for rid, hos, harch, gos, garch, backend, runtime, reason in rows]


def get_mesh_routes() -> list[dict]:
    """Static Track 5 route descriptors (JSON-serializable, no callables)."""
    return (_qemu_routes() + _hyperv_routes() + _avf_routes()
            + _microvm_routes() + _unsupported_routes())


# ------------------------------------------------------------------------ CLI
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="chimera.system_vm", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("capabilities", help="read-only acceleration/runtime readiness; launches nothing")
    plan = sub.add_parser("plan", help="dry-run plan; never launches a guest")
    plan.add_argument("image", nargs="?")
    plan.add_argument("--backend", default="qemu-system", choices=ALL_BACKENDS)
    plan.add_argument("--guest-arch")
    plan.add_argument("--kernel")
    plan.add_argument("--initrd")
    plan.add_argument("--append")
    plan.add_argument("--accel", default="auto")
    plan.add_argument("--machine")
    plan.add_argument("--memory-mib", type=int, default=DEFAULT_MEMORY_MIB)
    plan.add_argument("--cpus", type=int, default=DEFAULT_CPUS)
    plan.add_argument("--debug-exit", action="store_true")
    plan.add_argument("--expected-marker")
    plan.add_argument("--vm-name")
    options = parser.parse_args(argv)
    if options.action == "capabilities":
        report = {
            "host_os": platform.system(),
            "host_arch": normalize_isa(platform.machine()),
            "kvm": kvm_readiness(),
            "whpx": whpx_readiness(),
            "hvf": hvf_readiness(),
            "hyperv": hyperv_capabilities(probe=False),
            "qemu_system": {arch: [shutil.which(n) for n in names]
                            for arch, names in QEMU_SYSTEM_TARGETS.items()},
            "executes_guest": False,
        }
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    result = plan_system_vm(options.image, backend=options.backend, kernel=options.kernel,
                            initrd=options.initrd, append=options.append, accel=options.accel,
                            machine=options.machine, memory_mib=options.memory_mib, cpus=options.cpus,
                            guest_arch=options.guest_arch, debug_exit=options.debug_exit,
                            expected_marker=options.expected_marker, vm_name=options.vm_name)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("admitted") else 1


if __name__ == "__main__":
    raise SystemExit(main())
