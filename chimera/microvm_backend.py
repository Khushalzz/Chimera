"""Bounded Linux microVM planning for provisioned local runtimes.

No installation, privilege escalation, VM creation in explain, foreign ISA, or
automatic retry. A valid KVM API query is readiness evidence, not a VM boot.
libkrun uses a read-only dedicated directory, the v1.19 C ABI, no vsock/net/GPU.
muvm shares the host filesystem by design; it is explicitly a trusted workload.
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
import stat
import struct
import subprocess
import sys

MAX_TREE_ENTRIES = 4096
MAX_RUNTIME_BYTES = 256 * 1024 * 1024
KVM_GET_API_VERSION = 0xAE00
SUPPORTED = ("x86_64", "aarch64")
MACHINE = {"x86_64": 62, "aarch64": 183}
CONFIG_KEYS = ("CHIMERA_MICROVM", "CHIMERA_LIBKRUN_LIBRARY", "CHIMERA_LIBKRUN_SHA256",
               "CHIMERA_LIBKRUN_FIRMWARE", "CHIMERA_LIBKRUN_FW_SHA256", "CHIMERA_LIBKRUN_ROOTFS",
               "CHIMERA_MUVM_SHARED_ROOT")


def host_arch():
    raw = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(raw, raw)


def kvm_readiness():
    """Open the known character device and query only its API, never create VM."""
    report = {"path": "/dev/kvm", "status": "unavailable", "api_version": None}
    if platform.system() != "Linux":
        report["reason"] = "requires Linux KVM"
        return report
    fd = None
    try:
        import fcntl
        path = Path("/dev/kvm")
        info = path.lstat()
        if not stat.S_ISCHR(info.st_mode) or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (10, 232):
            raise ValueError("expected Linux /dev/kvm character device")
        fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        api = fcntl.ioctl(fd, KVM_GET_API_VERSION, 0)
        report.update(api_version=api)
        if api != 12:
            raise ValueError(f"unexpected KVM API version {api}")
        report.update(status="ready", reason="device opened and KVM_GET_API_VERSION returned 12; VM boot unverified")
    except (OSError, ValueError) as exc:
        report["reason"] = str(exc)
    finally:
        if fd is not None:
            os.close(fd)
    return report


def _sha256(path):
    if path.stat().st_size > MAX_RUNTIME_BYTES:
        raise ValueError("runtime file exceeds checksum limit")
    digest = hashlib.sha256()
    with path.open("rb") as f:
        extent = 0
        while chunk := f.read(1024 * 1024):
            extent += len(chunk)
            if extent > MAX_RUNTIME_BYTES:
                raise ValueError("runtime file exceeds checksum limit")
            digest.update(chunk)
    return digest.hexdigest()


def trusted_runtime_file(path, *, arch, digest=None, library=False):
    """A system-owned runtime or exact user-provisioned checksum, never PATH alone."""
    raw = Path(path)
    if not raw.is_absolute():
        raise ValueError("runtime path must be absolute")
    resolved = raw.resolve(strict=True)
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("runtime must be a regular file")
    if digest:
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest) or _sha256(resolved) != digest.lower():
            raise ValueError("runtime checksum does not match provisioned SHA256")
    # POSIX mode bits are not meaningful on Windows (every file reports group/other write).
    if os.name == "posix" and info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("runtime must be a regular non-set-ID file, not group/world writable")
    if not library and not os.access(resolved, os.X_OK):
        raise ValueError("runtime is not executable")
    if not digest:
        for component in (resolved, *resolved.parents):
            st = component.stat()
            if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ValueError("runtime is not root-owned with protected path; provision a verified SHA256")
    with resolved.open("rb") as f:
        h = f.read(64)
    if len(h) != 64 or h[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("runtime must be little-endian ELF64")
    typ, machine = struct.unpack_from("<HH", h, 16)
    if machine != MACHINE.get(arch) or (typ != 3 if library else typ not in (2, 3)):
        raise ValueError("runtime ELF architecture or type mismatch")
    return resolved


def _guest_artifact(path, arch):
    from .runner import elf_metadata
    src = Path(path).resolve(strict=True)
    info = src.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ValueError("guest must be a regular non-set-ID executable")
    if not os.access(src, os.X_OK):
        raise ValueError("guest lacks executable permission")
    meta = elf_metadata(src)
    if meta["guest_arch"] != arch or meta["interpreter"] is not None or meta["elf_type"] != "ET_EXEC":
        raise ValueError("microVM route currently requires matching-ISA static ELF ET_EXEC")
    from .artifact_inspection import inspect_artifact
    if inspect_artifact(src).dependencies != ():
        raise ValueError("microVM guest must have no dynamic dependency imports")
    return src

def _rootfs(path, src):
    """Only a dedicated owner-controlled bounded tree; not host / or arbitrary disk."""
    raw = Path(path)
    if not raw.is_absolute() or raw.is_symlink():
        raise ValueError("rootfs must be an absolute real directory")
    root = raw.resolve(strict=True)
    if root == Path("/") or root == Path.home() or Path.home().is_relative_to(root):
        raise ValueError("refuse host or home root as guest filesystem")
    if not src.is_relative_to(root) or src == root:
        raise ValueError("guest artifact must already reside in the dedicated rootfs")
    if not root.is_dir():
        raise ValueError("rootfs must be a directory")
    # Detect bind mounts too (st_dev alone misses same-device binds).
    with Path("/proc/self/mountinfo").open("rb") as f:
        mounts = f.read(2 * 1024 * 1024 + 1)
    if len(mounts) > 2 * 1024 * 1024:
        raise ValueError("mount inventory exceeds bounded inspection")
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) < 6:
            raise ValueError("invalid mount inventory")
        mount = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), fields[4])
        part = Path(os.fsdecode(mount))
        if part == root or part.is_relative_to(root):
            raise ValueError("rootfs contains a host mount or bind mount")
    owner = os.geteuid()
    pending = [root]
    root_dev = root.stat().st_dev
    count = 0
    while pending:
        p = pending.pop()
        count += 1
        if count > MAX_TREE_ENTRIES:
            raise ValueError("rootfs exceeds bounded inspection")
        s = p.lstat()
        if not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
            raise ValueError("rootfs contains symlink, device, socket or FIFO")
        # Overlayfs can report a distinct upperdir st_dev for regular files while
        # /proc/self/mountinfo above already rejects any nested mount or bind mount.
        bad_dev = stat.S_ISDIR(s.st_mode) and s.st_dev != root_dev
        bad_mode = bool(s.st_mode & (stat.S_ISUID | stat.S_IWOTH)) or (
            stat.S_ISREG(s.st_mode) and bool(s.st_mode & stat.S_ISGID)
        ) or (
            bool(s.st_mode & stat.S_IWGRP) and s.st_gid != os.getegid()
        )
        if s.st_uid != owner or bad_dev or bad_mode:
            raise ValueError("rootfs must be user-owned, one filesystem, no set-ID/group/world-writable entries")
        if stat.S_ISDIR(s.st_mode):
            with os.scandir(p) as entries:
                for ent in entries:
                    pending.append(Path(ent.path))
                    if len(pending) + count > MAX_TREE_ENTRIES:
                        raise ValueError("rootfs exceeds bounded inspection")
        elif not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise ValueError("rootfs contains symlink, device, socket, FIFO or hardlinked file")
    for required in ("dev", "proc", "sys", "run", "tmp"):
        if not (root / required).is_dir():
            raise ValueError(f"rootfs missing required empty mount directory: {required}")
        if any((root / required).iterdir()):
            raise ValueError(f"rootfs required mount directory is not empty: {required}")
    return root


def _muvm_idle():
    # muvm may connect to a running VM; never attach to an existing session.
    with os.scandir("/proc") as entries:
        for i, ent in enumerate(entries):
            if i >= 16384:
                raise ValueError("cannot bound existing muvm process inventory")
            if not ent.name.isdecimal():
                continue
            try:
                p = Path(ent.path)
                if p.stat().st_uid == os.geteuid() and (p / "comm").read_text()[:64].strip() in ("muvm", "muvm-guest"):
                    raise ValueError("existing muvm session detected; refusing to attach")
            except (FileNotFoundError, ProcessLookupError, PermissionError, UnicodeError):
                continue


def _system_muvm(arch):
    muvm = shutil.which("muvm")
    helper = shutil.which("muvm-guest")
    if helper is None:
        helper = next((str(p) for p in (Path("/usr/libexec/muvm-guest"), Path("/usr/local/libexec/muvm-guest")) if p.is_file()), None)
    if not muvm or not helper:
        raise ValueError("need installed muvm and muvm-guest; no installation performed")
    tool, guest = trusted_runtime_file(muvm, arch=arch), trusted_runtime_file(helper, arch=arch)
    triple = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu"}[arch]
    paths = (Path("/usr/lib") / triple, Path("/lib") / triple, Path("/usr/lib64"), Path("/usr/lib"), Path("/usr/local/lib"))
    installed = []
    for pattern in ("libkrun.so.*", "libkrunfw.so.*"):
        found = None
        for directory in paths:
            for candidate in sorted(directory.glob(pattern))[:64]:
                try:
                    found = trusted_runtime_file(candidate, arch=arch, library=True)
                    break
                except (OSError, ValueError):
                    continue
            if found:
                break
        if found is None:
            raise ValueError(f"muvm runtime dependency not found: {pattern}")
        installed.append(str(found))
    _muvm_idle()
    return tool, guest, installed


def make_microvm_plan(path, backend, *, guest_args=(), config=None):
    config = os.environ if config is None else config
    plan = {"backend": backend, "input": str(path), "admitted": False, "command": None,
            "executes_guest": False, "runtime_verified": False, "reason": None}
    try:
        if backend not in ("muvm", "libkrun"):
            raise ValueError("microVM profile must be muvm or libkrun")
        arch = host_arch()
        if platform.system() != "Linux" or arch not in SUPPORTED:
            raise ValueError("requires Linux x86_64/aarch64 hardware virtualization; no macOS guest route")
        if os.geteuid() == 0:
            raise ValueError("microVM adapter refuses root execution")
        src = _guest_artifact(path, arch)
        plan["input"] = str(src)
        kvm = kvm_readiness()
        plan["kvm"] = kvm
        if kvm["status"] != "ready":
            raise ValueError("KVM unavailable: " + kvm["reason"])
        if backend == "muvm":
            if config.get("CHIMERA_MUVM_SHARED_ROOT") != "1":
                raise ValueError("muvm exposes host filesystem; require CHIMERA_MUVM_SHARED_ROOT=1")
            tool, helper, libraries = _system_muvm(arch)
            command = [str(tool), "--interactive", "--mem=512", "--vram=128", str(src), *guest_args]
            plan.update(runtime=str(tool), guest_helper=str(helper), library_artifacts=libraries, host_filesystem_shared=True,
                        network_isolation_verified=False)
            reason = "matching static ELF and KVM readiness; trusted muvm/guest helper present; host filesystem shared, no sandbox or runtime success claim"
        else:
            vals = [config.get(k) for k in CONFIG_KEYS[1:6]]
            if not all(vals):
                raise ValueError("configure libkrun v1.19 library, firmware, both SHA256 digests and a dedicated rootfs")
            library, digest, firmware, fw_digest, rootpath = vals
            lib = trusted_runtime_file(library, arch=arch, digest=digest, library=True)
            fw = trusted_runtime_file(firmware, arch=arch, digest=fw_digest, library=True)
            if not re.fullmatch(r"libkrun\.so\.1\.19(?:\.\d+)?", lib.name) or not fw.name.startswith("libkrunfw.so."):
                raise ValueError("requires explicitly provisioned libkrun v1.19 and libkrunfw shared libraries")
            root = _rootfs(rootpath, src)
            # Child owns the VMM process; the parent remains in control of timeout.
            command = [sys.executable, "-B", "-m", "chimera.microvm_backend", "boot-libkrun", str(src),
                       "--trust-input", "--rootfs", str(root), "--library", str(lib),
                       "--library-sha256", digest, "--firmware", str(fw), "--firmware-sha256", fw_digest,
                       "--", *guest_args]
            plan.update(library=str(lib), firmware=str(fw), rootfs=str(root),
                        guest_path="/" + src.relative_to(root).as_posix(), host_filesystem_shared=False,
                        rootfs_read_only=True, network_devices_requested=False, vsock_disabled_requested=True)
            reason = "matching static ELF, KVM ready, bounded dedicated rootfs and pinned local v1.19 libraries; actual boot/guest isolation unverified"
        plan.update(admitted=True, command=command, reason=reason)
    except (OSError, ValueError, RuntimeError) as exc:
        plan["reason"] = str(exc)
    return plan


def _host_env():
    # Avoid forwarding ambient secrets, loader injections or GUI/graphics sockets.
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin"}
    for key in ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "XDG_RUNTIME_DIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def run_microvm(plan, timeout, *, trust_input=False):
    if trust_input is not True:
        raise ValueError("microVM execution requires --trust-input")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    if not plan.get("admitted") or not plan.get("command"):
        raise ValueError(plan.get("reason") or "microVM plan unavailable")
    # Recheck device at run boundary; no fallback if readiness changed.
    kvm = kvm_readiness()
    if kvm["status"] != "ready":
        raise ValueError("KVM unavailable: " + kvm["reason"])
    if plan["backend"] == "muvm":
        _system_muvm(host_arch())
    try:
        result = subprocess.run(plan["command"], check=False, shell=False, timeout=timeout,
                                cwd=Path(__file__).resolve().parent.parent, env=_host_env())
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except subprocess.TimeoutExpired:
        print("chimera: microVM timed out; runtime state may remain; no retry or fallback", file=sys.stderr)
        return 124


def _boot_libkrun(plan, guest_args, trust_input):
    """Only called in the dedicated worker after full repeated preflight."""
    if trust_input is not True or not plan["admitted"]:
        raise ValueError(plan.get("reason") or "libkrun worker requires explicit trust")
    import ctypes as c
    # The pinned, compatible firmware and libkrun are loaded only in this child.
    fw = c.CDLL(plan["firmware"], mode=c.RTLD_GLOBAL)
    lib = c.CDLL(plan["library"], mode=c.RTLD_LOCAL)
    u32, u8, i32, u64, cp = c.c_uint32, c.c_uint8, c.c_int32, c.c_uint64, c.c_char_p
    arrayp = c.POINTER(cp)
    signatures = {
        "krun_create_ctx": (),
        "krun_free_ctx": (u32,),
        "krun_set_vm_config": (u32, u8, u32),
        "krun_add_virtiofs3": (u32, cp, cp, u64, c.c_bool),
        "krun_disable_implicit_vsock": (u32,),
        "krun_set_workdir": (u32, cp),
        "krun_set_exec": (u32, cp, arrayp, arrayp),
        "krun_start_enter": (u32,),
    }
    calls = {}
    for name, types in signatures.items():
        fn = getattr(lib, name)  # fail closed if any required v1.19 symbol is missing
        fn.argtypes, fn.restype = list(types), i32
        calls[name] = fn
    ctx = calls["krun_create_ctx"]()
    if ctx < 0:
        raise RuntimeError(f"krun_create_ctx failed: {ctx}")
    def checked(name, *args):
        result = calls[name](ctx, *args)
        if result != 0:
            raise RuntimeError(f"{name} failed: {result}")
    started = False
    try:
        checked("krun_set_vm_config", 1, 512)
        # No net devices, no implicit vsock/TSI, no additional disks or mounts.
        checked("krun_disable_implicit_vsock")
        checked("krun_add_virtiofs3", b"/dev/root", os.fsencode(plan["rootfs"]), 64 * 1024 * 1024, True)
        checked("krun_set_workdir", b"/")
        args = (cp * (len(guest_args) + 1))(*(os.fsencode(a) for a in guest_args), None)
        env = (cp * 3)(b"PATH=/bin:/usr/bin", b"LANG=C", None)
        checked("krun_set_exec", os.fsencode(plan["guest_path"]), args, env)
        started = True
        # v1.19 consumes ctx; success exits the worker with guest status.
        result = calls["krun_start_enter"](ctx)
        raise RuntimeError(f"krun_start_enter returned before guest execution: {result}")
    finally:
        if not started:
            calls["krun_free_ctx"](ctx)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    guest_args = ()
    if "--" in args:
        i = args.index("--")
        args, guest_args = args[:i], tuple(args[i+1:])
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("capabilities")
    boot = sub.add_parser("boot-libkrun")
    boot.add_argument("input", type=Path)
    boot.add_argument("--trust-input", action="store_true")
    for key in ("rootfs", "library", "firmware", "library-sha256", "firmware-sha256"):
        boot.add_argument("--" + key, required=True)
    options = p.parse_args(args)
    try:
        if options.action == "capabilities":
            print(json.dumps({"host": platform.system(), "arch": host_arch(), "kvm": kvm_readiness(),
                              "muvm": shutil.which("muvm"), "muvm_guest": shutil.which("muvm-guest"),
                              "libkrun_configured": bool(os.environ.get("CHIMERA_LIBKRUN_LIBRARY")),
                              "executes_guest": False}, indent=2))
            return 0
        if not options.trust_input:
            raise ValueError("libkrun worker requires --trust-input")
        config = dict(CHIMERA_LIBKRUN_ROOTFS=options.rootfs, CHIMERA_LIBKRUN_LIBRARY=options.library,
                      CHIMERA_LIBKRUN_SHA256=options.library_sha256,
                      CHIMERA_LIBKRUN_FIRMWARE=options.firmware, CHIMERA_LIBKRUN_FW_SHA256=options.firmware_sha256)
        plan = make_microvm_plan(options.input, "libkrun", guest_args=guest_args, config=config)
        _boot_libkrun(plan, guest_args, True)
        return 1
    except (OSError, ValueError, RuntimeError, AttributeError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
