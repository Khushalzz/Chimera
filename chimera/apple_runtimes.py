"""Apple runtime mesh helpers: Rosetta 2, macOS GUI/CLI metadata, and macOS -> Linux VMs.

Philosophy: orchestrate existing runtimes only. Never install Rosetta, start VMs
during explain, run codesign during inspect, or fabricate execution evidence.
All status labels in static route descriptors are honest pre-verification states.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import struct
import subprocess
import time

from .artifact_inspection import inspect_artifact
from .macho_backend import (
    inspect_macho,
    inspect_macho_bundle,
    make_macho_plan,
    make_router_macho_plan,
    rosetta_installed_hint,
    run_router_macho,
    _host_mac_version,
    _is_apple_silicon_hardware,
)
from .metadata import FAT, THIN, MetadataError, classify_binary
from .sandbox import sanitized_env

GUI_FRAMEWORK_NAMES = frozenset({"AppKit", "Cocoa", "SwiftUI", "UIKit"})
CARBON_FRAMEWORK_NAMES = frozenset({"Carbon", "HIToolbox"})
_LIMA_SHELL_TIMEOUT = 10.0
_MAX_STAGE_BYTES = 512 * 1024 * 1024
_CS_RUNTIME = 0x10000
_CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
_CSMAGIC_CODEDIRECTORY = 0xFADE0C02
_DYLIB_CMDS = {0x0C, 0x80000018, 0x8000001F, 0x20, 0x80000023, 0x23, 0x8000001F}


def _framework_names(dependencies) -> set[str]:
    names = set()
    for dep in dependencies or ():
        for part in str(dep).replace("\\", "/").split("/"):
            if part.endswith(".framework") and len(part) > len(".framework"):
                names.add(part[:-len(".framework")])
    return names


def gui_framework_dependencies(dependencies) -> list[str]:
    hits = []
    for dep in dependencies or ():
        dep_s = str(dep)
        frameworks = {f for f in GUI_FRAMEWORK_NAMES | CARBON_FRAMEWORK_NAMES
                      if f"/{f}.framework/" in f"/{dep_s}" or dep_s.endswith(f"/{f}")}
        if frameworks:
            hits.append(dep_s)
    return hits


def classify_ui_kind(dependencies, *, is_bundle: bool = False,
                     ls_ui_element: bool = False) -> str:
    """Classify CLI vs GUI from direct framework loads and bundle metadata.

    Conservative: .app bundles default to gui (LSUIElement agents still recorded);
    strong AppKit/Cocoa/SwiftUI/UIKit or Carbon/HIToolbox imports classify as gui.
    """
    fw = _framework_names(dependencies)
    if fw & GUI_FRAMEWORK_NAMES:
        return "gui"
    if fw & CARBON_FRAMEWORK_NAMES:
        return "gui"
    if is_bundle:
        return "gui"
    return "cli"


def classify_dylibs(dependencies) -> dict:
    system, non_system = [], []
    for dep in dependencies or ():
        s = str(dep)
        if s.startswith(("/usr/lib/", "/System/Library/")):
            system.append(s)
        else:
            non_system.append(s)
    return {"system": system, "non-system": non_system}


def _cstring_bounded(buf: bytes, off: int) -> str:
    if not 0 <= off < len(buf):
        raise ValueError("invalid Mach-O string offset")
    end = buf.find(b"\0", off)
    if end < 0 or end - off > 4096:
        raise ValueError("unterminated Mach-O string")
    return buf[off:end].decode("utf-8", "backslashreplace")


def _load_command_details(path: Path) -> list[dict]:
    """Bounded per-slice load command parse for dylinker, LC_MAIN and LC_CODE_SIGNATURE."""
    out = []
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        magic = f.read(4)
        if magic in THIN:
            spans = [(0, size)]
        elif magic in FAT:
            p, bits = FAT[magic]
            count = struct.unpack(p + "I", f.read(4))[0]
            if not 1 <= count <= 32:
                raise ValueError("invalid universal slice count")
            fmt = struct.Struct(p + ("IIQQII" if bits == 64 else "IIIII"))
            table = f.read(count * fmt.size)
            spans = []
            for i in range(count):
                cpu, _, off, extent, *_ = fmt.unpack_from(table, i * fmt.size)
                if off < 8 + len(table) or extent < 28 or off + extent > size:
                    raise ValueError("invalid universal slice bounds")
                spans.append((off, extent))
        else:
            raise ValueError("not a Mach-O file")

        for off, extent in spans:
            f.seek(off)
            magic = f.read(4)
            p, bits = THIN[magic]
            hdr_n = 32 if bits == 64 else 28
            rest = f.read(hdr_n - 4)
            _, _, _, ncmd, cmdbytes, _ = struct.unpack_from(p + "6I", rest, 0)
            if ncmd > 16384 or cmdbytes > 4 * 1024 * 1024 or cmdbytes > extent - hdr_n:
                raise ValueError("invalid Mach-O load command bounds")
            table = f.read(cmdbytes)
            pos = 0
            deps, interp = [], None
            cs_range, has_main = None, False
            for _ in range(min(ncmd, 16384)):
                if pos + 8 > len(table):
                    break
                cmd, length = struct.unpack_from(p + "2I", table, pos)
                if length < 8 or length % 4 or length > len(table) - pos:
                    raise ValueError("invalid load command length")
                block = table[pos:pos + length]
                if cmd in _DYLIB_CMDS and length >= 24:
                    name_off = struct.unpack_from(p + "I", block, 8)[0]
                    deps.append(_cstring_bounded(block, name_off))
                elif cmd == 0x0E and length >= 12:
                    interp = _cstring_bounded(block, struct.unpack_from(p + "I", block, 8)[0])
                elif cmd == 0x1D and length >= 16:
                    dataoff, datasize = struct.unpack_from(p + "2I", block, 8)
                    cs_range = (dataoff, datasize)
                elif cmd == 0x80000028:  # LC_MAIN
                    has_main = True
                pos += length
            out.append({"dependencies": deps, "interpreter": interp,
                        "code_signature": cs_range is not None, "cs_range": cs_range,
                        "has_lc_main": has_main, "size": size})
    return out


def _hardened_runtime_hint(path: Path, cs_range, file_size: int):
    """Read CS_Runtime (0x10000) flag from a bounded CodeDirectory superblob. Hint only."""
    if not cs_range:
        return None
    dataoff, datasize = cs_range
    if datasize < 12 or datasize > 64 * 1024 * 1024 or dataoff > file_size or datasize > file_size - dataoff:
        return None
    try:
        with path.open("rb") as f:
            f.seek(dataoff)
            blob = f.read(datasize)
        magic, _, count = struct.unpack_from(">III", blob, 0)
        if magic != _CSMAGIC_EMBEDDED_SIGNATURE or count > 64 or 12 + count * 8 > len(blob):
            return None
        entries = [struct.unpack_from(">II", blob, 12 + i * 8) for i in range(count)]
        entries.sort(key=lambda e: 0 if e[0] == 0 else 1)
        for _, offset in entries:
            if offset + 16 <= len(blob):
                cmagic, _, _, flags = struct.unpack_from(">IIII", blob, offset)
                if cmagic == _CSMAGIC_CODEDIRECTORY:
                    return bool(flags & _CS_RUNTIME)
    except (OSError, ValueError, struct.error):
        return None
    return None


def describe_macho_runtime(path) -> dict:
    """Static Mach-O + dependency + code-sign-hint + UI description. Never runs codesign."""
    raw = Path(path)
    bundle_meta = None
    is_bundle = raw.suffix.lower() == ".app" and raw.is_dir()
    if is_bundle:
        bundle_meta = inspect_macho_bundle(raw)
        binary = Path(bundle_meta["executable_path"])
        slices = bundle_meta["slices"]
        ls_ui_element = bundle_meta["ls_ui_element"]
    else:
        binary = raw.resolve(strict=True)
        slices = inspect_macho(binary)
        ls_ui_element = False

    art = inspect_artifact(binary)
    extra = _load_command_details(binary)
    deps = tuple(art.dependencies or ())
    grouped = classify_dylibs(deps)
    if art.target_os not in (None, "macos"):
        ui_kind = "unknown"
    else:
        ui_kind = classify_ui_kind(deps, is_bundle=is_bundle, ls_ui_element=ls_ui_element)

    slice_reports = []
    hardened = None
    for s, e in zip(slices, extra):
        item = {
            "architecture": s["architecture"], "cpu_subtype": s["cpu_subtype"],
            "file_type": s["file_type"], "bits": s["bits"], "generic_cpu": s["generic_cpu"],
            "platform_id": s["platform_id"],
            "minimum_os": list(s["minimum_os"]) if s["minimum_os"] is not None else None,
            "dependencies": list(e["dependencies"]), "interpreter": e["interpreter"],
            "has_lc_main": e["has_lc_main"],
            "code_signature_present_hint": e["code_signature"],
        }
        hr = _hardened_runtime_hint(binary, e["cs_range"], e["size"])
        if hr is not None:
            item["hardened_runtime_hint"] = hr
            if hardened is None:
                hardened = hr
        slice_reports.append(item)

    arches = sorted({s["architecture"] for s in slices})
    needs_rosetta_arm64 = "aarch64" not in arches and "x86_64" in arches
    host_silicon = _is_apple_silicon_hardware()
    cs_hint = any(e["code_signature"] for e in extra)

    report = {
        "input": str(path),
        "path": str(binary),
        "format": "Mach-O",
        "container": "APP" if is_bundle else "Mach-O",
        "bundle": ({k: bundle_meta[k] for k in ("bundle_identifier", "ls_minimum_system_version", "ls_ui_element")}
                   if bundle_meta else None),
        "slices": slice_reports,
        "universal": len(slices) > 1,
        "architectures": arches,
        "target_os": art.target_os,
        "interpreter": art.interpreter,
        "system_dylibs": grouped["system"],
        "non_system_dylibs": grouped["non-system"],
        "graphics_apis": list(art.graphics_apis or ()),
        "code_signature_present_hint": cs_hint,
        "code_signature_scope": "static LC_CODE_SIGNATURE/CodeDirectory metadata hint only; NOT signature validity, team ID, or notarization",
        "ui_kind": ui_kind,
        "ls_ui_element": ls_ui_element,
        "display_required": ui_kind == "gui",
        "rosetta_needed_on_apple_silicon": needs_rosetta_arm64,
        "rosetta_needed_for_host": bool(host_silicon and needs_rosetta_arm64),
        "unverified": [
            "code signature presence/hardened-runtime hints do not prove signature validity or notarization (codesign never run)",
            "dylibs and @rpath/@executable_path non-system libraries not resolved or mapped",
            "transitive frameworks, entitlements, sandbox profiles and runtime behavior not guaranteed",
            "GUI window lifecycle is not supervised for GUI apps",
        ],
    }
    if hardened is not None:
        report["hardened_runtime_hint"] = hardened
    return report


def inspect_macho_app_or_binary(path) -> dict:
    """Inspect a .app bundle directory or regular Mach-O binary without executing."""
    return describe_macho_runtime(path)


def _lima_env() -> dict:
    env = sanitized_env()
    for key in ("HOME", "USER", "LOGNAME", "LANG"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.setdefault("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    return env


def _probe(argv: list[str], env: dict, timeout: float = _LIMA_SHELL_TIMEOUT):
    return subprocess.run(list(argv), capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=min(_LIMA_SHELL_TIMEOUT, float(timeout)),
                          check=False, shell=False, env=env)


def _map_linux_arch(machine: str) -> str:
    m = machine.strip().lower()
    return {"arm64": "aarch64", "aarch64": "aarch64", "amd64": "x86_64", "x86_64": "x86_64"}.get(m, m)


def _file_sha256(path: Path, limit: int = _MAX_STAGE_BYTES) -> str:
    size = path.stat().st_size
    if size > limit:
        raise ValueError(f"file exceeds bounded staging hash limit ({limit} bytes)")
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _linux_elf_precheck(path: Path) -> tuple[str, str]:
    src = path.resolve(strict=True)
    if not src.is_file():
        raise ValueError("input must be a regular Linux ELF file")
    meta = classify_binary(src)
    if meta.format != "ELF" or meta.kind not in ("executable", "shared object or PIE"):
        raise ValueError("macOS -> Linux VM route requires a Linux ELF executable/PIE")
    art = inspect_artifact(src)
    if art.target_os not in ("linux", None):
        raise ValueError(f"ELF target OS hint {art.target_os!r} is not Linux")
    if len(meta.architectures) != 1:
        raise ValueError("requires a single-architecture ELF")
    return str(src), meta.architectures[0]


def _lima_mount_guest_path(src_str: str, mounts: list) -> str | None:
    src = Path(src_str).resolve()
    for m in mounts or ():
        if isinstance(m, dict):
            host_loc = m.get("location") or m.get("hostPath")
            guest_loc = m.get("mountPoint") or m.get("guestPath") or host_loc
        else:
            host_loc = guest_loc = m
        if not isinstance(host_loc, str) or not host_loc or not isinstance(guest_loc, str):
            continue
        try:
            hroot = Path(host_loc).resolve()
            if src == hroot or src.is_relative_to(hroot):
                rel = src.relative_to(hroot)
                return str(PurePosixPath(guest_loc) / rel.as_posix()) if rel.parts else str(PurePosixPath(guest_loc))
        except OSError:
            continue
    return None


def _parse_lima_list(raw: str) -> list[dict]:
    text = raw.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
        if isinstance(parsed, dict):
            return [parsed]
    except json.JSONDecodeError:
        pass
    items = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    items.append(obj)
            except json.JSONDecodeError:
                continue
    return items


def plan_lima_linux(path, host_or_ctx=None, *, guest_args=(), instance=None,
                    allow_vm_start=False, allow_copy=True, runtime_hint=None) -> dict:
    host_os = host_or_ctx.os if hasattr(host_or_ctx, "os") else platform.system()
    backend = "macos-lima"
    report = {
        "input": str(path), "format": "ELF", "guest_os": "linux", "backend": backend,
        "runtime": "limactl", "host_os": host_os, "host_arch": None, "guest_arch": None,
        "command": None, "admitted": False, "executes_guest": False, "sandboxed": False,
        "runtime_verified": False, "maturity": "Implemented but unverified",
        "requires_trust": True, "software_emulation": False, "translation": False,
        "cpu_translation": False, "translation_origin": "native",
        "reason": None, "missing_dependency": None,
    }
    try:
        if host_os != "Darwin":
            raise ValueError("macos-lima requires a macOS (Darwin) host")
        report["host_arch"] = host_or_ctx.isa if hasattr(host_or_ctx, "isa") else _map_linux_arch(platform.machine())
        src_str, elf_arch = _linux_elf_precheck(Path(path))
        digest = _file_sha256(Path(src_str))
        report.update(guest_arch=elf_arch, input=src_str, artifact_sha256=digest)
        limactl = runtime_hint or shutil.which("limactl")
        if not limactl:
            report["missing_dependency"] = "limactl"
            raise ValueError("limactl not found on PATH; install Lima manually (Chimera never auto-installs runtimes)")
        limactl = str(limactl)
        env = _lima_env()

        listed = _probe([limactl, "list", "--json"], env)
        if listed.returncode != 0:
            raise ValueError("limactl list --json failed: " + (listed.stderr or listed.stdout).strip()[:300])
        instances = _parse_lima_list(listed.stdout)
        report["instances_seen"] = len(instances)
        if not instances:
            raise ValueError("no Lima instances configured; create one manually with limactl before running")

        chosen = None
        if instance is not None:
            chosen = next((i for i in instances if i.get("name") == instance), None)
            if chosen is None:
                raise ValueError(f"requested Lima instance {instance!r} does not exist")
        else:
            running = [i for i in instances if str(i.get("status")) == "Running"]
            chosen = (next((i for i in running if i.get("name") == "default"), None)
                      or (running[0] if running else instances[0]))

        name = chosen.get("name")
        if not isinstance(name, str) or not name or any(c.isspace() for c in name):
            raise ValueError("Lima instance name missing or invalid")
        state = str(chosen.get("status") or "Unknown")
        report.update(instance=name, instance_status=state, allow_vm_start=bool(allow_vm_start),
                      vm_start_required=False)
        if state != "Running":
            if not allow_vm_start:
                raise ValueError(f"Lima instance {name!r} is {state}, not Running. explain never starts VMs; "
                                 "pass allow_vm_start=True to authorize bounded 'limactl start' at run time only")
            lima_arch = _map_linux_arch(str(chosen.get("arch") or ""))
            if lima_arch != elf_arch:
                raise ValueError(f"stopped Lima instance arch {lima_arch or 'unknown'!r} != ELF arch {elf_arch!r}; "
                                 "cannot verify foreign-ISA guest tools without starting the VM")
            report["vm_start_required"] = True
            vm_arch = elf_arch
        else:
            uname = _probe([limactl, "shell", name, "uname", "-m"], env)
            if uname.returncode != 0:
                raise ValueError(f"Lima instance {name!r} Running but read-only uname -m probe failed: {uname.stderr.strip()[:200]}")
            vm_arch = _map_linux_arch(uname.stdout)
            report["vm_guest_arch"] = vm_arch

        qemu_prefix = []
        if vm_arch != elf_arch:
            qname = f"qemu-{elf_arch}"
            qwhich = _probe([limactl, "shell", name, "which", qname], env) if state == "Running" else None
            if qwhich is None or qwhich.returncode != 0 or not qwhich.stdout.strip():
                raise ValueError(f"Lima guest arch {vm_arch} != ELF arch {elf_arch} and {qname} not found in guest; "
                                 "cross-ISA without guest qemu-user is Unsupported")
            qemu_bin = qwhich.stdout.strip().splitlines()[0]
            qemu_prefix = [qemu_bin]
            report.update(software_emulation=True, translation=True, cpu_translation=True,
                          translation_origin="qemu-user-in-lima")

        guest_bin = _lima_mount_guest_path(src_str, chosen.get("mounts"))
        if guest_bin is not None:
            report.update(staging="mounted", guest_binary_path=guest_bin)
            full_inner = [*qemu_prefix, guest_bin, *[str(a) for a in guest_args]]
        else:
            if not allow_copy:
                raise ValueError("guest binary path is outside Lima mounted directories and allow_copy=False")
            sha8 = digest[:8]
            stage_dir = f"/tmp/chimera-{sha8}"
            guest_bin = f"{stage_dir}/guest"
            report.update(staging="lima-copy-runtime", stage_dir=stage_dir, guest_binary_path=guest_bin)
            full_inner = [*qemu_prefix, guest_bin, *[str(a) for a in guest_args]]

        command = [limactl, "shell", name, *full_inner]
        report.update(command=command, admitted=True, limactl=limactl,
                      child_env_policy="allowlist-plus-HOME-for-limactl-config",
                      reason=f"Lima instance {name} ({state}) via limactl shell; staging={report['staging']}; "
                             f"software_emulation={bool(qemu_prefix)}; guest libraries unverified")
    except (OSError, ValueError, MetadataError, subprocess.TimeoutExpired) as exc:
        report.update(admitted=False, command=None, reason=str(exc))
    return report


def plan_orbstack_linux(path, host_or_ctx=None, *, guest_args=(), instance=None,
                        runtime_hint=None) -> dict:
    host_os = host_or_ctx.os if hasattr(host_or_ctx, "os") else platform.system()
    report = {
        "input": str(path), "format": "ELF", "guest_os": "linux", "backend": "macos-orbstack",
        "runtime": "orbstack", "host_os": host_os, "host_arch": None, "guest_arch": None,
        "command": None, "admitted": False, "executes_guest": False, "sandboxed": False,
        "runtime_verified": False, "maturity": "Experimental", "requires_trust": True,
        "software_emulation": False, "translation": False, "cpu_translation": False,
        "translation_origin": "native", "reason": None, "missing_dependency": None,
    }
    try:
        if host_os != "Darwin":
            raise ValueError("macos-orbstack requires a macOS (Darwin) host")
        report["host_arch"] = host_or_ctx.isa if hasattr(host_or_ctx, "isa") else _map_linux_arch(platform.machine())
        src_str, elf_arch = _linux_elf_precheck(Path(path))
        report.update(guest_arch=elf_arch, input=src_str)
        orb = runtime_hint or shutil.which("orb") or shutil.which("orbctl")
        if not orb:
            report["missing_dependency"] = "orb/orbctl"
            raise ValueError("OrbStack CLI (orb or orbctl) not found on PATH")
        orb = str(orb)
        env = _lima_env()
        listed = _probe([orb, "list"], env)
        if listed.returncode != 0:
            raise ValueError("orb list failed: " + listed.stderr.strip()[:200])
        running = []
        for line in listed.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].upper() not in ("NAME", "ID", "MACHINE") and any(p.lower() == "running" for p in parts[1:]):
                running.append(parts[0])
        report["running_machines"] = running
        machine = instance or (running[0] if running else None)
        if not machine:
            raise ValueError("no Running OrbStack Linux machine found (Chimera never auto-starts machines during explain)")
        if machine not in running:
            raise ValueError(f"OrbStack machine {machine!r} is not in Running state")
        if not src_str.replace("\\", "/").startswith("/Users/"):
            raise ValueError("OrbStack Experimental route requires binary under /Users (shared macOS home mount)")
        command = [orb, "run", "-m", machine, "--", src_str, *[str(a) for a in guest_args]]
        report.update(command=command, machine=machine, instance=machine, admitted=True, staging="orbstack-shared-users",
                      reason="OrbStack running machine (Experimental); /Users host share assumed; guest libs and lifecycle unverified")
    except (OSError, ValueError, MetadataError, subprocess.TimeoutExpired) as exc:
        report.update(admitted=False, command=None, reason=str(exc))
    return report


def make_macos_linux_plan(path, runtime="lima", *, guest_args=(), instance=None,
                          allow_vm_start=False, allow_copy=True, host=None, runtime_hint=None) -> dict:
    if runtime == "lima":
        return plan_lima_linux(path, host, guest_args=guest_args, instance=instance,
                               allow_vm_start=allow_vm_start, allow_copy=allow_copy,
                               runtime_hint=runtime_hint)
    if runtime == "orbstack":
        return plan_orbstack_linux(path, host, guest_args=guest_args, instance=instance,
                                   runtime_hint=runtime_hint)
    raise ValueError("macOS -> Linux runtime must be 'lima' or 'orbstack'")


def plan_macos_linux_auto(path, host=None, *, guest_args=()) -> dict:
    """Pre-launch deterministic selection among Lima and OrbStack (never post-launch retry)."""
    candidates = []
    for rt in ("lima", "orbstack"):
        plan = make_macos_linux_plan(path, rt, guest_args=guest_args, host=host)
        candidates.append({"backend": plan["backend"], "status": "available" if plan["admitted"] else "unavailable",
                           "reason": plan["reason"]})
        if plan["admitted"]:
            plan["candidates"] = candidates
            return plan
    first = make_macos_linux_plan(path, "lima", guest_args=guest_args, host=host)
    first["candidates"] = candidates
    first["backend"] = "macos-lima"
    return first


def plan_macos_path(path, backend="auto", *, guest_args=(), allow_gui=False, host=None,
                    runtime_hint=None, translated_process=None) -> dict:
    """Unified macOS guest entry supporting binaries, .app bundles, native, Rosetta and Darling."""
    plat = host.os if hasattr(host, "os") else platform.system()
    if backend == "auto":
        backend = "mac-native" if plat == "Darwin" else ("darling" if plat == "Linux" else "mac-native")
    tp = translated_process if translated_process is not None else (
        getattr(host, "translated_process", None) if host is not None else None)
    return make_router_macho_plan(path, backend, guest_args=tuple(guest_args),
                                  runtime_hint=runtime_hint, translated_process=tp,
                                  allow_gui=allow_gui)


# Route-registry entry points: (target_or_path, host_or_ctx, ...) -> dict
def plan_native_macos(path, host_or_ctx=None, *, guest_args=(), allow_gui=False, **opts) -> dict:
    return make_router_macho_plan(path, "mac-native", guest_args=tuple(guest_args), allow_gui=allow_gui)


def plan_rosetta_macos(path, host_or_ctx=None, *, guest_args=(), allow_gui=False, **opts) -> dict:
    plan = make_router_macho_plan(path, "rosetta-macos", guest_args=tuple(guest_args), allow_gui=allow_gui)
    plan.setdefault("rosetta_installed_hint", rosetta_installed_hint())
    return plan


def plan_darling_macos(path, host_or_ctx=None, *, guest_args=(), allow_gui=False, runtime_hint=None, **opts) -> dict:
    return make_router_macho_plan(path, "darling", guest_args=tuple(guest_args),
                                  runtime_hint=runtime_hint, allow_gui=allow_gui)


def run_mesh_macos(plan, timeout, *, trust_input=False, **opts) -> int:
    backend = plan.get("backend")
    if backend in ("mac-native", "rosetta-macos", "darling"):
        return run_router_macho(plan, timeout, trust_input=trust_input)
    if backend in ("macos-lima", "macos-orbstack"):
        return run_macos_linux_vm(plan, timeout, trust_input=trust_input)
    raise ValueError(f"unsupported apple_runtimes backend {backend!r}")


def run_macos_plan(plan, timeout, *, trust_input=False, **opts) -> int:
    return run_mesh_macos(plan, timeout, trust_input=trust_input, **opts)


def run_macos_linux_vm(plan, timeout, *, trust_input=False, **opts) -> int:
    """Execute an admitted Lima/OrbStack plan. Trust required; never retries or stops user VMs."""
    if trust_input is not True:
        raise ValueError("run requires --trust-input; execution is unsandboxed")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    if not plan.get("admitted") or not plan.get("command"):
        raise ValueError(plan.get("reason") or "macOS -> Linux plan is not admitted")
    if platform.system() != "Darwin":
        raise ValueError("macOS -> Linux VM adapter can only execute on a real macOS host")

    deadline = time.monotonic() + timeout
    env = _lima_env()
    backend = plan["backend"]
    try:
        if backend == "macos-lima":
            limactl, name = plan["limactl"], plan["instance"]
            if plan.get("vm_start_required"):
                if plan.get("allow_vm_start") is not True:
                    raise ValueError("plan requests VM start but allow_vm_start is not True")
                start = subprocess.run([limactl, "start", name], check=False,
                                       timeout=min(180.0, _remaining_s(deadline)), env=env, shell=False)
                if start.returncode != 0:
                    raise RuntimeError(f"explicitly authorized limactl start failed with {start.returncode}; no fallback")
            if plan.get("staging") == "lima-copy-runtime":
                stage_dir = plan["stage_dir"]
                guest_bin = plan["guest_binary_path"]
                if not stage_dir.startswith("/tmp/chimera-") or not guest_bin.startswith(stage_dir + "/"):
                    raise ValueError("invalid Lima staging path in plan")
                mk = _probe_timed([limactl, "shell", name, "mkdir", "-p", stage_dir], env, _remaining_s(deadline))
                if mk.returncode != 0:
                    raise RuntimeError("failed to create guest staging directory: " + mk.stderr.strip()[:200])
                cp = subprocess.run([limactl, "copy", plan["input"], f"{name}:{guest_bin}"],
                                    check=False, timeout=_remaining_s(deadline), env=env, shell=False)
                if cp.returncode != 0:
                    raise RuntimeError(f"limactl copy failed with exit {cp.returncode}; guest binary not executed")
                chk = _probe_timed([limactl, "shell", name, "sha256sum", guest_bin], env, _remaining_s(deadline))
                tokens = chk.stdout.split()
                if chk.returncode != 0 or not tokens or tokens[0] != plan.get("artifact_sha256"):
                    raise RuntimeError("staged guest binary sha256sum mismatch or missing; refusing to execute")
        elif backend != "macos-orbstack":
            raise ValueError(f"unsupported macOS -> Linux backend {backend!r}")

        result = subprocess.run(plan["command"], check=False, timeout=_remaining_s(deadline),
                                env=env, shell=False)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except subprocess.TimeoutExpired:
        import sys
        print("chimera: macOS -> Linux VM backend timed out; no retry, fallback or VM auto-stop", file=sys.stderr)
        return 124


def _remaining_s(deadline: float) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise subprocess.TimeoutExpired("macOS -> Linux VM backend", 0)
    return rem


def _probe_timed(argv: list[str], env: dict, timeout: float):
    return subprocess.run(list(argv), capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=min(_LIMA_SHELL_TIMEOUT, timeout),
                          check=False, shell=False, env=env)


UNSUPPORTED_ROUTE_IDS = [
    "darwin-to-macos-ios-device-unsupported",
    "linux-to-macos-darling-sandboxed-gui-unsupported",
]


def _route(route_id, *, track, host_os, host_arch, guest_os, guest_arch, formats,
           backend, runtime, base_status, dependencies, graphics, limitations,
           plan_func, run_func):
    return {
        "route_id": route_id,
        "track": track,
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
        "module": "chimera.apple_runtimes",
        "plan_func": plan_func,
        "run_func": run_func,
    }


def get_mesh_routes() -> list[dict]:
    """Static route descriptors (status_kind='base'). Never claims Verified statically."""
    impl = "Implemented but unverified"
    exp = "Experimental"
    return [
        _route("darwin-aarch64-to-macos-aarch64-mac-native", track=3, host_os="Darwin",
               host_arch=["aarch64"], guest_os="macos", guest_arch=["aarch64"],
               formats=["Mach-O"], backend="mac-native", runtime="macos-native",
               base_status=impl, dependencies=[],
               graphics="native WindowServer for explicitly allowed GUI apps",
               limitations=[
                   "macOS platform_id==1 MH_EXECUTE generic 64-bit slice only; iOS/Catalyst slices refused",
                   "minimum macOS version must be <= host; requires --trust-input; unsandboxed",
                   "GUI apps require allow_gui=True and have unsupervised window lifecycle",
                   "child env is a minimal allowlist without DYLD_* injection",
               ], plan_func="plan_native_macos", run_func="run_mesh_macos"),
        _route("darwin-x86_64-to-macos-x86_64-mac-native", track=3, host_os="Darwin",
               host_arch=["x86_64"], guest_os="macos", guest_arch=["x86_64"],
               formats=["Mach-O"], backend="mac-native", runtime="macos-native",
               base_status=impl, dependencies=[],
               graphics="native WindowServer for explicitly allowed GUI apps",
               limitations=[
                   "on Intel macOS executes natively; if Python runs under Rosetta on Apple Silicon (x86_64 process arch) labeled translation_origin='rosetta2' instead",
                   "macOS platform_id==1 MH_EXECUTE only; minimum macOS must be <= host; unsandboxed",
                   "GUI apps require allow_gui=True and have unsupervised window lifecycle",
               ], plan_func="plan_native_macos", run_func="run_mesh_macos"),
        _route("darwin-aarch64-to-macos-x86_64-rosetta-macos", track=1, host_os="Darwin",
               host_arch=["aarch64"], guest_os="macos", guest_arch=["x86_64"],
               formats=["Mach-O"], backend="rosetta-macos", runtime="rosetta2",
               base_status=impl, dependencies=["/usr/bin/arch", "/Library/Apple/usr/share/rosetta"],
               graphics="WindowServer GUI frameworks under x86_64 translation if allow_gui=True",
               limitations=[
                   "runs x86_64 macOS slices via explicit /usr/bin/arch -x86_64 (translation_origin='external-rosetta2', cpu_translation=True), never labeled native",
                   "Rosetta installation verified by filesystem hint only during explain; never auto-installs (manual softwareupdate --install-rosetta)",
                   "refuses iOS/Catalyst slices and GUI apps without allow_gui=True; unsandboxed; requires --trust-input",
               ], plan_func="plan_rosetta_macos", run_func="run_mesh_macos"),
        _route("linux-x86_64-to-macos-x86_64-darling", track=3, host_os="Linux",
               host_arch=["x86_64"], guest_os="macos", guest_arch=["x86_64"],
               formats=["Mach-O"], backend="darling", runtime="darling-rootless",
               base_status=exp, dependencies=["rootless Darling", "CHIMERA_DARLING_EXECUTABLE", "CHIMERA_DARLING_SHA256", "CHIMERA_DARLING_PREFIX"],
               graphics="limited X11/Wayland compatibility unverified; GUI lifecycle unsupervised",
               limitations=[
                   "Experimental: rootless non-set-ID mode only with initialized idle user-owned prefix, userns allowed, and matching image slices",
                   "UNSANDBOXED and host filesystem is shared (sandbox='none', host_filesystem_shared=True); no bwrap isolation",
                   "status is verified via rootless status --json at plan/run time, but application compatibility and live run on CI remain unverified here",
               ], plan_func="plan_darling_macos", run_func="run_mesh_macos"),
        _route("linux-aarch64-to-macos-aarch64-darling", track=3, host_os="Linux",
               host_arch=["aarch64"], guest_os="macos", guest_arch=["aarch64"],
               formats=["Mach-O"], backend="darling", runtime="darling-rootless",
               base_status=exp, dependencies=["rootless Darling", "CHIMERA_DARLING_EXECUTABLE", "CHIMERA_DARLING_SHA256", "CHIMERA_DARLING_PREFIX"],
               graphics="limited; GUI lifecycle unsupervised",
               limitations=[
                   "Experimental: rootless non-set-ID only; unsandboxed and host filesystem shared",
                   "requires ARM64 Darling system image slice; arm64 Linux Darling packaging rare",
               ], plan_func="plan_darling_macos", run_func="run_mesh_macos"),
        _route("darwin-aarch64-to-linux-aarch64-macos-lima", track=3, host_os="Darwin",
               host_arch=["aarch64"], guest_os="linux", guest_arch=["aarch64"],
               formats=["ELF"], backend="macos-lima", runtime="limactl",
               base_status=impl, dependencies=["limactl", "configured Lima instance"],
               graphics="console-only (headless Linux guest shell)",
               limitations=[
                   "explain is read-only: only limactl list --json and (if already Running) bounded uname -m/which probes <=10s; never starts a VM during explain",
                   "stopped VM start allowed only at run time when allow_vm_start=True and never auto-stopped afterwards",
                   "unmounted binary staged via bounded limactl copy into /tmp/chimera-<sha8> at run time only, verified by guest sha256sum before execution",
                   "foreign guest CPU requires qemu-user inside guest else refused; guest ELF needs matching libs/interpreter",
               ], plan_func="plan_lima_linux", run_func="run_macos_linux_vm"),
        _route("darwin-x86_64-to-linux-x86_64-macos-lima", track=3, host_os="Darwin",
               host_arch=["x86_64"], guest_os="linux", guest_arch=["x86_64"],
               formats=["ELF"], backend="macos-lima", runtime="limactl",
               base_status=impl, dependencies=["limactl", "configured Lima instance"],
               graphics="console-only (headless Linux guest shell)",
               limitations=[
                   "same read-only explain and bounded run-time copy/start constraints as Lima arm64 route; never auto-stops VMs",
                   "guest ELF dynamic loader and shared libraries must exist inside the Lima guest",
               ], plan_func="plan_lima_linux", run_func="run_macos_linux_vm"),
        _route("darwin-aarch64-to-linux-aarch64-orbstack", track=3, host_os="Darwin",
               host_arch=["aarch64"], guest_os="linux", guest_arch=["aarch64"],
               formats=["ELF"], backend="macos-orbstack", runtime="orbstack",
               base_status=exp, dependencies=["orb or orbctl CLI", "Running OrbStack Linux machine"],
               graphics="console-only",
               limitations=[
                   "Experimental: CLI output parsing heuristic; only already-Running machines admitted; binary must be under /Users shared mount",
                   "guest ELF interpreter/libraries unverified",
               ], plan_func="plan_orbstack_linux", run_func="run_macos_linux_vm"),
        _route("darwin-x86_64-to-linux-x86_64-orbstack", track=3, host_os="Darwin",
               host_arch=["x86_64"], guest_os="linux", guest_arch=["x86_64"],
               formats=["ELF"], backend="macos-orbstack", runtime="orbstack",
               base_status=exp, dependencies=["orb or orbctl CLI", "Running OrbStack Linux machine"],
               graphics="console-only",
               limitations=[
                   "Experimental: CLI output parsing heuristic; only already-Running machines admitted; binary must be under /Users shared mount",
               ], plan_func="plan_orbstack_linux", run_func="run_macos_linux_vm"),
        _route("darwin-to-macos-ios-device-unsupported", track=3, host_os="Darwin",
               host_arch=["aarch64", "x86_64"], guest_os="ios", guest_arch=["aarch64"],
               formats=["Mach-O", "IPA"], backend="unsupported-ios-device", runtime="none",
               base_status="Unsupported", dependencies=[],
               graphics="none",
               limitations=[
                   "physical-device iOS Mach-O (LC_BUILD_VERSION platform 2) or encrypted App Store IPA cannot run as a macOS executable",
                   "Chimera never bypasses FairPlay DRM or code signing; iOS Simulator routes belong to a separate runtime track",
               ], plan_func=None, run_func=None),
        _route("linux-to-macos-darling-sandboxed-gui-unsupported", track=3, host_os="Linux",
               host_arch=["x86_64", "aarch64"], guest_os="macos", guest_arch=["x86_64", "aarch64"],
               formats=["Mach-O", "APP"], backend="unsupported-darling-gui-sandbox", runtime="none",
               base_status="Unsupported", dependencies=[],
               graphics="none",
               limitations=[
                   "Chimera does not provide a bwrap-sandboxed, filesystem-isolated or supervised GUI macOS app experience on Linux: rootless Darling shares the host filesystem and has unsupervised window lifecycle",
               ], plan_func=None, run_func=None),
    ]
