"""Linux Bubblewrap (bwrap) sandboxing and sanitized child environment helpers."""
from __future__ import annotations

import os
from pathlib import Path
import platform
import shutil

# Minimal safe environment allowlist; excludes HOME, WSL_INTEROP, WSLENV,
# DISPLAY, WAYLAND_DISPLAY, XDG_RUNTIME_DIR, APPDATA, LOCALAPPDATA, and secrets.
SAFE_ENV_KEYS = frozenset({
    "PATH", "LANG", "LANGUAGE", "TERM", "TZ", "TMP", "TEMP", "TMPDIR",
    "SystemRoot", "SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC", "PROGRAMDATA",
})
GUI_ENV_KEYS = frozenset({"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"})
WSL_ENV_KEYS = frozenset({"WSL_INTEROP", "WSLENV", "WSL_DISTRO_NAME"})


def sanitized_env(
    *,
    qemu: bool = False,
    gpu: bool = False,
    child_env_overrides: dict[str, str] | None = None,
    allow_gui: bool = False,
    allow_wsl: bool = False,
) -> dict[str, str]:
    """Build a minimal allowlisted environment for child execution."""
    allowed = set(SAFE_ENV_KEYS)
    if allow_gui or gpu:
        allowed |= GUI_ENV_KEYS
    if allow_wsl:
        allowed |= WSL_ENV_KEYS
    env = {
        k: v for k, v in os.environ.items()
        if k in allowed or k.startswith("LC_")
    }
    if qemu:
        env = {k: v for k, v in env.items() if not k.startswith("QEMU_")}
    if gpu:
        env = {k: v for k, v in env.items() if not k.startswith(("VK_", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"))}
        env["VK_LOADER_LAYERS_DISABLE"] = "~implicit~"
        env.update(child_env_overrides or {})
    elif child_env_overrides:
        env.update(child_env_overrides)
    return env


def bwrap_available() -> str | None:
    """Return path to bwrap on Linux if available, else None."""
    if platform.system() != "Linux":
        return None
    return shutil.which("bwrap")


def _mount_system_path(args: list[str], sys_path: str) -> None:
    p = Path(sys_path)
    if p.is_symlink():
        target = os.readlink(p)
        args.extend(["--symlink", target, sys_path])
    elif p.is_dir():
        args.extend(["--ro-bind", sys_path, sys_path])


def wrap_bwrap(
    cmd: list[str],
    *,
    target_path: Path | None = None,
    sysroot: Path | None = None,
    extra_ro_binds: tuple[Path, ...] = (),
) -> list[str]:
    """Wrap a Linux command in a strict Bubblewrap sandbox with no $HOME or network."""
    bwrap = bwrap_available()
    if not bwrap:
        raise RuntimeError("bwrap sandbox requested, but 'bwrap' is not installed on PATH")
    wrapped = [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
        "--setenv", "LANG", os.environ.get("LANG", "C.UTF-8"),
        "--setenv", "TMPDIR", "/tmp",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
    ]
    for sys_dir in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
        _mount_system_path(wrapped, sys_dir)
    if Path("/etc/ld.so.cache").is_file():
        wrapped.extend(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"])

    system_roots = (Path("/usr"), Path("/lib"), Path("/lib64"), Path("/bin"), Path("/sbin"))
    bound: set[Path] = set()

    def bind_ro(p: Path | None) -> None:
        if p is None:
            return
        resolved = p.resolve()
        if any(resolved == sr or resolved.is_relative_to(sr) for sr in system_roots):
            return
        if resolved in bound:
            return
        bound.add(resolved)
        wrapped.extend(["--ro-bind", str(resolved), str(resolved)])

    if cmd:
        exe = Path(cmd[0])
        if exe.is_absolute() and exe.exists():
            bind_ro(exe)
    bind_ro(target_path)
    if sysroot is not None and sysroot.resolve() == Path("/"):
        raise ValueError("sandbox sysroot cannot expose the host filesystem root")
    bind_ro(sysroot)
    for extra in extra_ro_binds:
        bind_ro(extra)

    wrapped.extend(["--", *cmd])
    return wrapped
