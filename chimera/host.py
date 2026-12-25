"""Host capability discovery. Never launch a backend while explaining a plan."""
from __future__ import annotations

from dataclasses import dataclass
import mmap
import os
from pathlib import Path
import platform
import shutil


@dataclass(frozen=True)
class HostSpec:
    os: str
    isa: str
    kernel: str
    page_size: int
    tools: dict[str, str]
    wsl2: tuple[str, ...] = ()


def _wsl2_distributions():
    import winreg
    names = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Lxss") as key:
            for index in range(winreg.QueryInfoKey(key)[0]):
                with winreg.OpenKey(key, winreg.EnumKey(key, index)) as sub:
                    if winreg.QueryValueEx(sub, "Version")[0] == 2:
                        names.append(winreg.QueryValueEx(sub, "DistributionName")[0])
    except OSError:
        pass
    return tuple(sorted(names))


def probe_host() -> HostSpec:
    system = platform.system()
    machine = platform.machine().lower()
    isa = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    tools = {}
    distros = ()
    if system == "Windows":
        wsl = Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"
        if wsl.is_file():
            tools["wsl2"] = str(wsl)
            distros = _wsl2_distributions()
    elif system == "Linux":
        for isa_name in ("x86_64", "aarch64", "riscv64"):
            name = "qemu-" + isa_name
            path = shutil.which(name) or shutil.which(name + "-static")
            if path:
                tools[name] = str(Path(path).resolve())
    return HostSpec(system, isa, platform.release(), mmap.PAGESIZE, tools, distros)
