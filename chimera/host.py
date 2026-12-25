"""Host capability discovery. Never launch a backend while explaining a plan."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from .host_capabilities import probe_host_capabilities


@dataclass(frozen=True)
class HostSpec:
    os: str
    isa: str
    kernel: str
    page_size: int
    tools: dict[str, str]
    wsl2: tuple[str, ...] = ()
    translated_process: bool | None = None
    wsl2_kernel_hint: bool = False
    wsl2_registry: str = "not applicable"


def _wsl2_distributions():
    import winreg
    names = []
    status = "available"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Lxss") as key:
            for index in range(winreg.QueryInfoKey(key)[0]):
                try:
                    with winreg.OpenKey(key, winreg.EnumKey(key, index)) as sub:
                        if winreg.QueryValueEx(sub, "Version")[0] == 2:
                            names.append(winreg.QueryValueEx(sub, "DistributionName")[0])
                except OSError:
                    status = "partial"
    except FileNotFoundError:
        status = "absent"
    except OSError:
        status = "unavailable"
    return tuple(sorted(names)), status


def probe_host(target=None) -> HostSpec:
    # A full PATH walk for every unrelated runtime is expensive on WSL mounts.
    # The CLI asks for only those command names relevant to this artifact.
    names = None
    if target is not None:
        names = set()
        if target.format == "ELF" and os.name != "nt":
            from .qemu_multiarch import qemu_candidate_names
            arch = target.architectures[0]
            names.update(qemu_candidate_names(arch))
            if arch == "x86_64":
                names.update(("box64", "box86", "FEX", "FEXInterpreter", "felix86"))
        if target.format == "PE" and os.name != "nt":
            names.update(("wine", "wine64", "hangover-wine", "wine-hangover", "umu-run"))
        if target.format == "Mach-O":
            names.add("darling")
        if target.format == "APK":
            names.update(("waydroid", "android-translation-layer"))
    inventory = probe_host_capabilities(command_names=names)
    info = inventory["host"]
    system = info["os"]
    tools = {entry["name"]: entry["path"] for group in inventory["backends"].values()
             for entry in group["commands"]}
    distros = ()
    registry = "not applicable"
    if system == "Windows":
        # Avoid a PATH-provided wsl.exe shadowing the system launcher.
        wsl = Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"
        if wsl.is_file():
            tools["wsl2"] = str(wsl)
            distros, registry = _wsl2_distributions()
    environment = inventory["environment"]
    return HostSpec(system, info["reported_isa"], info["release"], info["page_size"],
                    tools, distros, environment["rosetta"]["process_translated"],
                    environment["wsl"]["wsl2_kernel_indication"], registry)
