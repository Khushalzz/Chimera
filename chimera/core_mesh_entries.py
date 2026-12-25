"""Core v1.5.0 native route descriptors so the matrix is meaningful before every
worker module is merged. Worker providers take priority on route_id collisions.
"""
from __future__ import annotations


def _route(**kw) -> dict:
    return kw


def get_mesh_routes() -> list[dict]:
    return [
        _route(
            route_id="windows-x86_64-to-windows-x86_64-native",
            track=4, host_os="Windows", host_arch=["x86_64"],
            guest_os="windows", guest_arch=["x86_64"], formats=["PE"],
            backend="native", runtime="windows-native", base_status="Implemented but unverified",
            sandbox="none", requires_trust=True, dependencies=[],
            graphics="console-only; GPU support unverified",
            limitations=["local .exe only; dependencies unverified; unsandboxed (bwrap is Linux-only)"],
            module="chimera.wsl_mesh", plan_func="plan_windows_pe", run_func="run_windows_pe",
        ),
        _route(
            route_id="linux-x86_64-to-linux-x86_64-native",
            track=1, host_os="Linux", host_arch=["x86_64"],
            guest_os="linux", guest_arch=["x86_64"], formats=["ELF"],
            backend="native", runtime="linux-native", base_status="Implemented but unverified",
            sandbox="bwrap", requires_trust=True, dependencies=[],
            graphics="console-only; Vulkan preflight via gpu_capabilities",
            limitations=["matching ISA only; loader/dependencies unverified; MCP requires bwrap by default"],
            module="chimera.router", plan_func="plan_execution", run_func=None,
        ),
        _route(
            route_id="linux-aarch64-to-linux-aarch64-native",
            track=1, host_os="Linux", host_arch=["aarch64"],
            guest_os="linux", guest_arch=["aarch64"], formats=["ELF"],
            backend="native", runtime="linux-native", base_status="Implemented but unverified",
            sandbox="bwrap", requires_trust=True, dependencies=[],
            graphics="console-only; Vulkan preflight via gpu_capabilities",
            limitations=["matching ISA only; loader/dependencies unverified; MCP requires bwrap by default"],
            module="chimera.router", plan_func="plan_execution", run_func=None,
        ),
    ]
