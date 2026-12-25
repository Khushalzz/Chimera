"""Historical v1.5.0 release execution records (transcribed from docs/verification-v1.5.0.md).

These are RELEASE DOCUMENTATION records, not schema-1 receipt files. They are kept
strictly separate from current-host runtime availability: a release-documented
record never upgrades any route to Verified on the machine evaluating the matrix.
"""
from __future__ import annotations

RELEASE = "v1.5.0"
BASELINE_COMMIT = "8c1074b4ea738885945351bbffebe8d9423994c3"
SOURCE_DOCUMENT = "docs/verification-v1.5.0.md"

V1_5_RELEASE_RECORDS = (
    {
        "source": "release-doc", "release": RELEASE, "baseline_commit": BASELINE_COMMIT,
        "document": SOURCE_DOCUMENT, "track": 1, "route_id": "linux-x86_64-to-linux-aarch64-qemu",
        "host_os": "Linux", "host_arch": "x86_64", "guest_os": "linux", "guest_arch": "aarch64",
        "runtime": "qemu-user + ~/.chimera sysroots", "workload": "sqlite3 (ARM64)",
        "notes": "Local verification receipt recorded on owner Windows/WSL2 host; not reproduced by CI.",
    },
    {
        "source": "release-doc", "release": RELEASE, "baseline_commit": BASELINE_COMMIT,
        "document": SOURCE_DOCUMENT, "track": 1, "route_id": "linux-x86_64-to-linux-riscv64-qemu",
        "host_os": "Linux", "host_arch": "x86_64", "guest_os": "linux", "guest_arch": "riscv64",
        "runtime": "qemu-user + ~/.chimera sysroots", "workload": "sqlite3 (RISC-V)",
        "notes": "Local verification receipt recorded on owner Windows/WSL2 host; not reproduced by CI.",
    },
    {
        "source": "release-doc", "release": RELEASE, "baseline_commit": BASELINE_COMMIT,
        "document": SOURCE_DOCUMENT, "track": 4, "route_id": "linux-x86_64-to-windows-x86_64-wine",
        "host_os": "Linux", "host_arch": "x86_64", "guest_os": "windows", "guest_arch": "x86_64",
        "runtime": "Wine, durable prefix", "workload": "7z.exe (no timeout override)",
        "notes": "Local verification receipt recorded on owner Windows/WSL2 host; not reproduced by CI.",
    },
    {
        "source": "release-doc", "release": RELEASE, "baseline_commit": BASELINE_COMMIT,
        "document": SOURCE_DOCUMENT, "track": 4, "route_id": "windows-x86_64-to-linux-x86_64-wsl2",
        "host_os": "Windows", "host_arch": "x86_64", "guest_os": "linux", "guest_arch": "x86_64",
        "runtime": "WSL2", "workload": "sha256sum",
        "notes": "Local verification receipt recorded on owner Windows/WSL2 host; not reproduced by CI.",
    },
    {
        "source": "release-doc", "release": RELEASE, "baseline_commit": BASELINE_COMMIT,
        "document": SOURCE_DOCUMENT, "track": 4, "route_id": "windows-x86_64-to-linux-aarch64-wsl2-qemu",
        "host_os": "Windows", "host_arch": "x86_64", "guest_os": "linux", "guest_arch": "aarch64",
        "runtime": "WSL2 + QEMU-user", "workload": "ARM64 sqlite3",
        "notes": "Local verification receipt recorded on owner Windows/WSL2 host; not reproduced by CI.",
    },
    {
        "source": "release-doc", "release": RELEASE, "baseline_commit": BASELINE_COMMIT,
        "document": "docs/gpu-preflight-proof.md", "track": 4, "route_id": "wslg-to-vulkan-lavapipe",
        "host_os": "Linux", "host_arch": "x86_64", "guest_os": "linux", "guest_arch": "x86_64",
        "runtime": "Lavapipe software rendering (WSLg)", "workload": "vkcube",
        "notes": "GPU preflight proof document; software Vulkan rendering.",
    },
    {
        "source": "release-doc", "release": RELEASE, "baseline_commit": BASELINE_COMMIT,
        "document": SOURCE_DOCUMENT, "track": 4, "route_id": "wslg-to-directx11-dxvk-lavapipe",
        "host_os": "Linux", "host_arch": "x86_64", "guest_os": "windows", "guest_arch": "x86_64",
        "runtime": "Wine -> DXVK -> Lavapipe", "workload": "Microsoft DirectXTex, DirectCompute 5.0",
        "notes": "D3D11 compute via Wine/DXVK; no hardware acceleration.",
    },
)


def release_records_for_route(route_id: str) -> list[dict]:
    return [dict(r) for r in V1_5_RELEASE_RECORDS if r["route_id"] == route_id]
