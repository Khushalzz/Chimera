# Chimera v1.0 — Universal Execution Engine

**Universal execution is the direction, not a compatibility guarantee.** Chimera
is a binary-first execution orchestrator: it inspects an existing application,
detects local runtime capabilities, selects one suitable execution backend and
explains exactly what will happen. The v1.0 release candidate combines this
engine with a local, stdio Model Context Protocol (MCP) server for agent
integration. The MCP implementation has a raw stdio integration smoke test;
its interface and the engine's measured execution scope are documented below.
This is local execution, not a hosted universal compatibility service.

Chimera combines mature external runtimes rather than rebuilding operating
systems, GPU drivers, or CPU emulators. Its separate experimental AOT/JIT
translator still exists, with deliberately bounded semantics. **External
backend execution is not Chimera-native machine-code translation.**

## Quick start

From the repository in a Python 3.10+ project virtual environment:

    python -m pip install -r requirements.txt -r requirements-inspect.txt
    python -m chimera probe /absolute/path/to/application
    python -m chimera explain /absolute/path/to/application -- ARG1 ARG2
    python -m chimera run /absolute/path/to/application --trust-input -- ARG1 ARG2

`probe` inspects binary format metadata. `explain` produces a structured,
non-guest-executing plan containing architecture, interpreter, direct
dependency/graphics hints, local runtime candidates, the selected backend,
and its command. A plan is not an execution result. Unsupported combinations
return a specific blocker. Some readiness checks may query local host tools,
Vulkan drivers or WSL metadata; `explain` does not launch the target application.

The automatic route does not require a backend, sysroot, or GPU flag for the
measured supported cases. `--trust-input` is required at execution because the
program and its dependencies can access host files and networking. This is not
a sandbox. Chimera executes one selected route: it can choose another candidate
during preflight, but never retries a side-effecting program with a different
backend after launch or timeout. The arguments after `--` are guest arguments.

The existing explicit research/compatibility modes remain available:

    python -m chimera plan /path/to/owned-foreign.elf --backend qemu --sysroot /path/to/guest-root
    python -m chimera run /path/to/owned-foreign.elf --backend qemu --sysroot /path/to/guest-root --trust-input -- ARG

## Install local Linux runtime components

On an x86-64 Ubuntu Noble Linux process host (including Ubuntu WSL2), the
version-pinned setup command supports minimal AArch64 and RV64 Linux guest
runtimes and QEMU-user:

    python -m chimera setup --plan
    python -m chimera setup --trust-sources

The plan shows sources, versions, and package pins. The installation checks
official Ubuntu archive signatures and the signed package index, checks
package SHA-256 and size, and extracts approved payloads into versioned
directories under `~/.chimera/runtimes`. It retains package provenance,
copyright notices, and the durable cache in `~/.chimera/cache`.

No global Debian installation, sudo, automatic binfmt registration, maintainer
script execution, or guest launch is performed. Cached verified metadata and
packages support an explicit offline mode. This is a **minimal workload
runtime**, not a complete distribution or arbitrary dependency resolver.

Use the exact installed SQLite path printed by setup:

    python -m chimera explain /absolute/installed/root/usr/bin/sqlite3 -- -version
    python -m chimera run /absolute/installed/root/usr/bin/sqlite3 --trust-input -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'

See [runtime setup and offline reproduction](docs/runtime-setup.md) for the
complete command and registry formats. Wine, DXVK, faster CPU translators,
Android frameworks, and system VMs have their own separate installation
requirements; this setup recipe does not claim to install those engines.

### Windows → Linux using WSL2

Use an existing named WSL2 distribution and its local Linux file path through
the WSL filesystem share. Example in PowerShell:

    $app = '\\wsl.localhost\Ubuntu\usr\bin\sha256sum'
    python -m chimera explain $app -- '/mnt/c/path/to/file'
    python -m chimera run $app --trust-input -- '/mnt/c/path/to/file'

The router checks the actual ELF architecture against the distribution. For a
foreign-ISA guest it may chain WSL2 and an available verified QEMU-user
runtime with matching guest libraries. Paths and guest arguments remain
explicit; WSL2 is not Windows-native execution.

### Windows x64 console application on Linux

With a trusted matching Wine/wineserver installed, or the separately
verified user-local Wine 9.0 / DXVK 2.6.2 bundle available under
~/.chimera/runtimes, run from the application's intended working directory:

    python -m chimera explain ./7z.exe -- h -scrcCRC32 License.txt
    python -m chimera run ./7z.exe --trust-input -- h -scrcCRC32 License.txt
    python -m chimera run ./7z.exe --trust-input --fresh-prefix -- h -scrcCRC32 License.txt

The integrated Wine route has a 120-second default deadline, including cold
initialization (other CLI routes normally retain 30 seconds). A normal console
application reuses an owner-private prefix bound to its exact application,
working-directory/DLL, and Wine runtime fingerprints. The measured private
Wine 9.0 candidate completed the 7-Zip workload in about 10 seconds cold,
2 seconds warm, and 10 seconds with an independent fresh prefix. These are
local observations, not general performance guarantees; the original matrix
below predates prefix reuse. The default user Wine prefix is never selected.
Use --fresh-prefix for disposable isolated state; D3D11 uses a separate fresh
prefix. See [Wine compatibility validation](docs/wine.md) and
[durable Wine prefixes](docs/wine-prefixes.md). No automatic retry or fallback
is performed.

## Verified execution matrix

The clean unified main commit
[`cddbcc3c785f288e08e30a9f7c3a9ac036e31ee3`](https://github.com/Khushalzz/Chimera/commit/cddbcc3c785f288e08e30a9f7c3a9ac036e31ee3)
was tested on a Windows x86-64 PC and its Ubuntu x86-64 WSL2 distribution
using actual existing programs. **Five of five measured routes completed**
with successful plans and explicit trusted execution. The matrix uses
automatic backend selection, not explicit backend, sysroot or GPU flags.
The separate RV64 SQLite run also succeeded.

| Host / route | Actual application and observed output | Result |
|---|---|---|
| Linux x86-64 (WSL2) → QEMU AArch64 | ARM64 SQLite 3.45.1, SQL query `3.45.1\|42` | Exit 0 |
| Linux x86-64 (WSL2) → Wine | Windows 7-Zip 25.00 x64, CRC32 `18B88D2B` over its 6031-byte License.txt, `Everything is Ok` | Exit 0 with explicit 95-second deadline; prior default-timeout invocation exited 124 |
| Windows x86-64 → WSL2 | Ubuntu GNU sha256sum on the same file, SHA-256 `3a184aa13dc8ad30734e28ff901b478ccbcb5b41be52427a5e7609c8fd9e5ddb`, matching Windows native hash | Exit 0 |
| Windows x86-64 → WSL2 → QEMU AArch64 | Same real ARM64 SQLite query, `3.45.1\|42` | Exit 0 |
| Linux x86-64 (WSL2) → native Vulkan / Lavapipe | Actual vkcube graphics process selected `llvmpipe (LLVM 20.1.2, 256 bits), type: Cpu` | Exit 0, software Vulkan |
| Supplemental: Linux x86-64 (WSL2) → QEMU RV64 | RV64 SQLite query, `3.45.1\|42` | Exit 0 |

The release validation retained exact CLI commands, plan JSON, stdout/stderr,
exit codes, and artifact hashes. These observations establish those application
workflows with their tested runtime versions on that host. They do not
establish arbitrary application support, physical ARM/RISC-V execution,
Chimera AOT/JIT equivalence, or hardware GPU acceleration.

## Compatibility scope

| Capability | Current status / limits |
|---|---|
| ELF, PE, Mach-O, APK metadata | Offline format inspection and direct dependency/import/graphics hints; dynamically loaded and transitive components can be missed. |
| Native execution | Same-ISA, compatible Linux ELF and local Windows x64 user-mode PE routes. No OS translation. |
| QEMU-user | Verified AArch64 and RV64 Linux SQLite on x86-64 WSL2, including registered rootfs. Other combinations require actual compatible loaders and libraries. |
| Windows WSL2 and chained WSL2 + QEMU | Verified same-ISA Linux command and foreign ARM64 Linux application from Windows. Requires a registered local WSL2 distribution. |
| Wine | Verified Windows x64 console workload on Linux x64; durable owner-private per-application prefix reuse and fresh-prefix option, 120-second default deadline. Not arbitrary GUI, driver, DRM, or Windows OS coverage. See [prefix policy](docs/wine-prefixes.md). |
| Vulkan | Native Linux application through verified Lavapipe software preflight. No measured WSL hardware renderer; Windows hardware enumeration is not a Windows graphics launch proof. |
| Direct3D 11 / DXVK | Integrated bounded DXVK bridge; isolated proof used official Microsoft DirectXTex texconv 2026.12.15.2, DirectCompute 5.0 on llvmpipe, a valid 16,532-byte BC7 DX10 DDS, and DXVK 2.6.2 logs showing WineVulkan surface/Win32 surface and D3D feature level 11_0. Software compute, not hardware acceleration. Final same-main workflow revalidation is pending; D3D12 and arbitrary GUI/game compatibility remain unverified. See [D3D11 proof](docs/d3d11-dxvk.md). |
| FEX, Box64, felix86 | Conservative registered external CPU translator preflight implemented for supported Linux ARM64/RV64 hosts and x86-64 guest. No supported physical host available in this verification; no accelerated execution or speed claim. See [accelerated CPU preflight](docs/accelerated-cpu.md). |
| Mach-O / macOS | Metadata plus conditional matching native Darwin and rootless Darling adapters. Actual macOS/Darling execution is not verified here; Darling is absent on the observed host. No proprietary OS image, automatic Rosetta install, iOS or remote Mac claim. See [Mach-O/microVM adapters](docs/macho-microvm-adapters.md). |
| Android APK | Local readiness and experimental ATL adapter, manifest/ABI checks; actual OpenCalc APK inspected, but no compatible local Android runtime on the tested host. Waydroid install/launch is intentionally not automated. See [local Android](docs/android-local.md). |
| Full guest OS / microVM | Conditional, explicitly provisioned muvm/libkrun profiles for narrowly admitted static Linux ELF. Actual WSL2 KVM access denied and tools absent; no VM boot or guest-OS application launch verified. No automatic privilege or security-policy changes. |
| Transparent binfmt integration | register-binfmt dry-run verifies candidate rules and overlaps; observed WSLInterop MZ conflict preserved. Foreign ELF candidate rules were inspected, not registered. Administrator-managed allowlist and explicit system-wide authorization required; see [binfmt](docs/binfmt.md). |
| Chimera AOT / native JIT | Separate bounded Linux research implementation, not used by the execution matrix. |
| MCP server | Local stdio inspect, explain, run and offline setup interface; raw protocol smoke tested. No particular client UI, remote service, or sandbox claim. |

No route guarantees an application's entire dependency closure or compatibility
from its executable header, an installed command name, or a graphics driver
filename. Hardware acceleration must be measured separately from software
rendering. See the [compatibility roadmap](docs/compatibility-backends.md)
and [Vulkan preflight evidence](docs/gpu-preflight-proof.md).

## MCP agent integration

The local MCP stdio server exposes the same inspector, deterministic
route planner and execution gate as the CLI. Read [SKILL.md](SKILL.md) for
the full agent workflow, approval requirements, and protocol versions.
[mcp.json](mcp.json) is an example configuration, not automatic activation.
Use the reviewed project configuration for your chosen client only; replace
every path placeholder with its actual trusted local path. For WSL artifacts,
start inside the selected WSL distribution with its Linux Python and paths.

Example Codex user-approved stdio configuration (TOML):

    [mcp_servers.chimera]
    command = "/ABSOLUTE/PATH/TO/TRUSTED/PYTHON"
    args = ["-B", "-m", "chimera", "mcp", "--allow-root", "/ABSOLUTE/APPROVED/ARTIFACT/ROOT", "--allow-executable", "/ABSOLUTE/APPROVED/ARTIFACT/ROOT/EXACT_EXECUTABLE"]
    env = { PYTHONPATH = "/ABSOLUTE/PATH/TO/CHIMERA/CHECKOUT" }

The JSON configuration in mcp.json contains equivalent command/args/env.
For a planning-only server, omit --allow-executable. An approved root is
not blanket execution permission; exact executable paths must be explicitly
allowlisted at startup and their hashes are checked again before execution.
Do not allowlist shell, interpreter or generic launcher programs or let
untrusted content decide arguments, permissions, or execution.

| Tool | Structured input (examples) | Behavior |
|---|---|---|
| inspect | {"path":"/approved/app"} | Offline metadata, no guest execution |
| explain | {"path":"/approved/app","args":["literal argument"]} | Deterministic plan; optional approved sysroot, no guest launch |
| run | {"path":"/approved/app","args":["literal argument"]} | Plans by default. Actual run requires execute:true, trust_input:true, an unchanged startup-allowlisted binary, and explicit user approval of the exact invocation |
| setup | {"guest_arches":["aarch64","riscv64"]} | Pinned plan by default; actual setup requires startup --allow-setup, execute:true and trust_sources:true plus user authorization. Offline verified signed/cache inputs only |

Run's timeout_seconds is 1-120 (default 30 for MCP requests; specify 120
for a longer authorized Wine operation). The server has no generic shell
endpoint, arbitrary environment control, system installer or remote host
selection. It returns observed local CLI exit status, stdout/stderr and
capture status, including base64 fields for exact bytes. Plan results are
not execution evidence. Guests remain unsandboxed; client approval must
actually be obtained, not inferred from a trust boolean or external tool
output. There is no implicit retry or fallback.

Raw stdio testing of the isolated, reviewed MCP implementation on the
cddbcc3 base passed legacy initialize/ping/tools-list and modern 2026-07-28
server/discover and tools-list. All four tools were enumerated. Inspect and
explain ran without launching a guest; explicitly allowlisted, trusted
ARM64 and RV64 SQLite requests each returned exit 0 and the exact
3.45.1|42 followed by a newline. Missing trust was rejected, and setup
plan made no writes. Raw transcripts were retained. This is measured
protocol-level interoperability with the existing CLI route, not a claim
about a particular agent client's UI or approval behavior. Final merged
same-main revalidation is pending. See SKILL.md for the supported legacy
and stateless protocol forms.

## Optional transparent Linux dispatch

    python -m chimera register-binfmt

This command is dry-run by default. It reports proposed rules and conflicts;
it does not mount, elevate privileges, register anything or replace existing
WSL/distro dispatch. The measured WSL2 host already had an MZ interop
registration, so PE registration was correctly blocked. Administrator-owned
paths, a caller/application hash allowlist, explicit system-wide
authorization and separate review are needed for any real registration.
No rule was registered during the release tests. See [binfmt policy](docs/binfmt.md).

## Separate Chimera binary-translation research

The original translator remains available, but should not be confused with the
orchestration routes above:

- Narrow, admitted static Linux x86-64 and AArch64 inputs; typed guest IR,
  known-bit/flag state and modeled checked memory/stack.
- Native x86-64, AArch64 and RV64 AOT machine code via generated C and a
  native/cross compiler, and native-block LLVM DBT for admitted guest blocks.
- Limited direct/static calls, modeled process entry and virtual stdin,
  explicitly bounded legacy x86 v128 vector and Linux runtime profiles.
- No general PIE/dynamic linking, OS runtime, full libc/TLS, network,
  arbitrary files, signals/threads, general SIMD/FP or universal executable
  conversion claim. Unsupported operations reject instead of silently using
  another translator.

Reproduce the separately documented research demos:

    python -m pip install -r requirements.txt -r requirements-cross.txt -r requirements-jit.txt -r requirements-verify.txt
    python -m unittest discover -s tests -v
    python -m scripts.build_cobs --out cobs-demo --hex 11220033ff
    python scripts/build_virtumera.py --out virtumera-build
    python -m scripts.build_qoi --out tile-demo

Use fresh output directories and the documented static compilers/QEMU oracles.
See [COBS](examples/cobs/README.md), [VirtuMera](examples/virtumera/README.md),
[QOI](examples/qoi/README.md), the [historical bootstrap validation](docs/validation.md),
and [Wave 2 audit](docs/wave2-audit.md). The [libc hurdle probe](docs/owned-libc-probe.md)
reports unsupported cases honestly; these remain research limitations.
The [verified optimizer](docs/verified-optimization.md) accepts only
independently proven local rewrites, not general performance guarantees.

## Development and repository maintenance

    python -m unittest discover -s tests -v
    python scripts/audit_sprint_branches.py

The branch audit is read-only with respect to GitHub and the current checkout.
It checks exact remote `sprint/*` heads against remote main using a disposable
temporary Git repository, reports ancestry/unique commits, and never deletes or
force-pushes any branch. Other branches are outside its scope. See
[branch audit safety](docs/branch-audit.md).

The live audit against remote main cddbcc3 on 2026-12-25 found 75 total
remote heads, nine sprint heads and 66 other heads outside scope. All nine
sprint tips had at least one unique commit and were not ancestors of main:
zero candidates were eligible for pruning. No branch was deleted. Re-audit the
live refs rather than assuming a historical branch name is stale.

Chimera does not bundle proprietary OS images or promise licenses for third-party
programs. Use trusted runtimes and applications obtained from legitimate
sources, respect each component's licensing and preserve attribution. No
credentials, private inputs, runtime caches or provider secrets belong in
this repository.
