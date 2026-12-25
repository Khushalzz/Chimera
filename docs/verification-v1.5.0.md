# Chimera v1.5.0: verified execution and release evidence

**Release:** [v1.5.0](https://github.com/Khushalzz/Chimera/tree/v1.5.0) · commit [8c1074b](https://github.com/Khushalzz/Chimera/commit/8c1074b4ea738885945351bbffebe8d9423994c3) · [hosted CI run 51769039162](https://github.com/Khushalzz/Chimera/actions/runs/51769039162).

**Result:** 6/6 real execution routes, including both ARM64 and RISC-V SQLite in one cross-ISA case; 79 tests passed, 3 skipped, 34 subtests passed, zero failures or collection errors; all four MCP tools passed live stdio testing with actual Bubblewrap isolation. Core Python runtime dependencies: zero.

## Tested execution matrix

All six cases were re-run against the clean release commit on a Windows x86-64 PC with Ubuntu WSL2 and WSLg. Both `explain` and `run` returned exit 0 for every case, without explicit backend, sysroot or GPU selection flags. Every run explicitly trusted the known input. Commands below preserve the actual flags and guest arguments; environment-specific Python, binary and output paths are represented by aliases. Whitespace and private paths in displayed excerpts are normalized or redacted.

| Case | Host → guest / automatically selected route | Observed result | Explain / run |
|---|---|---|---|
| 1 | WSL2 x86-64 → ARM64 and RISC-V Linux ELF / QEMU-user and discovered guest sysroot | Both: `3.45.1\|42` | 0 / 0 each |
| 2 | WSL2 Linux → Windows 7-Zip / Wine | CRC32 `18B88D2B` (6031 bytes), `Everything is Ok` | 0 / 0 |
| 3 | Native Windows → WSL2 Linux / WSL2 | GNU sha256sum matched known SHA-256 | 0 / 0 |
| 4 | Native Windows → WSL2 Linux → ARM64 / WSL2 + QEMU-user | `3.45.1\|42` | 0 / 0 |
| 5 | WSL2 Linux with WSLg / native Vulkan, Lavapipe fallback | One 128 × 128 frame with llvmpipe CPU Vulkan | 0 / 0 |
| 6 | WSL2 Linux → Windows Direct3D 11 / Wine + DXVK 2.6.2 + Lavapipe | DirectCompute 5.0, 128 × 128 BC7 DDS, hash below | 0 / 0 |

## Commands and observed output excerpts

### 1. Cross-ISA Linux

From the release checkout in WSL2, the two ELF paths point to the actual SQLite executables under the provisioned ARM64 and RISC-V root filesystems:

```sh
python -B -m chimera explain "$ARM64_SQLITE" -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'
python -B -m chimera run "$ARM64_SQLITE" --trust-input -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'
python -B -m chimera explain "$RV64_SQLITE" -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'
python -B -m chimera run "$RV64_SQLITE" --trust-input -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'
```

Both plans selected `qemu`; each run printed exactly:

```text
3.45.1|42
```

Both stderr streams were empty.

### 2. Windows PE on Linux

The Wine-managed staging directory contained the real 64-bit 7-Zip 25.00 executable and its license. `$WIN_LICENSE` denotes the corresponding Wine-visible Z: path.

```sh
python -B -m chimera explain "$SEVEN_EXE" -- h -scrcCRC32 "$WIN_LICENSE"
python -B -m chimera run "$SEVEN_EXE" --trust-input -- h -scrcCRC32 "$WIN_LICENSE"
```

The Wine route succeeded with its default timeout, no `--timeout` override; observed wall time was 2.576 s.

```text
CRC32             Size  Name
-------- -------------  ------------
18B88D2B          6031  License.txt
...
CRC32  for data:              18B88D2B

Everything is Ok
```

### 3. Linux ELF from native Windows

Using the Ubuntu WSL2 UNC path in native Windows PowerShell:

```powershell
python -B -m chimera explain '\\wsl.localhost\Ubuntu\usr\bin\sha256sum' -- '/mnt/c/Program Files/7-Zip/License.txt'
python -B -m chimera run '\\wsl.localhost\Ubuntu\usr\bin\sha256sum' --trust-input -- '/mnt/c/Program Files/7-Zip/License.txt'
```

Backend `wsl2`. Exact stdout:

```text
3a184aa13dc8ad30734e28ff901b478ccbcb5b41be52427a5e7609c8fd9e5ddb  /mnt/c/Program Files/7-Zip/License.txt
```

### 4. Cross-OS + cross-ISA from native Windows

Here `$ARM64_SQLITE_UNC` is the UNC path under `\\wsl.localhost\Ubuntu\home\<user>\.chimera\runtimes\...\root\usr\bin\sqlite3`, not a Windows executable.

```powershell
python -B -m chimera explain $ARM64_SQLITE_UNC -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'
python -B -m chimera run $ARM64_SQLITE_UNC --trust-input -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'
```

Backend `wsl2+qemu`. Exact stdout, empty stderr:

```text
3.45.1|42
```

### 5. Automatic software Vulkan fallback

`$VKCUBE` points to the locally staged native Vulkan sample. The execution used a live WSLg display, not a headless test.

```sh
python -B -m chimera explain "$VKCUBE" -- --c 1 --width 128 --height 128 --suppress_popups
python -B -m chimera run "$VKCUBE" --trust-input -- --c 1 --width 128 --height 128 --suppress_popups
```

Run stdout empty; exact stderr:

```text
Selected GPU 0: llvmpipe (LLVM 20.1.2, 256 bits), type: Cpu
```

### 6. Direct3D 11 compute via Wine and DXVK

From the isolated texture fixture directory, using the genuine Microsoft DirectXTex texture converter and a 128 × 128 TGA:

```sh
python -B -m chimera explain ./texconv.exe -- -f BC7_UNORM -m 1 -o out texture.tga
python -B -m chimera run ./texconv.exe --trust-input --timeout 150 -- -f BC7_UNORM -m 1 -o out texture.tga
```

The timeout sets only a budget, not the backend. Observed runtime 12.712 s. Actual stdout excerpt:

```text
Microsoft (R) DirectX Texture Converter [DirectXTex] Version 2026.12.15.2
...
reading texture.tga (128x128 R8G8B8A8_UNORM 2D a:Opaque) as
[Using DirectCompute 5.0 on "llvmpipe (LLVM 20.1.2, 256 bits)"]
 (128x128 BC7_UNORM 2D a:Opaque)
writing out\texture.dds
```

Actual stderr excerpts:

```text
info:  DXVK: v2.6.2
info:  D3D11InternalCreateDevice: Using feature level D3D_FEATURE_LEVEL_11_0
info:    Driver : llvmpipe 25.2.8
```

DDS artifact size: **16,532 bytes**. SHA-256:

```text
e15f624bb956c0a417d244d9537c71a4ee7fc530ad0ce7411f8b07c100f51956
```

This is Direct3D software compute through DXVK/Lavapipe on WSLg, not the application's CPU-codec fallback, a physical GPU benchmark, or a DirectX 12/game compatibility claim.

## Package, MCP and CI proof

- Editable install `pip install -e ".[dev]"` installed `chimera-exec 1.5.0`. CLI help, inspect and explain passed.
- On the source-identical predecessor `af3f076`, full `pytest` produced 79 passed, 3 skipped, 34 subtests passed, with zero failures or collection errors. The only source-tree change from `af3f076` to release commit `8c1074b` was the hosted CI workflow.
- Live MCP stdio initialize/list/call succeeded for `inspect`, `explain`, `run`, and `setup` (the last was a plan). The exact CI script produced `CI_MCP_SMOKE_OK`, exit 0; real `bwrap` preflight with `chimera run /usr/bin/true --trust-input --sandbox bwrap` also exited 0. The run returned the asserted `ci-ok` output.
- Execution requires explicit startup executable allowlisting, an unchanged hash, `execute: true` and `trust_input: true`. By default actual MCP execution fails closed without a supported Linux Bubblewrap route. Non-Linux, graphics and unsupported adapter routes require an explicit server-startup `--unsandboxed` opt-out; planning is still available. Tests checked that a sandboxed process could not read a test file in the user's home. No network/sandbox downgrade fallback is implicit.
- The public hosted CI run linked above validates the Ubuntu runner workflow separately; the 6/6 matrix is local hardware evidence, not a claim that hosted CI tests Wine or WSLg.

## Scope and limitations

Chimera orchestrates existing local runtimes, not a universal ISA lifter or a full OS emulator. Runtime availability, system libraries, permissions and guest compatibility still determine what can execute. The matrix does not prove arbitrary applications, real games, hardware-accelerated graphics, DirectX 12, every platform, every architecture, or arbitrary untrusted-code safety. Android APK inspection and platform capability adapters exist; this release evidence does not demonstrate an Android or macOS guest launch, microVM boot, accelerated FEX/Box64/felix86 execution, or transparent binfmt registration on the test machine. Wine and GUI Vulkan interop require their compatible host runtimes and are not covered by the default MCP sandbox.
