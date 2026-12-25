# D3D11 bridge via Wine and DXVK (bounded Milestone 4)

Chimera uses a verified official DXVK 2.6.2 Windows x64 archive for selected
Windows D3D11 applications on x86-64 Linux. This is external Win32/API
compatibility; it neither rewrites PE to ELF nor translates CPU instructions.
No D3D8/9/10/12, vkd3d-proton, physical-GPU-performance, GUI-game compatibility,
or arbitrary application compatibility claim follows.

- The official DXVK release archive is checked against SHA-256
  17761876556afd55736cb895d184f5a1c55d43350f1b1e3b129f8d28706d7992.
  Source and license: https://github.com/doitsujin/dxvk/releases/tag/v2.6.2
  (zlib/libpng). Only the exact x64 d3d11.dll and dxgi.dll members are read;
  their machine/header and hashes are checked again before launch.
- Normal PE and delayed import metadata are bounded; pefile is supported but
  the lightweight parser handles those tables when the dependency is missing.
  Imports are hints, not proof of runtime use. Microsoft DirectXTex's exact
  official texconv.exe (release dec2026) is an additional vetted BC6H/BC7
  DirectCompute profile because its source explicitly uses LoadLibraryW for
  d3d11.dll. The SHA-256 is 0b45ededa2cd2ef99e90bdbbc4c201ed96e1cf6497ce188c8a6aedca91f7fa3c.
  Source/official download: https://github.com/microsoft/DirectXTex/releases/tag/dec2026
  (MIT); source https://github.com/microsoft/DirectXTex/blob/dec2026/Texconv/texconv.cpp.
- Explicit D3D11 imports or that exact dynamic workload profile choose DXVK.
  GUI, OpenGL/EGL, DXGI and similar hints trigger a diagnostic GPU preflight,
  not indiscriminate DXVK DLL overrides. Direct Vulkan imports preflight the
  Vulkan runtime. Missing/ambiguous Vulkan selection fails closed where a
  Vulkan bridge is required. A local X11 socket is required for Wine/DXVK
  WSI before guest launch; host enumeration alone does not prove WineVulkan
  WSI or D3D application feature support.
- The verified Lavapipe ICD selection is child-only. Native-only d3d11,dxgi
  override prevents Wine builtin-DLL fallback. The bridge stages only inside
  an isolated prefix after initialization, replaces symlink entries rather
  than opening their targets, and does not modify host Windows DLLs or global
  Wine settings. No automatic retry after the guest starts. The runtime log
  is bounded and forwarded as diagnostic evidence, not a universal success
  assertion. Wine is not a sandbox; --trust-input remains mandatory.

## Local runtime and proof

The private runtime is provisioned under the user's durable
~/.chimera/runtimes/wine-dxvk-9.0-2.6.2 directory in the WSL2 environment.
APT package payloads were checked against signed Ubuntu Noble metadata,
then extracted without global installation. Its provenance.json records
all package versions/digests; the private wineserver wrapper relocation
has an independent hash audit. Its activate.sh configures the private
runtime paths, CHIMERA_DXVK_ARCHIVE, private pefile/Capstone dependencies,
and the existing pinned Vulkaninfo diagnostic. Package provisioning can
be separately integrated with chimera setup. The app need not be given
a backend, sysroot, or graphics-selection argument.

With a verified runtime, existing local WSLg/X11 display and input TGA:

    python -m chimera explain ./texconv.exe -- -f BC7_UNORM -m 1 -o out texture.tga
    python -m chimera run ./texconv.exe --trust-input --timeout 150 -- -f BC7_UNORM -m 1 -o out texture.tga

The unmodified Microsoft texconv 2026.12.15.2 real workload achieved:

- [Using DirectCompute 5.0 on "llvmpipe (LLVM 20.1.2, 256 bits)"];
- DXVK v2.6.2 logs: WineVulkan, VK_KHR_surface and VK_KHR_win32_surface enabled,
  llvmpipe Mesa 25.2.8, D3D feature level 11.0;
- 128x128 BC7_UNORM DDS output, 16,532 bytes;
  SHA-256 e15f624bb956c0a417d244d9537c71a4ee7fc530ad0ce7411f8b07c100f51956;
- independent Pillow BC7 decode: 12,836 distinct pixels, alpha min 255,
  RMSE 0.71068, max absolute component error 6.

This is genuine D3D11 compute through the Vulkan bridge using **software
Lavapipe**, not hardware GPU acceleration. Before WSLg was supplied, WineVulkan
lacked VK_KHR_surface and the application internally fell back to its CPU
codec. That distinct failed proof cannot be counted. A separate diagnostic
compiled from examples/winevulkan_wsi.c with the installed MSVC verified
both WineVulkan surface extensions using the local WSLg display and
Lavapipe prior to the separately authorized successful run. It is a
diagnostic, not the application benchmark.

Existing real 7-Zip 25.00 and Microsoft texconv imports were compared on the
bounded parser and the separately verified pefile package, matching exactly
(5 and 18 named normal imports respectively, zero delayed descriptors).
The unsupported/dynamic cases are expressly labeled, not reconstructed.

If integrating persistent prefix reuse separately, key prefixes by engine and
bridge version/profile, or keep the D3D11 route on a dedicated fresh prefix.
Never leave DXVK-native DLLs in a console-only Wine prefix or reuse a
prefix already in use. Per-run logs must not overwrite previous evidence.
