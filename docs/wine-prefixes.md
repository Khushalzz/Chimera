# Persistent, isolated Wine application prefixes

For trusted x64 Windows console applications on x86-64 Linux, Wine receives
a 120-second default deadline (including cold initialization). Other backends
retain the previous 30-second default. An explicit --timeout overrides either.

    python -m chimera explain /path/to/7z.exe -- h -scrcCRC32 License.txt
    python -m chimera run /path/to/7z.exe --trust-input -- h -scrcCRC32 License.txt

The separately verified Wine 9.0 / DXVK 2.6.2 user-local bundle, if present
under ~/.chimera/runtimes/wine-dxvk-9.0-2.6.2, is discovered with exact pinned
provenance, loader, server, zlib, Vulkan utility and archive hashes. Its exact
private relocated wineserver script is validated. No activation script or
global LD_LIBRARY_PATH/PATH override is needed. This is recognition of one
specific separately provisioned verified bundle, not a general Wine installer.
If absent, the existing system Wine route remains available; a known but
damaged bundle fails closed. The private loader is used directly and zlib is
seeded exclusively in a newly initialized prefix, not copied over an existing
Wine installation.

A normal console application's persistent Wine prefix resides under
~/.chimera/prefixes/<identity>/prefix. The identity includes the resolved
application path and SHA256, app-local and cwd-local DLL SHA256s, cwd,
resolved Wine loader/server hashes, and managed runtime version and pins.
These are bounded local fingerprints, not proof of every dynamic dependency.
A per-identity owner-private lock spans initialization, execution and
prefix-scoped server cleanup. Initialization is performed once and metadata
is published only after wineboot creates registry files. Existing incomplete
or mismatched state is preserved and rejected rather than overwritten or
silently retried. The user's normal ~/.wine is not selected.

Use --fresh-prefix for a disposable independent prefix. D3D bridge runs must
use a separate fresh prefix until prefix-private DXVK DLL staging and
per-run logs support safe reuse; normal Wine prefixes never receive DXVK DLLs.
Wine's own internal dosdevice symlinks are expected, but managed directory,
lock and state paths must be local owner-controlled, not symbolic links.
This is not a sandbox, and --trust-input is still required for execution.
