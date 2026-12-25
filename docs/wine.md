# Windows console programs under Wine

The Wine backend targets Linux x86-64 and a trusted x86-64 Windows PE32+
console EXE. It uses external Wine for Windows API compatibility on the same
CPU architecture. There is no CPU emulation, Chimera lifting, GUI or GPU
compatibility claim. Explain checks format, host and tool availability.
It does not verify every section, DLL, runtime import or CPU feature.
PE inputs select Wine automatically. Other formats require explicit selection.

Put a matching wine64 (or wine) and wineserver64 (or wineserver) on PATH.
Use a trusted build, working directory, prefix storage and dependencies.
The process can access host files and the network. A prefix is **not a sandbox**.
Each run gets a fresh temporary prefix. User WINE* overrides are discarded.
The architecture is win64, debug tracing is off and Mono and Gecko overrides
disable their installation prompts. Setup runs wineboot with no caller input.
The EXE inherits the caller's working directory, standard streams and literal
arguments after the delimiter. Failure never triggers another backend.

The timeout covers initialization and execution. Allow time for cold startup.
Afterwards the runner asks that prefix's wineserver to stop and wait with
separate five-second cleanup timeouts, then removes the prefix. This profile
targets foreground tools. Settings and files inside the prefix do not persist.
Host-side writes survive errors and timeouts.

## Reproducing the 7-Zip check

The tested Windows 7-Zip 25.00 x64 files were copied unchanged with License.txt
into Linux storage on Ubuntu 24.04 WSL2. Direct execution from the Windows
mount timed out. The private extraction of Ubuntu Wine 9.0 required the
matching wineserver64 and the x64 zlib1.dll from libz-mingw-w64 copied to
the new prefix's system32 before wineboot by a local launcher. The standard
Wine installation path was not tested. No Wine, DLL or application is bundled.

Run from the directory containing those three files, with the checkout on
PYTHONPATH. The checksum exits 0, gives CRC32 18B88D2B for the 6031-byte
License.txt, and produces empty stderr. Direct Windows and Wine stdout both
contained 359 bytes with SHA-256
2c5c3a1d7ec97eb394291ded8ef3e3bd9a3e3f8129bcc56d9fbb1c81c9cd447a.

    python -m chimera explain ./7z.exe -- h -scrcCRC32 License.txt
    python -m chimera run ./7z.exe --trust-input --timeout 95 -- h -scrcCRC32 License.txt

For the archive test, run scripts/verify_7zip_backend.py on Windows with
--route native, then on Linux with --route wine --repo . --reference native.json
using the first run's UTF-8 JSON report. Both runs require --exe, --sha256,
--dll-sha256, --expect-version 25.00 and --provenance. Verify the hashes
and license independently before running. The tested digests were

- 7z.exe  634d38c0c414178e2f35de5cc0fb29aa082eec227e630c4481e1af7694980ac9
- 7z.dll  1d3bd7cfcb033c61966c890953919be21561590b95b63f9226809e92d79afd2a

Creation, technical listing, integrity test and extraction each returned
zero with no stderr. The test compares normalized application results,
member names, lengths and CRCs, independently reads the ZIP with Python
and verifies extracted bytes. Archive timestamps can vary.
