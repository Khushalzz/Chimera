# Persistent user-local QEMU and minimal Linux guest runtime

On an x86-64 Linux process host, including Ubuntu WSL2, inspect the exact
Ubuntu Noble package pins:

    python -m chimera setup --plan

Install both supported foreign guest runtimes:

    python -m chimera setup --trust-sources

Explicit selection is available with --host-os linux --host-isa x86_64
--guest-arch aarch64. The recipe uses pinned official Ubuntu Noble packages
and the host Ubuntu archive keyring, matching package SHA256 and size to signed
InRelease/Packages metadata. Versions are intentionally fixed; if mirrors no
longer carry the exact signed snapshot, supply matching cached metadata rather
than accepting newer unverified artifacts. Ubuntu package copyright notices are
retained; QEMU, glibc and other components have their respective licenses.

For a machine with cached packages and signed archive metadata:

    python -m chimera setup --trust-sources --offline \
        --metadata-dir /path/to/apt/lists \
        --metadata-dir /var/lib/apt/lists \
        --package-cache /path/to/qemu-debs \
        --package-cache /path/to/arm64-debs \
        --package-cache /path/to/riscv64-debs

The command stores verified packages and signed indexes under ~/.chimera/cache,
extracts payloads without executing maintainer scripts, and publishes versioned
roots under ~/.chimera/runtimes via atomic rename. It does not install Debian
packages into the host, register binfmt, run sudo or launch any engine or guest.
A repeat setup verifies the cached tree and can run offline using the durable
cache. It refuses malformed archive paths, traversal, absolute or escaping
links, special files, and collisions. No guest root is a security sandbox.

The ~/.chimera/runtimes/profile.json schema 1 has a tools object mapping
command names (e.g. qemu-aarch64 and qemu-aarch64-static) to
{path,sha256,version,manifest} and a rootfs object mapping guest ISA to
{path,manifest,version}. The companion rootfs.json maps guest ISA to its
absolute directory. A valid bounded guest ancestor is considered first,
so the registry does not hide a separately valid nested rootfs. Each immutable
versioned directory has manifest.json with exact package source URLs, versions,
SHA256, cryptographic index provenance, and a tree hash. execution_validated in
the setup manifest remains false, since installation is not a successful
execution claim. The optional accelerated.json contract is not changed.

The command prints actual installed application paths. On the tested Ubuntu
WSL host, the router found the engine and matching rootfs without a backend,
sysroot option or QEMU on PATH:

    python -m chimera explain ~/.chimera/runtimes/ubuntu-noble-aarch64-*/root/usr/bin/sqlite3 -- -version
    python -m chimera run ~/.chimera/runtimes/ubuntu-noble-aarch64-*/root/usr/bin/sqlite3 --trust-input -- -batch -noheader -list :memory: 'SELECT sqlite_version(),42;'

Use the exact path printed by setup if several versioned roots exist.
This rootfs is a minimal SQLite/glibc workload runtime, not a complete Ubuntu
distribution or arbitrary dependency resolver. A guest app must be within its
matching rootfs. Real ARM64 and RV64 SQLite transactions were verified on x86-64
WSL; this is backend-assisted execution, not CHIMERA AOT/JIT or testing on
physical ARM/RISC-V devices.

Wine and DXVK require separately verified dependency closures and validated
launch/prefix/graphics integration. This Linux setup recipe does not download,
install or advertise those components as operational. Keep separately verified
runtime files under ~/.chimera/runtimes, retaining upstream package/asset
provenance and license notices. If a validated private Wine/DXVK bundle has an
activation script, activate only that specific trusted bundle in the current
shell; do not overwrite the QEMU profile. No proprietary OS redistribution.
