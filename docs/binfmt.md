# Explicit Linux/WSL2 binfmt_misc integration

**Default is dry-run:** from an installed/check-out Chimera, run

    python -m chimera register-binfmt

This reads kernel readiness, emits candidate rule strings, and identifies
existing overlapping rules. No guest, installer, sudo, mount, rule write,
or fallback is run. ELF rules match only little-endian ELF64 ET_EXEC/ET_DYN,
specific foreign e_machine values, and OSABI 0 or 3. A host-native machine
never gets a foreign rule. The PE rule must match MZ because PE's signature
offset is variable; the wrapper then requires a full x86_64 PE32+ console
executable and allowlist. WSL2's normal Windows interop may already own MZ.
Chimera refuses overlapping enabled rules and does not disable or replace
WSLInterop or distro QEMU registrations. Select --kind elf if PE conflicts.

## Administrator setup (not performed automatically)

This is a persistent machine-wide Linux kernel integration, not a sandbox.
It changes exec behavior for matching files even when a guest is denied.
Review the dry-run before deciding to install. For an ordinary interactive
user, explicit chmod +x on an approved executable is still required.
The wrapper refuses root/set-id invocation, recursive dispatch, native ELF
and non-approved guests. It passes argument strings literally; the kernel
replaces custom argv[0] with the filename as normal for no-P binfmt rules.
No O/C/F/P flags, privilege elevation, shell expansion, fallback or retry.

Deploy a reviewed copy of Chimera and its dependencies under an administrator-
owned, non-user-writable prefix (default /opt/chimera). Use a compatible
administrator-managed Python interpreter; a root-managed virtual environment
may be selected with --python. Do not use a user-writable development
checkout or PATH. Render the exact wrapper using the selected paths:

    python -m chimera register-binfmt --render-wrapper

An administrator can save those exact bytes at
/usr/local/libexec/chimera-binfmt with root ownership, mode 0755, no set-id.
The installed wrapper must match this rendering exactly; --wrapper,
--python, --package-root and --policy customize the pinned paths.
Keep all these path components administrator-controlled.

Create an administrator-owned /etc/chimera/binfmt-policy.json (readable by
approved callers, not writable by them). Example structure; replace all
placeholder paths and SHA-256 values with the exact reviewed artifacts:

    {
      "schema": 1,
      "runtime_dirs": ["/usr/bin", "/usr/lib/wine"],
      "entries": [
        {
          "uid": 1000,
          "path": "/opt/approved/app.exe",
          "sha256": "<64 lowercase hex characters>",
          "backend": "wine",
          "root": "/opt/approved",
          "timeout_seconds": 300
        },
        {
          "uid": 1000,
          "path": "/opt/arm64-root/usr/bin/tool",
          "sha256": "<64 lowercase hex characters>",
          "backend": "qemu",
          "root": "/opt/arm64-root",
          "sysroot": "/opt/arm64-root"
        }
      ]
    }

There is no blanket directory or hash-only trust: canonical path, exact
SHA-256 and positive caller UID must all match. The app tree and every
path ancestor must be root-managed; user-writable files/ancestors,
set-id files, escaping symlinks and oversized trees are refused. Use local Linux storage, not WSL DrvFs/Windows mounts or remote filesystems. The
QEMU sysroot for a dynamic ELF must be explicitly approved and contain
the guest. Runtime search uses policy PATH directories, validates the
selected executable, and validates Wine's server or QEMU's native ISA.
Wine uses its fresh-prefix setup/cleanup, not a direct wine invocation.
User-created or mutable private runtimes are intentionally not eligible
for system-wide rules. This policy protects normal transparent dispatch
from accidental unapproved execution, not an adversary controlling their
own namespace/process or a malicious administrator. QEMU/Wine can
still access caller files; -L and Wine prefixes are not sandboxes.

After review, an administrator may explicitly execute the following in
the selected Linux/WSL2 environment with the same customization paths:

    python -m chimera register-binfmt --kind elf --install --ack-system-wide

Use --kind pe only if no conflicting entry exists and a reviewed Wine
policy is configured. No elevation is attempted; running as an ordinary
user fails. To remove only the exact owned rules, using the same wrapper
path and kind:

    python -m chimera register-binfmt --kind elf --unregister --ack-system-wide

These commands write only /proc/sys/fs/binfmt_misc registration entries.
They do not create /etc/binfmt.d files, restart services, mount anything,
or replace other rules. Kernel registrations persist until removed or the
kernel/namespace ends; no reboot persistence is configured. Concurrent
administrator changes are not transactional. Always verify actual kernel
rule state after administration.

The actual WSL2 inspection found enabled WSLInterop-late (MZ, /init,
flags P), so default PE registration conflicts; existing interop is
not modified. Foreign ELF candidates have no conflict in that observed
environment. Registration itself was not attempted.
