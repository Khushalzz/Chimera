# Explicit static TLS metadata loading

Ordinary load_elf/load_supported_elf still reject PT_TLS. The explicit
allow_tls_metadata=True path accepts only static x86-64 ET_EXEC, validates
one bounded TLS descriptor and requires an unambiguous readable PHDR table.
Initialized TLS bytes must belong to a unique readable file-backed PT_LOAD
at the correct guest VA and file-offset relation. Validated PT_LOAD segments
are unchanged; no extra region is added for TLS, no TCB/thread-pointer is
created, and no host FS register is modified. Template extent/alignment are
capped at 4 MiB for this runtime profile; the inspection-only path remains
separate. Dynamic linking, PT_INTERP, PT_DYNAMIC, PIE, and foreign TLS
remain rejected.

The attached ElfImage.tls descriptor is admitted by static x86 lifting only
with the explicit Linux process-entry and virtual runtime profile. Dynamic
lifter rejects it. Runner activates the metadata loader only when BOTH
--guest-entry and --linux-runtime are selected, and direct translate does
the same only with explicit guest_argv plus runtime. Existing CLI safety
gates and --trust-input requirements remain; no hidden fallback.

Owned diagnostic assembly contains .tdata/.tbss and inspects AT_PHDR and
AT_PHNUM to locate PT_TLS, reads template bytes from existing PT_LOAD memory,
and returns42 with those bytes. It never sets host FS or initializes libc.
Test compares native, reference, native C and optional DBT outputs, verifies
default rejection and PHDR ambiguity/missing failures. This is a metadata
test, not actual TLS initialization or malloc/libc compatibility.
