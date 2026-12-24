# Validated program-header metadata

Opt-in Linux entry uses AT_PHDR, AT_PHENT and AT_PHNUM only when
the full raw table lies inside exactly one readable file-backed PT_LOAD.
For ELF ET_EXEC the pointer is the segment VA plus file-offset difference.
This is the [Linux loader's VA calculation](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c#L1111-L1119)
and the [auxiliary entries](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c#L225-L241),
with an intentionally stricter entire-table/unique mapping check.
An optional PT_PHDR must agree exactly. Missing or ambiguous backing
does not expand legacy parser admission and yields no PHDR aux entries;
ElfImage.phdr_issue states the reason. No fake mappings.

`inspect_static_elf(path)` returns StaticELFMetadata, not an ElfImage suitable
for execution. It additionally accepts one bounded PT_TLS descriptor for
inspection only, with valid file/memory extents, alignment, and uniquely
readable file-backed initialized bytes when filesz is nonzero. TLS is still
rejected by load_elf and all existing execution paths; no guest TLS memory,
FS pointer, or syscall has been implemented by this change.

The tests cover synthetic valid, absent, short, ambiguous and inconsistent
PHDR mappings and truncated input, metadata-only TLS, and an owned native
freestanding fixture that reads the three aux entries directly. No new libc
compatibility claim.
