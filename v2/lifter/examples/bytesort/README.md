# ByteSort: original binary utility

A real, variable-input freestanding Linux command-line utility. It reads one
argument of at most 64 printable ASCII bytes, computes bubble sort with
shrinking suffixes, then compacts the sorted buffer in-place to remove duplicate
bytes. It prints sorted bytes and sorted unique bytes on two separate lines.
No libc or host file access, and no embedded result. Invalid input exits 2
without output. Ordinary valid input exits 0. Tiny writes are expected to
complete on the captured stdout pipe; no general partial-write-robust CLI claim.

Build and verify on x86-64 Linux with the existing project Python dependencies,
GNU binutils, cross-compilers or Zig, and QEMU-user:

```sh
python scripts/verify_bytesort.py --out ./bytesort-build
```

The script builds a stripped original x86 ELF; independently computes expected
output in Python; runs native, IR evaluation, CLI AOT, both native DBT modes, and
compares six separately emitted cross-target ELF runs for two different inputs.
AOT captures the input argv at translation time; it does not support arbitrary
new host argv on the emitted target. QEMU is only an execution oracle for the
foreign ELFs. Actual results must be reported from running the script; the
presence of this script does not by itself establish that the tests pass.

Manual example (after verification build):

```sh
./bytesort-build/bytesort-x86 'banana!'
python -m chimera run ./bytesort-build/bytesort-x86 --backend dbt --guest-entry --trust-input -- 'banana!'
```

Expected:
```
!aaabnn
!abn
```

This is a purpose-authored utility, not a third-party application or full libc
compatibility demonstration.
