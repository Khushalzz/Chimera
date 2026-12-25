# CSVStat — separately compiled original C utility

This freestanding C command-line application reads one CSV argument containing
one to eight fields, each one to three decimal digits. It computes count, min,
max, sum and integer average, formats them as four-digit decimal fields, and
prints one line. Invalid input exits 2 without output. The parser and decimal
formatter are in a separately compiled mini-library; the app is not a hand-written
assembly algorithm, does not use libc, and does not embed any result. The
existing owned Linux process entry and write/exit assembly bridge is reused.

Example input `7,12,5` yields:

```
count=0003 min=0005 max=0012 sum=0024 avg=0008
```

On x86-64 Linux with GNU GCC/binutils, pinned CHIMERA dependencies, supported
cross compilers or Zig, and QEMU-user, run from the repository root:

```sh
python scripts/verify_csvstat.py --out ./csvstat-build
```

The verifier compiles and links two independent C objects and the established
process entry, strips the executable, computes an independent Python oracle,
and runs the guest's ELF bytes only through the actual CLI AOT and both DBT
modes, IR evaluator, and emitted ELF x86/AArch64/RV64 architecture checks.
Foreign binaries run under QEMU-user as an execution oracle; no QEMU
translation fallback. AOT captures argv at translation, not host argv later.

This is a purpose-authored realistic utility with a minimal library, not a
third-party app or full libc compatibility. The verifier must actually run
successfully before claiming translation parity.
