# Owned-fixture coverage profile

Run on the repository's supported x86-64 Linux development host using the
existing GNU binutils/GCC, optional llvmlite JIT, and installed ARM64 cross
compiler plus QEMU-user (for original ARM execution only).

```sh
python scripts/profile_owned.py --trust-owned-fixtures > coverage.json
python scripts/profile_owned.py --trust-owned-fixtures --fixture x86-loop --fixture virtumera
python -m unittest discover -s tests -p test_owned_coverage.py -v
```

The script only accepts a finite allowlist of named, repository-owned sources.
It builds each selected name once in a temporary directory using commands
already exercised by the fixture tests. It never accepts a binary path,
arbitrary compiler command, guest arguments or an external executable.
The deliberately unsupported fixture is **rejection-only**: even if an
admission rule changes later and accepts it, the profiler still never runs it.
Only trust the fixture sources in your own checkout. This is a development
report, not a sandbox or an arbitrary-file analysis service.

The JSON schema records:

- Build/lift phase outcomes, ELF hash, static lifted block count, distinct guest
  PCs, call contexts, and effect/ALU/memory-width/terminator histograms.
- Reference interpretation, native-block DBT, and original native (or ARM
  QEMU-user) execution results with output sizes, SHA-256 and exit status.
  Exact parity is evaluated on the actual byte strings and exit status, not
  merely on the hashes. Unexpected errors and gaps retain their phase and reason.
- Lift time, reference time, JIT total time (including compilation and host
  dispatch), and original execution time. Repeated measurements may vary;
  these are not benchmark speedup claims.
- Per-run compiled-block count, total block visits, unique visited guest PCs,
  successful scalar memory read/write counts, and the ten hottest guest PCs.
  Hot effects and terminator counts are **static across admitted contexts**
  of that PC, not dynamic instruction counts. They suggest investigation targets.
  A high guest-PC visit count alone does not establish an optimization benefit.

All selected names are bounded, deduplicated and processed serially. Existing
DBT budgets apply and each external build/oracle process has a timeout. The
command exits nonzero on missing dependencies, unexpected rejection/admission,
runtime faults, or parity mismatch. A missing tool is not counted as a pass.
