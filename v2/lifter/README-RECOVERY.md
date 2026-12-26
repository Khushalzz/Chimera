# Restored CHIMERA lifter (v2 development component)

Restored verbatim from commit `61113d6460851e469bd3572de4cfa5685ea522a9`.

Why `61113d6` and not `archive/lifter-research/` alone:
- Commit `7010b7d` moved the lifter into `archive/lifter-research/` but left
  `chimera/__main__.py`, `chimera/runner.py`, and `chimera/metadata.py` at the repository root,
  causing 33+ `ModuleNotFoundError: No module named 'chimera.__main__'` errors in tests.
- `61113d6` is the exact tree that recorded **383/383 regression tests passing, zero skips**
  (`docs/sprint-application-3.md`).

`archive/lifter-research/` on `main` is left untouched as historical evidence.
This directory `v2/lifter/` is the isolated active v2 Python reference/oracle engine.
