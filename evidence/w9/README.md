# W9 evidence

Zero receipts on the development host: `wasmtime`, `wasmer`, `dosbox` and `dosbox-x` are
absent (probed with `shutil.which`). `tests/test_phase2_w9_mesh.py` (23 tests) uses
hand-encoded `.wasm`, `.COM`, `MZ`, PE and ELF OSABI fixtures with mocked subprocesses;
those are **not** execution evidence.

Real receipts are only written by `lab/w9/run_and_record.py` when a guest actually
executes and prints its expected marker. See `docs/phase2-integration/w9.md` for the
hosted-runner verification job.
