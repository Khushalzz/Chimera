# W9 evidence

Zero receipts on the development Windows host: `wasmtime`, `wasmer`, `dosbox` and `dosbox-x`
are absent (probed with `shutil.which`). Mocked `.wasm`, `.COM`, `MZ`, PE and ELF OSABI
tests in `tests/test_phase2_w9_mesh.py` are **not** execution evidence.

GitHub-hosted verification (`ubuntu-24.04`, DOSBox 0.74-3) produced a genuine DOS execution
receipt: `linux-x86_64-to-dos-dosbox__dos-lab.json` (commit `580bbec`). Because DOS console
output goes to guest VGA rather than host stdout, the guest wrote `RESULT.TXT` via INT 21h
file services into isolated mounted `C:` and the host verified exact bytes
(`CHIMERA_W9_DOS_OK\r\n`) plus clean exit 0. No `-c` shell string is used.

Real receipts are only written by `lab/w9/run_and_record.py` when genuine guest execution
proof is observed. WASM/WASI and non-DOS OS routes still have no receipts. See
`docs/phase2-integration/w9.md`.
