# W9 lab fixtures

- `build_wasm.py`: hand-encodes a minimal WASI preview1 core module (no `.wat` compiler needed).
- `build_dos.py`: hand-assembles a 32-byte DOS `.COM` printing `CHIMERA_W9_DOS_OK` via
  `int 21h AH=09h` and exiting via `int 21h AH=4Ch`.
- `run_and_record.py`: executes a built fixture through `plan_wasm`/`run_wasm` or
  `plan_dos`/`run_dos` and writes a schema-1 receipt only when the real child output
  contains the expected marker and the exit status is 0. Never commit generated binaries.

```bash
python lab/w9/build_wasm.py --out "$RUNNER_TEMP/hello.wasm"
python lab/w9/run_and_record.py wasm --artifact "$RUNNER_TEMP/hello.wasm" --marker CHIMERA_W9_WASM_OK
python lab/w9/build_dos.py --out "$RUNNER_TEMP/HELLO.COM"
python lab/w9/run_and_record.py dos --artifact "$RUNNER_TEMP/HELLO.COM" --marker CHIMERA_W9_DOS_OK
```
