# W6 lab guests

- `hello-x86_64.c`: static x86_64 CLI guest printing `CHIMERA_LAB_OK arch=x86_64 ...`.
- `hello-i386.c`: 32-bit x86 CLI guest for Box86 verification.
- `run_and_record.py`: selects an admitted translator via `chimera.accelerated.preflight_translators`
  and executes it through `run_accelerated`, capturing the real child output and emitting a
  schema-1 receipt in `evidence/w6/` only when `CHIMERA_LAB_OK` and exit status 0 are observed.

Cross-compile on an ARM64 host:

```bash
x86_64-linux-gnu-gcc -static -O2 lab/w6/hello-x86_64.c -o "$RUNNER_TEMP/hello-x86_64"
python lab/w6/run_and_record.py --backend box64 --guest "$RUNNER_TEMP/hello-x86_64"
```
