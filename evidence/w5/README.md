# W5 evidence

Zero receipts on the development host: no `qemu-system-*` binaries are installed and
`wsl.exe` is blocked by the sandbox policy (not retried). Mocked plan/argv/capture tests
live in `tests/test_phase2_w5_system_vm.py` and `tests/test_phase2_w5_routes.py`; they
are **not** execution evidence.

Real receipts are only written by `lab/w5/run_and_record.py` when a guest actually
executes and prints `CHIMERA_W5_SERIAL_OK` with the expected `isa-debug-exit` status.
