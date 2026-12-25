# W5 evidence

Zero receipts on the development Windows host: no `qemu-system-*` binaries are installed
and `wsl.exe` is blocked by the sandbox policy (not retried). Mocked plan/argv/capture
tests live in `tests/test_phase2_w5_system_vm.py` and `tests/test_phase2_w5_routes.py`;
they are **not** execution evidence.

GitHub-hosted verification (`ubuntu-24.04`, QEMU-system 8.2.2 TCG) produced a genuine
bare-metal Multiboot probe receipt:
`linux-x86_64-to-linux-x86_64-qemu-system__guest-serial.json` (commit `580bbec`).
It proves COM1 serial output `CHIMERA_W5_SERIAL_OK` and guest-initiated `isa-debug-exit`
(exit status 1), not a guest OS or application.

Real receipts are only written by `lab/w5/run_and_record.py` when a guest actually
executes and prints `CHIMERA_W5_SERIAL_OK` with the expected `isa-debug-exit` status.
