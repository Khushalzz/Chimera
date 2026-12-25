# W6 evidence

Zero receipts on the development host: it is x86_64 Windows, so FEX-Emu, Box64, Box86
and felix86 all honestly report `incompatible`. The plan/run logic, security hardening and
RISC-V ISA parser are covered by `tests/test_phase2_w6_accelerated.py` and
`tests/test_accelerated.py`; those are not execution evidence.

Real receipts can only be produced on an upstream-supported host (e.g. ARM64 Linux with
Box64) via `lab/w6/run_and_record.py`.
