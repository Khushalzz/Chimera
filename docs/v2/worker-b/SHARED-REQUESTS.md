# Worker B — Shared Change Requests

No edits to shared files (`x86_lifter.py`, `elf.py`, `c_lowerer.py`,
`ir/schema.py`, `ir/reference.py`) were needed.

Review notes for integration:

- `win32_abi.py` emits hidden scratch registers named `w32_t0`..`w32_t3` in
  `ir.Program.registers` (declared 64-bit, written before read) to carry the
  `WriteFile` handle/pointer/length and the `lstrlenA` loop counter across
  synthetic expansion blocks. All nodes/effects are existing schema v1 types;
  `ir.validate` passes. If a future schema restricts registers to architectural
  names, a proper block-parameter mechanism should replace this.
- `win32_abi.py` reuses `x86_lifter.Builder`, `Facts`, `decode`, `lower`,
  `Unsupported`, `REGS`, `MASK`, `STACK_LO` as read-only imports. No behavior of
  the shared lifter is modified.
- `PeImage` deliberately returns `chimera.elf.Segment` instances so
  `ir.validate` and `c_lowerer` accept mapped PE sections unmodified.
