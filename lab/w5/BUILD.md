# W5 lab fixtures

- `guest_serial.asm`: readable 32-bit Multiboot v1 source for the bare-metal COM1 + `isa-debug-exit` probe.
- `build_fixture.py`: emits the equivalent 32-byte-header + 32-bit code Multiboot image in pure Python
  (no assembler required; QEMU x86 `-kernel` rejects raw 16-bit flat files).
  Never commit the generated `.bin`.
- `run_and_record.py`: plans and launches the probe through `chimera.system_vm` and writes a
  schema-1 receipt to `evidence/w5/` **only** when the guest actually printed
  `CHIMERA_W5_SERIAL_OK` and exited with status 1 (`isa-debug-exit` value 0).
- `avf_helper.swift` + `avf_helper.entitlements`: self-authored Apple Virtualization Framework
  helper matching `render_avf_command` exactly (`--memory-mib`, `--cpus`, `--kernel`,
  `--initrd`, `--cmdline`, `--disk`, `--serial-log`, `--stop-file`). Requires macOS 13+,
  `swiftc`, `codesign` and the `com.apple.security.virtualization` entitlement. Chimera never
  compiles, signs or downloads the helper; the operator pins its SHA-256 via
  `CHIMERA_AVF_HELPER_SHA256`.

## Quick verification on a Linux host with QEMU

```bash
python lab/w5/build_fixture.py --out "$RUNNER_TEMP/chimera-w5-probe.bin"
python lab/w5/run_and_record.py --accel tcg
```
