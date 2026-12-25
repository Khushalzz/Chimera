# VirtuMera MiniVM: a tiny nested emulator

An original fixed-ROM, CHIP-8-inspired interpreter written in freestanding C,
compiled to an x86-64 Linux ELF and then translated by CHIMERA into other
architectures. It is an actual interpreter inside the translated program:
virtual instructions are fetched from bytes, decoded, then applied to 16
8-bit virtual registers, a virtual program counter, index and display state.
The built-in program clears the screen, loads coordinates, draws an original
three-pixel sprite, adjusts coordinates, draws again, then XOR-erases a row and
halts. Four rendered frames show the changing 8×8 framebuffer and collision
flag (0, 0, 0, 1). No prerecorded display output or external emulator.

Supported instruction subset:

| Instruction | Meaning |
| --- | --- |
| 00E0 | Clear virtual display |
| 6xnn | Load 8-bit immediate into Vx |
| 7xnn | Add immediate modulo 256 |
| Annn | Set virtual sprite address I |
| Dxy1 | XOR one eight-bit sprite row at Vx,Vy; set VF on collision |
| 00FD | Halt (Super-CHIP convention) |

The display is reduced to 8×8 with wrapping, not the historical CHIP-8 64×32.
The VM is bounded to its own 22-byte instruction stream, one original sprite
byte, 64-step budget, nine-frame cap, explicit index bounds and rejects
unsupported instructions. It is not a complete CHIP-8 emulator: no ROM loader,
keyboard, timers, sound, jumps, subroutines, general RAM, third-party ROMs or
arbitrary bytecode execution. No mGBA/GBA compatibility claim.

## Run the tests

From the repository root on x86-64 Linux with the usual CHIMERA dependencies,
GCC/binutils, both static cross-compilers and QEMU foreign execution oracles:

```sh
PYTHONPATH=tests:. python -m unittest -v \
  test_virtumera.VirtuMeraTests.test_mini_vm_native \
  test_virtumera.VirtuMeraTests.test_mini_vm_aot_foreign \
  test_virtumera.VirtuMeraTests.test_mini_vm_dbt
```

## Run the actual original and translated VM

```sh
D="$(mktemp -d)"
as --64 -o "$D/entry.o" examples/virtumera/entry.S
gcc -c -O1 -ffreestanding -fno-builtin -fno-pie -fno-pic \
  -fno-stack-protector -fno-tree-vectorize -fno-asynchronous-unwind-tables \
  -fno-unwind-tables -fno-optimize-sibling-calls -fno-if-conversion \
  -fno-if-conversion2 -fno-jump-tables -fno-tree-switch-conversion \
  -mno-red-zone examples/virtumera/mini_vm.c -o "$D/vm.o"
ld -m elf_x86_64 -s -static --build-id=none -o "$D/virtumera-vm-x86" \
  "$D/entry.o" "$D/vm.o"
"$D/virtumera-vm-x86"
python -m chimera "$D/virtumera-vm-x86" --target aarch64 -o "$D/virtumera-vm-arm"
python -m chimera "$D/virtumera-vm-x86" --target riscv64 -o "$D/virtumera-vm-rv"
qemu-aarch64 "$D/virtumera-vm-arm"
qemu-riscv64 "$D/virtumera-vm-rv"
python -m chimera run "$D/virtumera-vm-x86" --backend dbt --trust-input
```

QEMU is only an independent foreign-target execution oracle. AOT translation
accepts the stripped original x86 ELF bytes, not the C source. Tests compare
the native guest, translated ARM/RISC-V executables and JIT runtime to an
independent Python bytecode interpreter, including exact stdout, stderr
and exit status. Native foreign hardware execution requires actual matching
hardware and is not established by QEMU alone.
