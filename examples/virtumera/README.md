# VirtuMera

A tiny original terminal grid puzzle for the CHIMERA binary-only translation demo. Collect three stars (`*`), avoid walls (`#`), and reach the goal (`G`). The player is `@`. The deterministic demonstration runs eight moves; one collides with a wall. All nine boards and scores are rendered from the mutable game state by the guest, rather than embedding a pre-rendered transcript.

This is a freestanding Linux executable: the x86-64 guest contains no libc or external assets and uses only bounded memory, arithmetic, direct control flow, and Linux `write` / `exit`. The original input is compiled and stripped, then given to CHIMERA as ELF machine bytes alone. This is a replay, not an interactive input or rendering-engine compatibility claim.

## Build and demonstrate

Require an x86-64 Linux machine, GNU GCC/binutils, CHIMERA's usual dependencies, an AArch64 cross compiler (or Zig), and `qemu-aarch64` for observing the foreign executable if the test host is x86-64.

From the repository root:

```sh
D="$(mktemp -d)"
as --64 -o "$D/entry.o" examples/virtumera/entry.S
gcc -c -O1 -ffreestanding -fno-builtin -fno-pie -fno-pic \
  -fno-stack-protector -fno-tree-vectorize -fno-asynchronous-unwind-tables \
  -fno-unwind-tables -fno-optimize-sibling-calls -fno-if-conversion \
  -fno-if-conversion2 -fno-jump-tables -fno-tree-switch-conversion \
  -mno-red-zone examples/virtumera/virtumera.c -o "$D/game.o"
ld -m elf_x86_64 -s -static --build-id=none -o "$D/virtumera-x86" \
  "$D/entry.o" "$D/game.o"
"$D/virtumera-x86"
python -m chimera "$D/virtumera-x86" --target aarch64 -o "$D/virtumera-arm"
readelf -h "$D/virtumera-arm"
qemu-aarch64 "$D/virtumera-arm"
python -m unittest discover -s tests -p test_virtumera.py -v
```

QEMU is only an independent foreign-target **execution** oracle on an x86-64 host, not part of translation. The test compares the original and target's exact raw stdout, stderr and status, with an independent Python simulation as well. On a native ARM64 Linux host, the emitted AArch64 ELF can instead be executed directly. Do not claim successful native ARM hardware execution from QEMU alone.

## Reverse direction: original ARM64 guest

`virtumera_arm.S` is an independently authored freestanding AArch64 implementation
of the same fixed eight-move grid puzzle, not compiler-generated output from
`virtumera.c`. It mutates terrain, calculates the score, checks unsigned bounds,
and generates all nine frames from live guest state. It uses the narrow typed-IR
ARM subset, including unsigned-offset LDRB/STRB and conditional B.HS/B.LO.

With an AArch64 GNU cross toolchain, from the repository root:

```sh
D="$(mktemp -d)"
aarch64-linux-gnu-gcc -nostdlib -static -no-pie \
  -Wl,-T,examples/virtumera/virtumera_arm.ld,--build-id=none,-s,-e,_start \
  examples/virtumera/virtumera_arm.S -o "$D/virtumera-arm-original"
readelf -h "$D/virtumera-arm-original"
qemu-aarch64 "$D/virtumera-arm-original"
python -m chimera "$D/virtumera-arm-original" --target x86_64 -o "$D/virtumera-arm-to-x86"
readelf -h "$D/virtumera-arm-to-x86"
"$D/virtumera-arm-to-x86"
python -m unittest discover -s tests -p test_virtumera.py -v
```

The test can also use CHIMERA's configured Zig cross compiler. It compares the
original ARM under QEMU-user, typed-IR reference evaluation and the translated
native x86 executable against the complete independently calculated replay.
QEMU is solely an execution oracle for the original ARM guest; translated
execution runs directly on x86, without emulation. Actual test results should be
reported separately from this documented procedure. This does not demonstrate
same-C compiler coverage, ARM argv/interactive play, or general library support.
