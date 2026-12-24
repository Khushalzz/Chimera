# VirtuMera

A tiny original terminal grid puzzle for the CHIMERA binary-only translation demo. Collect three stars (`*`), avoid walls (`#`), and reach the goal (`G`). The player is `@`. The deterministic demonstration runs eight moves; one collides with a wall. All nine boards and scores are rendered from the mutable game state by the guest, rather than embedding a pre-rendered transcript.

This is a freestanding Linux executable: the x86-64 guest contains no libc or external assets and uses only bounded memory, arithmetic, direct control flow, and Linux `write` / `exit`. The original input is compiled and stripped, then given to CHIMERA as ELF machine bytes alone. The default entry demonstrates a deterministic replay. The separate process-entry variant below accepts a real move string via argv; neither variant provides an interactive input loop or rendering-engine compatibility.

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

## Play your own moves (argv variant)

Build the same original game core with the alternative entry object, using the build directory from the preceding example.

```sh
as --64 -o "$D/entry_argv.o" examples/virtumera/entry_argv.S
ld -m elf_x86_64 -s -static --build-id=none -o "$D/virtumera-user-x86" \
  "$D/entry_argv.o" "$D/game.o"
"$D/virtumera-user-x86" RRRDDRD    # win (seven moves)
"$D/virtumera-user-x86" RDL       # lose; see computed board and score
"$D/virtumera-user-x86" ""        # no moves
```

Use one argument of at most eight uppercase characters: R/L/U/D. No arguments runs the original replay. Invalid characters, more than eight moves, or multiple arguments result in a usage message and exit 2. The result exits 0 for a solved puzzle and 1 otherwise. The input is validated before rendering; it is a fixed-length replay supplied by you, not yet a live stdin game.

With the CHIMERA process-entry `guest_argv` integration, create a target executable using your chosen argument snapshot:

```sh
python - "$D" <<'PY'
from pathlib import Path
import os, sys
from chimera.__main__ import translate
d = Path(sys.argv[1])
src = d / "virtumera-user-x86"
dest = d / "virtumera-user-arm"
translate(src, dest, "aarch64", guest_argv=(os.fsencode(src), b"RRRDDRD"))
PY
qemu-aarch64 "$D/virtumera-user-arm"
```

The output target receives the explicit initial guest argv snapshot captured during translation. It does not yet read new host arguments from its own command line. To play a different move sequence, run the native x86 input with new arguments, or generate a new target path with a different guest argv snapshot. The alternative entry does actual guest-side argument scanning; move selection is not an output string precomputed during translation.
