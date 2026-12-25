# VirtuMera

A tiny original terminal grid puzzle for the CHIMERA binary-only translation demo. Collect three stars (`*`), avoid walls (`#`), and reach the goal (`G`). The player is `@`. The deterministic demonstration runs eight moves; one collides with a wall. All nine boards and scores are rendered from the mutable game state by the guest, rather than embedding a pre-rendered transcript.

This is a freestanding Linux executable: the x86-64 guest contains no libc or external assets and uses only bounded memory, arithmetic, direct control flow, and Linux `write` / `exit`. The original input is compiled and stripped, then given to CHIMERA as ELF machine bytes alone. The default entry demonstrates a deterministic replay. The separate process-entry variant below accepts a real move string via argv; neither variant provides an interactive input loop or rendering-engine compatibility.

## One-command verified build (recommended)

On x86-64 Linux with GNU GCC/binutils, CHIMERA dependencies, static cross
compilers (GNU or Zig) for ARM64 and RV64, and both QEMU user-mode execution
oracles installed, run from the repository root:

```sh
python scripts/build_virtumera.py --out ./virtumera-build
python scripts/build_virtumera.py --out ./virtumera-my-moves --moves RDL
```

Each command creates a *new* directory containing the original stripped x86-64
guest ELF, three AOT translated ELFs (x86-64, AArch64, RV64), actual execution
stdout/stderr files for each and a JSON manifest with binary SHA-256, sizes,
guest argv snapshot, execution method, exit status and exact byte-and-status
parity. The native game and translated x86 run directly; QEMU executes the two
foreign ELFs for comparison only, and is not a translation backend. The script
prints the actual reference replay and returns 0 for verified parity even if
the puzzle was legitimately lost (the recorded game exit is 1). It returns
nonzero for mismatch or build/dependency errors. No external binary input is
accepted. Choose a fresh output path for each run; existing directories are
refused. Reproducibility requires the same compiler versions and argv snapshot,
including the original executable's path; the manifest records actual hashes,
not a claim of identical binaries across toolchains or paths.

## Build and demonstrate manually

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

If the GNU cross compiler is absent, the pinned Zig Python package from
`requirements-cross.txt` can build the same original ARM guest. Replace only
the GNU cross compiler invocation above with:

```sh
python -m ziglang cc -target aarch64-linux-musl -nostdlib -static -no-pie \
  -Wl,-T,examples/virtumera/virtumera_arm.ld,--build-id=none,-s,-e,_start \
  examples/virtumera/virtumera_arm.S -o "$D/virtumera-arm-original"
```

Continue with the same readelf, QEMU, translation and native x86 commands.
The test can also use CHIMERA's configured Zig cross compiler. It compares the
original ARM under QEMU-user, typed-IR reference evaluation and the translated
native x86 executable against the complete independently calculated replay.
QEMU is solely an execution oracle for the original ARM guest; translated
execution runs directly on x86, without emulation. Actual test results should be
reported separately from this documented procedure. This does not demonstrate
same-C compiler coverage, ARM argv/interactive play, or general library support.


## Scripted stdin replay (DBT only)

With bounded virtual-input support integrated, the original game also accepts
one line from Linux stdin. Build a separate owned guest using the same game
object from the manual build above:

```sh
as --64 -o "$D/entry_stdin.o" examples/virtumera/entry_stdin.S
ld -m elf_x86_64 -s -static --build-id=none -o "$D/virtumera-stdin-x86" \
  "$D/entry_stdin.o" "$D/game.o"
printf 'RRRDDRD\n' | "$D/virtumera-stdin-x86"
python -m chimera run "$D/virtumera-stdin-x86" --backend dbt --trust-input --stdin-text RRRDDRD
```

The guest reads one byte at a time until newline or EOF, accepting at most eight
uppercase R/L/U/D characters. An empty line or empty EOF plays zero moves, not
the built-in winning replay. A ninth move, embedded NUL, or other invalid byte
causes usage/status 2. A second line is ignored. Native output is the same
board engine as before. CHIMERA passes only the explicit finite virtual stdin
bytes to this guest, not the host's real file descriptor or keyboard. This
is scripted input for DBT and not a live interactive game or AOT stdin feature.
