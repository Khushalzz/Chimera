"""Owned game: native x86-64 source build, binary-only AOT to AArch64."""
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from chimera.__main__ import compiler_for, translate, verify_target

GAME = Path(__file__).resolve().parents[1] / "examples" / "virtumera"
FLAGS = [
    "-ffreestanding", "-fno-builtin", "-fno-pie", "-fno-pic",
    "-fno-stack-protector", "-fno-tree-vectorize",
    "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
    "-fno-optimize-sibling-calls", "-fno-if-conversion",
    "-fno-if-conversion2", "-fno-jump-tables", "-fno-tree-switch-conversion",
    "-mno-red-zone",
]


def expected_replay():
    # Independent Python board engine, not the output of the compiled C.
    board = [list(row) for row in (
        "########", "#..*...#", "#.##...#",
        "#...**.#", "#...#G.#", "########",
    )]
    score = 0
    r, c = 1, 1
    snapshots = []

    def render(turn):
        rows = [row.copy() for row in board]
        rows[r][c] = "@"
        return (f"VirtuMera turn={turn} score={score}\n"
                + "\n".join("".join(row) for row in rows) + "\n\n")

    snapshots.append(render(0))
    for turn, move in enumerate("RRDRDDRD", 1):
        dr, dc = {"R": (0, 1), "L": (0, -1),
                  "D": (1, 0), "U": (-1, 0)}[move]
        nr, nc = r + dr, c + dc
        if board[nr][nc] != "#":
            r, c = nr, nc
            if board[r][c] == "*":
                score += 1
                board[r][c] = "."
        snapshots.append(render(turn))
    assert (r, c, score) == (4, 5, 3)
    assert snapshots[2].splitlines()[1:] == snapshots[3].splitlines()[1:]
    return ("".join(snapshots) + "Solved: all stars collected.\n").encode("ascii")


def run(cmd):
    return subprocess.run([str(a) for a in cmd],
                          capture_output=True, timeout=240)


class VirtuMeraTests(unittest.TestCase):
    def setUp(self):
        if (platform.system() != "Linux" or
                platform.machine().lower() not in ("x86_64", "amd64")):
            self.skipTest("native x86-64 Linux reference required")
        if not all(shutil.which(x) for x in ("gcc", "as", "ld")):
            self.skipTest("GCC and GNU binutils required")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def build(self):
        entry = self.work / "entry.o"
        game = self.work / "game.o"
        source = self.work / "virtumera-x86"
        for cmd in (
            ["as", "--64", "-o", entry, GAME / "entry.S"],
            ["gcc", "-c", "-O1", *FLAGS, GAME / "virtumera.c", "-o", game],
            ["ld", "-m", "elf_x86_64", "-s", "-static", "--build-id=none",
             "-o", source, entry, game],
        ):
            p = run(cmd)
            self.assertEqual(p.returncode, 0, p.stderr)
        verify_target(source, "x86_64")
        return source

    def test_native_replay(self):
        src = self.build()
        p = run([src])
        self.assertEqual((p.stdout, p.stderr, p.returncode),
                         (expected_replay(), b"", 0))

    def test_owned_arm_guest_to_x86_native(self):
        # Independent AArch64 assembly game, not same-C cross-compilation.
        qemu = shutil.which("qemu-aarch64")
        if not qemu:
            self.skipTest("qemu-aarch64 original ARM execution oracle required")
        try:
            cc = compiler_for("aarch64")
        except RuntimeError:
            self.skipTest("AArch64 assembler/linker required")
        src = self.work / "virtumera-arm-original"
        result = run([*cc, "-nostdlib", "-static", "-no-pie",
                      f'-Wl,-T,{GAME/"virtumera_arm.ld"},--build-id=none,-s,-e,_start',
                      GAME/"virtumera_arm.S", "-o", src])
        self.assertEqual(result.returncode, 0, result.stderr)
        verify_target(src, "aarch64")
        original = run([qemu, src])
        self.assertEqual((original.stdout, original.stderr, original.returncode),
                         (expected_replay(), b"", 0))
        from chimera.elf import load_arm_elf
        from chimera.arm_lifter import lift_arm_image
        from chimera.ir.reference import ir_eval
        oracle = ir_eval(lift_arm_image(load_arm_elf(src)))
        self.assertEqual((oracle.stdout, oracle.stderr, oracle.status),
                         (expected_replay(), b"", 0))
        dest = self.work / "virtumera-arm-to-x86"
        translate(src, dest, "x86_64")
        verify_target(dest, "x86_64")
        native = run([dest])  # no QEMU in translation or translated execution
        self.assertEqual((native.stdout, native.stderr, native.returncode),
                         (original.stdout, original.stderr, original.returncode))

    def test_aot_aarch64_exact_parity(self):
        qemu = shutil.which("qemu-aarch64")
        if not qemu:
            self.skipTest("qemu-aarch64 foreign execution oracle required")
        try:
            compiler_for("aarch64")
        except RuntimeError:
            self.skipTest("AArch64 cross compiler required")
        src = self.build()
        expected = run([src])
        self.assertEqual((expected.stdout, expected.stderr, expected.returncode),
                         (expected_replay(), b"", 0))
        dest = self.work / "virtumera-arm"
        # Binary input alone: translation calls the actual compiler, not QEMU.
        translate(src, dest, "aarch64")
        verify_target(dest, "aarch64")
        translated = run([qemu, dest])
        self.assertEqual((translated.stdout, translated.stderr, translated.returncode),
                         (expected.stdout, expected.stderr, expected.returncode))


if __name__ == "__main__":
    unittest.main()
