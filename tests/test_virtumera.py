"""Owned game: native x86-64 source build, binary-only AOT to AArch64."""
import hashlib
import inspect
import json
import os
import platform
import shutil
import subprocess
import sys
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


def expected_game(moves):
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
    for turn, move in enumerate(moves, 1):
        dr, dc = {"R": (0, 1), "L": (0, -1),
                  "D": (1, 0), "U": (-1, 0)}[move]
        nr, nc = r + dr, c + dc
        if board[nr][nc] != "#":
            r, c = nr, nc
            if board[r][c] == "*":
                score += 1
                board[r][c] = "."
        snapshots.append(render(turn))
    if moves == "RRDRDDRD":
        assert snapshots[2].splitlines()[1:] == snapshots[3].splitlines()[1:]
    won = (r, c, score) == (4, 5, 3)
    final = "Solved: all stars collected.\n" if won else "Puzzle unfinished.\n"
    return ("".join(snapshots) + final).encode("ascii"), 0 if won else 1


def expected_replay():
    output, status = expected_game("RRDRDDRD")
    assert status == 0
    return output


USAGE = b"Usage: supply one move string of 0-8 uppercase R/L/U/D characters.\n"


def expected_args(args):
    if len(args) == 0:
        return expected_game("RRDRDDRD")
    if len(args) != 1 or len(args[0]) > 8 or any(c not in "RLUD" for c in args[0]):
        return USAGE, 2
    return expected_game(args[0])


STDIN_CASES = (
    b"RRRDDRD\n", b"RRDRDDRD\n", b"RRDRDDRD",
    b"RDL\n", b"", b"\n", b"RRX\n", b"RRDRDDRDD\n",
    b"RR\x00DD\n", b"RDL\r\n", b"RRRDDRD\nRDL\n",
)


def expected_stdin(data):
    line = data.split(b"\n", 1)[0]
    if len(line) > 8 or any(c not in b"RLUD" for c in line):
        return USAGE, 2
    return expected_game(line.decode("ascii"))


def run(cmd, stdin=None):
    return subprocess.run([str(a) for a in cmd], input=stdin,
                          capture_output=True, timeout=240)


def expected_mini_vm():
    # Independent Python interpreter for the owned demo bytes. The C guest
    # performs its own fetch, decode and display updates in the translated ELF.
    memory = bytes.fromhex("00e0 6001 6102 a216 d011 7003 d011 7101 d011 d011 00fd e0")
    pc, index = 0x200, 0
    v = [0] * 16
    board = [[0] * 8 for _ in range(8)]
    frames = []
    collisions = []
    for _ in range(64):
        offset = pc - 0x200
        assert 0 <= offset < 22 and offset % 2 == 0
        word = int.from_bytes(memory[offset:offset+2], "big")
        pc += 2
        op, x, y, n = word >> 12, (word >> 8) & 15, (word >> 4) & 15, word & 15
        if word == 0x00e0:
            board = [[0] * 8 for _ in range(8)]
        elif word == 0x00fd:
            assert collisions == [0, 0, 0, 1]
            assert board[2] == [0, 1, 1, 1, 1, 1, 1, 0]
            assert not any(board[3])
            return ("".join(frames) + "VM halted\n").encode("ascii")
        elif op == 6:
            v[x] = word & 255
        elif op == 7:
            v[x] = (v[x] + (word & 255)) % 256
        elif op == 10:
            index = word & 4095
        elif op == 13 and n == 1:
            col, row = v[x], v[y]
            sprite = memory[index-0x200]
            hit = 0
            for bit in range(8):
                if sprite & (1 << (7-bit)):
                    location = (col+bit) % 8
                    hit |= board[row % 8][location]
                    board[row % 8][location] ^= 1
            v[15] = hit
            collisions.append(hit)
            frames.append(f"VM draw {len(frames)+1} collision {hit}\n" +
                          "".join("".join("#" if pixel else "." for pixel in line) + "\n"
                                  for line in board) + "\n")
        else:
            raise AssertionError(f"unknown demo opcode {word:04x}")
    raise AssertionError("demo did not halt")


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

    def build(self, entry_file="entry.S", game_file="virtumera.c"):
        entry = self.work / "entry.o"
        game = self.work / "game.o"
        source = self.work / "virtumera-x86"
        for cmd in (
            ["as", "--64", "-o", entry, GAME / entry_file],
            ["gcc", "-c", "-O1", *FLAGS, GAME / game_file, "-o", game],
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

    def test_native_user_moves(self):
        src = self.build("entry_argv.S")
        for args in ((), ("RRRDDRD",), ("RRDRDDRD",), ("RDL",),
                     ("",), ("RRX",), ("RRDRDDRDD",), ("RR", "DD")):
            with self.subTest(args=args):
                output, status = expected_args(args)
                p = run([src, *args])
                self.assertEqual((p.stdout, p.stderr, p.returncode),
                                 (output, b"", status))

    def test_aot_user_moves(self):
        qemu = shutil.which("qemu-aarch64")
        if not qemu:
            self.skipTest("qemu-aarch64 foreign execution oracle required")
        try:
            compiler_for("aarch64")
        except RuntimeError:
            self.skipTest("AArch64 cross compiler required")
        if "guest_argv" not in inspect.signature(translate).parameters:
            self.skipTest("guest_argv process-entry integration required")
        src = self.build("entry_argv.S")
        # Each AOT artifact embeds the bounded argv snapshot for its own run.
        cases = [(), ("RRRDDRD",), ("RDL",), ("",), ("RRX",), ("RRDRDDRDD",), ("RR", "DD")]
        for i, args in enumerate(cases):
            with self.subTest(args=args):
                output, status = expected_args(args)
                expected = run([src, *args])
                self.assertEqual((expected.stdout, expected.stderr, expected.returncode),
                                 (output, b"", status))
                dest = self.work / f"virtumera-user-{i}-arm"
                translate(src, dest, "aarch64", guest_argv=(os.fsencode(src), *(a.encode("ascii") for a in args)))
                verify_target(dest, "aarch64")
                translated = run([qemu, dest])
                self.assertEqual((translated.stdout, translated.stderr, translated.returncode),
                                 (expected.stdout, expected.stderr, expected.returncode))


    def test_build_bundle(self):
        if "guest_argv" not in inspect.signature(translate).parameters:
            self.skipTest("guest_argv process-entry integration required")
        if not all(shutil.which(x) for x in ("qemu-aarch64", "qemu-riscv64")):
            self.skipTest("both foreign execution oracles required")
        for target in ("x86_64", "aarch64", "riscv64"):
            try:
                compiler_for(target)
            except RuntimeError:
                self.skipTest(f"{target} cross compiler required")
        bundle = self.work / "bundle"
        builder = GAME.parents[1] / "scripts" / "build_virtumera.py"
        result = run([sys.executable, builder, "--out", bundle, "--moves", "RDL"])
        self.assertEqual(result.returncode, 0, result.stderr)
        expected, game_status = expected_game("RDL")
        self.assertEqual(result.stdout, expected)
        manifest_file = bundle / "manifest.json"
        before = manifest_file.read_bytes()
        manifest = json.loads(before)
        self.assertTrue(manifest["exact_parity"])
        self.assertEqual(manifest["moves"], "RDL")
        self.assertEqual(bytes.fromhex(manifest["guest_argv_hex"][1]), b"RDL")
        self.assertEqual(set(manifest["translations"]),
                         {"x86_64", "aarch64", "riscv64"})
        self.assertEqual(manifest["source_files_sha256"], {
            name: hashlib.sha256((GAME / name).read_bytes()).hexdigest()
            for name in ("entry_argv.S", "virtumera.c")
        })
        self.assertEqual(set(manifest["tool_versions"]),
                         {"gcc", "as", "ld", "qemu-aarch64", "qemu-riscv64"})
        self.assertEqual(set(manifest["compiler_versions"]),
                         {"x86_64", "aarch64", "riscv64"})
        probes = list(manifest["tool_versions"].values())
        for target in manifest["compiler_versions"].values():
            self.assertIn("compiler", target)
            probes.extend(target.values())
        for result in probes:
            if result["status"] == "ok":
                self.assertTrue(result["version"].strip())
            else:
                self.assertEqual(result["status"], "unavailable")
                self.assertTrue("error" in result or "exit_status" in result)
        self.assertEqual(manifest["source"]["execution"], "native")
        for target, record in manifest["translations"].items():
            self.assertEqual(record["architecture"], target)
            self.assertEqual(record["execution"],
                             "native" if target == "x86_64" else
                             f"qemu-{target} (execution oracle)")
        for record in [manifest["source"], *manifest["translations"].values()]:
            self.assertEqual(record["exit_status"], game_status)
            for stream, content in (("stdout", expected), ("stderr", b"")):
                observed = (bundle / record[stream]).read_bytes()
                self.assertEqual(observed, content)
                self.assertEqual(hashlib.sha256(observed).hexdigest(),
                                 record[stream + "_sha256"])
            path = bundle / record["elf"]
            self.assertEqual(path.stat().st_size, record["size_bytes"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), record["sha256"])
            verify_target(path, record["architecture"])
        second = run([sys.executable, builder, "--out", bundle, "--moves", "RRRDDRD"])
        self.assertNotEqual(second.returncode, 0)
        self.assertEqual(manifest_file.read_bytes(), before)

    def test_build_bundle_rejects_invalid_moves(self):
        builder = GAME.parents[1] / "scripts" / "build_virtumera.py"
        for invalid in ("X", "RRDRDDRDD"):
            bundle = self.work / "invalid"
            result = run([sys.executable, builder, "--out", bundle, "--moves", invalid])
            self.assertEqual(result.returncode, 2)
            self.assertFalse(bundle.exists())

    def test_dbt_replay(self):
        from chimera.elf import load_supported_elf
        from chimera.lift import lift_image
        from chimera.dbt import execute
        src=self.build(); native=run([src]); program=lift_image(load_supported_elf(src))
        result=execute(program,timeout=30)
        self.assertIsNone(result.fault)
        self.assertEqual((result.stdout,result.stderr,result.status),(native.stdout,native.stderr,native.returncode))
        self.assertGreater(result.compiled_blocks,0)
        self.assertGreater(max(dict(result.hot_counts).values()),1)

    def test_dbt_user_moves(self):
        from chimera.elf import load_supported_elf
        from chimera.linux_guest_abi import lift_x86_process
        from chimera.dbt import execute
        src=self.build("entry_argv.S"); image=load_supported_elf(src)
        for args in ((),("RRRDDRD",),("RDL",),("",),("RRX",),("RRDRDDRDD",),("RR","DD")):
            with self.subTest(args=args):
                native=run([src,*args]); program=lift_x86_process(image,(os.fsencode(src),*(a.encode('ascii') for a in args)))
                result=execute(program,timeout=30)
                self.assertIsNone(result.fault)
                self.assertEqual((result.stdout,result.stderr,result.status),(native.stdout,native.stderr,native.returncode))
                self.assertGreater(result.compiled_blocks,0)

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

    def test_native_stdin_moves(self):
        src = self.build("entry_stdin.S")
        for data in STDIN_CASES:
            with self.subTest(data=data):
                output, status = expected_stdin(data)
                native = run([src], stdin=data)
                self.assertEqual((native.stdout, native.stderr, native.returncode),
                                 (output, b"", status))

    def test_dbt_stdin_moves(self):
        from chimera.elf import load_supported_elf
        from chimera.x86_lifter import lift_x86_image
        from chimera.dbt import execute
        if ("allow_read" not in inspect.signature(lift_x86_image).parameters or
                "stdin" not in inspect.signature(execute).parameters):
            self.skipTest("explicit bounded virtual stdin integration required")
        src = self.build("entry_stdin.S")
        program = lift_x86_image(load_supported_elf(src), allow_read=True)
        for data in STDIN_CASES:
            with self.subTest(data=data):
                native = run([src], stdin=data)
                output, status = expected_stdin(data)
                self.assertEqual((native.stdout, native.stderr, native.returncode),
                                 (output, b"", status))
                result = execute(program, stdin=data, timeout=30)
                self.assertIsNone(result.fault)
                self.assertEqual((result.stdout, result.stderr, result.status),
                                 (native.stdout, native.stderr, native.returncode))
                self.assertGreater(result.compiled_blocks, 0)


    def test_mini_vm_native(self):
        src = self.build(game_file="mini_vm.c")
        native = run([src])
        self.assertEqual((native.stdout, native.stderr, native.returncode),
                         (expected_mini_vm(), b"", 0))

    def test_mini_vm_aot_foreign(self):
        src = self.build(game_file="mini_vm.c")
        native = run([src])
        expected = (expected_mini_vm(), b"", 0)
        self.assertEqual((native.stdout, native.stderr, native.returncode), expected)
        for target in ("aarch64", "riscv64"):
            with self.subTest(target=target):
                qemu = shutil.which("qemu-" + target)
                if not qemu:
                    self.skipTest(f"{target} execution oracle required")
                try:
                    compiler_for(target)
                except RuntimeError:
                    self.skipTest(f"{target} cross compiler required")
                dest = self.work / ("mini-vm-" + target)
                translate(src, dest, target)
                verify_target(dest, target)
                result = run([qemu, dest])
                self.assertEqual((result.stdout, result.stderr, result.returncode),
                                 expected)

    def test_mini_vm_dbt(self):
        from chimera.elf import load_supported_elf
        from chimera.lift import lift_image
        from chimera.dbt import execute
        src = self.build(game_file="mini_vm.c")
        native = run([src])
        expected = (expected_mini_vm(), b"", 0)
        self.assertEqual((native.stdout, native.stderr, native.returncode), expected)
        result = execute(lift_image(load_supported_elf(src)), timeout=30)
        self.assertIsNone(result.fault)
        self.assertEqual((result.stdout, result.stderr, result.status), expected)
        self.assertGreater(result.compiled_blocks, 0)


if __name__ == "__main__":
    unittest.main()
