# Sprint 4 IR contract

Shared specification for every agent touching the typed IR in Sprint 4. The Python
schema (`v2/lifter/chimera/ir/schema.py`) is normative; `tools/v2/ir_export.py` defines the
JSON bridge; `v2/lifter/chimera/ir/reference.py` is the executable specification that the
Rust interpreter and the ARM64 runtime must match. Keep edits to shared files small and
localized, and list every file you touch in your commit message.

## 1. Trap classes are distinct by construction

| Terminal | Meaning | Runtime |
|---|---|---|
| `ir.GuestTrap()` | ordinary guest `hlt` (`F4`); an intentional guest trap | status 125 |
| `ir.UnimplementedTrap(kind, pc, text)` | an instruction or service this model lacks; emitted only under `--allow-unsupported-traps` | status 124, `CHIMERA: unimplemented {kind} at guest 0x{pc:x}: {text}` |

`kind` is `'instruction'` or `'service'`; `text` names the instruction (`fld xword ptr [rbp - 0x90]`)
or the syscall (`syscall 8 (lseek)`). Strict lifting never admits an `UnimplementedTrap` block: it
raises `Unimplemented` and the compile fails. Validation requires the Linux runtime and an empty
effect list.

JSON: `{"op":"guest_trap"}` and `{"op":"unimplemented_trap","kind":"instruction","pc":4206585,"text":"..."}`.

Required end-to-end: the lifter attaches `(kind, pc, text)` to every `Unimplemented`; `chimera compile --json`
reports `guest_halt`, `unimplemented_instruction` and `unimplemented_service` as separate classes in
strict failures, trap listings and receipts; codegen emits the message and exit 124.

## 2. x87 state

Declared by the lifter in `Program.registers`; all other code refers to these names.

| Register | Width | Meaning |
|---|---|---|
| `x87_se0` … `x87_se7` | 16 | sign (bit 15) and biased exponent of physical register R0…R7 |
| `x87_m0` … `x87_m7` | 64 | significand with the explicit integer bit at bit 63 |
| `x87_v0` … `x87_v7` | 8 | non-empty tag: 1 when the physical register holds a value |
| `x87_cw` | 16 | control word; initial `0x037F` |
| `x87_sw` | 16 | status word; initial `0` |

`st(i)` is physical register `R[(TOP + i) mod 8]`. An 80-bit value in memory is `m` (LE u64) followed
by `se` (LE u16): 10 bytes, the 2 padding bytes of a 16-byte slot are never written by `fstp tbyte`.

The lifter tracks TOP in its static facts. Where TOP is identical on every incoming path it is a
compile-time constant; a join with differing TOP values is rejected with an explicit reason unless
it is modelled. A `fld` on a full stack or a use of an empty register is a guest fault (#IS), never
a silent read of an undefined value.

## 3. `ir.F80(op, outs, ins)` effect

`F80_SIGNATURES` in the schema gives the result and operand widths for every operation. Operands
are `(se, m)` pairs of SSA values; `rm` is the x87 RC field (0 nearest-even, 1 toward −∞, 2 toward +∞,
3 toward zero) read from `x87_cw` bits 10–11.

| Operation | Results | Operands | Note |
|---|---|---|---|
| `add` `sub` `mul` `div` | `se, m, exc` | `a_se, a_m, b_se, b_m, rm` | `sub` = a − b, `div` = a / b |
| `sqrt`, `round_to_int` | `se, m, exc` | `a_se, a_m, rm` | `round_to_int` is `frndint` |
| `rem`, `rem1` | `se, m, exc, cc` | `a_se, a_m, b_se, b_m` | a = dividend st(0), b = divisor st(1); `cc = C3<<3 \| C2<<2 \| C1<<1 \| C0` |
| `scale` | `se, m, exc` | `a_se, a_m, b_se, b_m` | a · 2^trunc(b) |
| `cmp` | `code` | `a_se, a_m, b_se, b_m` | 0: a<b, 1: a==b, 2: a>b, 3: unordered |
| `from_f32`, `from_f64` | `se, m` | `bits` | exact |
| `to_f32`, `to_f64` | `bits, exc` | `a_se, a_m, rm` | |
| `from_i16`, `from_i32`, `from_i64` | `se, m` | `v` (signed bit pattern) | exact |
| `to_i16`, `to_i32`, `to_i64` | `v, exc` | `a_se, a_m, rm` | integer indefinite + IE on invalid |

`exc` holds the x87 status exception bits: IE 0x01, DE 0x02, ZE 0x04, OE 0x08, UE 0x10, PE 0x20, SF 0x40.
Results are always the x87 masked results.

JSON: `{"op":"f80","f80":"add","outs":[{"id":..,"ty":16},..],"ins":[atom,..]}`.

### Four independent sources of truth

| Component | Owner | Role |
|---|---|---|
| `v2/lifter/tests/fixtures/x87/op_vectors.json` | vectors agent | native x86-64 hardware oracle; the ground truth |
| `v2/lifter/chimera/ir/f80.py` | Python f80 agent | pure-Python reference used by `reference.py` |
| `rust/crates/chimera-ir/src/f80.rs` | Rust f80 agent | pure-Rust module used by the interpreter |
| `runtime/f80/` | SoftFloat agent | C helpers called by generated ARM64 code (Berkeley SoftFloat 3e) |

All three implementations must match the vectors bit-for-bit. The C ABI is
`runtime/f80/include/chimera_f80.h` (`cf80 chimera_f80_add(cf80 a, cf80 b, int rm, uint32_t *exc)`:
`se` returns in x0, `m` in x1).

### Strict rejection list

The lifter raises `Unimplemented` for: transcendental instructions (`fsin`, `fcos`, `fsincos`, `fptan`,
`fpatan`, `f2xm1`, `fyl2x`, `fyl2xp1`), `fnstenv`/`fldenv`/`fsave`/`frstor`/`fxsave`/`fxrstor`, `fbld`/`fbstp`,
and any x87 form not in the admitted table. A control word with precision control ≠ 64-bit mantissa or
with any exception unmasked is checked at run time and fails closed; it is never ignored. Never widen
this list to make a binary compile: implement the form with vectors, or reject.

## 4. Codegen rule for `F80`

Each `F80` effect lowers to a call of the corresponding `chimera_f80_*` helper with the operands in
x0…x3. The helper sources are compiled and linked by the link driver only when the IR contains an
`F80` effect (Zig for `aarch64-linux-musl`, the NDK driver for `aarch64-linux-android`). Helpers are
pure functions of their arguments and touch no guest memory. No other generated C exists in native
outputs.

## 5. Linux file services

All require the Linux runtime and are `Syscall` terminators with fixed arity.

| Service | Args | Result |
|---|---|---|
| `read` | fd, addr, count | fd 0 reads the stdin stream; an opened file reads at its position; else −EBADF |
| `readv` | fd, table, count | ≤ 16 iovecs, every range validated before any transfer; ≤ 4 MiB; fd 0 or an opened file |
| `write`, `writev_stdio` | unchanged | fds 1 and 2 only |
| `lseek` | fd, off, whence | 0/1/2 → −ESPIPE; file → new position; negative result or bad whence → −EINVAL |
| `open_permitted` | path_addr, flags, mode | fd ≥ 3, or −errno |
| `close` | fd | 0/1/2 → 0 (stay valid); file → 0 and removed; else −EBADF |
| `fstat` | fd, stat_addr | writes the 144-byte x86-64 `struct stat`; −EBADF / −EFAULT |
| `fadvise_nop` | fd, addr, len, advice | 0 for an open descriptor, else −EBADF |
| `open_denied` | unchanged | used when no directory is permitted |
| `ioctl_nontty` | fd, request, arg | open descriptor: `TIOCGWINSZ` → −ENOTTY, other → −EINVAL; unknown fd → −EBADF |

### Path policy (`virtual_linux_files.check_path`)

The guest path is read from guest memory as a NUL-terminated string of at most 4096 bytes. It must be
absolute, component-normalized (no empty, `.` or `..` component) and lie below one of the permitted
directories at a component boundary. Relative paths resolve against a host cwd and are never permitted.
Only `O_RDONLY` (optionally with `O_CLOEXEC`) is accepted; any other flag → −EACCES. Missing file →
−ENOENT. At most 32 open files → −EMFILE. Result codes: −EACCES, −ENOENT, −ENAMETOOLONG, −EFAULT, −EMFILE.

### Host-side rule for the ARM64 runtime

No guest pointer is ever forwarded to the kernel. The runtime copies the string to host memory,
validates it with the same policy, then opens with an `openat` component walk using `O_NOFOLLOW` for
every component so a symlink can never escape the permitted directory, and admits only regular files
(`S_ISREG`). Descriptors carry `O_CLOEXEC`. The descriptor table maps guest fds (≥ 3) to host fds, at
most 32 entries; 0/1/2 are fixed.

`struct stat`: regular files report `S_IFREG|0644`, the real size, `st_blocks` rounded up to 512-byte
units and a deterministic inode derived from the path; standard descriptors report `S_IFIFO|0600`.

### `Program.permmitted_dirs`

Up to 16 absolute normalized directories, fixed at translation time and embedded in the output binary;
JSON key `permitted_dirs`. `open_permitted` without a permitted directory is invalid IR.
`chimera compile --allow-dir DIR` (repeatable) sets it. Permitted directories require the Linux runtime
and are not available for PE inputs.

## 6. Win32 services

Defined after the Windows spikes report. Mechanism: `Syscall` terminators with `linux_runtime == false`
and service names prefixed `win32_`; each must be added to the schema arity table, the Rust
`runtime::arity` table and a codegen helper. Unmodelled imports, ordinals and overlapped I/O stay rejected.
