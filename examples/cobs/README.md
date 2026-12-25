# Serial packet framing with cobs-c

Consistent Overhead Byte Stuffing (COBS) encodes a binary packet so a zero byte
can delimit it on a serial link. This demo compiles the upstream C encoder and
decoder locally, links them with a freestanding Linux entry point and a small
hex-input wrapper, and strips the static x86-64 ELF. The only program input to
CHIMERA is that ELF. A separate argv snapshot supplies the data.

## Reproduce

Use an x86-64 Linux host with GCC, GNU binutils, the repository's Python
requirements (including JIT and cross), and qemu-aarch64 and qemu-riscv64 on
PATH. From the repository root, use fresh directories for each run.

```sh
python -m scripts.build_cobs --out cobs-demo
python -m scripts.build_cobs --out cobs-other --hex 0000ff004100
python -m unittest discover -s tests -p test_cobs.py -v
```

The guest takes one contiguous hex argument (0–512 bytes, either case).
It encodes the bytes, decodes the resulting frame and checks the recovered
bytes against its input before writing anything. Stdout contains the COBS
wire frame including one zero delimiter, followed by the decoded bytes.
For the default input `11220033ff`, the wire frame is `0311220333ff00` and
the remaining five bytes are `11220033ff`. Exit codes are 0 for success,
2 for usage, 3 for encode failure, 4 for decode failure or mismatch and
5 for write failure.

The builder compares every byte of stdout and stderr and the exit code against
an independent Python framing algorithm and the original payload. It checks
native execution, CHIMERA IR evaluation, the DBT CLI and three CHIMERA AOT
outputs. The builder uses `translate(..., guest_argv=...)` for persistent AOT
artifacts. Each artifact embeds its argv snapshot. QEMU-user only runs the
emitted foreign ELFs on the x86 host. The output includes the verified ELF
architectures and hashes in `manifest.json`, separate raw streams per run,
and the upstream license.

Try different data with the same stripped guest. Only use these commands with
the trusted ELF you just built. CHIMERA is not a sandbox.

```sh
cobs-demo/packet.elf 00010200 | od -An -tx1
python -m chimera run cobs-demo/packet.elf --backend dbt --guest-entry --trust-input -- 00010200 | od -An -tx1
python -m chimera run cobs-demo/packet.elf --backend aot --guest-entry --trust-input -- 00010200 | od -An -tx1
readelf -h cobs-demo/translated-*.elf | grep Machine
```

## Provenance

The [cobs-c snapshot](https://github.com/cmcqueen/cobs-c/tree/387eee8a118158a9f31c0f7fec453aca4b21a288)
by Craig McQueen supplies `upstream/cobs.c`, `upstream/cobs.h` and
[`upstream/LICENSE.txt`](upstream/LICENSE.txt) unchanged. The regression test
pins SHA-256 values for all three files. Keep the MIT notice with copies of
the program or its translated binaries. The repository supplies `entry.S`,
`packet.c`, the builder and tests. No serial device, external input executable
or serial driver is involved.
