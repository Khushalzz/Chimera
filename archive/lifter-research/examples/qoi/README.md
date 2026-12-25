# Binary-only QOI tile encoder

This small sprite utility accepts an 8×8 tile of arbitrary RGBA pixels and
writes a complete Quite OK Image (QOI) file. It uses the original encoder in
[phoboslab/qoi](https://github.com/phoboslab/qoi/tree/ffb2d2cb74a1de60819b21b939f7209aa53e91c1).
The guest is a locally built, stripped, static x86-64 executable. CHIMERA
receives only that executable and an explicit snapshot of the pixel argument.

## Run

Use Linux x86-64, GCC and GNU binutils, the repository's Python dependencies
including cross and JIT, qemu-aarch64 and qemu-riscv64. From the repository
root, use fresh output directories.

```sh
python -m scripts.build_qoi --out tile-demo
python -c 'from pathlib import Path; Path("tile-demo/ramp.rgba").write_bytes(bytes(range(256)))'
python -m scripts.build_qoi --rgba tile-demo/ramp.rgba --out tile-ramp
python -m unittest discover -s tests -p test_qoi.py -v
```

The optional input must contain exactly 256 bytes, row-major from the top
left, with four bytes per pixel in R, G, B, A order. The builder passes it
to the guest as 512 hex characters. It saves the raw input, a QOI file and
stderr per execution, the source and target executables, the upstream license
and a manifest with the arguments, hashes, ELF architectures and results.

The builder checks the native encoder output with an independent Python
decoder, then compares every byte, stderr and exit status against CHIMERA's
IR reference, DBT CLI, and x86-64, AArch64 and RV64 AOT executions. CHIMERA
translates via its guest argv API. QEMU-user only executes foreign outputs.
The default pattern produced an 85-byte file on GCC 14.2. A changing-alpha
tile can use the full 342-byte buffer.

Try another tile on the same guest with the actual CLI. Use only the
locally built guest from the first command. CHIMERA is not a sandbox.

```sh
pixels="$(python -c 'print("000000ff"*64)')"
python -m chimera run tile-demo/tile.elf --backend dbt --guest-entry --trust-input -- "$pixels" > tile-demo/black.qoi
python -m chimera run tile-demo/tile.elf --backend aot --guest-entry --trust-input -- "$pixels" > tile-demo/black-aot.qoi
cmp tile-demo/black.qoi tile-demo/black-aot.qoi
wc -c tile-demo/black.qoi
```

An opaque black tile uses two run chunks and takes 24 bytes. Persistent AOT
files embed the supplied pixels at translation time. The guest exits with
2 on invalid arguments, 3 on encode failure or 4 on a short write.

## Scope and provenance

The unchanged `upstream/qoi.h` and [MIT license](upstream/LICENSE) are from
Dominic Szablewski's commit `ffb2d2cb74a1de60819b21b939f7209aa53e91c1`.
The test pins both SHA-256 digests. Include the MIT notice when distributing
the encoder or translated binaries.

The repository supplies the process entry, hex parser, static buffer, test
pattern, builder and decoder check. The wrapper selects QOI_NO_STDIO and
provides QOI_MALLOC for one fixed-size encoding and QOI_ZEROARR for clearing
the pixel cache. Only the encoder is linked. The Python decoder is a check
for this fixed tile format. It runs outside CHIMERA.

GCC link-time optimization specializes dimension checks for the fixed tile
and disabling store merging avoids a byte-swap instruction. Other compiler
versions may emit instructions outside the admitted subset. No new translator
permissions, filesystem operations in the guest or general syscall support
are required.
