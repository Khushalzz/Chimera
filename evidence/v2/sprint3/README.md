# Sprint III verification

Ubuntu 24.04 WSL2 x86-64, Python 3.12 lifter venv, Zig 0.17.1, QEMU user AArch64 8.2.2, Android NDK r30 API 28. Original guests executed directly on x86. QEMU observed generated Linux ARM64 only. Run from the integration checkout with fresh output directories.

```bash
cd ~/chimera
source ~/venvs/lifter/bin/activate
Z=$VIRTUAL_ENV/lib/python3.12/site-packages/ziglang/zig
N=build/sprint2/android-ndk-r30/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang
D=build/s3
mkdir -p "$D"
(cd rust && cargo build --locked -p chimera-codegen -p chimera-ir && cargo test --workspace --locked)
python rust/crates/chimera-codegen/tests/runtime_smoke.py rust/target/debug/chimera-native "$Z"
python tools/v2/verify_arithmetic.py "$D/math1"
python tools/v2/verify_musl_native.py --elf build/sprint2/musl-string/libc-string-original-x86 --out "$D/string-2" --ndk-cc "$N"
for a in argv alloc; do
  python tools/v2/verify_musl_native.py --elf build/sprint2/musl-$a-original --out "$D/$a-2" --allow-unsupported-traps --ndk-cc "$N"
done
"$Z" cc -target x86_64-linux-musl -static -fno-pie -no-pie -O2 -s -fno-builtin-malloc -fno-builtin-free v2/lifter/tests/fixtures/libc_input_alloc.c -o "$D/input-x86"
python tools/v2/verify_musl_native.py --elf "$D/input-x86" --out "$D/input-2" --ndk-cc "$N" --allow-unsupported-traps
(cd v2/lifter && PYTHONPATH=.:tests python -m unittest -v test_x86_carry_depth test_virtual_linux_runtime_ir test_virtual_linux_tls test_linux_guest_abi test_virtual_linux_stdio test_whole_ir_vector test_x86_vector_lifter.VectorLifterTests.test_movdqa_aligned_memory_and_faults test_x86_vector_lifter.VectorLifterTests.test_reject_unmodeled_forms test_owned_stack_alias test_owned_stack_facts test_x86_singleton_target)
```

All commands above exited 0. The application checks used a2aa9f7 with cached Sprint II inputs and the input fixture saved in 42ae0e4. Binary hashes, argv, stdin, status, streams, traps and build receipts are in the four application JSON files. Six matching cases and two rejected entries per executable. Compare hashes before reusing prior inputs. Rebuild the first three inputs from tests/fixtures under v2/lifter using the Zig flags in scripts/probe_libc_string.py and scripts/probe_libc_owned.py. Do not overwrite existing binaries.

Arithmetic covers 117 successful divisions in six batches, 18 SIGFPE cases mapped to guest faults, and one mixed SSE2 binary. The five paths in arithmetic.json compare full result buffers. Rust reference interpretation covers these instruction probes. It still rejects dynamic startup and extended Linux services. The application oracle is Python with independently materialized entry bytes.

Rust workspace 29 passed, 0 failed, 0 ignored. Native runtime 38 passed. Initial Python discovery was interrupted after 33 successes during RISC-V CLI compilation. First focused run had 49 passes and three failures in legacy vector admission. The profile fix in 42ae0e4 restored those checks. The narrower rerun included all three failures and passed 47/47 with no skips. The full historical suite remains outstanding. Before munmap support the allocator faulted in all six cases. Results here supersede that build.

Android ELF headers were checked with readelf -hlWd. ADB returned no devices. See docs/v2/TERMUX-SPRINT3.md. No physical Android or Windows parity claim.
