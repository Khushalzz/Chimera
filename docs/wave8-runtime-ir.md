# Wave 8: reference virtual Linux runtime and guarded region plan

**236 tests passed, zero skips, 67.845 s** on the combined candidate.

- Explicit appended opt-in Linux runtime IR, reference interpreter only. Typed anonymous RW mmap subset (six args, null hint, private anonymous, no execute/files, bounded 16 MiB arena + 64 MiB total, deterministic zero pages) shares guest memory with Load/Store and TLS. Synthetic FS base / ARCH_SET_FS and GET_FS / set_tid_address, checked signed FS relative access and stack definedness. Negative errno returned as guest u64, unsupported commands/mapping/alignment/overlap rejected. C AOT and DBT still explicitly reject this runtime; no frontend admission until next slice. Actual libc not yet running.
- `--shared-engine` plan/run option explicit DBT-only, existing trust, argv, stdin and admission checks kept. Owned write fixture exact parity and non-DBT/trust negative tests pass. Prior measured 1.503x total JIT speedup remains one workload.
- Standalone region eligibility/scratch guard checks canonical region, exact initial register defined masks and flags, original total guest step budget and original PC hit accounting. Rejects extra predecessor, insufficient budget, missing definedness, trace enabled, untrusted candidate/successor/scratch changes; no native JIT integration yet. Six tests pass.

Next: opt-in frontend syscall9/158/218 and bounded exact FS-load decoding using owned fixture, followed by checked runtime DBT/C. Vector-native DBT independent branch tested separately, merge after exact combined suite. No host syscall passthrough, arbitrary unknown binary execution, or broad libc/Android/Windows claims.
