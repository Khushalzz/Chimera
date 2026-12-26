# Verified local optimizer — Wave 2 D

The opt-in `--opt-verify` flag uses backwards flag liveness and pure constant folding. The solver observes register bits and definedness, live flags and first undefined-state fault. Only a PROVEN_EQUIVALENT result authorizes a rewrite; solver timeout/unsupported/missing dependency leaves the candidate unchanged. Closed executable exit observes stdout/stderr/status/fault rather than final flags. All registers remain live for proofs. Memory, stack and unsupported terminator/effect candidates are not rewritten. Unobserved ReadFlag/ReadReg effects are retained because they may fault.

Measured on x86-64 Linux GCC 14.2.0 using original deterministic flag_bench.S, 50 warm alternating process launches per variant, verified identical outputs and reference:
- Four blocks PROVEN_EQUIVALENT, four changed.
- Generated C lines: 132 → 89 (32.6% fewer).
- Static executable .text: 478,713 → 478,713 bytes (unchanged).
- Warm median process latency: 0.768 → 0.718 ms on this run; includes process startup/capture, not authoritative speedup. No native code size or benchmark-wide speedup claim; repeat under controlled hardware before interpreting timing.

Run `python -m benchmarks.flag_opt` with optional Z3 installed.
