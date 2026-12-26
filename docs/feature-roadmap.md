# Chimera roadmap

## v1.7.1 — Selective Rust file reads

- Read only the ELF header and metadata ranges needed for inspection while retaining existing bounds, structured errors, and fail-closed behavior.
- Verify differential output and malformed-input handling for selective path reads.
- Rerun the published large-ELF latency and peak-memory benchmark on the same fixture and report the results.

## External runtime mesh — future work

- Add receipt-backed verification on ARM hosts for Box64/Box86/FEX and on RISC-V hosts for felix86.
- Verify WASI workloads and explicitly scoped BSD/illumos/Solaris guest-image routes on suitable hosts.
- Broaden real application testing separately from instructional fixtures and VM boot probes.
- Improve platform-specific runtime discovery and operator-facing installation guidance without automatic installation or fallback.
- Retain deterministic routing, explicit trust, evidence provenance and fail-closed sandbox policies.

## Archived translation research (historical, outside the released core)

The original research ideas below refer to `archive/lifter-research/`. v1.7.0 ships inspection with the existing external runtime mesh.

1. Compatibility inspector (initial version implemented): reports ELF segments, target plan and first unsupported reachable instruction, using static checks rather than running the guest.
2. Differential validation laboratory: compare native guest behavior and translated behavior, with defined register/flag state and first-divergence reporting. Start with synthetic deterministic instruction sequences; expand only supported semantics.
3. Compact per-target AOT cache: persist translated regions with keys bound to executable hash, guest PC, target ISA/capabilities and ABI assumptions. Measure code size and cold/warm performance. JIT fallback must share exactly the same state and memory model.
4. Native library substitution (future): carefully verify known library signatures, ABI marshalling, precision and side effects before replacing expensive guest calls. No generic thunking by symbol name.
5. Adaptive compute placement (future): choose target CPU ISA and variants according to measured latency, then only consider accelerators for independently proved compatible computation regions with explicit buffer/effect semantics. Include transfer, sync and compile costs.

Prior art already includes Arancini and ElevatorII, FEX caching, Box64 forwarding and heterogeneous scheduling runtimes. Research success requires measurable differentiation, not merely implementation of those ideas.
