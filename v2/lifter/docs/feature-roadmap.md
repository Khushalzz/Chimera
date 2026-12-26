# Features beyond the bootstrap

1. Compatibility inspector (initial version implemented): reports ELF segments, target plan and first unsupported reachable instruction, using static checks rather than running the guest.
2. Differential validation laboratory: compare native guest behavior and translated behavior, with defined register/flag state and first-divergence reporting. Start with synthetic deterministic instruction sequences; expand only supported semantics.
3. Compact per-target AOT cache: persist translated regions with keys bound to executable hash, guest PC, target ISA/capabilities and ABI assumptions. Measure code size and cold/warm performance. JIT fallback must share exactly the same state and memory model.
4. Native library substitution (future): carefully verify known library signatures, ABI marshalling, precision and side effects before replacing expensive guest calls. No generic thunking by symbol name.
5. Adaptive compute placement (future): choose target CPU ISA and variants according to measured latency, then only consider accelerators for independently proved compatible computation regions with explicit buffer/effect semantics. Include transfer, sync and compile costs.

Prior art already includes Arancini and ElevatorII, FEX caching, Box64 forwarding and heterogeneous scheduling runtimes. Research success requires measurable differentiation, not merely implementation of those ideas.
