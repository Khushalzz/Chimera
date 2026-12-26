# Phase 3 native translation research

The Phase 3 Rust core implements inspection. `core_info()["native_translation"]` returns `false`. Chimera runs supported workloads through its existing host and external runtime integrations. Format recognition and dependency metadata are inputs to planning and cannot establish that a workload can run.

The archived lifter tree preserves earlier research on guest instruction semantics, intermediate representation, translation, and hosted Linux guest ABI. Its [IR contract](../archive/lifter-research/docs/ir-contract-v1.md), [guest ABI notes](../archive/lifter-research/docs/linux-guest-abi.md), and [validation notes](../archive/lifter-research/docs/validation.md) describe that research. The archive is separate from current runtime support and compatibility evidence.

Any future translation proposal would need a defined guest architecture and ABI, reference execution for a documented instruction subset, explicit treatment of unsupported instructions and faults, and independent checks of memory permissions and runtime isolation. Claims would require reproducible tests on named hosts and self-authored workloads. Inspection benchmarks measure metadata processing only.
