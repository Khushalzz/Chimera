# Virtual stdio native-block DBT dispatch

The four synthetic stdio services are supported by native-block DBT only
when the program has linux_runtime enabled and execute is explicitly
called with allow_linux_runtime=True. Existing vector opt-in is independent.

The compiled current-block terminator emits a distinct service marker and
writes its three validated u64 operands into preallocated guest-state
argument slots. The marker is matched against that exact validated
terminator; no arbitrary syscall number or native pointer is used.
Host-side dispatch invokes the SAME guest-memory-only helper as the
reference evaluator, including stack-definedness-aware callbacks, then
sets the masked result/clobbers and continues. writev snapshots are added
to captured output only on nonnegative result; no host writev, open,
ioctl, poll, actual descriptor table or path access occurs.

Regression tests exercise both independent and shared native engines,
explicit admission, output-only poll fields, malformed mapping/undefined
input precedence, read-only polling, writev overlap and late invalid vector
without partial output, shared output cap, and denied operations ignoring
pointer arguments. Native AOT remains a separate implementation.

No arbitrary Linux behavior, interactive polling or full libc claim.
