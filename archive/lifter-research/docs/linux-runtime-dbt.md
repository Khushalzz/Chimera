# Explicit virtual Linux runtime DBT

`dbt.execute(program, allow_linux_runtime=True)` is a separate opt-in for
programs validated with linux_runtime=True. Default admission rejects it.
Vector programs independently require allow_vectors=True. There is no CLI
route or arbitrary ELF compatibility expansion.

The backend uses the same VirtualLinuxRuntime and GuestMemory as the
reference interpreter: six checked syscall argument slots for the five
typed services, deterministic bounded anonymous RW mappings, virtual
FS base and TID, and explicit caller-supplied stdin. Existing scalar and
vector slot offsets are unchanged; the extra three slots are appended
only for runtime programs. Native completion markers match the validated
current terminator, never guest-supplied host addresses.

FSLoad uses a host-owned checked callback taking a signed displacement and
one scalar width. The callback computes synthetic guest VA, checks mapping,
permissions and stack definedness, and publishes value/fault through the
existing checked memory return path. GET_FS uses trusted store_bytes to
mark exactly successfully written stack bytes. Callback references and
engine lifetimes follow existing ownership order (native blocks, engine,
then guest state). No host FS register, real mmap syscall, network, thread
or filesystem service; no fallback and no host pointers formed from guest
values.

Tests compare reference and DBT behavior under both independent and shared
engines, including explicit stdin feeding mapped vector bytes, negative FS
displacement, GET_FS stack definedness, service errors, extreme offsets,
and slot layout. AOT remains unsupported for runtime programs. This is
not full musl or Linux compatibility.
