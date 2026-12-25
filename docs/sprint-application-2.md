# Application sprint — codecs and C utility

Base 95eb0ecaf6b3afc548fe1483af3566b51d628fc4 (368 tests).

The upstream MIT-licensed COBS packet encoder/decoder is built from pinned
original sources into a stripped x86-64 ELF. Independent Python framing,
native original, reference, DBT CLI and actual AOT target ELF outputs match
for three cases including 512 bytes. Default input 11220033ff produces binary
hex 0311220333ff0011220033ff, empty stderr, exit 0. Earlier independent
upstream/native native-length sweep covered all 513 supported lengths.

The upstream MIT-licensed QOI image encoder is built into a stripped x86-64
ELF. Three distinct input 8x8 RGBA tiles yielded exact original pixels when
encoded outputs were independently decoded (18 files across native/reference/
DBT and three target ELF executions). Source provenance and notices retained.

Root reran five COBS tests (5.075 s) and five QOI tests (4.250 s) successfully
on the combined candidate. No translator or guard changes in these demos.

CSVStat is a separately compiled owned C application and decimal
parsing/formatting library. Ten variable input cases compared against Python,
native original, reference, actual CLI AOT and both DBT modes; six emitted
x86/ARM/RV executable runs across two inputs matched exactly. It computes
count/min/max/sum/floor-average. For 7,12,5 the output is
count=0003 min=0005 max=0012 sum=0024 avg=0008.
Five valid and five invalid inputs, including maximum bound, passed.

This is real source-built application logic with binary-only translation.
Foreign ELFs were observed through QEMU-user, never translator fallback.
No arbitrary third-party binaries, full libc, physical foreign hardware,
or general OS application compatibility claim.

Full combined suite: **378/378 passed, zero skips, 156.093 s.**
