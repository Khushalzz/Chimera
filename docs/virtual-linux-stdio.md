# Restricted synthetic Linux stdio services

All four typed services require the existing explicit linux_runtime flag. Each
takes three unsigned 64-bit IR operands; results are masked to Linux-style
negative guest errno results where specified. No real host poll/open/ioctl/writev
or descriptor access is performed. Existing write/read behavior is unchanged.
C and DBT currently reject these four services until equivalent lowerings exist.

- poll_stdio(ptr,nfds,timeout): requires exactly 3 and 0; validates one
  writable 24-byte range and three readable input 6-byte prefixes;
  expected little-endian fd 0,1,2 in that order and events=0.
  The output-only revents need not be initialized. On success writes a
  single transactional 24-byte snapshot with each revents zero, result0.
  Other values return -EINVAL; invalid mapping returns -EFAULT; undefined
  stack inputs fault under existing model. Never waits or reports host readiness.
- open_denied(path,flags,mode): always -EACCES; no path dereference or allocation.
- ioctl_nontty(fd,request,arg): fd 0/1/2 only (-EBADF otherwise), exact
  TIOCGWINSZ 0x5413 returns -ENOTTY; other request -EINVAL; no arg access.
- writev_stdio(fd,table,count): fd1/2 only, count 0..16, zero count ignores
  table pointer. Each guest LP64 iovec contains little-endian u64 base and
  length. Validate entire table, parse and checked sum <=4MiB, validate all
  nonzero payload ranges, snapshot bytes, then check remaining shared output
  cap. Zero-length ignores base, overlap and duplicate payloads allowed.
  Bad fd -EBADF, bad count/aggregate -EINVAL, unmapped/readonly inputs as
  appropriate -EFAULT, insufficient remaining output cap -ENOMEM. Undefined
  stack inputs fault. Append only after complete success; no partial output.

This ordering is a deterministic bounded fixture contract, not a universal
Linux errno or partial-write guarantee. Musl's secure stdio source path
checks equal UID/GID and AT_SECURE before polling; no branch is removed and
no successful open is fabricated. Source reference:
[Zig-vendored musl startup](https://github.com/ziglang/zig/blob/master/lib/libc/musl/src/env/__libc_start_main.c#L21-L52)
and [Linux pollfd layout](https://github.com/torvalds/linux/blob/v6.12/include/uapi/asm-generic/poll.h#L33-L37).

No x86 frontend changes or claims of full libc support. Exit-group remains
a future frontend mapping to existing typed Exit.
