"""Explicit Linux ELF and Wine execution backends; planning never executes a guest."""
from __future__ import annotations
import argparse
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

ARCH = {62: 'x86_64', 183: 'aarch64', 243: 'riscv64'}
QEMU = {a: 'qemu-' + a for a in ARCH.values()}
EHDR = struct.Struct('<16sHHIQQQIHHHHHH')
PHDR = struct.Struct('<IIQQQQQQ')


def host_architecture():
    raw = platform.machine().lower()
    return {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(raw, raw)


def elf_metadata(path: Path) -> dict:
    """Bounded structural precheck, not proof that a binary is safe or runnable."""
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('input must be a regular file')
        h = f.read(EHDR.size)
        if len(h) != EHDR.size:
            raise ValueError('truncated ELF header')
        ident, typ, machine, version, entry, phoff, _, _, ehsize, phentsize, phnum, _, _, _ = EHDR.unpack(h)
        if ident[:7] != b'\x7fELF\x02\x01\x01' or ident[7] not in (0, 3) or version != 1:
            raise ValueError('requires little-endian ELF64 SysV/Linux ABI version 1')
        if typ not in (2, 3) or machine not in ARCH:
            raise ValueError('unsupported ELF type or machine')
        if ehsize != EHDR.size or phoff < ehsize or phentsize != PHDR.size or not 1 <= phnum <= 256 or phoff + phnum * phentsize > info.st_size:
            raise ValueError('invalid program header table')
        f.seek(phoff)
        table = f.read(phnum * phentsize)
        if len(table) != phnum * phentsize:
            raise ValueError('truncated program header table')
        interpreter = None
        executable_entry = False
        for i in range(phnum):
            kind, flags, off, va, _, filesz, memsz, _ = PHDR.unpack_from(table, i * phentsize)
            if kind not in (1, 3):
                continue
            if off > info.st_size or filesz > info.st_size - off:
                raise ValueError('segment outside file')
            if kind == 1:
                if filesz > memsz or va + memsz > 1 << 64:
                    raise ValueError('invalid PT_LOAD bounds')
                executable_entry |= bool(flags & 1) and va <= entry < va + filesz
            else:
                if interpreter is not None or not 2 <= filesz <= 4096:
                    raise ValueError('invalid PT_INTERP')
                f.seek(off)
                raw = f.read(filesz)
                if len(raw) != filesz or raw[-1:] != b'\0' or b'\0' in raw[:-1]:
                    raise ValueError('invalid interpreter path')
                path_text = os.fsdecode(raw[:-1])
                guest = PurePosixPath(path_text)
                if not guest.is_absolute() or '..' in guest.parts or guest == PurePosixPath('/'):
                    raise ValueError('unsupported interpreter path')
                interpreter = path_text
        if not executable_entry:
            raise ValueError('entry outside file-backed executable PT_LOAD')
    return {'guest_arch': ARCH[machine], 'elf_type': 'ET_EXEC' if typ == 2 else 'ET_DYN', 'entry': hex(entry), 'interpreter': interpreter}


def _guest_argv(src, args):
    return (os.fsencode(src), *(os.fsencode(a) for a in args))


def _guest_program(src, args, entry, *, allow_read=False, allow_vector=False, allow_linux_runtime=False):
    try:
        from .elf import load_supported_elf
    except ImportError as exc:
        raise RuntimeError('legacy AOT/DBT lifter is archived in archive/lifter-research/') from exc
    image = load_supported_elf(src, allow_tls_metadata=True) if allow_linux_runtime and entry else load_supported_elf(src)
    if allow_read:
        from .x86_lifter import lift_x86_image
        return lift_x86_image(image, allow_read=True)
    if entry:
        from .linux_guest_abi import lift_x86_process
        return lift_x86_process(image, _guest_argv(src, args), allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)
    from .lift import lift_image
    return lift_image(image, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)


def make_plan(
    path: Path,
    backend: str,
    *,
    sysroot: Path | None = None,
    guest_args: tuple[str, ...] = (),
    guest_entry: bool = False,
    stdin: bytes | None = None,
    shared_engine: bool = False,
    allow_vector: bool = False,
    allow_linux_runtime: bool = False,
) -> dict:
    host = host_architecture()
    report = {
        'input': str(path), 'backend': backend, 'host_arch': host, 'guest_arch': None,
        'interpreter': None, 'admitted': False, 'reason': None, 'command': None, 'compiler': None,
        'sysroot': None, 'executes_guest': False, 'shared_engine': False, 'allow_vector': False, 'linux_runtime': False,
    }
    try:
        if type(allow_linux_runtime) is not bool:
            raise ValueError('invalid runtime option')
        if allow_linux_runtime and (backend not in ('aot', 'dbt') or stdin is not None):
            raise ValueError('--linux-runtime requires AOT/DBT and cannot combine with --stdin-text')
        if type(allow_vector) is not bool:
            raise ValueError('invalid vector option')
        if allow_vector and (backend not in ('aot', 'dbt') or stdin is not None):
            raise ValueError('--allow-vector requires AOT/DBT and cannot combine with --stdin-text')
        if type(shared_engine) is not bool:
            raise ValueError('invalid shared engine option')
        if shared_engine and backend != 'dbt':
            raise ValueError('--shared-engine is only for dbt')
        if backend not in ('native', 'aot', 'qemu', 'dbt', 'wine'):
            raise ValueError('choose explicit backend native, aot, qemu, dbt, or wine')
        if backend == 'wine':
            from .wine import plan_wine
            if guest_entry or stdin is not None or sysroot is not None:
                raise ValueError('wine cannot use --guest-entry, --stdin-text or --sysroot')
            src = Path(path).resolve(strict=True)
            if not src.is_file():
                raise ValueError('input must be a regular file')
            report['input'] = str(src)
            plan_wine(report, src, guest_args, platform.system())
            return report
        if platform.system() != 'Linux' or (backend != 'qemu' and host not in ARCH.values()):
            raise ValueError('requires Linux on x86_64, aarch64 or riscv64 (or any Linux host for qemu backend)')
        src = Path(path).resolve(strict=True)
        if not src.is_file():
            raise ValueError('input must be a regular file')
        report['input'] = str(src)
        multiarch_info = None
        try:
            report.update(elf_metadata(src))
        except ValueError:
            if backend != 'qemu':
                raise
            from .qemu_multiarch import elf_precheck
            multiarch_info = elf_precheck(src)
            report.update({k: multiarch_info[k] for k in ('guest_arch', 'interpreter', 'elf_type')})
        guest = report['guest_arch']
        if allow_linux_runtime and (guest != 'x86_64' or report['elf_type'] != 'ET_EXEC' or report['interpreter'] is not None):
            raise ValueError('--linux-runtime requires static x86-64 ET_EXEC')
        if allow_vector and (guest != 'x86_64' or report['elf_type'] != 'ET_EXEC' or report['interpreter'] is not None):
            raise ValueError('--allow-vector requires static x86-64 ET_EXEC')
        if stdin is not None:
            try:
                from .virtual_stdin import VirtualInput
            except ImportError as exc:
                raise RuntimeError('legacy DBT virtual stdin is archived in archive/lifter-research/') from exc
            VirtualInput(stdin)
            if guest_entry or backend != 'dbt' or guest != 'x86_64' or report['elf_type'] != 'ET_EXEC' or report['interpreter'] is not None:
                raise ValueError('--stdin-text requires DBT static x86-64 ET_EXEC without --guest-entry')
        if guest_entry and (backend not in ('aot', 'dbt') or guest != 'x86_64' or report['elf_type'] != 'ET_EXEC' or report['interpreter'] is not None):
            raise ValueError('--guest-entry requires AOT/DBT static x86-64 ET_EXEC')
        if backend != 'qemu' and sysroot is not None:
            raise ValueError('--sysroot is only for qemu')
        if backend == 'native':
            if guest != host:
                raise ValueError(f'native backend requires matching ISA ({guest} vs {host})')
            if not os.access(src, os.X_OK):
                raise ValueError('input is not executable')
            report['command'] = [str(src), *guest_args]
            reason = 'native ISA/header checks passed; loader and dependencies not verified'
        elif backend == 'qemu' and multiarch_info is not None:
            from .qemu_multiarch import plan_qemu_linux
            sub = plan_qemu_linux(src, None, guest_args=tuple(guest_args), sysroot=sysroot)
            if not sub['admitted']:
                raise ValueError(sub['reason'])
            report['sysroot'] = sub.get('sysroot')
            report['command'] = sub['command']
            reason = sub['reason']
        elif backend == 'qemu':
            from .runtime_registry import runtime_tool
            exe = runtime_tool(QEMU[guest]) or runtime_tool(QEMU[guest] + '-static')
            if not exe:
                raise ValueError(f'{QEMU[guest]} not installed; install QEMU user-mode manually')
            if not os.access(src, os.X_OK):
                raise ValueError('input is not executable')
            command = [str(Path(exe).resolve())]
            root = None
            if sysroot is not None:
                root = Path(sysroot).resolve(strict=True)
                if not root.is_dir():
                    raise ValueError('sysroot must be a directory')
                report['sysroot'] = str(root)
                command += ['-L', str(root)]
            if report['interpreter']:
                if root is None:
                    raise ValueError('dynamic guest requires explicit --sysroot with guest loader/libraries')
                interp = (root / report['interpreter'].lstrip('/')).resolve(strict=True)
                if not interp.is_relative_to(root) or not interp.is_file():
                    raise ValueError('guest interpreter outside sysroot or missing')
                if elf_metadata(interp)['guest_arch'] != guest:
                    raise ValueError('guest interpreter architecture mismatch')
            report['command'] = [*command, str(src), *guest_args]
            reason = 'installed QEMU-user selected; dependencies and compatibility not verified'
        elif backend == 'dbt':
            if guest_args and not guest_entry:
                raise ValueError('DBT bootstrap does not implement guest argv')
            if guest not in ('x86_64', 'aarch64'):
                raise ValueError('DBT bootstrap guest unsupported')
            try:
                from .dbt import admit, backend_status
            except ImportError as exc:
                raise RuntimeError('legacy DBT backend is archived in archive/lifter-research/') from exc
            p = _guest_program(
                src, guest_args, guest_entry,
                allow_read=stdin is not None, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime,
            )
            admit(p, allow_vectors=allow_vector, allow_linux_runtime=allow_linux_runtime)
            available, detail = backend_status()
            if not available:
                raise RuntimeError(detail)
            report['blocks'] = len(p.blocks)
            report['jit_host'] = detail
            report['command'] = ['<in-process-dbt>']
            report['shared_engine'] = shared_engine
            reason = 'typed static scalar/opt-in vector subset admitted; optional LLVM runtime available; guest not executed'
        else:
            if guest_args and not guest_entry:
                raise ValueError('AOT bootstrap does not implement guest argv')
            if guest not in ('x86_64', 'aarch64'):
                raise ValueError('AOT bootstrap input must be x86_64 or aarch64')
            try:
                from .__main__ import compiler_for
                from .elf import load_supported_elf
                from .lift import emit_c
            except ImportError as exc:
                raise RuntimeError('legacy AOT backend is archived in archive/lifter-research/') from exc
            if guest_entry:
                from .c_lowerer import emit_c as emit_ir_c
                generated = emit_ir_c(_guest_program(src, guest_args, True, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime))
            else:
                generated = emit_c(load_supported_elf(src), allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)
            report['generated_c_bytes'] = len(generated.encode())
            report['compiler'] = compiler_for(host)
            report['target'] = host
            report['command'] = ['<temporary-native-elf>']
            reason = 'AOT subset admitted and compiler located; compilation and runtime unverified'
        report.update(
            admitted=True, reason=reason, guest_entry=guest_entry,
            virtual_stdin=stdin is not None, allow_vector=allow_vector, linux_runtime=allow_linux_runtime,
        )
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        report.update(admitted=False, reason=str(exc), command=None)
    return report


def _child_status(
    cmd: list[str],
    timeout: float,
    *,
    qemu=False,
    gpu=False,
    child_env_overrides=None,
    sandbox: str = 'none',
    target_path: Path | None = None,
    sysroot: Path | None = None,
    allow_wsl: bool = False,
) -> int:
    from .sandbox import sanitized_env, wrap_bwrap
    env = sanitized_env(qemu=qemu, gpu=gpu, child_env_overrides=child_env_overrides, allow_wsl=allow_wsl)
    run_cmd = cmd
    if sandbox == 'bwrap':
        run_cmd = wrap_bwrap(cmd, target_path=target_path, sysroot=sysroot)
    elif sandbox != 'none':
        raise ValueError(f'unsupported sandbox mode: {sandbox}')
    try:
        result = subprocess.run(run_cmd, check=False, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        print('chimera: selected process timed out; no retry or fallback', file=sys.stderr)
        return 124
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


def execute(
    path: Path,
    backend: str,
    *,
    trust_input=False,
    sysroot=None,
    guest_args=(),
    timeout=None,
    guest_entry=False,
    stdin=None,
    shared_engine=False,
    allow_vector=False,
    allow_linux_runtime=False,
    fresh_prefix=False,
    sandbox: str = 'none',
) -> int:
    if not trust_input:
        raise ValueError('run requires --trust-input')
    if sandbox not in ('none', 'bwrap'):
        raise ValueError(f'unsupported sandbox mode: {sandbox}')
    if sandbox == 'bwrap' and (platform.system() != 'Linux' or backend not in ('native', 'qemu')):
        raise ValueError('bwrap sandbox supports native Linux ELF and QEMU-user routes only; use --unsandboxed explicitly to run without isolation')
    if fresh_prefix and backend != 'wine':
        raise ValueError('--fresh-prefix is only for Wine')
    if timeout is None:
        timeout = 120.0 if backend == 'wine' else 30.0
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('timeout must be positive and finite')
    plan = make_plan(
        path, backend, sysroot=sysroot, guest_args=guest_args, guest_entry=guest_entry,
        stdin=stdin, shared_engine=shared_engine, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime,
    )
    if not plan['admitted']:
        raise ValueError(plan['reason'])
    if backend == 'wine':
        from .wine import run_wine
        return run_wine(plan, timeout, fresh_prefix=fresh_prefix)
    if backend == 'dbt':
        from .dbt import execute as run_dbt
        result = run_dbt(
            _guest_program(Path(plan['input']), guest_args, guest_entry, allow_read=stdin is not None, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime),
            timeout=timeout, stdin=stdin, shared_engine=plan['shared_engine'],
            allow_vectors=allow_vector, allow_linux_runtime=allow_linux_runtime,
        )
        sys.stdout.buffer.write(result.stdout)
        sys.stdout.buffer.flush()
        sys.stderr.buffer.write(result.stderr)
        sys.stderr.buffer.flush()
        return result.status
    if backend == 'aot':
        from .__main__ import translate
        with tempfile.TemporaryDirectory(prefix='chimera-run-') as td:
            binary = Path(td) / 'translated.elf'
            if guest_entry:
                translate(Path(plan['input']), binary, plan['target'], guest_argv=_guest_argv(Path(plan['input']), guest_args), allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)
            else:
                translate(Path(plan['input']), binary, plan['target'], allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)
            return _child_status([str(binary)], timeout)
    return _child_status(plan['command'], timeout, qemu=(backend == 'qemu'), sandbox=sandbox, target_path=Path(plan['input']), sysroot=Path(plan['sysroot']) if plan.get('sysroot') else None)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    guest_args = ()
    if '--' in argv:
        cut = argv.index('--')
        guest_args = tuple(argv[cut + 1:])
        argv = argv[:cut]
    parser = argparse.ArgumentParser(description='Plan or explicitly execute a trusted ELF or Windows console PE via one backend')
    sub = parser.add_subparsers(dest='action', required=True)
    for action in ('plan', 'run', 'explain'):
        p = sub.add_parser(action)
        p.add_argument('input', type=Path)
        p.add_argument('--backend', required=action == 'plan', choices=('native', 'aot', 'qemu', 'dbt', 'wine'))
        p.add_argument('--sysroot', type=Path)
        p.add_argument('--guest-entry', action='store_true', help='Opt in to bounded static x86-64 process entry with explicit arguments')
        p.add_argument('--stdin-text', default=None, help='Explicit bounded DBT stdin; not inherited host input')
        p.add_argument('--shared-engine', action='store_true', help='Opt in to run-local shared LLVM engine (DBT only)')
        p.add_argument('--allow-vector', action='store_true', help='Explicit legacy x86 vector mode (AOT/DBT only)')
        p.add_argument('--linux-runtime', action='store_true', help='Explicit bounded virtual Linux runtime (AOT/DBT only)')
        if action == 'run':
            p.add_argument('--trust-input', action='store_true', help='I trust this program and dependencies; without --sandbox=bwrap execution is unsandboxed')
            p.add_argument('--timeout', type=float, default=None)
            p.add_argument('--fresh-prefix', action='store_true', help='Use disposable owner-private Wine prefix')
            p.add_argument('--sandbox', choices=('none', 'bwrap'), default='none', help='Linux Bubblewrap sandbox mode')
            p.add_argument('--unsandboxed', action='store_true', help='Explicitly disable sandboxing')
    args = parser.parse_args(argv)
    if args.backend is None:
        from .metadata import classify_binary
        try:
            info = classify_binary(args.input)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        if info.format != 'PE':
            parser.error('select an explicit --backend for non-PE programs')
        args.backend = 'wine'
    stdin = None if args.stdin_text is None else os.fsencode(args.stdin_text)
    if args.action in ('plan', 'explain'):
        report = make_plan(
            args.input, args.backend, sysroot=args.sysroot, guest_args=guest_args,
            guest_entry=args.guest_entry, stdin=stdin, shared_engine=args.shared_engine,
            allow_vector=args.allow_vector, allow_linux_runtime=args.linux_runtime,
        )
        print(json.dumps(report, indent=2))
        return 0 if report['admitted'] else 1
    try:
        if args.unsandboxed and args.sandbox != 'none':
            raise ValueError('--unsandboxed conflicts with --sandbox=bwrap')
        return execute(
            args.input, args.backend, trust_input=args.trust_input, sysroot=args.sysroot,
            guest_args=guest_args, timeout=args.timeout, guest_entry=args.guest_entry,
            stdin=stdin, shared_engine=args.shared_engine, allow_vector=args.allow_vector,
            allow_linux_runtime=args.linux_runtime, fresh_prefix=args.fresh_prefix,
            sandbox=args.sandbox,
        )
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f'chimera: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
