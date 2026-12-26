"""Link and run direct-IR service probes. Usage: python runtime_smoke.py CHIMERA_NATIVE ZIG."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def const(n, width=64):
    return dict(k='const', ty=width, value=n % (1 << width))


def call(name, *args, next_pc=2):
    return dict(op='syscall', service=name, args=list(map(const, args)),
                result_reg='rax', next=dict(pc=next_pc))


def check_result(expected):
    return [dict(op='read_reg', out=dict(id=1, ty=64), reg='rax'),
            dict(op='check_target', src=dict(k='value', id=1, ty=64),
                 expected=expected % (1 << 64))]


def probe(name, service, expected, *, effects=(), data=b'', output=b'', trap=False, prefix=()):
    p = dict(registers=[dict(name='rax', width=64)], linux_runtime=True,
             segments=[dict(vaddr=4096, data=list(data), memsz=128, flags=6)],
             stack=dict(base=8192, size=128), entry=dict(pc=1),
             blocks=[dict(key=dict(pc=1), effects=[], terminator=service),
                     dict(key=dict(pc=2), effects=check_result(expected) + list(effects),
                          terminator=dict(op='exit', status=const(0)))])
    for block in reversed(prefix):
        p['blocks'].insert(0, block)
        p['entry'] = block['key']
    with tempfile.TemporaryDirectory() as root:
        src = Path(root) / 'input.json'
        exe = Path(root) / 'arm64'
        src.write_text(json.dumps(p))
        subprocess.run([sys.argv[1], src, '--output', exe, '--cc', sys.argv[2]],
                       check=True, timeout=90, stdout=subprocess.DEVNULL)
        r = subprocess.run(['qemu-aarch64', exe], capture_output=True, timeout=10)
        want = (125, b'', b'CHIMERA: native runtime fault\n') if trap else (0, output, b'')
        if (r.returncode, r.stdout, r.stderr) != want:
            raise AssertionError((name, r, want))
        print('PASS', name)


if __name__ == '__main__':
    # Read the whole stack word after overlapping stores to check byte widths,
    # mapping-helper clobbers and initializedness across positive/negative offsets.
    effects = [dict(op='fs_store', disp=-4, src=const(0)),
               dict(op='fs_store', disp=-4, src=const(0x11223344, 32)),
               dict(op='fs_store', disp=0, src=const(0x5566, 16)),
               dict(op='fs_store', disp=2, src=const(0x77, 8)),
               dict(op='fs_load', out=dict(id=2, ty=64), disp=-4),
               dict(op='check_target', src=dict(k='value', id=2, ty=64), expected=0x77556611223344)]
    probe('TLS roundtrip', call('arch_prctl', 0x1002, 8196), 0, effects=effects)
    probe('TLS out of bounds', call('arch_prctl', 0x1002, 8193), 0,
          effects=effects, trap=True)
    probe('futex unaligned', call('futex_wait_private', 4097, 128, 1), 0, trap=True)
    probe('futex mismatch', call('futex_wait_private', 4096, 128, 1), -11)
    probe('futex match', call('futex_wait_private', 4096, 128, 1 << 32), 0, trap=True)
    probe('futex undefined', call('futex_wait_private', 8192, 128, 1), 0, trap=True)
    probe('futex unsupported operation', call('futex_wait_private', 4096, 129, 1), 0, trap=True)
    vectors = struct.pack('<6Q', 4146, 2, 0, 0, 4144, 2) + b'abcd'
    probe('writev ordered', call('writev_stdio', 1, 4096, 3), 4, data=vectors, output=b'cdab')
    probe('writev no partial output', call('writev_stdio', 1, 4096, 2), -14,
          data=struct.pack('<4Q', 4096, 2, 0, 2))
    probe('writev overflow first', call('writev_stdio', 1, 4096, 2), -22,
          data=struct.pack('<4Q', 0, 2, 0, 2**64-1))
    probe('writev undefined table', call('writev_stdio', 1, 8192, 2), 0, trap=True)
    for w in (32, 64):
        effects = [dict(op='alu', alu='ashr', out=dict(id=2, ty=w),
                        lhs=const(1 << (w - 1), w), rhs=const(w + 1, w), flags=[])]
        if w == 32:
            effects.append(dict(op='cast', kind='zext', out=dict(id=3, ty=64),
                                src=dict(k='value', id=2, ty=32)))
        effects.append(dict(op='check_target', src=dict(k='value', id=3 if w == 32 else 2, ty=64),
                            expected=3 << (w-2)))
        probe(f'masked ASR {w}', call('writev_stdio', 1, 0, 0), 0, effects=effects)
        effects[0] = dict(op='mul_high', out=dict(id=2, ty=w),
                          lhs=const(-1, w), rhs=const(-1, w))
        effects[-1]['expected'] = (1 << w) - 2
        probe(f'unsigned MUL high {w}', call('writev_stdio', 1, 0, 0), 0, effects=effects)

    arena = 0x600000000000
    first = dict(key=dict(pc=0), effects=[], terminator=call('mmap_anon', 0, 4096, 3, 34, -1, 0, next_pc=1))
    cross = [dict(op='store', addr=const(arena + 4092), src=const(42)),
             dict(op='load', addr=const(arena + 4092), out=dict(id=2, ty=64)),
             dict(op='check_target', src=dict(k='value', id=2, ty=64), expected=42)]
    probe('mmap spans pages', call('mmap_anon', 0, 4097, 3, 34, -1, 0), arena, effects=cross)
    for op in cross[:2]:
        probe('mmap cross-region ' + op['op'], call('mmap_anon', 0, 1, 3, 34, -1, 0),
              arena + 4096, effects=[op], trap=True, prefix=[first])

    affinity = [dict(op='load', addr=const(8192), out=dict(id=2, ty=64)),
                dict(op='check_target', src=dict(k='value', id=2, ty=64), expected=1)]
    probe('affinity mask', call('sched_getaffinity', 0, 128, 8192), 8, effects=affinity)
    probe('affinity invalid pid', call('sched_getaffinity', 1, 8, 8192), -22)
    probe('affinity short buffer', call('sched_getaffinity', 0, 0, 8192), -22)
    probe('affinity odd size', call('sched_getaffinity', 0, 9, 8192), -22)
    probe('affinity unmapped', call('sched_getaffinity', 0, 8, 0), -14)

    end = arena + (16 << 20)
    for addr, length in [(arena - 4096, 1), (arena + 1, 1), (arena, 0), (arena, -1),
                         (end - 4096, 4097), (end, 1)]:
        probe(f'munmap invalid {addr:#x} / {length}', call('munmap', addr, length), -22)
    probe('munmap entire hole', call('munmap', arena, end - arena), 0)
    large = dict(key=dict(pc=3), effects=[], terminator=call('mmap_anon', 0, 16384, 3, 34, -1, 0, next_pc=1))
    split = call('munmap', arena + 8192, 1)
    survivors = cross + [dict(op='store', addr=const(arena + 12288), src=const(43))]
    probe('munmap both fragments', split, 0, effects=survivors, prefix=[large])
    for offset in (8188, 8192, 12280):
        probe(f'munmap load {offset}', split, 0, prefix=[large], trap=True,
              effects=[dict(op='load', addr=const(arena + offset), out=dict(id=2, ty=64))])
    trim = dict(key=dict(pc=4), effects=check_result(arena),
                terminator=call('munmap', arena + 8192, 1, next_pc=1))
    prefix = [dict(large, terminator=dict(large['terminator'], next=dict(pc=4))), trim]
    probe('munmap overlap hole', call('munmap', arena + 4096, 8193), 0, prefix=prefix)
    probe('munmap no reuse', call('mmap_anon', 0, 4096, 3, 34, -1, 0), arena + 16384, prefix=prefix)
    probe('munmap trimmed long read', call('write', 1, arena, 8193), 0, trap=True, prefix=prefix)
    probe('munmap probe hole', call('sched_getaffinity', 0, 8, arena + 8192), -14, prefix=prefix)
