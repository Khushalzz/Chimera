"""Binary-derived bounded dispatch, return guards and checked-memory regressions."""
from dataclasses import replace
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from chimera.elf import load_supported_elf
from chimera.x86_lifter import Facts, Unsupported, lift_x86_image, MAX_CANDIDATES
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval


class BoundedDispatchTests(unittest.TestCase):
    def setUp(self):
        if not all(shutil.which(x) for x in ('as', 'ld')):
            self.skipTest('GNU x86 assembler/linker required')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)

    def build(self, text):
        src, obj, elf = (self.work / x for x in ('input.S', 'input.o', 'input'))
        src.write_text('.global _start\n.text\n' + text + '\n.section .note.GNU-stack,"",@progbits\n')
        for cmd in (['as', '--64', '-o', obj, src], ['ld', '-static', '--build-id=none', '-o', elf, obj]):
            subprocess.run([str(x) for x in cmd], check=True, capture_output=True, timeout=30)
        return elf

    def joined(self, choice, kind='call', copy=False):
        transfer = 'mov %r14,%r15\n' if copy else ''
        reg = 'r15' if copy else 'r14'
        tail = 'ret' if kind == 'call' else 'mov $60,%eax\nsyscall'
        return self.build(f'''_start:
sub $8,%rsp
movq ${choice},(%rsp)
cmpq $0,(%rsp)
lea first(%rip),%r14
je join
lea second(%rip),%r14
join:
{transfer}{kind} *%{reg}
mov $60,%eax
syscall
first:
mov $41,%edi
{tail}
second:
mov $42,%edi
{tail}
''')

    def native_backend(self, p, target='x86_64'):
        from chimera.c_lowerer import emit_c
        from chimera.__main__ import compiler_for, verify_target
        src, elf = self.work / (target + '.c'), self.work / target
        src.write_text(emit_c(p))
        subprocess.run([*compiler_for(target), '-O2', '-static', str(src), '-o', str(elf)],
                       check=True, capture_output=True, timeout=180)
        verify_target(elf, target)
        cmd = [str(elf)] if target == 'x86_64' else ['qemu-aarch64', str(elf)]
        r = subprocess.run(cmd, capture_output=True, timeout=10)
        return r.returncode, r.stdout, r.stderr

    def test_joined_call_jump_and_register_copy(self):
        for kind, choice, copy in (('call', 0, False), ('call', 1, True), ('jmp', 1, False)):
            with self.subTest(kind=kind, choice=choice, copy=copy):
                elf = self.joined(choice, kind, copy)
                p = lift_x86_image(load_supported_elf(elf), allow_linux_runtime=True)
                ref = ir_eval(p)
                native = subprocess.run([str(elf)], capture_output=True, timeout=10)
                self.assertEqual((ref.status, ref.stdout, ref.stderr, ref.fault),
                                 (native.returncode, native.stdout, native.stderr, None))
                self.assertTrue(any(b.key.pc >= 0x7e000000 for b in p.blocks))
                self.assertEqual(self.native_backend(p), (ref.status, ref.stdout, ref.stderr))
        self.assertEqual(self.native_backend(p, 'aarch64'), (42, b'', b''))

    def test_unknown_runtime_target_fails_closed(self):
        elf = self.joined(0)
        p = lift_x86_image(load_supported_elf(elf), allow_linux_runtime=True)
        dispatch = next(b for b in p.blocks if isinstance(b.terminator, ir.Branch)
                        and b.terminator.yes.pc >= 0x7e000000)
        bad = replace(dispatch, effects=(ir.WriteReg('r14', ir.Const(0xdeadbeef, 64)),) + dispatch.effects)
        p = replace(p, blocks=tuple(bad if b.key == bad.key else b for b in p.blocks))
        ref = ir_eval(p)
        self.assertEqual((ref.status, ref.stderr), (125, b'CHIMERA: guest indirect target mismatch\n'))
        self.assertEqual(self.native_backend(p), (125, ref.stdout, ref.stderr))

    def test_readonly_jump_table_unknown_index(self):
        elf = self.build('''_start:
sub $8,%rsp
movq $1,(%rsp)
mov (%rsp),%rax
jmp *table(,%rax,8)
first:
mov $17,%edi
mov $60,%eax
syscall
second:
mov $23,%edi
mov $60,%eax
syscall
.section .rodata
table: .quad first,second
''')
        p = lift_x86_image(load_supported_elf(elf), allow_linux_runtime=True)
        self.assertEqual(ir_eval(p).status, 23)
        self.assertEqual(self.native_backend(p), (23, b'', b''))

    def test_corrupt_guest_return_and_stack_bounds(self):
        elf = self.joined(0)
        p = lift_x86_image(load_supported_elf(elf), allow_linux_runtime=True)
        ret = next(b for b in p.blocks if isinstance(b.terminator, ir.Ret))
        pointer = ir.Value(60000, 64)
        bad = replace(ret, effects=ret.effects + (ir.ReadReg(pointer, 'rsp'),
                                                 ir.Store(pointer, ir.Const(0xdeadbeef, 64))))
        changed = replace(p, blocks=tuple(bad if b.key == bad.key else b for b in p.blocks))
        self.assertEqual(ir_eval(changed).status, 125)
        self.assertIsNotNone(ir_eval(changed).fault)
        self.assertEqual(self.native_backend(changed)[0], 125)
        call = next(b for b in p.blocks if isinstance(b.terminator, ir.Call))
        bad = replace(call, effects=(ir.WriteReg('rsp', ir.Const(0, 64)),) + call.effects)
        changed = replace(p, blocks=tuple(bad if b.key == bad.key else b for b in p.blocks))
        self.assertEqual(ir_eval(changed).status, 125)
        self.assertIsNotNone(ir_eval(changed).fault)

    def test_uncertain_saved_value_requires_runtime_guard(self):
        for offset in (32, 0):
            elf = self.build(f'''_start:
sub $64,%rsp
lea leaf(%rip),%r14
push %r14
movq ${offset},16(%rsp)
mov 16(%rsp),%rax
movq $0x1234,(%rsp,%rax)
pop %r14
call *%r14
mov $60,%eax
syscall
leaf:
mov $37,%edi
ret
''')
            p = lift_x86_image(load_supported_elf(elf), allow_linux_runtime=True)
            result = ir_eval(p)
            if offset:
                original = subprocess.run([str(elf)], capture_output=True, timeout=10)
                self.assertEqual((original.returncode, result.status, result.fault), (37, 37, None))
            else:
                # Never execute the corrupted original guest; translated code
                # must reject its actual overwritten value, not assume a save.
                self.assertEqual((result.status, result.stderr),
                                 (125, b'CHIMERA: guest indirect target mismatch\n'))
            self.assertEqual(self.native_backend(p), (result.status, result.stdout, result.stderr))
        f = Facts(defined=frozenset({'rsp'}), track_constants=True).push_value(0x1000).clear_stack()
        self.assertIsNone(f.pop_value()[0])
        self.assertEqual(dict(f.stack_history)[0], (0x1000,))
        self.assertFalse(f.store_relative(0, 8).stack_history)
        self.assertFalse(f.shift_stack(None).stack_history)

    def test_single_thread_cmpxchg_and_variable_shift(self):
        programs = (
            ('''_start:
sub $64,%rsp
movq $0,(%rsp)
movabs $0x100000000,%rax
mov $1,%ecx
lock cmpxchg %ecx,(%rsp)
shr $32,%rax
mov %eax,%edi
mov $60,%eax
syscall
''', 1),
            ('''_start:
sub $64,%rsp
movq $7,(%rsp)
mov $2,%eax
mov $9,%ecx
lock cmpxchg %ecx,(%rsp)
mov %eax,%edi
mov $60,%eax
syscall
''', 7),
            ('''_start:
sub $64,%rsp
movq $3,(%rsp)
mov (%rsp),%rcx
mov $8,%r14d
shl %cl,%r14
mov %r14d,%edi
mov $60,%eax
syscall
''', 64),
            ('''_start:
xor %eax,%eax
mov $0x40000000,%ecx
cmp %eax,%eax
bt $30,%ecx
jnc bad
jne bad
mov $42,%edi
mov $60,%eax
syscall
bad:
mov $17,%edi
mov $60,%eax
syscall
''', 42),
        )
        for source, expected in programs:
            elf = self.build(source)
            p = lift_x86_image(load_supported_elf(elf), allow_linux_runtime=True)
            original = subprocess.run([str(elf)], capture_output=True, timeout=10)
            result = ir_eval(p)
            self.assertEqual((original.returncode, result.status, result.fault), (expected, expected, None))
            self.assertEqual(self.native_backend(p), (expected, b'', b''))

    def test_candidate_bounds_and_unknown_joins(self):
        f = Facts(track_constants=True).put('r14', 1)
        self.assertEqual(f.join(f.put('r14', 2)).candidate_set('r14'), (1, 2))
        self.assertEqual(f.join(f.put('r14')).candidate_set('r14'), ())
        for i in range(2, MAX_CANDIDATES + 2):
            f = f.join(Facts(track_constants=True).put('r14', i))
        self.assertEqual(f.candidate_set('r14'), ())


if __name__ == '__main__':
    unittest.main()
