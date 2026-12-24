"""Register INC/DEC: native parity, exact flag effects and conservative admission."""
from dataclasses import replace
from pathlib import Path
import platform,shutil,subprocess,tempfile,unittest
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from chimera.elf import ElfImage,Segment,PF_R,PF_X,load_supported_elf
from chimera.lift import lift_image
from chimera.x86_lifter import lower,Facts,Unsupported
from chimera.ir import schema as ir
from chimera.ir.reference import ir_eval

ENC={('inc',8):'fec0',('inc',16):'66ffc0',('inc',32):'ffc0',('inc',64):'48ffc0',
     ('dec',8):'fec8',('dec',16):'66ffc8',('dec',32):'ffc8',('dec',64):'48ffc8'}
CAP=Cs(CS_ARCH_X86,CS_MODE_64);CAP.detail=True
MASK=(1<<64)-1
def image(hexcode):
    data=bytes.fromhex(hexcode+' 31ff b83c000000 0f05')
    return ElfImage(0x1000,(Segment(0x1000,data,len(data),PF_R|PF_X),))
def expected_flags(op,a,width,cf):
    mask=(1<<width)-1;sign=1<<(width-1);a&=mask
    v=(a+(1 if op=='inc' else -1))&mask
    return {'CF':cf,'OF':a==(sign-1 if op=='inc' else sign),'SF':bool(v&sign),
            'ZF':v==0,'AF':bool((a^1^v)&16),'PF':(v&255).bit_count()%2==0}
class IncDecTests(unittest.TestCase):
    def test_flags_every_width_and_cf_initial_state(self):
        for (op,width),encoded in ENC.items():
            mask=(1<<width)-1;sign=1<<(width-1)
            for a in (0,1,15,16,sign-1,sign,mask):
                for cf in (False,True,None):
                    with self.subTest(op=op,width=width,a=a,cf=cf):
                        ins=next(CAP.disasm(bytes.fromhex(encoded),0x1000))
                        initial=(0xdeadbeef12345678&~mask)|a
                        facts=Facts(frozenset({'rax'}),frozenset({'CF'}) if cf is not None else frozenset(),initial)
                        b,edges,_=lower(ins,facts)
                        self.assertNotIn('CF',[x.name for x in b.effects if isinstance(x,ir.WriteFlag)])
                        self.assertEqual('CF' in edges[0][2].flags,cf is not None)
                        expected=expected_flags(op,a,width,cf)
                        effects=list(b.effects);counter=100;packed=ir.Const(0,64);target=0
                        for flag,val in expected.items():
                            if val is None:continue
                            cond=ir.Value(counter,'bool');chosen=ir.Value(counter+1,64);merged=ir.Value(counter+2,64)
                            bit=1<<counter%8
                            # Every flag gets its own comparison, encoded as a mismatch bit.
                            effects.extend((ir.ReadFlag(cond,flag),ir.Select(chosen,cond,ir.Const(0 if val else bit,64),ir.Const(bit if val else 0,64)),
                                ir.Alu(merged,'or',packed,chosen)))
                            packed=merged;counter+=3
                        p=ir.Program((ir.RegDecl('rax'),),(('rax',initial,MASK),),(('CF',cf),),(),None,b.key,
                            (replace(b,effects=tuple(effects),terminator=ir.Exit(packed)),))
                        result=ir_eval(p)
                        self.assertEqual((result.status,result.fault),(0,None))
    def test_undefined_cf_and_memory_reject(self):
        # INC cannot conjure a known CF; JC must still reject.
        for code in ('b800000000 ffc0 7200','b800000000 48ff00','fec0'):
            with self.subTest(code=code),self.assertRaises(Unsupported):
                lift_image(image(code))
    def test_native_owned_register_and_observable_flag_parity(self):
        if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64') or not all(shutil.which(x) for x in ('as','ld')):
            self.skipTest('native x86-64 Linux binutils required')
        lines=['.global _start','.text','_start:','lea buffer(%rip), %rsi'];expected=bytearray()
        for (op,width),encoded in ENC.items():
            reg={8:'al',16:'ax',32:'eax',64:'rax'}[width];mask=(1<<width)-1
            for a,cf in (((1<<(width-1))-1,True),(0,False),(mask,True)):
                n=len(expected);initial=(0xdeadbeef12345678&~mask)|a
                value=(a+(1 if op=='inc' else -1))&mask
                final=((initial&~mask)|value) if width<32 else value
                flags=expected_flags(op,a,width,cf)
                lines.extend(('mov $0, %ecx',f'cmp ${1 if cf else 0}, %ecx',
                    f'movabs ${initial:#x}, %rax',f'{op} %{reg}',f'mov %rax, {n}(%rsi)'))
                expected.extend(final.to_bytes(8,'little'))
                for i,(suffix,flag) in enumerate((('c','CF'),('o','OF'),('s','SF'),('z','ZF'),('p','PF'))):
                    lines.append(f'set{suffix} {n+8+i}(%rsi)');expected.append(int(flags[flag]))
        lines.extend(('mov $1, %eax','mov $1, %edi',f'mov ${len(expected)}, %edx','syscall',
            'xor %edi,%edi','mov $60,%eax','syscall','.bss','buffer:',f'.zero {len(expected)}',
            '.section .note.GNU-stack,"",@progbits'))
        with tempfile.TemporaryDirectory() as td:
            source,obj,elf=(Path(td)/name for name in ('fixture.S','fixture.o','owned-incdec'))
            source.write_text('\n'.join(lines)+'\n')
            for command in (['as','--64','-o',str(obj),str(source)],
                    ['ld','-m','elf_x86_64','-static','-s','--build-id=none','-o',str(elf),str(obj)]):
                subprocess.run(command,capture_output=True,check=True,timeout=30)
            result=ir_eval(lift_image(load_supported_elf(elf)))
            native=subprocess.run([str(elf)],capture_output=True,check=False,timeout=5)
            self.assertEqual((native.returncode,native.stdout,native.stderr),(0,bytes(expected),b''))
            self.assertEqual((result.status,result.stdout,result.stderr,result.fault),(0,bytes(expected),b'',None))
if __name__=='__main__':unittest.main()
