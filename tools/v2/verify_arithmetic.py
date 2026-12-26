"""Native x86 binary differential against both IR evaluators, C and ARM64."""
import base64
import hashlib
import json
from pathlib import Path
import random
import resource
import signal
import sys
from verify_native import checked, run, NATIVE, ZIG, export_program, lift_x86_image, load_supported_elf, ir_eval
from chimera.c_lowerer import emit_c


def division(w, signed, n, d, offset):
    m = (1 << w) - 1
    # Sentinel upper bits exercise partial AX/DX and EAX/EDX zero-extension.
    tag = 0xaabbccddeeff0000 & ~m
    reg = {16:'cx',32:'ecx',64:'rcx'}[w]
    return f"""
    mov rax, {tag | (n & m)}
    mov rdx, {tag | ((n >> w) & m)}
    mov rcx, {d & m}
    {'idiv' if signed else 'div'} {reg}
    mov [rip+buf+{offset}], rax
    mov [rip+buf+{offset+8}], rdx
"""


def probes():
    rng = random.Random(721)
    for w in (16,32,64):
        b = 1 << (w-1)
        for signed in (False, True):
            name = ('idiv' if signed else 'div') + str(w)
            pairs = [(-b,1),(b-1,1),(-7,3),(7,-3)] if signed else [(2*b+1,3),(2*b-1,1),((2*b-1)**2,2*b-1)]
            for _ in range(16):
                d = rng.randrange(1, b if signed else 2*b)
                q = rng.randrange(-b,b) if signed else rng.randrange(2*b)
                n = q*d + (-1 if q<0 else 1)*rng.randrange(d)
                pairs.append((n,-d if signed and rng.getrandbits(1) else d))
            yield name, ''.join(division(w,signed,n,d,i*16) for i,(n,d) in enumerate(pairs)),len(pairs)*16,False
            errors = [(1,0),(b if signed else 2*b,1)]
            if signed:errors += [(-b,-1),(-(1<<(2*w-1)),-1)]
            for i,(n,d) in enumerate(errors):
                yield name+'-fault-'+str(i),division(w,signed,n,d,0),16,True
    code = ''
    for i,op in enumerate(('pmuludq','punpckldq','pcmpgtd','pandn')):
        code += f"""
    movdqa xmm0, [rip+a]
    movdqa xmm1, [rip+b]
    {op} xmm0, xmm1
    movdqu [rip+buf+{16*i}], xmm0
"""
    code += """
    movq rax, xmm1
    movq xmm0, rax
    movdqu [rip+buf+64], xmm0
    movd [rip+buf+80], xmm1
    movq [rip+buf+84], xmm1
    movd [rip+buf+92], xmm1
"""
    yield 'simd',code,96,False


def verify(root,name,code,size,fault):
    work=root/name
    work.mkdir()
    x86,arm,payload=work/'x86',work/'arm',work/'ir.json'
    source=work/'in.S'
    source.write_text('.intel_syntax noprefix\n.global _start\n.text\n_start:\n'+code+f"""
    mov eax,1
    mov edi,1
    lea rsi,[rip+buf]
    mov edx,{size}
    syscall
    mov eax,60
    xor edi,edi
    syscall
.data
.balign 16
a: .long 0xffffffff,0x12345678,0x80000001,0x76543210
b: .long 0xffffffff,5,0xdeadbeef,0xabcdef12
buf: .fill {size},1,0x55
""")
    checked(['as','--64',source,'-o',work/'in.o'])
    checked(['ld','-static','--build-id=none',work/'in.o','-o',x86])
    native=run([x86])
    p=lift_x86_image(load_supported_elf(x86),allow_linux_runtime=True,allow_vector=True)
    ref=ir_eval(p)
    payload.write_text(json.dumps(export_program(p)))
    rust=json.loads(checked([NATIVE.with_name('ir-eval'),payload]).stdout)
    checked([NATIVE,payload,'--cc',ZIG,'--output',arm])
    observed=run(['qemu-aarch64',arm])
    (work/'out.c').write_text(emit_c(p))
    checked(['gcc','-O1','-fsanitize=undefined','-fno-sanitize-recover=all',work/'out.c','-o',work/'c'])
    c=run([work/'c'])
    codes=[native.returncode,ref.status,rust['status'],c.returncode,observed.returncode]
    outputs=[native.stdout,ref.stdout,base64.b64decode(rust['stdout_b64']),c.stdout,observed.stdout]
    errors=[native.stderr,ref.stderr,base64.b64decode(rust['stderr_b64']),c.stderr,observed.stderr]
    if fault:
        passed=(codes==[-signal.SIGFPE,125,125,125,125] and not any(outputs)
                and all(b'divide error' in e for e in errors[1:4]) and b'native runtime fault' in errors[4])
    else:
        passed=codes==[0]*5 and not any(errors) and len(native.stdout)==size and len(set(outputs))==1
    sha=lambda v:hashlib.sha256(v).hexdigest()
    return dict(name=name,passed=passed,codes=codes,input_sha256=sha(x86.read_bytes()),
                arm_sha256=sha(arm.read_bytes()),stdout_sha256=[sha(o) for o in outputs],
                fault=ref.fault,rust_fault=rust['fault'],bytes=len(native.stdout))


if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    root=Path(sys.argv[1])
    root.mkdir()
    cases=[]
    for args in probes():
        case=verify(root,*args)
        cases.append(case)
        print(case['name'],case['passed'],case['codes'],flush=True)
    report=dict(command=sys.argv,revision=checked(['git','rev-parse','HEAD']).stdout.decode().strip(),
                order=['x86','Python','Rust','C-UBSan','ARM64-QEMU'],cases=cases)
    (root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    sys.exit(int(not all(c['passed'] for c in cases)))
