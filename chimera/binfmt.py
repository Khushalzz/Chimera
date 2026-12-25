"""Opt-in Linux binfmt_misc for explicitly approved apps; dry-run by default."""
from __future__ import annotations
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import sys

BINFMT=Path("/proc/sys/fs/binfmt_misc")
MACHINES={"x86_64":62,"aarch64":183,"riscv64":243}
ACTIVE="CHIMERA_BINFMT_ACTIVE"
MAX_TREE=100000
MAX_TARGET_BYTES=1<<30

@dataclass(frozen=True)
class Rule:
    name:str
    magic:bytes
    mask:bytes
    interpreter:str
    def registration(self):
        if not re.fullmatch(r"[A-Za-z0-9_-]+",self.name) or not self.interpreter.startswith("/") or len(os.fsencode(self.interpreter))>127 or any(c in self.interpreter for c in ":\r\n\0") or not 1<=len(self.magic)==len(self.mask)<=128:
            raise ValueError("invalid registration")
        def esc(raw):return "".join("\\x%02x"%b for b in raw)
        # No O, C, F, P, set-id or shell. The handler receives filename then args.
        return f":{self.name}:M:0:{esc(self.magic)}:{esc(self.mask)}:{self.interpreter}:"
    def report(self):
        return dict(name=self.name,magic=self.magic.hex(),mask=self.mask.hex(),interpreter=self.interpreter,flags="",registration=self.registration())

def host_isa():
    raw=platform.machine().lower()
    return {"amd64":"x86_64","arm64":"aarch64"}.get(raw,raw)

def rules_for_host(isa,wrapper,kind="all"):
    if isa not in MACHINES:raise ValueError("unsupported host ISA")
    rules=[]
    if kind in ("all","elf"):
        for guest,machine in MACHINES.items():
            if guest==isa:continue
            for abi,tag in ((0,"sysv"),(3,"linux")):
                magic=b"\x7fELF\x02\x01\x01"+bytes([abi])+b"\0"*8+struct.pack("<HHI",2,machine,1)
                mask=bytearray(b"\xff"*len(magic));mask[16]=0xfe # ET_EXEC or ET_DYN
                rules.append(Rule(f"chimera-elf-{guest}-{tag}",magic,bytes(mask),wrapper))
    if kind in ("all","pe") and isa=="x86_64":
        # e_lfanew is variable: the kernel can only match the exact DOS
        # magic. A single MZ rule avoids self-overlap; the dispatcher enforces
        # exact PE32+ (x86_64) or PE32 (i386) console admission and allowlist.
        rules.append(Rule("chimera-pe-x64",b"MZ",b"\xff\xff",wrapper))
    if not rules:raise ValueError("no supported rules for this host/selection")
    return tuple(rules)

@dataclass(frozen=True)
class Observed:
    name:str
    enabled:bool
    interpreter:str
    flags:str
    offset:int|None
    magic:bytes|None
    mask:bytes|None
    def exact(self,r):
        return (self.name,self.interpreter,self.flags,self.offset,self.magic,self.mask)==(r.name,r.interpreter,"",0,r.magic,r.mask)

def parse_rule(name,text):
    lines=text.strip().splitlines()
    if not lines or lines[0] not in ("enabled","disabled"):raise ValueError(f"unrecognized rule {name}")
    fields={}
    for line in lines[1:]:
        key,_,value=line.partition(" ")
        if key in fields:raise ValueError(f"ambiguous rule {name}")
        fields[key]=value
    if "magic" in fields:
        magic=bytes.fromhex(fields["magic"])
        mask=bytes.fromhex(fields["mask"]) if "mask" in fields else b"\xff"*len(magic)
        offset=int(fields["offset"])
        if not magic or len(mask)!=len(magic) or offset<0:raise ValueError(f"invalid mask/offset {name}")
    elif "extension" in fields:magic=mask=offset=None
    else:raise ValueError(f"unknown rule type {name}")
    return Observed(name,lines[0]=="enabled",fields["interpreter"],fields["flags:"],offset,magic,mask)

def overlaps(rule,seen):
    if not seen.enabled:return False
    if seen.magic is None:return True # extension and magic may coincide
    for i in range(seen.offset,min(len(rule.magic),seen.offset+len(seen.magic))):
        j=i-seen.offset
        if (rule.magic[i]^seen.magic[j]) & rule.mask[i] & seen.mask[j]:return False
    return True

def conflicts(rule,existing):
    return [name for name,seen in existing.items() if
            name==rule.name and (not seen.exact(rule) or not seen.enabled)] + [
            name for name,seen in existing.items() if name!=rule.name and overlaps(rule,seen)]

def read_rule(name):
    with (BINFMT/name).open("r",encoding="ascii") as stream:text=stream.read(4097)
    if len(text)>4096:raise ValueError("oversized registration")
    return parse_rule(name,text)

def observed_rules():
    found={};errors=[]
    try:
        for p in sorted(BINFMT.iterdir()):
            if p.name in ("register","status"):continue
            try:found[p.name]=read_rule(p.name)
            except (OSError,ValueError,KeyError) as e:errors.append(f"{p.name}: {e}")
    except OSError as e:errors.append(str(e))
    return found,errors

def kernel_status():
    mounted=False
    try:
        with open("/proc/self/mountinfo",encoding="utf-8") as f:
            for line in f:
                left,_,right=line.partition(" - ")
                if left.split()[4:5]==[str(BINFMT)] and right.split()[:1]==["binfmt_misc"]:mounted=True;break
    except OSError:pass
    try:status=(BINFMT/"status").read_text(encoding="ascii").strip()
    except OSError:status="unavailable"
    return dict(os=platform.system(),kernel=platform.release(),isa=host_isa(),mounted=mounted,status=status,
                register_present=(BINFMT/"register").exists(),register_writable_by_caller=os.access(BINFMT/"register",os.W_OK),
                caller_uid=os.getuid() if hasattr(os,"getuid") else None)

def absolute(path):
    p=Path(path)
    if not p.is_absolute() or ".." in p.parts:raise ValueError(f"absolute path without traversal required: {p}")
    return p

def _owned(p,link=False):
    s=p.lstat()
    if s.st_uid!=0:raise ValueError(f"not administrator-owned: {p}")
    if stat.S_ISLNK(s.st_mode):
        if not link:raise ValueError(f"unexpected symlink: {p}")
    elif s.st_mode & (stat.S_IWGRP|stat.S_IWOTH|stat.S_ISUID|stat.S_ISGID):
        raise ValueError(f"writable or set-id path: {p}")
    return s

def _local_linux_filesystem(path):
    # Do not mistake WSL DrvFs metadata or remote mount ownership for
    # immutable local Linux trust. Fail closed on an unknown filesystem.
    local={"ext2","ext3","ext4","xfs","btrfs","f2fs","zfs","overlay","tmpfs"}
    best=None
    with open("/proc/self/mountinfo",encoding="utf-8") as stream:
        for line in stream:
            left,_,right=line.partition(" - ")
            fields=left.split()
            if len(fields)<5 or not right.split():continue
            mount=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),fields[4]))
            if path.is_relative_to(mount) and (best is None or len(mount.parts)>best[0]):
                best=(len(mount.parts),right.split()[0])
    if best is None or best[1] not in local:
        raise ValueError(f"approved path needs local Linux filesystem: {path}")

def managed_path(path,*,directory=False,executable=False):
    """All lexical and resolved path components must be administrator managed."""
    p=absolute(path);real=p.resolve(strict=True)
    for cand in (p,real):
        for parent in reversed(cand.parents):
            _owned(parent,link=True)
            if not parent.is_dir():raise ValueError(f"not a directory: {parent}")
        _owned(cand,link=True)
    _local_linux_filesystem(real)
    mode=_owned(real).st_mode
    if not (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)):raise ValueError(f"wrong file type: {real}")
    if executable and not mode&0o111:raise ValueError(f"not executable: {real}")
    return real

def managed_tree(path):
    root=managed_path(path,directory=True)
    if root==root.parent:raise ValueError("refuse / as approved tree")
    count=0
    def error(e):raise e
    for base,dirs,files in os.walk(root,followlinks=False,onerror=error):
        for name in dirs+files:
            count+=1
            if count>MAX_TREE:raise ValueError("approved tree exceeds file-count budget")
            p=Path(base)/name;s=_owned(p,link=True)
            if stat.S_ISDIR(s.st_mode):_local_linux_filesystem(p)
            if stat.S_ISLNK(s.st_mode):
                real=p.resolve(strict=True)
                if not real.is_relative_to(root):raise ValueError(f"approved tree link escapes: {p}")
                managed_path(real,directory=real.is_dir())
            elif not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)):raise ValueError(f"unsupported tree file: {p}")
    return root

def digest(path):
    if path.stat().st_size>MAX_TARGET_BYTES:raise ValueError('approved guest exceeds hash size budget')
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()

def read_policy(path):
    p=managed_path(path)
    with p.open("rb") as f:raw=f.read(65537)
    if len(raw)>65536:raise ValueError("policy too large")
    def unique(items):
        out={}
        for k,v in items:
            if k in out:raise ValueError("duplicate policy key")
            out[k]=v
        return out
    data=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(data,dict) or set(data)!={"schema","runtime_dirs","entries"} or data["schema"]!=1 or not isinstance(data["runtime_dirs"],list) or not 1<=len(data["runtime_dirs"])<=32 or not isinstance(data["entries"],list) or not 1<=len(data["entries"])<=256:
        raise ValueError("invalid binfmt policy schema")
    dirs=tuple(str(managed_path(d,directory=True)) for d in data["runtime_dirs"])
    entries=[];seen=set()
    for e in data["entries"]:
        if not isinstance(e,dict) or not {"path","sha256","uid","backend","root"}<=set(e) or set(e)-{"path","sha256","uid","backend","root","sysroot","timeout_seconds"}:raise ValueError("invalid allowlist entry")
        target=absolute(e["path"]);root=absolute(e["root"]);sysroot=absolute(e["sysroot"]) if e.get("sysroot") is not None else None
        if root==root.parent or not target.is_relative_to(root):raise ValueError("target outside approved tree")
        if type(e["uid"]) is not int or e["uid"]<=0 or not isinstance(e["sha256"],str) or not re.fullmatch(r"[a-f0-9]{64}",e["sha256"]) or e["backend"] not in ("qemu","wine"):raise ValueError("need positive UID, SHA-256 and supported backend")
        if (target,e["uid"]) in seen:raise ValueError("ambiguous allowlist entry")
        seen.add((target,e["uid"]))
        if sysroot is not None and (e["backend"]!="qemu" or not sysroot.is_relative_to(root) or not target.is_relative_to(sysroot)):raise ValueError("bad approved sysroot")
        seconds=e.get("timeout_seconds",300)
        if type(seconds) is not int or not 1<=seconds<=86400:raise ValueError("invalid timeout")
        entries.append(dict(path=target,root=root,sysroot=sysroot,uid=e["uid"],sha256=e["sha256"],backend=e["backend"],timeout=seconds))
    return dirs,entries

def render_wrapper(package_root,python,policy):
    root,python,policy=map(absolute,(package_root,python,policy))
    if any(c.isspace() for c in str(python)):raise ValueError("Python shebang cannot contain whitespace")
    return (f"#!{python} -I\nimport sys\nsys.dont_write_bytecode = True\n"
            f"sys.path.insert(0, {str(root)!r})\nfrom chimera.binfmt import dispatch\n"
            f"raise SystemExit(dispatch({str(policy)!r}, sys.argv[1:]))\n").encode("utf-8")

def approved_target(policy,target,uid):
    dirs,entries=read_policy(policy)
    target=managed_path(Path(target).absolute(),executable=True)
    entry=next((e for e in entries if e["path"]==target and e["uid"]==uid),None)
    if entry is None:raise ValueError("guest is not allowlisted by exact canonical path and UID")
    root=managed_tree(entry["root"])
    if not target.is_relative_to(root) or digest(target)!=entry["sha256"]:raise ValueError("guest hash/root differs from approval")
    if entry["sysroot"] is not None:
        sr=managed_path(entry["sysroot"],directory=True)
        if not sr.is_relative_to(root) or not target.is_relative_to(sr):raise ValueError("sysroot escapes approved tree")
        entry={**entry,"sysroot":sr}
    return target,dirs,entry

def dispatch(policy,argv):
    """Called by the pinned wrapper, not a public trust-bypass switch."""
    try:
        if platform.system()!="Linux" or os.getuid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid():
            raise ValueError("root or credential-changing transparent execution refused")
        if ACTIVE in os.environ or not argv:raise ValueError("recursive or missing guest")
        target,dirs,e=approved_target(policy,argv[0],os.getuid())
        for k in tuple(os.environ):
            if k.startswith(("LD_","PYTHON","QEMU_","WINE","VK_")) or k in ("GCONV_PATH","GLIBC_TUNABLES"):
                os.environ.pop(k,None)
        os.environ["PATH"]=os.pathsep.join(dirs);os.environ[ACTIVE]="1"
        from .inspector import inspect_target
        from .runner import elf_metadata,_child_status
        from .router import plan_execution
        info=inspect_target(target)
        if e["backend"]=="qemu":
            if info.format!="ELF":raise ValueError("approved QEMU target must be ELF")
            meta=elf_metadata(target)
            if meta["guest_arch"]==host_isa():raise ValueError("native ELF never routed by binfmt")
            if meta["interpreter"] and e["sysroot"] is None:raise ValueError("explicitly approved sysroot required")
        elif info.format!="PE" or (info.architectures,info.bits) not in ((("x86_64",),64),(("x86",),32)) or info.kind!="executable" or info.abi!="Windows console hint" or host_isa()!="x86_64":
            raise ValueError("transparent Wine supports x86_64 PE32+ or x86 PE32 console EXEs only on x86_64 Linux")
        elif not Path.cwd().resolve(strict=True).is_relative_to(managed_path(e["root"],directory=True)):
            raise ValueError("transparent Wine requires cwd inside the reviewed managed app root")
        plan=plan_execution(target,guest_args=tuple(argv[1:]),sysroot=e["sysroot"])
        if plan.backend!=e["backend"] or not plan.command:raise ValueError(f"approved backend unavailable: {plan.reason}")
        def tool(path):
            # Preserve the actual launcher path, but require its resolved file
            # to be under a policy-managed runtime PATH directory.
            real=managed_path(path,executable=True)
            if not any(real.is_relative_to(Path(d)) for d in dirs):raise ValueError("runtime escaped approved PATH")
            return real
        resolved=tool(plan.command[0])
        if plan.backend=="qemu":
            if elf_metadata(resolved)["guest_arch"]!=host_isa():raise ValueError("non-native QEMU refused")
            return _child_status(list(plan.command),e["timeout"],qemu=True)
        if plan.wine is None:raise ValueError("Wine adapter plan missing")
        tool(plan.wine["tools"]["wineserver"])
        from .wine import run_wine
        return run_wine(plan.wine,e["timeout"],fresh_prefix=True)
    except (OSError,ValueError,RuntimeError,TypeError,KeyError) as exc:
        print(f"chimera binfmt: {exc}",file=sys.stderr);return 126

def write_kernel(path,raw):
    with path.open("wb",buffering=0) as stream:
        if stream.write(raw)!=len(raw):raise OSError(f"short kernel write: {path}")

def change_rules(o,rules,expected):
    if not o.ack_system_wide:raise ValueError("global change requires --ack-system-wide")
    if os.geteuid()!=0:raise ValueError("administrator UID 0 required; no elevation attempted")
    state=kernel_status()
    if not state["mounted"] or state["status"]!="enabled" or not state["register_writable_by_caller"]:raise ValueError("binfmt_misc not enabled and writable; no mount attempted")
    existing,errors=observed_rules()
    if errors:raise ValueError("existing rules not fully verified: "+"; ".join(errors))
    if o.unregister:
        for r in rules:
            if r.name in existing and not existing[r.name].exact(r):raise ValueError(f"not our exact rule: {r.name}")
        removed=[]
        for r in rules:
            if r.name in existing:
                if not read_rule(r.name).exact(r):raise ValueError(f"rule changed before unregister: {r.name}")
                write_kernel(BINFMT/r.name,b"-1");removed.append(r.name)
        return {"removed":removed}
    wrapper=managed_path(o.wrapper,executable=True)
    with wrapper.open("rb") as f:actual=f.read(len(expected)+1)
    if actual!=expected:raise ValueError("wrapper differs from pinned rendering")
    managed_path(o.python,executable=True);managed_path(o.package_root,directory=True)
    managed_tree(o.package_root)
    _,entries=read_policy(o.policy);backends={e["backend"] for e in entries}
    for r in rules:
        if ("wine" if r.name.startswith("chimera-pe") else "qemu") not in backends:raise ValueError("selected rule lacks approved backend")
        clash=conflicts(r,existing)
        if clash:raise ValueError(f"{r.name} conflicts with {', '.join(clash)}")
    created=[]
    try:
        for r in rules:
            if r.name not in existing:
                write_kernel(BINFMT/"register",r.registration().encode("ascii"));created.append(r)
                if not read_rule(r.name).exact(r):raise OSError(f"registration mismatch: {r.name}")
    except (OSError,ValueError,KeyError):
        for r in reversed(created):
            try:
                if read_rule(r.name).exact(r):write_kernel(BINFMT/r.name,b"-1")
            except (OSError,ValueError,KeyError):
                print(f"chimera binfmt: inspect partial registration {r.name}",file=sys.stderr)
        raise
    return {"installed":[r.name for r in created]}

def main(argv=None):
    parser=argparse.ArgumentParser(prog="chimera register-binfmt",description=__doc__)
    parser.add_argument("--kind",choices=("all","elf","pe"),default="all")
    parser.add_argument("--wrapper",default="/usr/local/libexec/chimera-binfmt")
    parser.add_argument("--package-root",default="/opt/chimera")
    parser.add_argument("--python",default="/usr/bin/python3")
    parser.add_argument("--policy",default="/etc/chimera/binfmt-policy.json")
    acts=parser.add_mutually_exclusive_group()
    acts.add_argument("--render-wrapper",action="store_true")
    acts.add_argument("--install",action="store_true")
    acts.add_argument("--unregister",action="store_true")
    parser.add_argument("--ack-system-wide",action="store_true")
    o=parser.parse_args(argv)
    try:
        if platform.system()!="Linux":raise ValueError("register-binfmt requires Linux/WSL2")
        expected=render_wrapper(o.package_root,o.python,o.policy)
        if o.render_wrapper:sys.stdout.write(expected.decode("utf-8"));return 0
        wrapper=str(absolute(o.wrapper));rules=rules_for_host(host_isa(),wrapper,o.kind)
        if o.install or o.unregister:print(json.dumps(change_rules(o,rules,expected),indent=2));return 0
        found,errors=observed_rules()
        report=dict(schema=1,dry_run=True,system_changed=False,guest_executed=False,kernel=kernel_status(),
                    wrapper=wrapper,wrapper_sha256=hashlib.sha256(expected).hexdigest(),policy=o.policy,
                    rules=[dict(**r.report(),conflicts=conflicts(r,found)) for r in rules],existing_rule_names=sorted(found),
                    inspection_errors=errors,note="No rule installed. Administrator-owned pinned wrapper and policy required. MZ is only a kernel filter; full PE inspection and explicit allowlist required.")
        print(json.dumps(report,indent=2));return 0
    except (OSError,ValueError,RuntimeError,TypeError,KeyError) as exc:
        print(f"chimera register-binfmt: {exc}",file=sys.stderr);return 1
