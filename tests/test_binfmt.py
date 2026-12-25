"""Owned unit regressions; never register or mount a real kernel rule."""
import os
from pathlib import Path, PurePosixPath
import platform
import tempfile
import types
import unittest
from unittest.mock import patch
from chimera import binfmt as b

WRAPPER="/usr/local/libexec/chimera-binfmt"

def matches(rule,header):
    return len(header)>=len(rule.magic) and all(not ((a^c)&m) for a,c,m in zip(header,rule.magic,rule.mask))

class BinfmtTests(unittest.TestCase):
    def test_foreign_exact_elf_rules(self):
        for host,machine in b.MACHINES.items():
            rules=b.rules_for_host(host,WRAPPER,"elf")
            self.assertEqual(len(rules),4)
            self.assertFalse(any(host in r.name for r in rules))
            for r in rules:
                self.assertTrue(matches(r,r.magic))
                self.assertTrue(matches(r,r.magic[:16]+b"\x03"+r.magic[17:]))
                for i,value in ((4,1),(5,2),(7,9),(16,1),(18,machine&255)):
                    changed=bytearray(r.magic);changed[i]=value
                    self.assertFalse(matches(r,changed))
                self.assertTrue(r.registration().endswith(":"))
                self.assertEqual(r.report()["flags"],"")

    def test_existing_conflicts_fail_closed(self):
        rules=b.rules_for_host("x86_64",WRAPPER)
        wsl=b.parse_rule("WSLInterop-late","enabled\ninterpreter /init\nflags: P\noffset 0\nmagic 4d5a\n")
        py=b.parse_rule("python3.12","enabled\ninterpreter /usr/bin/python3.12\nflags: \noffset 0\nmagic cb0d0d0a\n")
        self.assertEqual([r.name for r in rules if b.overlaps(r,wsl)],["chimera-pe-x64"])
        self.assertFalse(any(b.overlaps(r,py) for r in rules))
        extension=b.parse_rule("exe","enabled\ninterpreter /other\nflags: \nextension .exe\n")
        self.assertTrue(all(b.overlaps(r,extension) for r in rules))
        own=rules[0]
        seen=b.parse_rule(own.name,f"enabled\ninterpreter {WRAPPER}\nflags: \noffset 0\nmagic {own.magic.hex()}\nmask {own.mask.hex()}\n")
        self.assertTrue(seen.exact(own))
        self.assertFalse(b.conflicts(own,{own.name:seen}))

    def test_acknowledgement_guards_mutation(self):
        opts=types.SimpleNamespace(ack_system_wide=False)
        with patch.object(b,"write_kernel",side_effect=AssertionError("unexpected write")):
            with self.assertRaisesRegex(ValueError,"ack-system-wide"):
                b.change_rules(opts,(),b"")

    def test_pinned_wrapper(self):
        # Wrapper shebang/sys.path paths are always Linux paths. On Windows,
        # pathlib.Path is WindowsPath where '/opt/chimera' has no drive and is
        # not absolute; evaluate POSIX path semantics explicitly on all hosts.
        with patch.object(b,"Path",PurePosixPath):
            a=b.render_wrapper("/opt/chimera","/usr/bin/python3","/etc/chimera/binfmt-policy.json")
            self.assertEqual(a,b.render_wrapper("/opt/chimera","/usr/bin/python3","/etc/chimera/binfmt-policy.json"))
            self.assertTrue(a.startswith(b"#!/usr/bin/python3 -I\n"))
            self.assertIn(b"sys.argv[1:]",a)
            self.assertNotIn(b"--trust-input",a)
            with self.assertRaises(ValueError):b.render_wrapper("relative","/usr/bin/python3","/etc/chimera/policy.json")
            with self.assertRaises(ValueError):b.render_wrapper("../opt","/usr/bin/python3","/etc/chimera/policy.json")

    @unittest.skipUnless(platform.system()=="Linux","POSIX ownership check")
    def test_untrusted_tmp_target_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"target";p.write_bytes(b"MZ");p.chmod(0o755)
            with self.assertRaises(ValueError):b.managed_path(p,executable=True)

if __name__=="__main__":unittest.main()
