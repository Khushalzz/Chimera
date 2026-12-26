"""Test the paired benchmark logic without timing or compiling arbitrary inputs."""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import benchmark_shared_owned as bench


class SharedEngineBenchTests(unittest.TestCase):
    def result(self, **overrides):
        fields = dict(status=42, stdout=b"", stderr=b"", fault=None, steps=11,
                      compiled_blocks=3, memory_reads=1, memory_writes=2,
                      hot_counts=((0x401000, 2), (0x401004, 1)))
        fields.update(overrides)
        return SimpleNamespace(**fields)

    def test_four_fixtures_and_ten_pairs(self):
        self.assertEqual(bench.FIXTURES,
                         ("x86-loop", "x86-bitcount", "x86-call", "virtumera"))
        self.assertEqual(bench.PAIRS, 10)
        self.assertEqual(bench.EXTENDED_FIXTURES,
                         ("x86-vector-fill", "x86-linux-runtime", "mini-vm"))
        self.assertEqual(bench.owned.DEFAULT,
                         ("x86-loop", "x86-bitcount", "x86-call", "arm-loop",
                          "arm-memory", "virtumera", "x86-reject"))
        for name, options in (("x86-vector-fill", {"allow_vectors": True}),
                              ("x86-linux-runtime", {"allow_linux_runtime": True}),
                              ("mini-vm", {})):
            self.assertEqual(bench.owned.dbt_options(bench.owned.FIXTURES[name]), options)
        with self.assertRaises(ValueError):
            bench.benchmark_fixture("unowned")

    def test_alternating_order_and_fresh_execution(self):
        flags = []
        def execute(_program, **kwargs):
            flags.append(kwargs["shared_engine"])
            return self.result()
        # durations 20,10,10,20 = medians 20 legacy and 10 shared
        times = [0,20, 20,30, 30,40, 40,60]
        with patch.object(bench.owned.dbt, "execute", side_effect=execute), \
             patch.object(bench.time, "perf_counter_ns", side_effect=times):
            report = bench.measure_pairs(None, self.result(), pair_count=2)
        self.assertEqual(flags, [False, True, True, False])
        self.assertEqual(report["raw_ns"], {"legacy": [20,20], "shared": [10,10]})
        self.assertEqual(report["median_ns"], {"legacy": 20, "shared": 10})
        self.assertEqual(report["legacy_over_shared_median_ratio"], 2)
        self.assertTrue(report["verified"])
        self.assertEqual(report["pairs"][1]["order"], ["shared", "legacy"])

    def test_options_are_explicit_and_applied_to_both_modes(self):
        calls = []
        def execute(_program, **kwargs):
            calls.append(kwargs)
            return self.result()
        with patch.object(bench.owned.dbt, "execute", side_effect=execute):
            report = bench.measure_pairs(None, self.result(), pair_count=1,
                                         dbt_options={"allow_vectors": True})
        self.assertTrue(report["verified"])
        self.assertEqual([c["allow_vectors"] for c in calls], [True, True])
        self.assertEqual([c["shared_engine"] for c in calls], [False, True])

    def test_invalid_parity_never_claims_speedup(self):
        for changed in (dict(stdout=b"wrong"), dict(steps=12),
                        dict(memory_reads=99), dict(fault="fault")):
            with self.subTest(changed=changed), \
                 patch.object(bench.owned.dbt, "execute",
                              side_effect=[self.result(), self.result(**changed)]):
                report = bench.measure_pairs(None, self.result(), pair_count=1)
            self.assertFalse(report["verified"])
            self.assertIn("pair 1, shared", report["reason"])
            self.assertIsNone(report["legacy_over_shared_median_ratio"])
            self.assertEqual(len(report["raw_ns"]["legacy"]), 1)
            self.assertEqual(len(report["raw_ns"]["shared"]), 1)


if __name__ == "__main__":
    unittest.main()
