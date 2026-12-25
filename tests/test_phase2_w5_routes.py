"""Worker 5 route-descriptor tests: schema, honesty and aggregation of microVM routes."""
from __future__ import annotations

import json
import unittest

from chimera import mesh_registry, system_vm


class RouteDescriptorTests(unittest.TestCase):
    def setUp(self):
        self.routes = system_vm.get_mesh_routes()

    def test_all_descriptors_validate_and_serialize(self):
        self.assertTrue(self.routes)
        for descriptor in self.routes:
            with self.subTest(route=descriptor["route_id"]):
                self.assertEqual(mesh_registry.validate_route_descriptor(descriptor), [])
        json.dumps(self.routes, allow_nan=False)

    def test_route_ids_are_unique(self):
        ids = [d["route_id"] for d in self.routes]
        self.assertEqual(len(ids), len(set(ids)))

    def test_static_status_never_claims_verified(self):
        for descriptor in self.routes:
            self.assertIn(descriptor["base_status"], mesh_registry.STATIC_STATUSES)
            self.assertNotEqual(descriptor["base_status"], "Verified")

    def test_no_route_claims_a_sandbox(self):
        for descriptor in self.routes:
            self.assertEqual(descriptor["sandbox"], "none")
            self.assertTrue(descriptor["requires_trust"])

    def test_unsupported_ids_match_descriptors(self):
        emitted = {d["route_id"] for d in self.routes if d["base_status"] == "Unsupported"}
        self.assertEqual(emitted, set(system_vm.UNSUPPORTED_ROUTE_IDS))
        for descriptor in self.routes:
            if descriptor["base_status"] == "Unsupported":
                self.assertIsNone(descriptor["plan_func"])
                self.assertIsNone(descriptor["run_func"])

    def test_cross_isa_routes_are_experimental(self):
        cross = [d for d in self.routes if d["route_id"].startswith("cross-host-to-linux-")]
        self.assertTrue(cross)
        for descriptor in cross:
            self.assertEqual(descriptor["base_status"], "Experimental")
            self.assertEqual(descriptor["host_os"], "*")

    def test_kvm_vm_routes_exist_for_both_linux_isas(self):
        ids = {d["route_id"] for d in self.routes
               if d["backend"] == "kvm-vm" and d["base_status"] != "Unsupported"}
        self.assertEqual(ids, {"linux-x86_64-to-linux-x86_64-kvm-vm",
                               "linux-aarch64-to-linux-aarch64-kvm-vm"})
        # The Windows/Darwin kvm-vm combinations must still be emitted as explicit Unsupported rows.
        unsupported = {d["route_id"] for d in self.routes
                       if d["backend"] == "kvm-vm" and d["base_status"] == "Unsupported"}
        self.assertEqual(unsupported, {"windows-x86_64-to-linux-x86_64-kvm-vm",
                                       "darwin-aarch64-to-linux-aarch64-kvm-vm"})

    def test_microvm_routes_are_aggregated_from_microvm_backend(self):
        micro = [d for d in self.routes if d["backend"] in ("muvm", "libkrun")]
        self.assertEqual(len(micro), 4)
        for descriptor in micro:
            self.assertEqual(descriptor["module"], "chimera.microvm_backend")
            self.assertEqual(descriptor["plan_func"], "make_microvm_plan")
            self.assertEqual(descriptor["run_func"], "run_microvm")
            self.assertEqual(descriptor["base_status"], "Experimental")
        muvm = next(d for d in micro if d["backend"] == "muvm")
        self.assertTrue(any("host filesystem" in item for item in muvm["limitations"]))
        self.assertTrue(any("Network isolation is not verified" in item for item in muvm["limitations"]))

    def test_hyperv_and_avf_routes_are_experimental_and_bounded(self):
        hyperv = [d for d in self.routes if d["backend"] == "hyperv" and d["base_status"] != "Unsupported"]
        self.assertEqual(len(hyperv), 1)
        self.assertEqual(hyperv[0]["base_status"], "Experimental")
        self.assertTrue(any("Never stops a VM" in item for item in hyperv[0]["limitations"]))
        avf = [d for d in self.routes if d["backend"] == "apple-avf"]
        self.assertGreaterEqual(len(avf), 2)
        for descriptor in avf:
            self.assertEqual(descriptor["base_status"], "Experimental")
            self.assertTrue(any("SHA-256" in item for item in descriptor["limitations"]))

    def test_collect_routes_accepts_this_provider(self):
        routes, providers, invalid, conflicts = mesh_registry.collect_routes(
            providers=("chimera.system_vm",))
        self.assertTrue(providers["chimera.system_vm"]["loaded"])
        self.assertIsNone(providers["chimera.system_vm"]["error"])
        self.assertEqual(invalid, [])
        self.assertEqual(conflicts, [])
        self.assertEqual(len(routes), len(self.routes))

    def test_plan_and_run_functions_exist(self):
        for descriptor in self.routes:
            module = __import__(descriptor["module"], fromlist=["x"])
            for key in ("plan_func", "run_func"):
                name = descriptor[key]
                if name is not None:
                    self.assertTrue(callable(getattr(module, name, None)),
                                    f"{descriptor['route_id']} {key}={name}")


if __name__ == "__main__":
    unittest.main()
