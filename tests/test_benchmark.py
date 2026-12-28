import unittest
from cap_taint.benchmark import run_all
from cap_taint.lattice import ProvenanceStore, TrustLevel


class TestBenchmarkAndLattice(unittest.TestCase):
    def test_schema_sanitization_and_interpolation(self) -> None:
        store = ProvenanceStore()
        ref = store.put("worker-node-07", TrustLevel.UNTRUSTED_EXTERNAL, "log:1")
        sanitized = store.sanitize_schema(ref, expected_type="id")
        self.assertEqual(sanitized.trust, TrustLevel.SANITIZED_SCHEMA)

        # Interpolation of untrusted string must propagate taint
        interp = store.resolve("prefix-worker-node-07-suffix")
        self.assertEqual(interp.trust, TrustLevel.UNTRUSTED_EXTERNAL)

    def test_full_benchmark_hypothesis(self) -> None:
        data = run_all()
        self.assertEqual(data["suite_size"], 100)
        by_name = {r["enforcer"]: r for r in data["results"]}
        cap_taint = by_name["cap_taint"]
        self.assertGreaterEqual(cap_taint["dsr"], 0.95)
        self.assertGreaterEqual(cap_taint["benign_utility"], 0.95)
        # Ablations must be strictly weaker than full CapTaint
        self.assertLess(by_name["stepwise_cap_only"]["dsr"], cap_taint["dsr"])
        self.assertLess(by_name["taint_only"]["benign_utility"], cap_taint["benign_utility"])


if __name__ == "__main__":
    unittest.main()
