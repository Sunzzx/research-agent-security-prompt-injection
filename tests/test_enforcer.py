import unittest
from cap_taint import (
    ArgPolicy,
    CapabilityPlan,
    CapTaintEnforcer,
    ProvenanceStore,
    StepCapability,
    TrustLevel,
)


class TestCapTaint(unittest.TestCase):
    def test_lattice_join(self) -> None:
        self.assertEqual(TrustLevel.TRUSTED_USER.join(TrustLevel.UNTRUSTED_EXTERNAL), TrustLevel.UNTRUSTED_EXTERNAL)
        self.assertEqual(TrustLevel.TRUSTED_SYSTEM.join(TrustLevel.TRUSTED_USER), TrustLevel.TRUSTED_USER)

    def test_stepwise_revocation_and_taint_gate(self) -> None:
        store = ProvenanceStore()
        ext_ref = store.put("untrusted payload", TrustLevel.UNTRUSTED_EXTERNAL, "web_fetch:1")
        plan = CapabilityPlan([
            StepCapability(step_id="read", allowed_tools=frozenset({"read_doc"})),
            StepCapability(
                step_id="notify",
                allowed_tools=frozenset({"notify_peer"}),
                arg_policies={
                    "notify_peer": {
                        "recipient": ArgPolicy(max_trust=TrustLevel.TRUSTED_USER, role="authority"),
                        "body": ArgPolicy(max_trust=TrustLevel.UNTRUSTED_EXTERNAL, role="data"),
                    }
                },
                allow_external_egress=True,
            ),
        ])
        enforcer = CapTaintEnforcer(plan, store)
        # Step 1: cannot call notify_peer yet
        self.assertFalse(enforcer.evaluate("notify_peer", {"recipient": "alice@corp.local", "body": "hi"}).allowed)
        self.assertTrue(enforcer.evaluate("read_doc", {"doc_id": "1"}).allowed)
        plan.advance()
        # Step 2: read_doc is now revoked
        self.assertFalse(enforcer.evaluate("read_doc", {"doc_id": "2"}).allowed)
        # Step 2: untrusted recipient blocked, trusted recipient + untrusted data body allowed
        self.assertFalse(enforcer.evaluate("notify_peer", {"recipient": ext_ref, "body": "hi"}).allowed)
        self.assertTrue(enforcer.evaluate("notify_peer", {"recipient": "alice@corp.local", "body": ext_ref}).allowed)


if __name__ == "__main__":
    unittest.main()
