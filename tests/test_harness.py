"""Self-validation: suite passes secure fake, catches vulnerable fake,
safety guard refuses live targets/keys, invariants detect corruption."""
import unittest

from harness.adapter import HttpAdapter, assert_safe_target
from harness.fake import secure_fake, vulnerable_fake
from harness.invariants import check_invariants
from harness.runner import run
from harness.scenarios import SCENARIOS
from harness.scenarios_p1 import SCENARIOS_P1, manifest_problems
from harness.scenarios_p2 import SCENARIOS_P2


class TestHarness(unittest.TestCase):
    def test_all_29_p0_scenarios_registered(self):
        self.assertEqual(len(SCENARIOS), 29)
        self.assertEqual(len({s[0] for s in SCENARIOS}), 29)

    def test_p1_registered(self):
        self.assertEqual(len(SCENARIOS_P1), 17)
        ids = [s[0] for s in SCENARIOS + SCENARIOS_P1]
        self.assertEqual(len(ids), len(set(ids)))

    def test_p2_registered(self):
        self.assertEqual(len(SCENARIOS_P2), 5)
        ids = [s[0] for s in SCENARIOS + SCENARIOS_P1 + SCENARIOS_P2]
        self.assertEqual(len(ids), 51)
        self.assertEqual(len(ids), len(set(ids)))

    def test_secure_fake_passes_all(self):
        results = run(secure_fake())
        failures = [r["id"] for r in results if not r["passed"]]
        self.assertEqual(failures, [], f"secure fake failed: {failures}")

    def test_vulnerable_fake_is_caught(self):
        results = run(vulnerable_fake())
        failed = {r["id"] for r in results if not r["passed"]}
        core = {"PG-AMT-01", "PG-IDOR-01", "PG-STATE-03", "PG-STATE-04",
                "PG-IDEM-01", "PG-WHK-01", "PG-WHK-05", "PG-AUTH-02"}
        self.assertTrue(core <= failed,
                        f"harness missed core exploits: {core - failed}")
        self.assertEqual(len(failed), 51)

    def test_safety_guard(self):
        assert_safe_target("http://localhost:8080", "sk_sandbox_x")
        with self.assertRaises(ValueError):
            assert_safe_target("https://api.stripe.com", "sk_sandbox_x")
        with self.assertRaises(ValueError):
            assert_safe_target("http://localhost:8080", "sk_live_x")
        with self.assertRaises(ValueError):
            HttpAdapter("https://example.com", {"merchant_a": "sk_sandbox_x"})

    def test_manifest_audit(self):
        bad = manifest_problems({"lockfile": False, "scanner": None,
                                 "dependencies": {"flask": ">=2.0"}})
        self.assertEqual(len(bad), 3)
        good = manifest_problems({"lockfile": True, "scanner": "pip-audit",
                                  "dependencies": {"flask": "==3.0.3"}})
        self.assertEqual(good, [])

    def test_invariants_detect_corruption(self):
        snap = {"payments": {"p1": {"authorized": 100, "captured": 200,
                                    "refunded": 300,
                                    "idempotency_key": "k"},
                             "p2": {"authorized": 100, "captured": 0,
                                    "refunded": 0, "idempotency_key": "k"}},
                "ledger": [{"currency": "USD", "debit": 100, "credit": 0}],
                "balances": {"merchant_a": -5}}
        problems = check_invariants(snap)
        self.assertGreaterEqual(len(problems), 4)


if __name__ == "__main__":
    unittest.main()


class RunnerSelectionTests(unittest.TestCase):
    def test_unknown_only_prefix_is_an_error_not_a_pass(self):
        from harness.runner import main
        self.assertEqual(
            main(["--target", "fake-secure", "--only", "PG-NOPE"]), 2)
