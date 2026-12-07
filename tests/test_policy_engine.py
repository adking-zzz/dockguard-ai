import unittest
from pathlib import Path

from policy_engine import REQUIRED, evaluate, load_policy, validate_policy


class TestPolicyEngine(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(Path(__file__).resolve().parents[1] / "policy.yml")
        self.results = {s: {"status": "success", "findings": []} for s in REQUIRED}

    def add(self, scanner, rule, severity, n=1):
        self.results[scanner]["findings"].extend(
            {"scanner": scanner, "rule_id": rule, "severity": severity} for _ in range(n)
        )

    def decision(self):
        return evaluate(self.policy, self.results)["decision"]

    def test_pass(self):
        self.assertEqual(self.decision(), "PASS")

    def test_code_rule(self):
        self.add("code_scanner", "CODE-001", "HIGH")
        self.assertEqual(self.decision(), "FAIL")

    def test_docker_rule(self):
        self.add("docker_scanner", "DOCKER-002", "MEDIUM")
        self.assertEqual(self.decision(), "FAIL")

    def test_high_boundary(self):
        self.add("trivy_scanner", "IMAGE-002", "HIGH", 5)
        self.assertEqual(self.decision(), "PASS")
        self.add("trivy_scanner", "IMAGE-002", "HIGH")
        self.assertEqual(self.decision(), "FAIL")

    def test_critical(self):
        self.add("trivy_scanner", "IMAGE-001", "CRITICAL")
        self.assertEqual(self.decision(), "FAIL")

    def test_unknown(self):
        self.add("trivy_scanner", "IMAGE-003", "UNKNOWN")
        self.assertEqual(self.decision(), "FAIL")

    def test_scanner_error(self):
        self.results["trivy_scanner"]["status"] = "error"
        self.assertEqual(self.decision(), "FAIL")

    def test_missing_scanner(self):
        self.results.pop("code_scanner")
        self.assertEqual(self.decision(), "FAIL")

    def test_invalid_policy(self):
        self.policy["image"]["max_high"] = -1
        with self.assertRaises(ValueError):
            validate_policy(self.policy)

    def test_invalid_findings(self):
        self.results["code_scanner"]["findings"] = None
        self.assertEqual(self.decision(), "FAIL")
