import unittest

from scanners.risk import assess, risk_level
from scanners.trivy_scanner import cvss_evidence


class TestRiskAssessment(unittest.TestCase):
    def test_boundaries(self):
        for score, level in [(1, "LOW"), (4, "LOW"), (5, "MEDIUM"),
                             (11, "MEDIUM"), (12, "HIGH"), (19, "HIGH"),
                             (20, "CRITICAL"), (25, "CRITICAL")]:
            self.assertEqual(risk_level(score), level)

    def test_baselines(self):
        for rule in ("CODE-001", "CODE-002", "CODE-003", "DOCKER-001",
                     "DOCKER-002", "DOCKER-003", "DOCKER-004"):
            result = assess(rule)
            evidence = result["assessment"]
            self.assertEqual(evidence["score"], evidence["likelihood"] * evidence["impact"])
            self.assertEqual(result["severity"], "MEDIUM" if rule == "DOCKER-002" else "HIGH")

    def test_cvss(self):
        for version in ("3.0", "3.1"):
            with self.subTest(version=version):
                vector = f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                entry = {"V3Score": 9.8, "V3Vector": vector}
                self.assertEqual(cvss_evidence({"CVSS": {"nvd": entry}}),
                                 [{"source": "nvd", "score": 9.8, "vector": vector}])

    def test_missing_or_invalid_cvss(self):
        self.assertEqual(cvss_evidence({}), [])
        for version in ("3x1", "3.2", "4.0"):
            with self.subTest(version=version):
                vector = f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                entry = {"V3Score": 9.8, "V3Vector": vector}
                self.assertEqual(cvss_evidence({"CVSS": {"nvd": entry}}),
                                 [{"source": "nvd", "score": 9.8}])
        self.assertEqual(cvss_evidence({"CVSS": {"nvd": {"V3Score": float("nan")},
                                                 "vendor": {"V3Score": True}}}), [])
