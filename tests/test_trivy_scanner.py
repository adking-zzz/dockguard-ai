import json
import subprocess
import unittest
from unittest.mock import patch

from scanners import trivy_scanner as trivy


def fixture(severities=()):
    return {
        "SchemaVersion": 2, "ArtifactType": "container_image",
        "Metadata": {"ImageConfig": {"history": ["synthetic-do-not-report"]}},
        "Results": [{"Target": "test-linux", "Class": "os-pkgs", "Vulnerabilities": [
            {"VulnerabilityID": f"TEST-{i}", "PkgName": "example-package",
             "InstalledVersion": "1", "FixedVersion": "2", "Severity": severity}
            for i, severity in enumerate(severities)
        ]}],
    }


class TestTrivyScanner(unittest.TestCase):
    def test_normalize(self):
        findings = trivy.parse_report(fixture(["CRITICAL", "HIGH", "LOW"]))
        self.assertEqual([f["rule_id"] for f in findings], ["IMAGE-001", "IMAGE-002", "IMAGE-003"])
        self.assertNotIn("synthetic-do-not-report", str(findings))

    def test_cvss_does_not_override_vendor_severity(self):
        data = fixture(["MEDIUM"])
        data["Results"][0]["Vulnerabilities"][0]["CVSS"] = {"nvd": {"V3Score": 9.8}}
        finding = trivy.parse_report(data)[0]
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["assessment"]["cvss_v3"], [{"source": "nvd", "score": 9.8}])

    def test_clean(self):
        data = fixture()
        data["Results"][0].pop("Vulnerabilities")
        self.assertEqual(trivy.parse_report(data), [])

    def test_missing_targets(self):
        data = fixture()
        data["Results"] = []
        with self.assertRaises(trivy.ScannerError):
            trivy.parse_report(data)

    def test_invalid_severity(self):
        with self.assertRaises(trivy.ScannerError):
            trivy.parse_report(fixture(["BAD"]))

    @patch("scanners.trivy_scanner.subprocess.run")
    def test_scan_invokes_docker_and_trivy(self, run):
        run.side_effect = [subprocess.CompletedProcess([], 0, "", ""),
                           subprocess.CompletedProcess([], 0, json.dumps(fixture(["HIGH"])), "")]
        self.assertEqual(len(trivy.scan_image("dockguard-demo:local")), 1)
        self.assertEqual(run.call_args_list[0].args[0][:3], ["docker", "image", "save"])
        command = run.call_args_list[1].args[0]
        self.assertIn("/scan/image.tar", command)
        self.assertIn(trivy.TRIVY_IMAGE, command)
        self.assertNotIn("/var/run/docker.sock", " ".join(command))

    @patch("scanners.trivy_scanner.subprocess.run")
    def test_docker_failure(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, "", "synthetic-secret")
        with self.assertRaises(trivy.ScannerError) as caught:
            trivy.scan_image("missing:tag")
        self.assertNotIn("synthetic-secret", str(caught.exception))

    @patch("scanners.trivy_scanner.subprocess.run")
    def test_invalid_json(self, run):
        run.side_effect = [subprocess.CompletedProcess([], 0, "", ""),
                           subprocess.CompletedProcess([], 0, "not json", "")]
        with self.assertRaises(trivy.ScannerError):
            trivy.scan_image("dockguard-demo:local")
