import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from main import main, run_gate, summary_text
from sarif_report import build_sarif
from scanners.trivy_scanner import ScannerError


class TestSecurityGate(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "app.py"
        self.source.write_text("x = 1\n", encoding="utf-8")
        self.dockerfile = self.root / "Dockerfile"
        self.dockerfile.write_text("FROM python:3.12-slim\nUSER appuser\n", encoding="utf-8")
        self.policy = Path(__file__).resolve().parents[1] / "policy.yml"
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "add", "app.py", "Dockerfile"], cwd=self.root, check=True)

    def gate(self):
        return run_gate(self.root, self.dockerfile, "dockguard-demo:local", self.policy)

    @patch("main.trivy_scanner.scan_image", return_value=[])
    def test_pass(self, scan):
        report = self.gate()
        self.assertEqual(report["decision"], "PASS")
        self.assertIn("Decision: PASS", summary_text(report))
        scan.assert_called_once_with("dockguard-demo:local")

    @patch("main.trivy_scanner.scan_image", return_value=[])
    def test_code_fail(self, scan):
        self.source.write_text('password = "demo-only"\n', encoding="utf-8")
        report = self.gate()
        self.assertEqual(report["decision"], "FAIL")
        self.assertIn("CODE-001", str(report["reasons"]))
        self.assertNotIn("demo-only", str(report))

    @patch("main.trivy_scanner.scan_image", side_effect=ScannerError("Docker failed"))
    def test_scan_fail_closed(self, scan):
        report = self.gate()
        self.assertEqual(report["decision"], "FAIL")
        self.assertEqual(report["scanners"]["trivy_scanner"]["status"], "error")
        self.assertNotIn("Image findings by severity", summary_text(report))

    @patch("main.trivy_scanner.scan_image", return_value=[])
    def test_invalid_policy(self, scan):
        self.policy = self.root / "bad.yml"
        self.policy.write_text("version: broken", encoding="utf-8")
        self.assertEqual(self.gate()["decision"], "FAIL")
        scan.assert_not_called()

    @patch("main.trivy_scanner.scan_image", return_value=[{
        "scanner": "trivy_scanner", "rule_id": "IMAGE-002", "severity": "HIGH",
    }])
    def test_cli_exports_source_locations_on_fail(self, scan):
        self.source.write_text('password = "demo-sarif-fixture"\n', encoding="utf-8")
        dockerfile = self.root / "Docker file"
        dockerfile.write_text("FROM python:latest\nUSER 1000\n", encoding="utf-8")
        json_path = self.root / "reports" / "security.json"
        sarif_path = self.root / "reports" / "findings.sarif"
        args = ["dockguard", "--root", str(self.root), "--dockerfile", str(dockerfile), "--image", "demo:local",
                "--policy", str(self.policy), "--report", str(json_path), "--sarif-report", str(sarif_path)]
        with patch("sys.argv", args), patch("main.print"):
            self.assertEqual(main(), 1)

        report = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["decision"], "FAIL")
        self.assertEqual(report["image_counts"]["HIGH"], 1)
        exported = sarif_path.read_text(encoding="utf-8")
        self.assertNotIn("demo-sarif-fixture", exported)
        sarif = json.loads(exported)
        self.assertEqual(sarif["version"], "2.1.0")
        run, = sarif["runs"]
        self.assertEqual(run["invocations"], [{"executionSuccessful": True}])
        self.assertEqual([r["ruleId"] for r in run["results"]], ["CODE-001", "DOCKER-002"])
        self.assertEqual([r["level"] for r in run["results"]], ["error", "warning"])
        self.assertEqual([r["locations"][0]["physicalLocation"] for r in run["results"]], [
            {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}
            for uri in ("app.py", "Docker%20file")
        ])

    def test_sarif_marks_source_scan_errors_and_omits_outside_files(self):
        report = {"scanners": {
            "code_scanner": {"status": "error", "findings": []},
            "docker_scanner": {"status": "success", "findings": [{"file": "../outside/Dockerfile"}]},
        }}
        run, = build_sarif(report, self.root)["runs"]
        self.assertEqual(run["invocations"], [{"executionSuccessful": False}])
        self.assertEqual(run["results"], [])
