import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from main import run_gate, summary_text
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
