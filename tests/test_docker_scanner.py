import tempfile
import unittest
from pathlib import Path

from scanners.docker_scanner import scan_file


class TestDockerScanner(unittest.TestCase):
    def scan(self, source):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Dockerfile"
            path.write_text(source, encoding="utf-8")
            return scan_file(path)

    def ids(self, source):
        return [f["rule_id"] for f in self.scan(source)]

    def test_safe_dockerfile(self):
        self.assertEqual(self.scan("FROM python:3.12-slim\nUSER appuser\n"), [])

    def test_root_user(self):
        self.assertEqual(self.ids("FROM python:3.12-slim\nUSER root\n"), ["DOCKER-001"])

    def test_missing_user(self):
        self.assertEqual(self.ids("FROM python:3.12-slim\nWORKDIR /app\n"), ["DOCKER-001"])

    def test_latest_tag(self):
        self.assertEqual(self.ids("FROM python:latest\nUSER appuser\n"), ["DOCKER-002"])

    def test_chmod_777(self):
        self.assertEqual(self.ids("FROM python:3.12-slim\nRUN chmod 777 /app\nUSER appuser\n"), ["DOCKER-003"])

    def test_hardcoded_secret(self):
        findings = self.scan("FROM python:3.12-slim\nENV DB_PASSWORD=demo-password-123\nUSER appuser\n")
        self.assertEqual([f["rule_id"] for f in findings], ["DOCKER-004"])
        self.assertNotIn("demo-password-123", str(findings))

    def test_multiple_errors(self):
        findings = self.scan("FROM python:latest\nRUN chmod 777 /app\nENV API_KEY=demo-key\nUSER root\n")
        self.assertEqual(len(findings), 4)
        self.assertEqual({f["rule_id"] for f in findings}, {"DOCKER-001", "DOCKER-002", "DOCKER-003", "DOCKER-004"})

    def test_invalid_dockerfile(self):
        with self.assertRaises(ValueError):
            self.scan("WORKDIR /app")

    def test_final_stage(self):
        self.assertEqual(self.ids("FROM python:3.12-slim AS builder\nUSER appuser\nFROM builder\nUSER 0:0\n"), ["DOCKER-001"])

    def test_implicit_tag_and_exec_form(self):
        self.assertEqual(self.ids('FROM python\nRUN ["chmod", "777", "/app"]\nUSER 1000\n'), ["DOCKER-002", "DOCKER-003"])

    def test_multiline_and_reference(self):
        findings = self.scan("FROM python:3.12-slim\nRUN chmod \\\n  777 /app\nENV DB_PASSWORD=$DB_PASSWORD\nUSER appuser\n")
        self.assertEqual([(f["rule_id"], f["line"]) for f in findings], [("DOCKER-003", 2)])
