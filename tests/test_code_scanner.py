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

    def test_safe_dockerfile(self):
        findings = self.scan(
            "FROM python:3.12-slim\n"
            "WORKDIR /app\n"
            "USER appuser\n"
        )

        self.assertEqual(findings, [])

    def test_root_user(self):
        findings = self.scan(
            "FROM python:3.12-slim\n"
            "USER root\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "DOCKER-001")

    def test_missing_user(self):
        findings = self.scan(
            "FROM python:3.12-slim\n"
            "WORKDIR /app\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "DOCKER-001")

    def test_latest_tag(self):
        findings = self.scan(
            "FROM python:latest\n"
            "USER appuser\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "DOCKER-002")

    def test_chmod_777(self):
        findings = self.scan(
            "FROM python:3.12-slim\n"
            "RUN chmod 777 /app\n"
            "USER appuser\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "DOCKER-003")

    def test_hardcoded_secret(self):
        findings = self.scan(
            "FROM python:3.12-slim\n"
            "ENV DB_PASSWORD=demo-password-123\n"
            "USER appuser\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "DOCKER-004")

        self.assertNotIn(
            "demo-password-123", str(findings)
        )

    def test_multiple_errors(self):
        findings = self.scan(
            "FROM python:latest\n"
            "RUN chmod 777 /app\n"
            "ENV API_KEY=demo-key\n"
            "USER root\n"
        )

        rule_ids = {f["rule_id"] for f in findings}

        self.assertEqual(len(findings), 4)

        self.assertEqual(rule_ids, {
            "DOCKER-001",
            "DOCKER-002",
            "DOCKER-003",
            "DOCKER-004"
        })

    def test_invalid_dockerfile(self):
        with self.assertRaises(ValueError):
            self.scan("WORKDIR /app")


if __name__ == "__main__":
    unittest.main()