import tempfile
import unittest
from pathlib import Path

from scanners.code_scanner import scan_file


class TestCodeScanner(unittest.TestCase):

    def scan(self, source):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.py"
            path.write_text(source, encoding="utf-8")
            return scan_file(path)

    def test_password(self):
        findings = self.scan(
            'password = "demo-password-123"'
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "CODE-001")

    def test_api_key(self):
        findings = self.scan(
            'api_key = "demo-api-key"'
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "CODE-002")

    def test_token(self):
        findings = self.scan(
            'access_token = "demo-token"'
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "CODE-003")

    def test_safe_code(self):
        findings = self.scan(
            'import os\n'
            'password = os.getenv("DB_PASSWORD")'
        )

        self.assertEqual(findings, [])

    def test_comment(self):
        findings = self.scan(
            '# password = "demo-password"'
        )

        self.assertEqual(findings, [])

    def test_secret_not_exposed(self):
        findings = self.scan(
            'password = "demo-password-123"'
        )

        self.assertEqual(len(findings), 1)
        self.assertNotIn("demo-password-123", str(findings))

    def test_invalid_python(self):
        with self.assertRaises(SyntaxError):
            self.scan("password =")


if __name__ == "__main__":
    unittest.main()