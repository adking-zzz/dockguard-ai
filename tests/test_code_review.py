import json
import subprocess
import tempfile
import unittest
from contextlib import chdir, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from agent.code_review import main, render
from agent.gemini_client import AgentError, GeminiClient
from agent.logic_review import ask_gemini, findings_for, snapshot, suggested_patch
from scanners.code_scanner import scan_file
from test_ai_agent import FakeClient


SOURCE = '''LABEL = "outside-selection"

def qualifies(points):
    """At least ten points qualify."""
    return points > 10
'''
ISSUE = {
    "start_line": 5, "before": ["    return points > 10"], "after": ["    return points >= 10"],
    "reason": "The lower bound is inclusive.", "example": "qualifies(10)",
    "observed": "False", "expected": "True",
}


def response(answer):
    return {"candidates": [{"finishReason": "STOP", "content": {"parts": [
        {"thought": True, "text": "ignore"}, {"text": json.dumps(answer)}]}}]}


class TestCodeReview(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.enterContext(chdir(directory.name))
        self.file = Path("points.py")
        self.file.write_bytes(SOURCE.encode())
        self.selected = snapshot(self.file, "qualifies")
        self.answer = {"findings": [ISSUE.copy()]}

    def track(self):
        subprocess.run(["git", "init", "-q"], check=True)
        subprocess.run(["git", "add", "--", str(self.file)], check=True)

    def test_logic_finding_outside_rule_catalog_and_minimal_disclosure(self):
        self.assertEqual(scan_file(self.file), [])
        client = FakeClient([response(self.answer)])
        result = ask_gemini(client, self.selected)
        self.assertEqual(findings_for(self.selected, result), [ISSUE])
        sent = client.requests[0]
        self.assertNotIn("outside-selection", str(sent))
        self.assertNotIn("points.py", str(sent))
        self.assertNotIn("tools", sent)
        rows = json.loads(sent["contents"][0]["parts"][0]["text"])
        self.assertEqual(rows[-1], {"line": 5, "text": ISSUE["before"][0]})

    def test_no_claim_when_evidence_is_insufficient(self):
        md, patches = render(self.selected, {"findings": []}, "test")
        self.assertIn("Không có lỗi logic được báo cáo", md)
        self.assertEqual(patches, {})

    def test_only_exact_in_scope_evidence(self):
        for change in ({"start_line": True}, {"start_line": 1, "before": [SOURCE.splitlines()[0]]},
                       {"before": ["return points > 10"]}, {"before": []}, {"start_line": 6},
                       {"path": "other.py"}, {"expected": ""}, {"reason": " " * 10}):
            with self.subTest(change=change), self.assertRaises(AgentError):
                findings_for(self.selected, {"findings": [{**ISSUE, **change}]})

    def test_rejects_incomplete_or_oversized_response(self):
        for invalid in (None, [], {"findings": [ISSUE] * 6}, {"findings": [], "decision": "PASS"}):
            with self.assertRaises(AgentError):
                findings_for(self.selected, invalid)
        with self.assertRaises(AgentError):
            ask_gemini(FakeClient([{"candidates": [{"finishReason": "MAX_TOKENS"}]}]), self.selected)

    def test_drop_bad_patch_but_keep_explanation(self):
        for replacement in (None, [], ISSUE["before"], ["    return ("], ["    return 1\nx = 3"],
                            ["    import math", "    return True"], ["    return False", "x = 1"],
                            ["    password = 'synthetic-example'", "    return True"]):
            item = {**ISSUE, "after": replacement, "reason": "<img>123"}
            md, patches = render(self.selected, {"findings": [item]}, "test")
            self.assertIn("&lt;img&gt;123", md)
            self.assertIn("qualifies(10)", md)
            self.assertFalse(patches)

    def test_preserves_no_final_newline_and_does_not_execute_source(self):
        self.file.write_bytes(("raise AssertionError()\n" + SOURCE.rstrip()).encode())
        selected = snapshot(self.file)
        diff = suggested_patch(selected, {**ISSUE, "start_line": 6})
        self.assertIn("\\ No newline at end of file", diff)
        self.assertIn("+    return points >= 10", diff)

    def test_method_selection_and_ambiguous_names(self):
        self.file.write_text("class A:\n    async def total(self):\n        return 0\n")
        self.assertEqual(snapshot(self.file, "total").first, 2)
        self.file.write_text(SOURCE + SOURCE)
        for name in ("qualifies", "missing", ""):
            with self.assertRaises(AgentError):
                snapshot(self.file, name)

    def test_secret_screening_and_size_limits_before_upload(self):
        self.track()
        for text in ("password = 'synthetic-secret'", "# -----BEGIN PRIVATE KEY-----\n" + SOURCE,
                     "# many\n" * 401, "#" * 17000, "#" * 140000):
            self.file.write_text(text)
            with patch.object(GeminiClient, "generate") as send:
                self.assertEqual(self.cli("--send-source"), 2)
                send.assert_not_called()

    def cli(self, *options):
        with patch("sys.argv", ["agent.code_review", str(self.file), *options]), \
                patch("agent.code_review.os.environ", {"GEMINI_API_KEY": "dummy"}), redirect_stdout(StringIO()):
            return main()

    def test_rejects_untracked_and_outside_files(self):
        with patch.object(GeminiClient, "generate") as send:
            self.assertEqual(self.cli("--send-source"), 2)
            send.assert_not_called()
        with self.assertRaises(AgentError):
            snapshot(Path("../outside.py"))

    def test_cli_gemini_preview_no_write_to_source(self):
        self.track()
        with patch.object(GeminiClient, "generate", return_value=response(self.answer)) as send:
            self.assertEqual(self.cli("--function", "qualifies", "--send-source"), 0)
            send.assert_called_once()
        diff, = Path("reports").glob("code-review-*/fix-1.patch")
        subprocess.run(["git", "apply", "--check", str(diff)], check=True)
        self.assertIn("+    return points >= 10", diff.read_text())
        self.assertEqual(self.file.read_bytes(), SOURCE.encode())
        self.assertFalse(Path("reports/security-report.json").exists())

    def test_reject_file_changed_during_review(self):
        self.track()

        def changed(payload):
            self.file.write_text(SOURCE + "# changed\n")
            return response(self.answer)

        with patch.object(GeminiClient, "generate", side_effect=changed):
            self.assertEqual(self.cli("--send-source"), 2)
        self.assertFalse(Path("reports").exists())

    def test_offline_review_does_not_contact_model_or_reuse_old_patch(self):
        self.track()
        saved = Path("answer.json")
        with patch.object(GeminiClient, "generate") as send:
            for answer in (self.answer, {"findings": []}):
                saved.write_text(json.dumps(answer))
                self.assertEqual(self.cli("--response", str(saved)), 0)
            send.assert_not_called()
        self.assertEqual(len(list(Path("reports").glob("*/review.md"))), 2)
        self.assertEqual(len(list(Path("reports").glob("*/fix-1.patch"))), 1)

    def test_documented_offline_example_matches_source(self):
        examples = Path(__file__).resolve().parents[1] / "examples"
        sample = Path("shipping.py")
        sample.write_bytes((examples / sample).read_bytes())
        saved = json.loads((examples / "shipping-review.json").read_text(encoding="utf-8"))
        self.track()
        subprocess.run(["git", "add", str(sample)], check=True)
        report, patches = render(snapshot(sample, "shipping_fee"), saved, "offline")
        self.assertIn("shipping_fee(500)", report)
        self.assertIn("+    return 0 if total >= 500 else 25", patches["fix-1.patch"])

    def test_git_check_failure_suppresses_patch(self):
        with patch("agent.code_review.git_ok", return_value=False):
            _, patches = render(self.selected, self.answer, "test")
            self.assertFalse(patches)
