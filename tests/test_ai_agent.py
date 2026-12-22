import copy
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from agent.ai_agent import main, render_report, run_agent, validate_answer
from agent.gemini_client import AgentError, GeminiClient
from agent.tools import ReportTools


def fixture(clean=False):
    rows = [] if clean else [{
        "scanner": "code_scanner", "rule_id": "CODE-001", "severity": "HIGH",
        "file": "src/app.py", "line": 3, "message": "Raw secret should never be sent: DEMO-SENSITIVE",
    }]
    return {"decision": "PASS" if clean else "FAIL", "reasons": [] if clean else ["CODE-001: 1 blocking finding(s)"],
            "scanners": {"code_scanner": {"status": "success", "findings": rows},
                         "docker_scanner": {"status": "success", "findings": []},
                         "trivy_scanner": {"status": "success", "findings": []}}}


def call(name, args=None, signature="opaque-signature"):
    return {"candidates": [{"content": {"role": "model", "parts": [
        {"functionCall": {"name": name, "args": args or {}, "id": "call_1"}, "thoughtSignature": signature}
    ]}, "finishReason": "STOP"}]}


def final(ids=("F0001",), **extra):
    answer = {"summary": "Review summary", "limitations": "Limited scan scope",
              "recommendations": [{"finding_ids": list(ids), "root_cause": "Hardcoded credential",
                                   "action": "Read a variable from the environment",
                                   "verification": "Rescan for CODE-001"}] if ids else []}
    answer.update(extra)
    return {"candidates": [{"content": {"role": "model", "parts": [{"text": json.dumps(answer)}]}, "finishReason": "STOP"}]}


class FakeClient:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []

    def generate(self, payload):
        self.requests.append(copy.deepcopy(payload))
        return next(self.responses)


class TestAgent(unittest.TestCase):
    def test_tools_hide_raw_source(self):
        t = ReportTools(fixture())
        result = t.call("list_findings", {})
        self.assertNotIn("DEMO-SENSITIVE", str(result))
        self.assertNotIn("src/app.py", str(result))
        self.assertEqual(result["findings"][0]["id"], "F0001")
        self.assertEqual(t.get_scan_summary()["decision"], "FAIL")

    def test_pagination_and_invalid_arguments(self):
        t = ReportTools(fixture())
        self.assertEqual(t.list_findings(severity="LOW")["total"], 0)
        for args in ({"limit": 100}, {"offset": -1}, {"scanner": "unknown"}, {"limit": True}):
            with self.assertRaises(ValueError):
                t.call("list_findings", args)

    def test_loop_preserves_model_part(self):
        t = ReportTools(fixture())
        original = call("get_scan_summary")
        client = FakeClient([original, call("list_findings", {"scanner": "code_scanner"}), final()])
        answer = run_agent(t, client)
        self.assertEqual(answer["recommendations"][0]["finding_ids"], ["F0001"])
        self.assertEqual([i["tool"] for i in t.trace], ["get_scan_summary", "list_findings"])
        self.assertEqual(client.requests[1]["contents"][1], original["candidates"][0]["content"])
        self.assertEqual(client.requests[1]["contents"][2]["parts"][0]["functionResponse"]["id"], "call_1")
        self.assertNotIn("DEMO-SENSITIVE", str(client.requests))
        self.assertNotIn("src/app.py", str(client.requests))
        self.assertEqual(t.decision, "FAIL")

    def test_pass_no_findings(self):
        t = ReportTools(fixture(clean=True))
        result = run_agent(t, FakeClient([call("get_scan_summary"), final(ids=())]))
        self.assertEqual(result["recommendations"], [])
        self.assertEqual(t.decision, "PASS")

    def test_reports_non_python_source_as_not_applicable(self):
        report = fixture(clean=True)
        report["scanners"]["code_scanner"]["status"] = "not_applicable"
        tools = ReportTools(report)
        self.assertEqual(tools.get_scan_summary()["scanners"]["code_scanner"]["status"], "not_applicable")
        self.assertIn("code_scanner: not_applicable", render_report(tools, "skipped", "gemini-test"))

    def test_no_unobserved_findings(self):
        t = ReportTools(fixture())
        with self.assertRaises(AgentError):
            run_agent(t, FakeClient([call("get_scan_summary"), call("list_findings"), final(ids=("F9999",))]))

    def test_rejects_empty_recommendations_after_observing_findings(self):
        tools = ReportTools(fixture())
        client = FakeClient([call("get_scan_summary"), call("list_findings"), final(ids=())])
        with self.assertRaisesRegex(AgentError, "omitted recommendations despite available evidence"):
            run_agent(tools, client)

    def test_rejects_recommendations_that_skip_the_policy_block(self):
        report = fixture()
        report["scanners"]["trivy_scanner"]["findings"] = [
            {"scanner": "trivy_scanner", "rule_id": "IMAGE-003", "severity": "LOW", "package": "example"},
        ]
        tools = ReportTools(report)
        self.assertEqual([r["blocking"] for r in tools.rows], [True, False])
        client = FakeClient([call("get_scan_summary"), call("list_findings", {"scanner": "trivy_scanner"}),
                             final(ids=("F0002",))])
        with self.assertRaisesRegex(AgentError, "omitted evidence contributing to the policy block"):
            run_agent(tools, client)

    def test_validation_reports_safe_diagnostics(self):
        answer = {"summary": "Review", "recommendations": [], "limitations": "Sampled results"}
        cases = [
            ("private-payload", "parsed as JSON"),
            (json.dumps({**answer, "private-payload": True}), "top-level report schema"),
            (json.dumps({**answer, "summary": "\ud800"}), "invalid Unicode in summary"),
            (json.dumps({**answer, "recommendations": [{
                "finding_ids": ["private-payload"], "root_cause": "Review", "action": "Update", "verification": "Rescan",
            }]}), "unobserved evidence in recommendation 1"),
        ]
        for text, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(AgentError, diagnostic) as caught:
                validate_answer(text, {"F0001"})
            self.assertNotIn("private-payload", str(caught.exception))

    def test_prioritizes_blocking_evidence_and_reports_unique_coverage(self):
        report = fixture()
        report["reasons"] = ["Image HIGH: 2 exceeds allowed 1"]
        report["scanners"]["trivy_scanner"]["findings"] = [
            {"scanner": "trivy_scanner", "rule_id": "IMAGE-002", "severity": "HIGH", "fixed_version": fixed}
            for fixed in ("", "2.0")
        ]
        tools = ReportTools(report)
        response = tools.call("list_findings", {"limit": 1})
        self.assertEqual(response["findings"][0]["id"], "F0003")
        tools.call("list_findings", {"limit": 1})
        self.assertEqual(tools.get_scan_summary()["blocking_findings"], 2)
        self.assertIn("Evidence returned by tools: 1 / 3", render_report(tools, "success", "gemini-test"))
        self.assertIn("Evidence contributing to a policy block: 1 / 2", render_report(tools, "success", "gemini-test"))

    def test_reject_decision_override(self):
        text = json.dumps({"summary": "OK", "recommendations": [], "limitations": "None", "decision": "PASS"})
        with self.assertRaises(AgentError):
            validate_answer(text, set())

    def test_no_shell_tool(self):
        t = ReportTools(fixture())
        with self.assertRaises(AgentError):
            run_agent(t, FakeClient([call("run_shell", {"command": "echo test"})]))

    def test_required_lookup(self):
        t = ReportTools(fixture())
        with self.assertRaises(AgentError):
            run_agent(t, FakeClient([call("get_scan_summary"), final(ids=())]))

    def test_round_limit(self):
        t = ReportTools(fixture(clean=True))
        with self.assertRaises(AgentError):
            run_agent(t, FakeClient([call("get_scan_summary")] * 5))

    def test_render_escapes_model_output(self):
        t = ReportTools(fixture())
        answer = {"summary": "<script>danger</script>", "recommendations": [], "limitations": "Review"}
        report = render_report(t, "success", "gemini-test", answer)
        self.assertIn("Security gate: FAIL", report)
        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertNotIn("Gợi ý theo quy tắc", report)

    def test_fallback_groups_source_rules_and_packages_without_inventing_fixes(self):
        report = fixture()
        report["reasons"].append("Image HIGH: 3 exceeds allowed 1")
        code_rows = report["scanners"]["code_scanner"]["findings"]
        code_rows.append({**code_rows[0], "file": "src/other.py"})
        package = {"scanner": "trivy_scanner", "rule_id": "IMAGE-002", "severity": "HIGH",
                   "package": "example", "installed_version": "1.0", "vulnerability_id": "TEST-001"}
        report["scanners"]["trivy_scanner"]["findings"] = [
            package, {**package, "vulnerability_id": "TEST-002", "fixed_version": "2.0"},
            {**package, "package": "another", "vulnerability_id": "TEST-003"},
        ]
        tools = ReportTools(report)
        fallback = render_report(tools, "error", "gemini-test")
        self.assertEqual(fallback.count("Góp phần làm gate FAIL"), 3)
        self.assertIn("src/app.py:3", fallback)
        self.assertNotIn("src/other.py", fallback)
        self.assertNotIn("DEMO-SENSITIVE", fallback)
        self.assertIn("TEST-002 | example | 1.0 | 2.0", fallback)
        self.assertNotIn("TEST-001", fallback)
        self.assertIn("TEST-003 | another | 1.0 |", fallback)
        self.assertIn("Kiểm tra thông báo của nhà cung cấp", fallback)
        self.assertIn("Evidence returned by tools: 0 / 5", fallback)

    def test_fallback_limits_the_number_of_distinct_groups(self):
        report = fixture(clean=True)
        report["scanners"]["trivy_scanner"]["findings"] = [
            {"scanner": "trivy_scanner", "rule_id": "IMAGE-003", "severity": "LOW", "package": f"package-{i}"}
            for i in range(8)
        ]
        fallback = render_report(ReportTools(report), "skipped", "gemini-test")
        self.assertEqual(fallback.count("Cần xem xét"), 6)
        self.assertNotIn("package-6", fallback)

    def test_no_key_preserves_gate_report(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "security.json"
            output = Path(directory) / "ai.md"
            original = json.dumps(fixture())
            source.write_text(original, encoding="utf-8")
            # Replace the mapping without rewriting the Windows process environment.
            with patch("agent.ai_agent.os.environ", {"GEMINI_API_KEY": ""}), \
                    patch("sys.argv", ["agent", "--report", str(source), "--output", str(output)]), redirect_stdout(StringIO()):
                self.assertEqual(main(), 0)
            self.assertEqual(source.read_text(), original)
            advisory = output.read_text(encoding="utf-8")
            self.assertIn("AI status: **skipped**", advisory)
            self.assertIn("Security gate: FAIL", advisory)
            self.assertIn("Gợi ý theo quy tắc", advisory)

    def test_api_failure_preserves_gate_report(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "security.json"
            output = Path(directory) / "ai.md"
            original = json.dumps(fixture())
            source.write_text(original, encoding="utf-8")
            with patch("agent.ai_agent.os.environ", {"GEMINI_API_KEY": "dummy-for-test"}), \
                    patch("sys.argv", ["agent", "--report", str(source), "--output", str(output)]), \
                    patch.object(GeminiClient, "generate", side_effect=AgentError("Gemini API HTTP 429")), redirect_stdout(StringIO()):
                self.assertEqual(main(), 2)
            self.assertEqual(source.read_text(), original)
            advisory = output.read_text(encoding="utf-8")
            self.assertIn("AI status: **error**", advisory)
            self.assertIn("Security gate: FAIL", advisory)
            self.assertNotIn("dummy-for-test", advisory)
            self.assertIn("src/app.py:3", advisory)
