import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from agent.ai_agent import main, render_report, run_agent, validate_answer
from agent.gemini_client import AgentError, GeminiClient
from agent.preview import preview_user
from agent.tools import ReportTools
from scanners.docker_scanner import scan_file
from scanners.risk import assess
from test_ai_agent import FakeClient, call, final, fixture

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def with_image(report, entries):
    report["scanners"]["trivy_scanner"]["findings"] = [{
        "scanner": "trivy_scanner", "rule_id": "IMAGE-003", "severity": "MEDIUM",
        "assessment": {"method": "trivy-reported", "cvss_v3": entries},
    }]
    return report


class TestRemediation(unittest.TestCase):
    def test_verified_baseline_in_model_payload_and_report(self):
        report = fixture()
        finding = report["scanners"]["code_scanner"]["findings"][0]
        finding.update(assess("CODE-001"))
        finding["assessment"]["rationale"] = "private-note"
        tools = ReportTools(report)
        client = FakeClient([call("get_scan_summary"), call("list_findings"), final()])
        answer = run_agent(tools, client)
        request = client.requests[-1]["contents"][-1]["parts"][0]["functionResponse"]
        row = request["response"]["result"]["findings"][0]
        self.assertEqual(row["assessment"], assess("CODE-001")["assessment"])
        self.assertNotIn("private-note", str(client.requests))
        md = render_report(tools, "success", "gemini-test", answer)
        for label in ("4 × 4 = 16/25", "Nguyên nhân", "Cách kiểm chứng", "Rescan for CODE-001"):
            self.assertIn(label, md)

    def test_optional_assessment_does_not_break_old_or_malformed_reports(self):
        for assessment in (None, "text", {"method": "baseline-risk-matrix-v1",
                                          "likelihood": 4, "impact": 4, "score": 17}):
            report = fixture()
            report["scanners"]["code_scanner"]["findings"][0]["assessment"] = assessment
            row = ReportTools(report).list_findings()["findings"][0]
            self.assertNotIn("assessment", row)

    def test_cvss_is_bounded_and_does_not_reclassify_findings(self):
        entry = {"source": "nvd", "score": 9.8, "vector": VECTOR}
        report = with_image(fixture(clean=True), [entry, {"source": "vendor", "score": 5},
                                                   {"source": "third", "score": 4},
                                                   {"source": "fourth", "score": 1}])
        tools = ReportTools(report)
        row = tools.list_findings()["findings"][0]
        self.assertEqual(row["severity"], "MEDIUM")
        self.assertFalse(row["blocking"])
        self.assertEqual(len(row["assessment"]["cvss_v3"]), 3)
        row["assessment"]["cvss_v3"].clear()
        md = render_report(tools, "skipped", "gemini-test")
        self.assertIn("nvd 9.8/10 " + VECTOR, md)
        self.assertIn("Security gate: PASS", md)

    def test_cvss_rejects_invalid_scores_sources_and_untrusted_text(self):
        entries = [None, {"source": "private note", "score": 10},
                   {"source": "vendor", "score": 7, "vector": "CVSS:3.1/PRIVATE:NOTE",
                    "message": "private note"}]
        entries += [{"source": "nvd", "score": n} for n in (False, float("nan"), 11, -1, "9")]
        tools = ReportTools(with_image(fixture(True), entries))
        row = tools.list_findings()["findings"][0]
        self.assertEqual(row["assessment"]["cvss_v3"], [{"source": "vendor", "score": 7}])

    def test_representative_sampling_and_distinct_citation_counts(self):
        report = fixture()
        report["scanners"]["code_scanner"]["findings"] *= 30
        report["reasons"].append("Image HIGH: 6 exceeds allowed 5")
        report["scanners"]["trivy_scanner"]["findings"] = [
            {"scanner": "trivy_scanner", "rule_id": "IMAGE-002", "severity": "HIGH",
             "fixed_version": "2.0" if i == 5 else ""} for i in range(6)]
        tools = ReportTools(report)
        self.assertEqual(tools.get_scan_summary()["finding_groups"]["Image HIGH"],
                         {"count": 6, "blocking": True})
        client = FakeClient([call("get_scan_summary"), call("list_findings", {"limit": 2}),
                             final(ids=("F0001", "F0001"))])
        answer = run_agent(tools, client)
        self.assertEqual(tools.seen, {"F0001", "F0036"})
        md = render_report(tools, "success", "gemini-test", answer)
        self.assertIn("| CODE-001 | Có | 30 | 1 | 1 |", md)
        self.assertIn("| Image HIGH | Có | 6 | 1 | 0 |", md)
        self.assertIn("chưa có trích dẫn từ AI:** Image HIGH", md)
        ids = [row["id"] for offset in range(0, 36, 8)
               for row in tools.list_findings(offset=offset, limit=8)["findings"]]
        self.assertEqual(len(set(ids)), 36)

    def test_default_page_represents_every_group_before_duplicates(self):
        report = fixture()
        report["scanners"]["code_scanner"]["findings"] = [
            {"scanner": "code_scanner", "rule_id": rule, "severity": "HIGH"}
            for rule in ("CODE-001", "CODE-002", "CODE-003") for _ in range(15)]
        report["scanners"]["docker_scanner"]["findings"] = [
            {"scanner": "docker_scanner", "rule_id": f"DOCKER-00{i}", "severity": "HIGH"}
            for i in range(1, 5)]
        report["scanners"]["trivy_scanner"]["findings"] = [
            {"scanner": "trivy_scanner", "rule_id": rule, "severity": severity}
            for rule, severity in (("IMAGE-001", "CRITICAL"), ("IMAGE-002", "HIGH"),
                                   ("IMAGE-003", "UNKNOWN"), ("IMAGE-003", "LOW"),
                                   ("IMAGE-003", "MEDIUM"))]
        report["reasons"] = []
        report["decision"] = "PASS"
        page = ReportTools(report).list_findings()
        self.assertEqual(len({(r["rule_id"], r["severity"]) for r in page["findings"]}), 12)
        self.assertEqual(page["next_offset"], 12)

    def test_require_cause_action_and_verification(self):
        item = {"finding_ids": ["F0001"], "root_cause": "Cause", "action": "Fix", "verification": "Check"}
        for field in ("root_cause", "action", "verification"):
            response = {"summary": "s", "limitations": "l", "recommendations": [{**item, field: " "}]}
            with self.assertRaises(AgentError):
                validate_answer(json.dumps(response), {"F0001"})


class TestLocalPreview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "Dockerfile"
        self.source = "FROM python:3.12\nENV TOKEN=synthetic-fixture\nUSER root"
        self.path.write_text(self.source, encoding="utf-8")
        self.report = fixture(clean=True)
        self.report.update(decision="FAIL", reasons=["DOCKER-001: 1 blocking finding(s)"])
        self.report["scanners"]["docker_scanner"]["findings"] = scan_file(self.path)
        self.tools = ReportTools(self.report)

    def test_preview_preserves_unrelated_findings_and_source(self):
        result = preview_user(self.tools, self.path, "10001")
        self.assertIn("+USER 10001", result)
        self.assertIn("2 → 1", result)
        self.assertIn("F0002", result)
        self.assertNotIn("synthetic-fixture", result)
        self.assertEqual(self.path.read_text(), self.source)
        self.assertEqual(self.tools.decision, "FAIL")

    def test_missing_user_in_final_stage(self):
        self.path.write_text("FROM python:3.12 AS build\nUSER 1000\nFROM build\n", encoding="utf-8")
        self.report["scanners"]["docker_scanner"]["findings"] = scan_file(self.path)
        result = preview_user(ReportTools(self.report), self.path, "10001")
        self.assertIn("1 → 0", result)
        self.assertIn("@@ -3,0 +4 @@", result)

    def test_preview_line_count_matches_scanner_for_cr_endings(self):
        self.path.write_bytes(b"FROM python:3.12\rUSER root\r")
        self.report["scanners"]["docker_scanner"]["findings"] = scan_file(self.path)
        result = preview_user(ReportTools(self.report), self.path, "10001")
        self.assertIn("@@ -2,0 +3 @@", result)

    def test_invalid_uid_or_stale_report_skips_patch(self):
        for uid in ("0", "-1", "1\nRUN echo", "2147483648", "root", "00"):
            self.assertNotIn("+USER", preview_user(self.tools, self.path, uid))
        self.path.write_text("FROM python:3.12\nUSER 1000\n", encoding="utf-8")
        self.assertNotIn("+USER", preview_user(self.tools, self.path, "10001"))

    def test_cli_preview_is_local_only_and_cannot_overwrite_input(self):
        report = self.path.with_suffix(".json")
        report.write_text(json.dumps(self.report), encoding="utf-8")
        output = self.path.with_suffix(".md")
        args = ["agent", "--report", str(report), "--preview-uid", "10001",
                "--dockerfile", str(self.path), "--output", str(output)]
        responses = [call("get_scan_summary"), call("list_findings"), final(ids=("F0002",))]
        with patch("agent.ai_agent.os.environ", {"GEMINI_API_KEY": "dummy"}), \
                patch.object(GeminiClient, "generate", side_effect=responses) as generate, \
                patch("sys.argv", args), redirect_stdout(StringIO()):
            self.assertEqual(main(), 0)
            self.assertNotIn("synthetic-fixture", str(generate.call_args_list))
            self.assertNotIn("10001", str(generate.call_args_list))
            args[-1] = str(self.path)
            self.assertEqual(main(), 2)
        md = output.read_text(encoding="utf-8")
        self.assertIn("+USER 10001", md)
        self.assertNotIn("synthetic-fixture", md)
        self.assertEqual(self.path.read_text(), self.source)
