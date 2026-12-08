import io
import json
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from agent.ai_agent import run_agent
from agent.gemini_client import AgentError, GeminiClient
from agent.tools import ReportTools
from test_ai_agent import FakeClient, call, fixture, final


def http_error(code):
    return HTTPError("https://example.invalid", code, "private-body", {}, io.BytesIO(b"private-body"))


def ok_response():
    response = MagicMock()
    response.__enter__.return_value.read.return_value = b'{"candidates": []}'
    return response


class TestAgentReliability(unittest.TestCase):
    def test_hydrogen_config(self):
        client = GeminiClient("dummy", "gemini-4-hydrogen")
        payload = {"generationConfig": {"maxOutputTokens": 4096}, "contents": []}
        with patch.object(client.opener, "open", return_value=ok_response()) as opener:
            client.generate(payload)
        request = json.loads(opener.call_args.args[0].data)
        self.assertEqual(request["generationConfig"], {"maxOutputTokens": 8192, "thinkingConfig": {"thinkingLevel": "LOW"}})
        self.assertEqual(payload["generationConfig"], {"maxOutputTokens": 4096})

    def test_flash_lite_unchanged(self):
        client = GeminiClient("dummy", "gemini-3.5-flash-lite")
        payload = {"generationConfig": {"maxOutputTokens": 4096}}
        with patch.object(client.opener, "open", return_value=ok_response()) as opener:
            client.generate(payload)
        self.assertEqual(json.loads(opener.call_args.args[0].data), payload)

    @patch("agent.gemini_client.time.sleep")
    def test_retry_recovers(self, sleep):
        client = GeminiClient("dummy")
        with patch.object(client.opener, "open", side_effect=[http_error(503), ok_response()]) as opener:
            self.assertEqual(client.generate({}), {"candidates": []})
        self.assertEqual(opener.call_count, 2)
        self.assertEqual(sleep.call_count, 1)

    @patch("agent.gemini_client.time.sleep")
    def test_retry_budget_shared_across_rounds(self, sleep):
        client = GeminiClient("dummy")
        with patch.object(client.opener, "open", side_effect=[http_error(503), ok_response(), http_error(503), http_error(503)]) as opener:
            client.generate({})
            with self.assertRaisesRegex(AgentError, "HTTP 503"):
                client.generate({})
        self.assertEqual(opener.call_count, 4)
        self.assertEqual(sleep.call_count, 2)

    @patch("agent.gemini_client.time.sleep")
    def test_no_retry_on_client_error(self, sleep):
        client = GeminiClient("dummy")
        with patch.object(client.opener, "open", side_effect=http_error(403)) as opener:
            with self.assertRaisesRegex(AgentError, "HTTP 403") as caught:
                client.generate({})
        self.assertEqual(opener.call_count, 1)
        sleep.assert_not_called()
        self.assertNotIn("private-body", str(caught.exception))

    def test_max_tokens_diagnostic(self):
        t = ReportTools(fixture())
        with self.assertRaisesRegex(AgentError, "round=3, finishReason=MAX_TOKENS"):
            run_agent(t, FakeClient([call("get_scan_summary"), call("list_findings"), {"candidates": [{"finishReason": "MAX_TOKENS"}]}]))
        self.assertEqual(t.decision, "FAIL")

    def test_block_reason_diagnostic(self):
        with self.assertRaisesRegex(AgentError, "blockReason=SAFETY"):
            run_agent(ReportTools(fixture()), FakeClient([{"promptFeedback": {"blockReason": "SAFETY"}}]))

    def test_unknown_enum_not_logged(self):
        with self.assertRaises(AgentError) as caught:
            run_agent(ReportTools(fixture()), FakeClient([{"candidates": [{"finishReason": "private-data"}]}]))
        self.assertIn("finishReason=UNKNOWN", str(caught.exception))
        self.assertNotIn("private-data", str(caught.exception))

    def test_thought_only_is_not_final_answer(self):
        t = ReportTools(fixture())
        with self.assertRaisesRegex(AgentError, "finishReason=STOP"):
            run_agent(t, FakeClient([call("get_scan_summary"), call("list_findings"), {"candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [{"thought": True, "text": "private"}]}}]}]))

    def test_valid_final_still_works(self):
        t = ReportTools(fixture())
        result = run_agent(t, FakeClient([call("get_scan_summary"), call("list_findings"), final()]))
        self.assertEqual(result["recommendations"][0]["finding_ids"], ["F0001"])
