"""Gemini generateContent REST adapter; no SDK or extra dependencies."""
import json
import re
import urllib.error
import urllib.request

DEFAULT_MODEL = "gemini-4-hydrogen"

class AgentError(RuntimeError):
    """Sanitized failure message (no API payloads or credentials)."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GeminiClient:
    def __init__(self, credential, model=DEFAULT_MODEL):
        if not credential or not isinstance(credential, str):
            raise AgentError("Gemini API key missing")
        if not isinstance(model, str) or not re.fullmatch(r"gemini-[a-zA-Z0-9.-]{1,80}", model):
            raise AgentError("Invalid Gemini model ID")
        self.credential = credential
        self.model = model
        self.opener = urllib.request.build_opener(NoRedirect())

    def generate(self, payload):
        request = urllib.request.Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            data=json.dumps(payload, ensure_ascii=True).encode("utf-8"),
            headers={"Content-Type": "application/json", "x-goog-api-key": self.credential},
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=45) as response:
                raw = response.read(1_000_001)
            if len(raw) > 1_000_000:
                raise AgentError("Gemini response exceeded size limit")
            return json.loads(raw)
        except urllib.error.HTTPError as exc:
            # Never print response body or request headers.
            raise AgentError(f"Gemini API HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError, UnicodeError):
            raise AgentError("Gemini request failed or returned invalid JSON") from None
