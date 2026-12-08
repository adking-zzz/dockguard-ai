"""Gemini generateContent REST adapter; no SDK or extra dependencies."""
import json
import random
import re
import time
import urllib.error
import urllib.request

DEFAULT_MODEL = "gemini-3.5-flash-lite"
RETRYABLE_HTTP = frozenset({502, 503, 504})
MAX_RETRIES = 2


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
        # Shared budget for the whole agent run, not for every round.
        self.retries_used = 0

    def generate(self, payload):
        if self.model == "gemini-4-hydrogen":
            config = dict(payload.get("generationConfig", {}))
            config["maxOutputTokens"] = 8192
            config["thinkingConfig"] = {"thinkingLevel": "LOW"}
            payload = {**payload, "generationConfig": config}
        request = urllib.request.Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            data=json.dumps(payload, ensure_ascii=True).encode("utf-8"),
            headers={"Content-Type": "application/json", "x-goog-api-key": self.credential},
            method="POST",
        )
        while True:
            try:
                with self.opener.open(request, timeout=45) as response:
                    raw = response.read(1_000_001)
                if len(raw) > 1_000_000:
                    raise AgentError("Gemini response exceeded size limit")
                return json.loads(raw)
            except urllib.error.HTTPError as exc:
                # Never print response body or request headers.
                code = exc.code
                exc.close()
                if code not in RETRYABLE_HTTP or self.retries_used >= MAX_RETRIES:
                    raise AgentError(f"Gemini API HTTP {code}") from None
                self.retries_used += 1
                time.sleep(2 ** self.retries_used + random.uniform(0, 0.5))
            except (urllib.error.URLError, OSError, ValueError, UnicodeError):
                raise AgentError("Gemini request failed or returned invalid JSON") from None
