"""Bounded function-calling agent. Its output never changes the security gate."""
import argparse
import html
import json
import os
import re
from pathlib import Path

from .gemini_client import AgentError, DEFAULT_MODEL, GeminiClient
from .prompts import SYSTEM_PROMPT, USER_PROMPT
from .tools import DECLARATIONS, ReportTools

MAX_ROUNDS = 5
MAX_CALLS = 8
# Only log known API enum values, never arbitrary model output or raw payloads.
FINISH_REASONS = frozenset({
    "FINISH_REASON_UNSPECIFIED", "STOP", "MAX_TOKENS", "SAFETY", "RECITATION",
    "LANGUAGE", "OTHER", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII",
    "MALFORMED_FUNCTION_CALL", "UNEXPECTED_TOOL_CALL", "TOO_MANY_TOOL_CALLS",
    "MISSING_THOUGHT_SIGNATURE", "MALFORMED_RESPONSE", "ESCALATION",
    "CONTINUATION", "IMAGE_SAFETY", "IMAGE_PROHIBITED_CONTENT",
    "IMAGE_OTHER", "NO_IMAGE", "IMAGE_RECITATION",
})
BLOCK_REASONS = frozenset({
    "BLOCK_REASON_UNSPECIFIED", "SAFETY", "OTHER", "BLOCKLIST",
    "PROHIBITED_CONTENT", "IMAGE_SAFETY", "MODEL_ARMOR",
})


def candidate_error(response, candidate, turn):
    finish = candidate.get("finishReason") if isinstance(candidate, dict) else None
    feedback = response.get("promptFeedback") if isinstance(response, dict) else None
    blocked = feedback.get("blockReason") if isinstance(feedback, dict) else None
    finish = finish if isinstance(finish, str) and finish in FINISH_REASONS else "UNKNOWN"
    blocked = blocked if isinstance(blocked, str) and blocked in BLOCK_REASONS else "UNKNOWN"
    return AgentError(f"Gemini returned no usable candidate (round={turn + 1}, "
                      f"finishReason={finish}, blockReason={blocked})")


def validate_answer(text, observed_ids):
    if not isinstance(text, str):
        raise AgentError("Model output was not text")
    text = text.strip()
    if text.startswith("```"):
        match = re.fullmatch(r"```(?:json)?\s*([\s\S]+?)\s*```", text, re.I)
        if not match:
            raise AgentError("Model output had an invalid JSON code fence")
        text = match.group(1)
    try:
        answer = json.loads(text)
    except (ValueError, RecursionError):
        raise AgentError("Model output could not be parsed as JSON") from None

    if not isinstance(answer, dict) or set(answer) != {"summary", "recommendations", "limitations"}:
        raise AgentError("Model output did not match the top-level report schema")

    def validate_text(value, field):
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 1600:
            raise AgentError(f"Model output had invalid text in {field}")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise AgentError(f"Model output had invalid Unicode in {field}") from None

    for key in ("summary", "limitations"):
        validate_text(answer[key], key)
    items = answer["recommendations"]
    if not isinstance(items, list) or len(items) > 6:
        raise AgentError("Model output had an invalid recommendations list")
    for index, item in enumerate(items, 1):
        field = f"recommendation {index}"
        if not isinstance(item, dict) or set(item) != {"finding_ids", "explanation", "action"}:
            raise AgentError(f"Model output did not match the schema for {field}")
        ids = item["finding_ids"]
        if not isinstance(ids, list) or not 1 <= len(ids) <= 12:
            raise AgentError(f"Model output had an invalid finding_ids list in {field}")
        if not all(isinstance(identifier, str) and identifier in observed_ids for identifier in ids):
            raise AgentError(f"Model output cited unobserved evidence in {field}")
        for key in ("explanation", "action"):
            validate_text(item[key], f"{field} {key}")
    return answer


def run_agent(tools, client):
    history = [{"role": "user", "parts": [{"text": USER_PROMPT}]}]
    for turn in range(MAX_ROUNDS):
        # Require summary and at least one evidence lookup if findings exist.
        # After that the model chooses filters and follow-up calls.
        if turn == 0:
            mode = {"mode": "ANY", "allowedFunctionNames": ["get_scan_summary"]}
        elif turn == MAX_ROUNDS - 1:
            mode = {"mode": "NONE"}
        elif tools.rows and not tools.seen:
            mode = {"mode": "ANY", "allowedFunctionNames": ["list_findings"]}
        else:
            mode = {"mode": "AUTO"}
        response = client.generate({
            "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": history,
            "tools": [{"functionDeclarations": DECLARATIONS}],
            "toolConfig": {"functionCallingConfig": mode},
            "generationConfig": {"maxOutputTokens": 4096},
            "store": False,
        })
        candidate = None
        try:
            candidate = response["candidates"][0]
            if not isinstance(candidate, dict) or candidate.get("finishReason") not in (None, "STOP"):
                raise ValueError
            content = candidate["content"]
            parts = content["parts"]
            if (content.get("role") != "model" or not isinstance(parts, list) or not parts
                    or not all(isinstance(p, dict) for p in parts)):
                raise ValueError
            calls = [p["functionCall"] for p in parts if "functionCall" in p]
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            raise candidate_error(response, candidate, turn) from None
        if calls:
            if mode["mode"] == "NONE" or len(tools.trace) + len(calls) > MAX_CALLS:
                raise AgentError("Tool-call budget exceeded")
            replies = []
            for call in calls:
                try:
                    name = call["name"]
                    if mode["mode"] == "ANY" and name not in mode["allowedFunctionNames"]:
                        raise ValueError
                    data = tools.call(name, call.get("args", {}))
                    reply = {"name": name, "response": {"result": data}}
                    if isinstance(call.get("id"), str):
                        reply["id"] = call["id"]
                    replies.append({"functionResponse": reply})
                except (KeyError, TypeError, ValueError, AttributeError):
                    raise AgentError("Invalid or unauthorized tool call") from None
            # Preserve complete model parts, including opaque thought signatures.
            history.append(content)
            history.append({"role": "user", "parts": replies})
            continue
        if not any(t["tool"] == "get_scan_summary" for t in tools.trace) or (tools.rows and not tools.seen):
            raise AgentError("Required evidence tools were not used")
        try:
            answer_text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        except (TypeError, AttributeError):
            raise AgentError("Invalid final response") from None
        if not answer_text.strip():
            raise candidate_error(response, candidate, turn)
        return validate_answer(answer_text, tools.seen)
    raise AgentError("Agent exceeded round limit")


def escaped(value):
    # Render API output as literal text; do not create links, images or commands.
    return html.escape(str(value)).replace("\r", " ").replace("\n", " ")


def literal(value):
    return "<pre>" + escaped(value) + "</pre>"


def render_report(tools, status, model, answer=None, note=None):
    lines = ["## DockGuard AI analysis", "", f"**Security gate: {tools.decision}**", "",
             f"AI status: **{status}**", "", "Model: " + escaped(model), "",
             "### Verified scanner results", ""]
    for scanner, info in tools.statuses.items():
        lines.append(f"- {scanner}: {info['status']} ({info['finding_count']} findings)")
    counts = tools.get_scan_summary()["image_counts"]
    if counts is not None:
        lines += ["", "Image counts: " + ", ".join(f"{k}: {v}" for k, v in counts.items())]
    lines += ["", "### Policy reasons", ""]
    lines += ["- " + escaped(r) for r in tools.reasons] or ["- No blocking reasons reported."]
    lines += ["", "### Tool calls (actual executed calls)", ""]
    for entry in tools.trace:
        suffix = f" - returned {entry['returned']} / {entry['matching']}" if "returned" in entry else ""
        lines.append("- " + entry["tool"] + suffix)
    if not tools.trace:
        lines.append("- None")
    lines += ["", f"Evidence returned by tools: {len(tools.seen)} / {len(tools.rows)} findings."]
    if tools.blocking_ids:
        lines.append(f"Evidence contributing to a policy block: "
                     f"{len(tools.seen & tools.blocking_ids)} / {len(tools.blocking_ids)} findings.")
    lines += ["", "### AI recommendations (advisory only)", ""]
    if answer:
        lines += [literal(answer["summary"]), ""]
        by_id = {r["id"]: r for r in tools.rows}
        for i, item in enumerate(answer["recommendations"], 1):
            lines += [f"#### Recommendation {i}", "", literal(item["explanation"]), "",
                      literal(item["action"]), "", "Evidence:", ""]
            for fid in dict.fromkeys(item["finding_ids"]):
                row = by_id[fid]
                evidence = f"{fid} | {row['rule_id']} | {row['severity']}"
                if fid in tools.local_locations:
                    path, number = tools.local_locations[fid]
                    evidence += f" | {path}:{number}"
                else:
                    evidence += " | " + " | ".join(row.get(k, "") for k in ("vulnerability_id", "package", "installed_version", "fixed_version"))
                lines += [literal(evidence)]
            lines.append("")
        lines += ["### Limitations", "", literal(answer["limitations"])]
    else:
        lines += [literal(note or "AI unavailable. Review the deterministic scanner report.")]
    lines += ["", "AI cannot override the security gate. Review all recommendations before acting. Evidence coverage is bounded; a finding not inspected by AI is not cleared.", ""]
    return "\n".join(lines)


def read_report(path):
    with path.open("rb") as file:
        raw = file.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError("Report exceeds size limit")
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description="DockGuard read-only AI review")
    parser.add_argument("--report", type=Path, default=Path("reports/security-report.json"))
    parser.add_argument("--output", type=Path, default=Path("reports/ai-report.md"))
    args = parser.parse_args()
    if args.report.resolve() == args.output.resolve():
        print("AI output must not overwrite security report")
        return 2
    try:
        tools = ReportTools(read_report(args.report))
    except (OSError, ValueError, TypeError):
        print("AI status: error; security report missing or invalid")
        return 2
    credential = os.environ.get("GEMINI_API_KEY", "").strip()
    model = os.environ.get("GEMINI_MODEL", "").strip() or DEFAULT_MODEL
    # Only show a validated model identifier, never arbitrary environment values.
    if not re.fullmatch(r"gemini-[a-zA-Z0-9.-]{1,80}", model):
        model = "invalid-model-id"
    answer = None
    note = None
    if not credential:
        status, note = "skipped", "Gemini API key not configured. The gate decision is unchanged."
    else:
        try:
            answer = run_agent(tools, GeminiClient(credential, model))
            status = "success"
        except AgentError as exc:
            status, note = "error", str(exc)
    report = render_report(tools, status, model, answer, note)
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report, encoding="utf-8")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
                file.write("\n" + report + "\n")
    except OSError:
        print("AI status: error; could not write AI report")
        return 2
    print(f"AI status: {status}")
    print(f"Security gate (unchanged): {tools.decision}")
    print(f"Tool calls: {len(tools.trace)}")
    if note:
        print(note)
    print(f"AI report: {args.output}")
    return 2 if status == "error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
