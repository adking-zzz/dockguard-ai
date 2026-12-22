"""Bounded function-calling agent. Its output never changes the security gate."""
import argparse
import html
import json
import os
import re
from collections import Counter
from pathlib import Path

from .assessment import assessment_text
from .gemini_client import AgentError, DEFAULT_MODEL, GeminiClient
from .preview import preview_user
from .prompts import SYSTEM_PROMPT, USER_PROMPT
from .tools import DECLARATIONS, ReportTools, group_key

MAX_ROUNDS = 5
MAX_CALLS = 8
MAX_RECOMMENDATIONS = 6
REVIEW_FIELDS = ("root_cause", "action", "verification")
RULE_ACTIONS = {
    "CODE-001": "Đọc mật khẩu từ biến môi trường hoặc trình quản lý bí mật.",
    "CODE-002": "Đọc khóa từ biến môi trường hoặc trình quản lý bí mật.",
    "CODE-003": "Đọc token từ biến môi trường hoặc trình quản lý bí mật.",
    "DOCKER-001": "Khai báo USER không phải root ở stage cuối và kiểm tra quyền của ứng dụng.",
    "DOCKER-002": "Chọn phiên bản base image cụ thể và quét lại sau khi build.",
    "DOCKER-003": "Giảm quyền của tệp hoặc thư mục xuống mức ứng dụng cần.",
    "DOCKER-004": "Cấp bí mật qua môi trường chạy hoặc Docker build secrets theo mục đích sử dụng.",
}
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


def validate_answer(text, observed_ids, blocking_ids=frozenset()):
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
    if not isinstance(items, list) or len(items) > MAX_RECOMMENDATIONS:
        raise AgentError("Model output had an invalid recommendations list")
    if observed_ids and not items:
        raise AgentError("Model output omitted recommendations despite available evidence")
    cited_ids = set()
    for index, item in enumerate(items, 1):
        field = f"recommendation {index}"
        if not isinstance(item, dict) or set(item) != {"finding_ids", *REVIEW_FIELDS}:
            raise AgentError(f"Model output did not match the schema for {field}")
        ids = item["finding_ids"]
        if not isinstance(ids, list) or not 1 <= len(ids) <= 12:
            raise AgentError(f"Model output had an invalid finding_ids list in {field}")
        if not all(isinstance(identifier, str) and identifier in observed_ids for identifier in ids):
            raise AgentError(f"Model output cited unobserved evidence in {field}")
        cited_ids.update(ids)
        for key in REVIEW_FIELDS:
            validate_text(item[key], f"{field} {key}")
    if blocking_ids and not cited_ids.intersection(blocking_ids):
        raise AgentError("Model output omitted evidence contributing to the policy block")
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
        return validate_answer(answer_text, tools.seen, tools.blocking_ids)
    raise AgentError("Agent exceeded round limit")


def escaped(value):
    # Render API output as literal text; do not create links, images or commands.
    text = str(value).encode("utf-8", "backslashreplace").decode("utf-8")
    return html.escape(text).replace("\r", " ").replace("\n", " ")


def literal(value):
    return "<pre>" + escaped(value) + "</pre>"


def evidence_text(row, locations):
    fid = row["id"]
    fields = [fid, row["rule_id"], row["severity"]]
    if fid in locations:
        path, line = locations[fid]
        fields.append(f"{path}:{line}" if line is not None else path)
    else:
        fields.extend(row[k] for k in ("vulnerability_id", "package", "installed_version", "fixed_version"))
    if "assessment" in row:
        fields.append(assessment_text(row["assessment"]))
    return " | ".join(fields)


def fallback_lines(tools):
    lines = ["", "### Gợi ý theo quy tắc từ kết quả quét", "",
             "Các mục dưới đây do DockGuard chọn từ báo cáo quét. Mỗi mục là một bằng chứng đại diện.", ""]
    groups = set()
    for row in tools.rows:
        if row["scanner"] == "trivy_scanner":
            group = (row["scanner"], row["package"] or row["vulnerability_id"] or row["id"],
                     row["installed_version"])
            action = (f"Xác minh phiên bản vá {row['fixed_version']} cho phát hiện này và quét lại image sau khi cập nhật."
                      if row["fixed_version"] else
                      "Kiểm tra thông báo của nhà cung cấp gói để xác định phiên bản vá cho phát hiện này.")
        else:
            group = (row["scanner"], row["rule_id"])
            action = RULE_ACTIONS[row["rule_id"]]
        if group in groups:
            continue
        groups.add(group)
        label = "Góp phần làm gate FAIL" if row["id"] in tools.blocking_ids else "Cần xem xét"
        lines += [f"#### {len(groups)}. {label}", "", literal(evidence_text(row, tools.local_locations)), "",
                  literal(action), ""]
        if len(groups) == MAX_RECOMMENDATIONS:
            break
    return lines


def coverage_lines(tools, answer):
    if not tools.groups:
        return []
    cited = {fid for rec in answer["recommendations"] for fid in rec["finding_ids"]} if answer else set()
    sampled = Counter(group_key(r) for r in tools.rows if r["id"] in tools.seen)
    referenced = Counter(group_key(r) for r in tools.rows if r["id"] in cited)
    lines = ["", "### Phạm vi phân tích", "",
             "| Nhóm | Chặn theo policy | Tổng | Đã gửi cho AI | AI trích dẫn |",
             "|---|---|---:|---:|---:|"]
    missing = []
    for group, info in sorted(tools.groups.items(), key=lambda item: not item[1]["blocking"]):
        label = "Có" if info["blocking"] else "Không"
        lines.append(f"| {group} | {label} | {info['count']} | {sampled[group]} | {referenced[group]} |")
        if info["blocking"] and not referenced[group]:
            missing.append(group)
    if missing:
        lines += ["", "**Nhóm chặn chưa có trích dẫn từ AI:** " + ", ".join(missing) + "."]
    return lines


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
    lines.extend(coverage_lines(tools, answer))
    lines += ["", "### AI recommendations (advisory only)", ""]
    if answer:
        lines += [literal(answer["summary"]), ""]
        by_id = {r["id"]: r for r in tools.rows}
        for i, item in enumerate(answer["recommendations"], 1):
            lines += [f"#### Recommendation {i}", "", "**Nguyên nhân và tác động**", "",
                      literal(item["root_cause"]), "", "**Cách khắc phục**", "",
                      literal(item["action"]), "", "**Cách kiểm chứng**", "",
                      literal(item["verification"]), "", "Evidence:", ""]
            for fid in dict.fromkeys(item["finding_ids"]):
                lines.append(literal(evidence_text(by_id[fid], tools.local_locations)))
            lines.append("")
        lines += ["### Limitations", "", literal(answer["limitations"])]
    else:
        lines += [literal(note or "AI unavailable. Review the deterministic scanner report.")]
        if status in ("error", "skipped") and tools.rows:
            lines.extend(fallback_lines(tools))
    lines += ["", "AI cannot override the security gate. Review all recommendations before acting. Evidence coverage is bounded; a finding not inspected by AI is not cleared.", ""]
    return "\n".join(lines)


def read_report(path):
    with path.open("rb") as file:
        raw = file.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError("Report exceeds size limit")
    return json.loads(raw)


def same_file(left, right):
    return left.resolve() == right.resolve() or (left.exists() and right.exists() and left.samefile(right))


def main():
    parser = argparse.ArgumentParser(description="DockGuard read-only AI review")
    parser.add_argument("--report", type=Path, default=Path("reports/security-report.json"))
    parser.add_argument("--output", type=Path, default=Path("reports/ai-report.md"))
    parser.add_argument("--preview-uid", help="Preview a non-root runtime UID locally for DOCKER-001")
    parser.add_argument("--dockerfile", type=Path, default=Path("Dockerfile"),
                        help="Local file to compare with the scan when --preview-uid is set")
    args = parser.parse_args()
    if args.preview_uid is not None and same_file(args.dockerfile, args.output):
        print("AI output must not overwrite the Dockerfile")
        return 2
    if same_file(args.report, args.output):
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
    if args.preview_uid is not None:
        report += "\n### Bản vá thử nghiệm cục bộ\n\n" + preview_user(tools, args.dockerfile, args.preview_uid) + "\n"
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
