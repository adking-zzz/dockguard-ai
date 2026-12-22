"""Optional source-aware Python review, separate from the release gate."""
import argparse
import html
import json
import os
import subprocess
import tempfile
from pathlib import Path

from .gemini_client import AgentError, DEFAULT_MODEL, GeminiClient
from .logic_review import ask_gemini, findings_for, snapshot, suggested_patch


def git_ok(*args, data=None):
    result = subprocess.run(["git", *args], input=data, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=15)
    return result.returncode == 0


def render(selected, answer, origin):
    findings = findings_for(selected, answer)
    lines = ["# Kiểm tra logic Python", "", f"Nguồn phân tích: {origin}",
             f"Tệp: `{selected.path.as_posix()}`, dòng {selected.first}–{selected.last}.", "",
             "Đây là nhận định để kiểm chứng. DockGuard chưa chạy mã, áp dụng bản vá hoặc thay đổi gate.", ""]
    if not findings:
        lines.append("Không có lỗi logic được báo cáo trong phạm vi đã chọn.")
    patches = {}
    for i, item in enumerate(findings, 1):
        start = item["start_line"]
        lines += [f"## {i}. Dòng {start}–{start + len(item['before']) - 1}", ""]
        lines += ["<pre>" + html.escape("\n".join(item["before"])) + "</pre>", ""]
        for field, label in (("reason", "Lý do"), ("example", "Ca kiểm thử"),
                             ("observed", "Kết quả dự đoán"), ("expected", "Kết quả mong đợi")):
            lines += [f"**{label}**", "", "<pre>" + html.escape(item[field]) + "</pre>", ""]
        diff = suggested_patch(selected, item)
        if diff and git_ok("apply", "--check", "--whitespace=error", "-", data=diff.encode()):
            name = f"fix-{i}.patch"
            patches[name] = diff
            lines += [f"[Xem bản vá]({name}) · Đã kiểm tra cú pháp và `git apply --check`.",
                      "", "<pre>" + html.escape(diff) + "</pre>", ""]
        else:
            lines += ["Chưa có bản vá phù hợp. Kiểm tra thủ công bằng ca thử trên.", ""]
    lines.append("Mỗi bản vá dựa trên cùng bản gốc. Đọc diff và kiểm thử riêng trước khi sử dụng.")
    return "\n".join(lines) + "\n", patches


def review(args):
    if not Path(".git").exists() or not git_ok(
            "--literal-pathspecs", "ls-files", "--error-unmatch", "--", args.file.as_posix()):
        raise AgentError("Run from the repository root and choose a Git-tracked file.")
    selected = snapshot(args.file, args.function)
    if args.send_source:
        client = GeminiClient(os.getenv("GEMINI_API_KEY", "").strip(),
                              os.getenv("GEMINI_MODEL", "").strip() or DEFAULT_MODEL)
        answer = ask_gemini(client, selected)
        origin = "Gemini"
    else:
        with args.response.open("rb") as file:
            raw = file.read(1_000_001)
        if len(raw) > 1_000_000:
            raise AgentError("Offline response exceeds the size limit.")
        answer = json.loads(raw)
        origin = "JSON cục bộ (không gọi Gemini)"
    if snapshot(args.file, args.function) != selected:
        raise AgentError("Source changed during review. Run again.")
    report, patches = render(selected, answer, origin)
    root = Path("reports")
    if root.is_symlink() or root.resolve().parent != Path.cwd().resolve():
        raise AgentError("Use a local reports directory.")
    root.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=root, prefix="code-review-"))
    for name, diff in patches.items():
        (folder / name).write_bytes(diff.encode())
    path = folder / "review.md"
    path.write_text(report, encoding="utf-8")
    print(f"Review: {path} ({len(answer['findings'])} findings, {len(patches)} patch previews)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="Tracked Python path relative to the Git root")
    parser.add_argument("--function", help="Limit review to one uniquely named function or method")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--send-source", action="store_true",
                      help="Send selected code including comments and literals to Gemini")
    mode.add_argument("--response", type=Path, help="Read a saved JSON review offline")
    try:
        review(parser.parse_args())
    except AgentError as exc:
        print(f"Review unavailable: {exc}")
        return 2
    except (OSError, ValueError, SyntaxError, RecursionError, OverflowError, subprocess.SubprocessError):
        print("Review unavailable. Check the source, Git checkout and JSON input.")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
