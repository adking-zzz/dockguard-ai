"""Local Dockerfile preview. No shell, build, model-generated code or source upload."""
import re
from pathlib import Path

from scanners.docker_scanner import scan_text

MAX_BYTES = 256 * 1024


def preview_user(tools, dockerfile: Path, uid: str):
    """Show only an added instruction after checking the original and proposed text."""
    rows = [r for r in tools.rows if r["scanner"] == "docker_scanner"]
    target = next((r for r in rows if r["rule_id"] == "DOCKER-001"), None)
    if not target:
        return "Không có phát hiện DOCKER-001 để thử thay đổi USER."
    if not re.fullmatch(r"[1-9][0-9]{0,9}", uid) or int(uid) > 2147483647:
        return "Bỏ qua bản vá. UID phải là số nguyên từ 1 đến 2147483647."

    try:
        # Only open the explicit CLI input, never a path read from a report.
        if dockerfile.is_symlink() or not dockerfile.is_file():
            raise ValueError
        with dockerfile.open("rb") as file:
            raw = file.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError
        source = raw.decode("utf-8-sig")
        before = scan_text(source, dockerfile)
        expected = sorted((r["rule_id"], r["severity"], *tools.local_locations[r["id"]]) for r in rows)
        actual = sorted((f["rule_id"], f["severity"], f["file"], f["line"]) for f in before)
        if expected != actual:
            return "Dockerfile không khớp với phát hiện trong báo cáo. Hãy quét lại trước khi thử."
        # Append after build steps. Never echo context lines, which can contain secrets.
        line = source.count("\n") + int(not source.endswith("\n"))
        candidate = source + ("" if source.endswith("\n") else "\n") + f"USER {uid}\n"
        after = scan_text(candidate, dockerfile)
    except (ValueError, TypeError, OSError):
        return "Không thể kiểm tra Dockerfile. Hãy kiểm tra tệp, kích thước và cú pháp."
    if after != [f for f in before if f["rule_id"] != "DOCKER-001"]:
        return "Bỏ qua bản vá vì kết quả quét lại khác với dự kiến."
    return (
        f"{target['id']} · DOCKER-001 · Thêm vào cuối Dockerfile sau dòng {line}.\n\n"
        f"```diff\n@@ -{line},0 +{line + 1} @@\n+USER {uid}\n```\n\n"
        f"Quét Dockerfile trong bộ nhớ: **{len(before)} → {len(after)}** phát hiện. "
        "DOCKER-001 không còn xuất hiện. Các phát hiện khác giữ nguyên.\n\n"
        "Chưa ghi tệp, build image hoặc chạy container. Xác minh UID, quyền đọc/ghi và "
        "khả năng khởi động, sau đó build và chạy lại toàn bộ gate."
    )
