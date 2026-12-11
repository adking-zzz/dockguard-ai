"""Export source findings as SARIF for code scanning and review."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote

from policy_engine import RULES

SOURCE_SCANNERS = ("code_scanner", "docker_scanner")
LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def build_sarif(report: dict, root: Path) -> dict:
    root = root.resolve()
    scanner_results = report["scanners"]
    source_scan_complete = (
        scanner_results.get("code_scanner", {}).get("status") in ("success", "not_applicable")
        and scanner_results.get("docker_scanner", {}).get("status") == "success"
    )
    results = []
    for scanner in SOURCE_SCANNERS:
        for finding in scanner_results.get(scanner, {}).get("findings", []):
            path = Path(finding["file"])
            if scanner == "code_scanner":
                path = root / path
            path = path.resolve()
            if not path.is_relative_to(root):
                continue

            results.append({
                "ruleId": finding["rule_id"],
                "level": LEVELS.get(finding["severity"], "warning"),
                "message": {"text": finding["message"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(path.relative_to(root).as_posix(), errors="surrogateescape")},
                    "region": {"startLine": finding["line"]},
                }}],
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "DockGuard AI", "rules": [
                {"id": rule} for scanner in SOURCE_SCANNERS for rule in sorted(RULES[scanner])
            ]}},
            "invocations": [{"executionSuccessful": source_scan_complete}],
            "results": results,
        }],
    }


def write_sarif(report: dict, root: Path, path: Path) -> None:
    content = json.dumps(build_sarif(report, root), indent=2, ensure_ascii=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as directory:
        staged = Path(directory) / path.name
        staged.write_text(content, encoding="utf-8")
        staged.replace(path)
