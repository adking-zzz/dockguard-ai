"""DockGuard CLI: scan source, Dockerfile and image, then enforce policy."""
import argparse
import json
import os
import subprocess
from pathlib import Path

import yaml

from policy_engine import evaluate, load_policy
from sarif_report import write_sarif
from scanners import code_scanner, docker_scanner, trivy_scanner


def scan_source(root: Path, source_dir: Path = Path("."), allow_no_python: bool = False) -> list[dict] | None:
    # Git index defines the Python source scope. Run git add for new files first.
    root = root.resolve()
    top = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=root)
    if Path(os.fsdecode(top).strip()).resolve() != root:
        raise ValueError("Run at Git repository root")
    scope = (root / source_dir).resolve(strict=True)
    if source_dir.is_absolute() or not scope.is_relative_to(root) or not scope.is_dir():
        raise ValueError("Source directory must be a directory within the Git repository")
    relative_scope = scope.relative_to(root)
    entries = subprocess.check_output(["git", "ls-files", "-z", "--", "*.py"], cwd=root)
    paths = {os.fsdecode(p) for p in entries.split(b"\0") if p}
    paths = sorted(p for p in paths if Path(p).is_relative_to(relative_scope))
    if not paths:
        if allow_no_python:
            return None
        raise ValueError("No tracked Python files found")
    findings = []
    for relative in paths:
        path = root / relative
        if path.is_symlink() or not path.resolve().is_relative_to(scope):
            raise ValueError("Unsupported symbolic link in source scope")
        for finding in code_scanner.scan_file(path):
            finding["file"] = Path(relative).as_posix()
            findings.append(finding)
    return findings


def collect(scanner, function, *args):
    try:
        return {"status": "success", "findings": function(*args)}
    except (OSError, UnicodeError, SyntaxError, ValueError, subprocess.SubprocessError,
            trivy_scanner.ScannerError) as exc:
        message = str(exc) if isinstance(exc, trivy_scanner.ScannerError) else f"{scanner} could not complete"
        return {"status": "error", "findings": [], "message": message}


def run_gate(root: Path, dockerfile: Path, image: str, policy_path: Path, *,
             source_dir: Path = Path("."), allow_no_python: bool = False) -> dict:
    try:
        policy = load_policy(policy_path)
    except (OSError, UnicodeError, ValueError, yaml.YAMLError):
        return {"decision": "FAIL", "reasons": ["Policy could not be loaded or validated"],
                "image_counts": None, "scanners": {}}
    code_result = collect("code_scanner", scan_source, root, source_dir, allow_no_python)
    if allow_no_python and code_result["findings"] is None:
        code_result = {"status": "not_applicable", "findings": [],
                       "message": "No Git-tracked Python files in the selected source directory"}
    results = {
        "code_scanner": code_result,
        "docker_scanner": collect("docker_scanner", docker_scanner.scan_file, dockerfile),
        "trivy_scanner": collect("trivy_scanner", trivy_scanner.scan_image, image),
    }
    result = evaluate(policy, results, allow_no_python=allow_no_python)
    return {**result, "image": image, "scanners": results}


def summary_text(report: dict) -> str:
    lines = ["## DockGuard security gate", "", f"**Decision: {report['decision']}**", ""]
    for scanner, result in report["scanners"].items():
        lines.append(f"- {scanner}: {result['status']} ({len(result['findings'])} findings)")
        if "message" in result:
            lines.append(f"  - {result['message']}")
    if report["image_counts"] is not None and report["scanners"]["trivy_scanner"]["status"] == "success":
        lines += ["", "Image findings by severity:", ""]
        lines += [f"- {level}: {count}" for level, count in report["image_counts"].items()]
    lines += ["", "Policy reasons:"]
    lines += [f"- {reason}" for reason in report["reasons"]] or ["- No blocking policy violations."]
    lines += ["", "PASS means the configured checks passed; it is not a security certification.", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="DockGuard security gate")
    parser.add_argument("--image", required=True, help="Local image tag or ID")
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--source-dir", type=Path, default=Path("."), help="Python scan directory relative to --root")
    parser.add_argument("--source-mode", choices=("python", "auto"), default="python",
                        help="Require Python files, or allow a valid source directory with none in auto mode")
    parser.add_argument("--dockerfile", type=Path, default=Path("Dockerfile"))
    parser.add_argument("--policy", type=Path, default=Path("policy.yml"))
    parser.add_argument("--report", type=Path, default=Path("reports/security-report.json"))
    parser.add_argument("--sarif-report", type=Path, help="Optional SARIF output for source and Dockerfile findings")
    args = parser.parse_args()
    if args.sarif_report is not None and args.sarif_report.resolve() == args.report.resolve():
        parser.error("--sarif-report and --report must use different paths")
    report = run_gate(args.root, args.dockerfile, args.image, args.policy,
                      source_dir=args.source_dir, allow_no_python=args.source_mode == "auto")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if args.sarif_report is not None:
        write_sarif(report, args.root, args.sarif_report)
    summary = summary_text(report)
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write(summary + "\n")
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
