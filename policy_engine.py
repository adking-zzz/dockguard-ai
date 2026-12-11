"""Deterministic security gate, independent of any AI service."""
from collections import Counter
from pathlib import Path

import yaml

REQUIRED = ("code_scanner", "docker_scanner", "trivy_scanner")
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
RULES = {
    "code_scanner": {"CODE-001", "CODE-002", "CODE-003"},
    "docker_scanner": {"DOCKER-001", "DOCKER-002", "DOCKER-003", "DOCKER-004"},
    "trivy_scanner": {"IMAGE-001", "IMAGE-002", "IMAGE-003"},
}


def load_policy(path: Path) -> dict:
    with path.open(encoding="utf-8-sig") as file:
        policy = yaml.safe_load(file)
    validate_policy(policy)
    return policy


def validate_policy(policy: dict) -> None:
    if (not isinstance(policy, dict)
        or set(policy) != {"version", "block_rules", "image"}
        or type(policy["version"]) is not int or policy["version"] != 1):
        raise ValueError("Invalid policy schema/version")
    rules = policy["block_rules"]
    supported = RULES["code_scanner"] | RULES["docker_scanner"]
    if (not isinstance(rules, list) or not all(isinstance(r, str) and r in supported for r in rules)
        or len(set(rules)) != len(rules)):
        raise ValueError("Invalid or duplicate blocking rule")
    limits = policy["image"]
    if (not isinstance(limits, dict) or set(limits) != {"max_critical", "max_high", "max_unknown"}
        or any(type(n) is not int or n < 0 for n in limits.values())):
        raise ValueError("Image thresholds must be non-negative integers")


def evaluate(policy: dict, scanner_results: dict, *, allow_no_python: bool = False) -> dict:
    validate_policy(policy)
    reasons = []
    counts = Counter({level: 0 for level in SEVERITIES})
    blocked = Counter()
    for scanner in REQUIRED:
        result = scanner_results.get(scanner)
        if (allow_no_python and scanner == "code_scanner" and isinstance(result, dict)
                and result.get("status") == "not_applicable" and result.get("findings") == []):
            continue
        if not isinstance(result, dict) or result.get("status") != "success":
            reasons.append(f"Required scanner failed or missing: {scanner}")
            continue
        findings = result.get("findings")
        if not isinstance(findings, list):
            reasons.append(f"Invalid scanner findings: {scanner}")
            continue
        for finding in findings:
            if (not isinstance(finding, dict) or finding.get("scanner") != scanner
                or not isinstance(finding.get("rule_id"), str)
                or finding.get("rule_id") not in RULES[scanner]
                or finding.get("severity") not in SEVERITIES):
                reasons.append(f"Invalid finding: {scanner}")
                continue
            if scanner == "trivy_scanner":
                counts[finding["severity"]] += 1
            elif finding["rule_id"] in policy["block_rules"]:
                blocked[finding["rule_id"]] += 1
    for rule, count in sorted(blocked.items()):
        reasons.append(f"{rule}: {count} blocking finding(s)")
    for level in ("CRITICAL", "HIGH", "UNKNOWN"):
        limit = policy["image"][f"max_{level.lower()}"]
        if counts[level] > limit:
            reasons.append(f"Image {level}: {counts[level]} exceeds allowed {limit}")
    return {"decision": "FAIL" if reasons else "PASS", "reasons": reasons,
            "image_counts": dict(counts) if (
                isinstance(scanner_results.get("trivy_scanner"), dict)
                and scanner_results["trivy_scanner"].get("status") == "success"
            ) else None}
