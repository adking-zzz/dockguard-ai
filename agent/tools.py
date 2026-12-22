"""Bounded, read-only access to normalized scanner findings (not raw source)."""
import re
from collections import Counter
from copy import deepcopy

from .assessment import assessment_for

SCANNERS = ("code_scanner", "docker_scanner", "trivy_scanner")
LEVELS = ("CRITICAL", "HIGH", "UNKNOWN", "MEDIUM", "LOW")
RULES = {
    "code_scanner": {"CODE-001", "CODE-002", "CODE-003"},
    "docker_scanner": {"DOCKER-001", "DOCKER-002", "DOCKER-003", "DOCKER-004"},
    "trivy_scanner": {"IMAGE-001", "IMAGE-002", "IMAGE-003"},
}
RULE_TEXT = {
    "CODE-001": "Hardcoded password", "CODE-002": "Hardcoded key",
    "CODE-003": "Hardcoded token", "DOCKER-001": "Explicit non-root USER missing or unverifiable",
    "DOCKER-002": "Base image version is implicit, latest or unverifiable",
    "DOCKER-003": "Overly permissive chmod 777", "DOCKER-004": "Hardcoded ENV or ARG secret",
}

DECLARATIONS = [
    {"name": "get_scan_summary", "description": "Get the gate decision, scanner statuses, counts, blocking reasons and finding groups across all pages."},
    {"name": "list_findings", "description": "Read findings with available baseline risk or CVSS, sampling each blocking group first. Use scanner and severity filters. Finding IDs can be cited in recommendations.",
     "parameters": {"type": "OBJECT", "properties": {
         "scanner": {"type": "STRING", "enum": ["all", *SCANNERS]},
         "severity": {"type": "STRING", "enum": ["all", *LEVELS]},
         "offset": {"type": "INTEGER", "description": "Zero-based starting index, defaults to 0"},
         "limit": {"type": "INTEGER", "description": "1 to 12, defaults to 12"},
     }}},
]


def safe_metadata(value):
    # No paths, source, arbitrary descriptions, or raw secret values go to the API.
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:+~@/-]{1,120}", value):
        return value
    return ""


def safe_reason(value):
    if not isinstance(value, str):
        return "Other policy violation (see local report)"
    patterns = (
        r"(?:CODE-00[1-3]|DOCKER-00[1-4]): \d+ blocking finding\(s\)",
        r"Image (?:CRITICAL|HIGH|UNKNOWN): \d+ exceeds allowed \d+",
        r"(?:Required scanner failed or missing|Invalid scanner findings|Invalid finding): (?:code_scanner|docker_scanner|trivy_scanner)",
        r"Policy could not be loaded or validated",
    )
    if any(re.fullmatch(pattern, value) for pattern in patterns):
        return value
    return "Other policy violation (see local report)"


def group_key(row):
    return "Image " + row["severity"] if row["scanner"] == "trivy_scanner" else row["rule_id"]


class ReportTools:
    def __init__(self, report):
        if not isinstance(report, dict) or report.get("decision") not in ("PASS", "FAIL"):
            raise ValueError("Invalid gate report")
        results = report.get("scanners")
        reasons = report.get("reasons")
        if not isinstance(results, dict) or not isinstance(reasons, list):
            raise ValueError("Invalid scanner results or reasons")
        self.decision = report["decision"]
        self.reasons = [safe_reason(r) for r in reasons[:100]]
        blocking_rules = {r.split(":", 1)[0] for r in self.reasons if r.startswith(("CODE-", "DOCKER-"))}
        blocking_levels = {r.split()[1].rstrip(":") for r in self.reasons if r.startswith("Image ")}
        self.blocking_ids = set()
        self.rows = []
        self.statuses = {}
        self.seen = set()
        self.trace = []
        self.local_locations = {}
        for scanner in SCANNERS:
            result = results.get(scanner, {})
            if not isinstance(result, dict):
                raise ValueError("Invalid scanner result")
            status = result.get("status", "missing")
            if (status not in ("success", "error", "missing")
                    and (status != "not_applicable" or scanner != "code_scanner")):
                raise ValueError("Invalid scanner status")
            findings = result.get("findings", [])
            if not isinstance(findings, list) or len(findings) > 50000:
                raise ValueError("Invalid or oversized finding list")
            if status != "success" and findings:
                raise ValueError("Unexpected findings for unavailable scanner")
            self.statuses[scanner] = {"status": status, "finding_count": len(findings)}
            for f in findings:
                if (not isinstance(f, dict) or f.get("scanner") != scanner
                        or f.get("rule_id") not in RULES[scanner]
                        or f.get("severity") not in LEVELS):
                    raise ValueError("Invalid finding")
                fid = f"F{len(self.rows) + 1:04d}"
                row = {"id": fid, "scanner": scanner, "rule_id": f["rule_id"], "severity": f["severity"]}
                assessment = assessment_for(f)
                if assessment:
                    row["assessment"] = assessment
                if scanner == "trivy_scanner":
                    for field in ("vulnerability_id", "package", "installed_version", "fixed_version"):
                        row[field] = safe_metadata(f.get(field))
                else:
                    row["description"] = RULE_TEXT[f["rule_id"]]
                    line = f.get("line")
                    row["line"] = line if type(line) is int and line > 0 else None
                    # Local rendering only; this mapping is never sent to Gemini.
                    path = f.get("file")
                    self.local_locations[fid] = (path if isinstance(path, str) else "", row["line"])
                row["blocking"] = (f["rule_id"] in blocking_rules
                                   or (scanner == "trivy_scanner" and f["severity"] in blocking_levels))
                if row["blocking"]:
                    self.blocking_ids.add(fid)
                self.rows.append(row)
        # Keep stable IDs. A single noisy rule should not hide every other blocker.
        self.rows.sort(key=lambda r: (r["scanner"] == "trivy_scanner", LEVELS.index(r["severity"]),
                                      not r.get("fixed_version")))
        self.groups = {}
        for row in self.rows:
            group = self.groups.setdefault(group_key(row), {
                "count": 0, "blocking": row["blocking"], "first": row["id"],
            })
            group["count"] += 1
        self.rows.sort(key=lambda r: (not r["blocking"], self.groups[group_key(r)]["first"] != r["id"]))

    def get_scan_summary(self):
        counts = Counter(r["severity"] for r in self.rows if r["scanner"] == "trivy_scanner")
        return {"decision": self.decision, "reasons": self.reasons.copy(),
                "scanners": {s: v.copy() for s, v in self.statuses.items()},
                "image_counts": {level: counts[level] for level in LEVELS}
                if self.statuses["trivy_scanner"]["status"] == "success" else None,
                "finding_groups": {name: {"count": g["count"], "blocking": g["blocking"]}
                                   for name, g in self.groups.items()},
                "total_findings": len(self.rows), "blocking_findings": len(self.blocking_ids)}

    def list_findings(self, scanner="all", severity="all", offset=0, limit=12):
        if scanner not in ("all", *SCANNERS) or severity not in ("all", *LEVELS):
            raise ValueError("Invalid filter")
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 12:
            raise ValueError("Invalid pagination")
        rows = [r for r in self.rows if (scanner == "all" or r["scanner"] == scanner)
                and (severity == "all" or r["severity"] == severity)]
        page = rows[offset:offset + limit]
        self.seen.update(r["id"] for r in page)
        return {"total": len(rows), "findings": deepcopy(page),
                "next_offset": offset + len(page) if offset + len(page) < len(rows) and page else None}

    def call(self, name, args):
        if not isinstance(args, dict):
            raise ValueError("Invalid tool arguments")
        if name == "get_scan_summary" and not args:
            result = self.get_scan_summary()
        elif name == "list_findings" and set(args) <= {"scanner", "severity", "offset", "limit"}:
            result = self.list_findings(**args)
        else:
            raise ValueError("Unknown tool or invalid arguments")
        entry = {"tool": name}
        if name == "list_findings":
            entry["returned"] = len(result["findings"])
            entry["matching"] = result["total"]
        self.trace.append(entry)
        return result
