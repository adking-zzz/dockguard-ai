"""Scan a local Docker image with a pinned Trivy container; no socket mount."""
import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

# Official GHCR manifest digest for Trivy 0.77.0 (2026-12-01).
TRIVY_IMAGE = "ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")


class ScannerError(RuntimeError):
    """A required scan could not be completed or validated."""


def cvss_evidence(vulnerability):
    """Keep bounded CVSS v3 evidence; never override Trivy's severity."""
    data = vulnerability.get("CVSS")
    if not isinstance(data, dict):
        return []
    evidence = []
    for source, entry in sorted(data.items()):
        if (not isinstance(source, str) or not source.isascii()
                or not source.replace("-", "").replace("_", "").isalnum()
                or len(source) > 40 or not isinstance(entry, dict)):
            continue
        score = entry.get("V3Score")
        if type(score) not in (int, float) or not 0 <= score <= 10:
            continue
        vector = entry.get("V3Vector")
        item = {"source": source, "score": score}
        if (isinstance(vector, str) and len(vector) <= 120
                and re.fullmatch(r"CVSS:3\\.[01]/(?:[A-Z]+:[A-Z]+/)*[A-Z]+:[A-Z]+", vector)):
            item["vector"] = vector
        evidence.append(item)
    return evidence


def parse_report(data: dict) -> list[dict]:
    if (not isinstance(data, dict) or data.get("SchemaVersion") != 2
        or data.get("ArtifactType") != "container_image"):
        raise ScannerError("Unexpected Trivy JSON schema or artifact type")
    results = data.get("Results")
    if not isinstance(results, list) or not results:
        # Do not mistake a missing/unsupported scan for a clean result.
        raise ScannerError("Trivy returned no verifiable scan targets")
    findings = []
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("Target"), str):
            raise ScannerError("Invalid Trivy scan target")
        # This project requires evidence of package vulnerability scanning.
        if result.get("Class") not in ("os-pkgs", "lang-pkgs"):
            raise ScannerError("Unexpected Trivy target class")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            raise ScannerError("Invalid Trivy vulnerabilities list")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ScannerError("Invalid Trivy vulnerability entry")
            severity = vulnerability.get("Severity")
            identifier = vulnerability.get("VulnerabilityID")
            package = vulnerability.get("PkgName")
            if (severity not in SEVERITIES or not isinstance(identifier, str)
                or not identifier or not isinstance(package, str) or not package):
                raise ScannerError("Incomplete Trivy vulnerability entry")
            # Deliberately exclude raw metadata, descriptions and image history.
            findings.append({
                "scanner": "trivy_scanner",
                "rule_id": "IMAGE-001" if severity == "CRITICAL" else
                           "IMAGE-002" if severity == "HIGH" else "IMAGE-003",
                "file": result["Target"], "line": None,
                "severity": severity, "assessment": {"method": "trivy-reported",
                    "cvss_v3": cvss_evidence(vulnerability)}, "message": "Known package vulnerability detected",
                "vulnerability_id": identifier, "package": package,
                "installed_version": str(vulnerability.get("InstalledVersion") or ""),
                "fixed_version": str(vulnerability.get("FixedVersion") or ""),
            })
    return findings


def _run(command: list[str], timeout: int, phase: str) -> str:
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="strict", timeout=timeout,
                                   check=False)
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        raise ScannerError(f"{phase} could not complete") from exc
    if completed.returncode != 0:
        # Avoid logging untrusted scanner output or secrets.
        raise ScannerError(f"{phase} failed (exit code {completed.returncode})")
    return completed.stdout


def scan_image(image: str) -> list[dict]:
    if not image or image.startswith("-"):
        raise ScannerError("Invalid image reference")
    with tempfile.TemporaryDirectory(prefix="dockguard-") as directory:
        archive = Path(directory) / "image.tar"
        _run(["docker", "image", "save", "--output", str(archive), image], 300,
             "Docker image export")
        output = _run([
            "docker", "run", "--rm",
            "--mount", f"type=bind,source={directory},target=/scan,readonly",
            "--mount", "type=volume,source=dockguard-trivy-cache,target=/root/.cache/trivy",
            TRIVY_IMAGE, "image", "--input", "/scan/image.tar",
            "--scanners", "vuln", "--format", "json", "--exit-code", "0",
            "--ignorefile", "", "--no-progress", "--timeout", "10m",
        ], 900, "Trivy image scan")
        try:
            data = json.loads(output)
        except (ValueError, UnicodeError) as exc:
            raise ScannerError("Trivy did not return valid JSON") from exc
        return parse_report(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="DockGuard Trivy Image Scanner")
    parser.add_argument("image", help="Local Docker image tag or ID")
    args = parser.parse_args()
    try:
        findings = scan_image(args.image)
    except (ScannerError, OSError) as exc:
        print(json.dumps({"scanner": "trivy_scanner", "status": "error",
                          "message": str(exc) if isinstance(exc, ScannerError) else "Temporary storage failed"}))
        return 2
    print(json.dumps({"scanner": "trivy_scanner", "status": "success",
                      "findings": findings}, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
