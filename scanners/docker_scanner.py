"""Small, conservative Dockerfile scanner for DockGuard's supported syntax."""
import argparse
import json
import re
import shlex
from pathlib import Path

if __package__:
    from .risk import assess
else:
    from risk import assess


def read_instructions(path: Path):
    yield from _instructions(path.read_text(encoding="utf-8-sig"))


def _instructions(source: str):
    parts = []
    start_line = 0
    for number, raw in enumerate(source.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            if re.match(r"#\s*escape\s*=", line, re.I):
                if line.split("=", 1)[1].strip() != "\\":
                    raise ValueError("Unsupported Dockerfile escape directive")
            continue
        if not parts:
            start_line = number
        if line.endswith("\\"):
            parts.append(line[:-1].rstrip())
            continue
        parts.append(line)
        instruction, value = " ".join(parts).split(maxsplit=1)
        if instruction.upper() in {"RUN", "COPY", "ADD"} and re.search(r"<<-?\s*['\"]?\w", value):
            raise ValueError("Heredoc syntax is not supported")
        yield start_line, instruction.upper(), value
        parts = []
    if parts:
        raise ValueError("Incomplete Dockerfile instruction")


def scan_file(path: Path) -> list[dict]:
    return scan_text(path.read_text(encoding="utf-8-sig"), path)


def scan_text(source: str, path: Path) -> list[dict]:
    """Use the same checks for the original file and an in-memory preview."""
    findings = []
    stages = set()
    from_line = user = user_line = None

    def add(rule_id, line, message):
        findings.append({
            "scanner": "docker_scanner", "rule_id": rule_id,
            "file": str(path), "line": line,
            **assess(rule_id), "message": message,
        })

    for line, instruction, value in _instructions(source):
        if instruction == "FROM":
            words = shlex.split(value)
            words = [w for w in words if not w.startswith("--")]
            if not words or (len(words) != 1 and not (
                len(words) == 3 and words[1].upper() == "AS"
            )):
                raise ValueError("Invalid FROM instruction")
            image = words[0]
            from_line = line
            user = user_line = None
            if image.lower() not in stages and image != "scratch":
                image_name = image.rsplit("/", 1)[-1]
                if "$" in image:
                    add("DOCKER-002", line, "Base image version cannot be verified")
                elif "@" not in image and (
                    ":" not in image_name or image_name.endswith(":latest")
                ):
                    add("DOCKER-002", line, "Base image uses latest or an implicit tag")
            if len(words) == 3:
                stages.add(words[2].lower())
        elif instruction == "USER":
            user = value.split(":", 1)[0].strip()
            user_line = line
        elif instruction == "RUN":
            command = value
            if value.startswith("["):
                args = json.loads(value)
                if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                    raise ValueError("Invalid RUN exec form")
                command = " ".join(args)
            if re.search(r"\bchmod\s+(?:-\S+\s+)*0?777\b", command):
                add("DOCKER-003", line, "Overly permissive chmod 777 detected")
        elif instruction in ("ENV", "ARG"):
            words = shlex.split(value)
            if not words:
                raise ValueError("Missing ENV or ARG value")
            if instruction == "ENV" and "=" not in words[0]:
                words = [words[0] + "=" + " ".join(words[1:])]
            for word in words:
                name, separator, secret = word.partition("=")
                sensitive = re.search(
                    r"(?:^|_)(password|passwd|api_key|secret_key|token|secret)$",
                    name, re.IGNORECASE,
                )
                reference = re.fullmatch(
                    r"\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}", secret
                )
                if separator and sensitive and secret and not reference:
                    add("DOCKER-004", line, "Hardcoded secret detected in ENV or ARG")

    if from_line is None:
        raise ValueError("Missing FROM instruction")
    if (not user or user.lower() == "root" or "$" in user
        or not re.fullmatch(r"[A-Za-z0-9_.-]+", user)
        or (user.isdecimal() and not user.strip("0"))):
        add("DOCKER-001", user_line or from_line,
            "Final stage has no verifiable explicit non-root USER")
    return sorted(findings, key=lambda item: (item["line"], item["rule_id"]))


def main() -> int:
    parser = argparse.ArgumentParser(description="DockGuard Dockerfile Scanner")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        findings = scan_file(args.path)
    except (OSError, UnicodeError, ValueError):
        print(json.dumps({"scanner": "docker_scanner", "status": "error",
                          "message": "Unable to read or parse Dockerfile"}))
        return 2
    print(json.dumps({"scanner": "docker_scanner", "status": "success",
                      "findings": findings}, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
