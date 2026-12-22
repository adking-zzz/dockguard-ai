import argparse
import ast
import json
import tokenize
from pathlib import Path

if __package__:
    from .risk import assess
else:
    from risk import assess


RULES = [
    ("CODE-001", ("password", "passwd"), "Hardcoded password detected"),
    ("CODE-002", ("api_key", "secret_key"), "Hardcoded key detected"),
    ("CODE-003", ("token",), "Hardcoded token detected"),
]


def scan_file(path: Path) -> list[dict]:
    with tokenize.open(path) as file:
        return scan_tree(ast.parse(file.read(), filename=str(path)), path)


def scan_tree(tree: ast.AST, path: Path) -> list[dict]:
    findings = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue

        if not isinstance(node.value, ast.Constant):
            continue

        if not isinstance(node.value.value, str) or not node.value.value:
            continue

        for target in targets:
            if not isinstance(target, ast.Name):
                continue

            name = target.id.lower()

            for rule_id, keywords, message in RULES:
                if any(
                    name == key or name.endswith("_" + key)
                    for key in keywords
                ):
                    findings.append({
                        "scanner": "code_scanner",
                        "rule_id": rule_id,
                        "file": str(path),
                        "line": target.lineno,
                        **assess(rule_id),
                        "message": message,
                    })

    return sorted(
        findings,
        key=lambda item: (item["line"], item["rule_id"])
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="DockGuard Python Code Scanner"
    )

    parser.add_argument(
        "path", type=Path, help="Python file to scan"
    )

    args = parser.parse_args()

    try:
        findings = scan_file(args.path)
    except (OSError, UnicodeError, SyntaxError):
        print(json.dumps({
            "scanner": "code_scanner",
            "status": "error",
            "message": "Unable to read or parse Python file"
        }))
        return 2

    print(json.dumps({
        "scanner": "code_scanner",
        "status": "success",
        "findings": findings
    }, indent=2))

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())