# Architecture

DockGuard separates security detection, enforcement, and advisory analysis. The application image contains the sample Flask application, not the DockGuard scanner or AI agent. The CLI runs on the host or CI runner.

## Components

| Component | Implementation | Responsibility |
|---|---|---|
| CLI | `main.py` | Collect scanner results, evaluate policy, write JSON and job summary |
| Python scanner | `scanners/code_scanner.py` | Parse Python AST and detect selected literal credential assignments |
| Dockerfile scanner | `scanners/docker_scanner.py` | Parse supported instructions and check configuration rules |
| Image scanner | `scanners/trivy_scanner.py` | Export a local image, run Trivy, normalize vulnerability findings |
| Policy engine | `policy_engine.py`, `policy.yml` | Validate policy and scanner results, determine PASS or FAIL |
| AI review | `agent/ai_agent.py`, `agent/tools.py`, `agent/prompts.py`, `agent/gemini_client.py`, `agent/assessment.py`, `agent/preview.py` | Bounded advisory analysis of an existing report |
| CI orchestration | `.github/workflows/docker-ci.yml` | Tests, build, gate, reports, conditional registry publication |

## Execution flow

```mermaid
sequenceDiagram
    participant CI as GitHub Actions
    participant CLI as DockGuard CLI
    participant S as Scanners
    participant P as Policy engine
    participant A as AI agent
    CI->>CI: Test and build image
    CI->>CLI: Scan exact local image ID
    CLI->>S: Collect source, Dockerfile and image findings
    S-->>CLI: Status and normalized findings
    CLI->>P: Evaluate results against policy.yml
    P-->>CLI: Decision and reasons
    CLI-->>CI: JSON report and exit code
    CI->>CI: Upload security report
    alt Gate passes on main, not PR
        CI->>CI: Tag scanned ID and push to Docker Hub
    else Gate fails or branch not eligible
        CI->>CI: Skip publication
    end
    opt AI eligible and job not cancelled
        CI->>A: Read security report
        A-->>CI: Advisory Markdown report
    end
```

The scanner executions are sequential. The policy is loaded before scanning. `collect()` handles expected scan exceptions and preserves the distinction between successful empty findings and scan errors. An invalid policy causes FAIL without executing the scanners.

### Image handling

The workflow tags the built image using the commit SHA and captures its local image ID with `docker image inspect`. The CLI scans that ID; the push step tags the same ID rather than resolving the build tag again.

Trivy runs in a container pinned by manifest digest in `scanners/trivy_scanner.py`. DockGuard exports the target image with `docker image save` to a temporary archive, mounts that directory read-only, and uses a named volume for Trivy's database cache. The Docker socket is not mounted into Trivy. The temporary directory is removed when the scan finishes or raises an exception. The database is not frozen, so results are time-dependent.

## Report contract

`reports/security-report.json` is the authoritative gate result. Its top-level fields are:

| Field | Type | Meaning |
|---|---|---|
| `decision` | string | `PASS` or `FAIL` |
| `reasons` | array of strings | Blocking policy or execution reasons |
| `image_counts` | object or null | Counts per severity, null if the image scan is unavailable |
| `image` | string | Input local image reference (omitted when policy loading fails) |
| `scanners` | object | Named scanner results |

Each scanner result contains `status`, `findings` (array), and an optional `message`. In `auto` source mode, the Python scanner can return `not_applicable` with an empty findings array when the selected directory has no Git-tracked Python files. Dockerfile and Trivy still require `success`. Invalid policy reports can contain an empty scanner map.

Example normalized finding (illustrative, not an actual scan result):

```json
{
  "scanner": "docker_scanner",
  "rule_id": "DOCKER-001",
  "file": "Dockerfile",
  "line": 17,
  "severity": "HIGH",
  "message": "Final stage has no verifiable explicit non-root USER"
}
```

The optional `assessment` object holds a baseline risk score for custom rules or source-specific CVSS v3 evidence for image findings. See the [scoring methodology](security-policy.md#severity-assessment-methodology).

Image findings additionally include `vulnerability_id`, `package`, `installed_version`, and `fixed_version`; `line` is null. An empty `fixed_version` means no fixed version was reported by the scanner, not proof that none exists.

## Trust boundaries and failure handling

- The Git index and the optional source directory define Python file scope. File contents are read from the working tree. Result locations are relative to the Git repository root. Unsupported symbolic links and certain parsing failures are rejected.
- The gate validates required scanner statuses, supported rules, severity values and policy structure. Missing or invalid required data blocks release.
- Scanner success indicates successful execution, not absence of findings.
- The report-only AI agent receives a restricted view of the report. It has no shell, file-editing or publication tool. Its output is separate from the gate report. When requested by the CLI user, a local preview reads the specified Dockerfile and rescans a proposed `USER` instruction in memory after the agent finishes. Gemini cannot choose the file or UID.
- The separate `agent.code_review` CLI can send selected Python source to Gemini with explicit `--send-source`. It accepts line replacements only for the chosen file and generates patch files locally. It never applies the change, runs model output or affects the gate. The offline `--response` mode makes no Gemini call.
- The CI workflow uses a read-only GitHub token and repository secrets for external services. Secret-bearing workflows should only execute reviewed code.
- This is not an independent security boundary against users who can modify workflow or policy files. Branch protection and review are recommended.

## Related documentation

[Security policy](security-policy.md) | [AI agent](ai-agent.md) | [Testing](testing.md) | [README](../README.md)
