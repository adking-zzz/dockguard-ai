# Security policy

The deterministic policy engine is the authority for release eligibility. It does not depend on the AI service. Policy version 1 is defined in `policy.yml`.

## Default configuration

```yaml
version: 1
block_rules:
  - CODE-001
  - CODE-002
  - CODE-003
  - DOCKER-001
  - DOCKER-002
  - DOCKER-003
  - DOCKER-004
image:
  max_critical: 0
  max_high: 5
  max_unknown: 0
```

Any finding whose code or Dockerfile rule is listed in `block_rules` blocks release, regardless of its severity. Image findings are evaluated using severity counts rather than the code/Dockerfile rule list. These are project-specific policy defaults, not universal industry requirements.

## Rule catalog

| Rule | Severity | Detection |
|---|---|---|
| CODE-001 | HIGH | Non-empty string literal assigned directly to `password`, `passwd`, or a name ending with the corresponding underscore suffix |
| CODE-002 | HIGH | Non-empty string literal assigned directly to `api_key`, `secret_key`, or a matching underscore suffix |
| CODE-003 | HIGH | Non-empty string literal assigned directly to `token` or a name ending in `_token` |
| DOCKER-001 | HIGH | Final stage has no explicit, syntactically verifiable non-root `USER` |
| DOCKER-002 | MEDIUM | External base image has implicit tag, `latest`, or an unverifiable variable-based reference |
| DOCKER-003 | HIGH | Supported `RUN` instruction contains a matching `chmod 777` command |
| DOCKER-004 | HIGH | Non-empty literal credential-like value in `ENV` or `ARG`, excluding supported variable references |
| IMAGE-001 | CRITICAL | Trivy vulnerability finding classified as CRITICAL |
| IMAGE-002 | HIGH | Trivy vulnerability finding classified as HIGH |
| IMAGE-003 | Other | Trivy vulnerability finding classified as UNKNOWN, LOW, or MEDIUM |

Rule names and severities describe the current implementation. They do not imply exhaustive coverage of equivalent insecure constructs.

## Severity assessment methodology

Custom source and Dockerfile rules use a project-defined baseline risk matrix:
likelihood (1 rare, 2 unlikely, 3 possible, 4 likely, 5 almost certain) multiplied
by impact (1 negligible, 2 minor, 3 moderate, 4 major, 5 severe).
Scores 1–4 are LOW, 5–11 MEDIUM, 12–19 HIGH and 20–25 CRITICAL.

| Rule | Likelihood | Impact | Score |
|---|---:|---:|---:|
| CODE-001/002/003 | 4 | 4 | 16 |
| DOCKER-001 | 3 | 5 | 15 |
| DOCKER-002 | 3 | 3 | 9 |
| DOCKER-003/004 | 4 | 4 | 16 |

These are baseline assumptions, not measured probabilities or CVSS scores.
The scanner computes the score and includes its rationale in each JSON finding.
Actual exploitability depends on deployment, credential validity and access.

Image findings retain Trivy's authoritative severity, which may reflect vendor
advisories rather than CVSS alone. Available CVSS v3 scores and vectors are
included with their source in `assessment.cvss_v3`; an empty list means no
usable score was supplied. Scores are not fabricated or used to override the
gate. CVSS v3 qualitative bands are 0 NONE, 0.1–3.9 LOW, 4–6.9 MEDIUM,
7–8.9 HIGH and 9–10 CRITICAL (https://www.first.org/cvss/v3.1/specification-document).

The existing blocking rules and image thresholds remain unchanged.

## Image thresholds

| Severity | Maximum allowed | Effect |
|---|---:|---|
| CRITICAL | 0 | Any finding blocks |
| HIGH | 5 | Six or more findings block |
| UNKNOWN | 0 | Any finding blocks |
| MEDIUM | No configured limit | Reported only |
| LOW | No configured limit | Reported only |

Counts are findings, not distinct CVE identifiers. A CVE affecting multiple installed packages may be counted multiple times. UNKNOWN represents undetermined severity, not a harmless issue.

## Enforcement

The policy engine validates the version, exact expected top-level keys, supported blocking rules without duplicate entries, and non-negative integer thresholds. Dockerfile and Trivy must succeed and provide valid findings. The Python scanner must also succeed in the default `python` source mode. In `auto` mode, an empty Python scan scope may report `not_applicable` after the Git index is read successfully. Scanner errors still produce FAIL.

The CLI returns exit code `0` for PASS or `1` for FAIL. Scanner or report execution errors also prevent successful CI publication. The workflow requires both a successful gate and an eligible `main` branch event before Docker Hub login and push.

## Configuration and review

Use `--policy path/to/policy.yml` to evaluate an alternative policy. Only supported code and Dockerfile rule IDs can appear in `block_rules`. Review any change to thresholds, rules and CI conditions as a security-sensitive change. Prefer remediating the underlying findings instead of weakening policy to make CI green.

## Coverage limitations

The Python scanner checks direct name assignments of string literals using AST, not all secret locations or data flows. The Dockerfile scanner supports selected syntax and heuristics; it cannot prove the effective runtime UID of arbitrary named users or evaluate all shell behavior. Trivy detects known package vulnerabilities in supported image targets; it does not establish exploitability or complete runtime security. A passing gate does not certify the application as secure.

See [Architecture](architecture.md) for report and scan contracts, and [Testing](testing.md) for verification.
