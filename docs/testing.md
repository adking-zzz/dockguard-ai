# Testing and validation

## Automated tests

Install the DockGuard dependencies and run from the repository root:

```sh
python -m pip install -r requirements-dockguard.txt
python -m unittest discover -s tests -v
```

The suite contains 105 tests.

| Test module | Tests | Coverage |
|---|---:|---|
| `test_code_scanner.py` | 7 | Literal credentials, safe assignments, comments, parse errors, no secret value in report |
| `test_docker_scanner.py` | 11 | Rule detection, multi-stage and multi-line parsing, variable references |
| `test_risk.py` | 4 | Risk thresholds, rule profiles, CVSS v3 scores and vector formats |
| `test_trivy_scanner.py` | 8 | Normalization, vendor severity preservation, scan targets, malformed output, Docker/Trivy invocation |
| `test_policy_engine.py` | 10 | PASS, blocked rules, threshold boundaries, missing/error scanners, validation |
| `test_security_gate.py` | 10 | Gate orchestration, scan errors, SARIF, directory scope, optional Python and enforced image policy |
| `test_ai_agent.py` | 19 | Tool access, blocking-evidence validation, advisory fallback, and reports without a Python scan |
| `test_agent_reliability.py` | 10 | Retry budget, HTTP failures, candidate diagnostics, model-specific configuration |
| `test_remediation.py` | 12 | Risk and CVSS filtering, sampling, citation coverage, structured advice and local Dockerfile preview |
| `test_code_review.py` | 14 | Function selection, grounded logic findings, malformed replies, source changes, offline example, syntax and Git patch checks |
| Total | 105 | |

Docker, Trivy and Gemini interactions are mocked in relevant tests. Passing the suite alone does not prove that live external services are working.

## Offline demo

Download [DockGuard-Demo.html](DockGuard-Demo.html) and open the file in a browser. It embeds the Trivy and Gemini reports from [Docker CI](https://github.com/adking-zzz/dockguard-ai/actions/runs/51004141395). The original policy allows five HIGH findings. Set the limit to zero to see the one HIGH finding block release, then reset it to restore PASS. The Python patch tab uses a separate offline example with a handwritten response.

## Composite Action integration

The [integration workflow](../.github/workflows/action-integration.yml) builds images for two independent Git repositories. The Python monorepo fixture verifies that `source-dir` selects one service, returns FAIL for a synthetic credential inside that service, and keeps the repository-relative file and line in SARIF. The Node.js fixture verifies that `auto` allows a source scope without Python while still running Dockerfile and Trivy. Fixture policies isolate these regressions from changes in the Trivy database. The job runs locally built images through the gate without registry credentials.

The Node.js fixture also checks that changing the Dockerfile under review to `USER 0` triggers `DOCKER-001` while Trivy still succeeds against the original locally built image.

This workflow verifies the separate caller and Action paths on a GitHub runner. To validate private-repository distribution, run the README example from an authorized separate GitHub repository using a commit SHA that contains `action.yml`.

[Integration run #1](https://github.com/adking-zzz/dockguard-ai/actions/runs/48726506991) passed both cases and uploaded both JSON reports. [Docker CI #22](https://github.com/adking-zzz/dockguard-ai/actions/runs/48726506753) also passed on the same commit using the default policy.

[Integration run #3](https://github.com/adking-zzz/dockguard-ai/actions/runs/48730618736) passed both cases with the caller repository checked out in a nested directory. The FAIL case recorded `CODE-001` at `app.py:3` in SARIF and retained the exact scanned image ID in JSON.

## Local integration check

```sh
docker build --pull -t dockguard-demo:local .
python main.py --image dockguard-demo:local --report reports/security-report.json
python -m agent.ai_agent --report reports/security-report.json --output reports/ai-report.md
```

A gate FAIL can still produce a valid JSON report. Inspect its `decision` and the reasons before starting AI review. Supply the API key securely if AI analysis is required.

To check the application separately:

```sh
docker run --rm -p 127.0.0.1:5000:5000 dockguard-demo:local
```

Verify `/` and `/health` respond on port 5000. Docker CI checks both endpoints on a dynamically assigned loopback port before running the security gate.

## Recorded CI integration evidence

These runs were completed on December 8, 2026. The recorded CI jobs all ran 61 tests successfully. The two base-image variants used the same security policy.

| Run | Commit | Gate | AI status | Tool calls | Docker Hub push |
|---|---|---|---|---:|---|
| [#15](https://github.com/adking-zzz/dockguard-ai/actions/runs/47973132825) | `247e651` | FAIL | success | 3 | skipped |
| [#17](https://github.com/adking-zzz/dockguard-ai/actions/runs/47979684512) | `9e368fe` | PASS | success | 2 | skipped |
| [#19](https://github.com/adking-zzz/dockguard-ai/actions/runs/47984683441) | `9f23c15` | PASS | error | 2 | success |

Run #15 used Debian Slim and exceeded the HIGH and UNKNOWN limits. Its AI report was successfully produced despite the failed gate. Run #17 used Alpine and passed the same policy; publication was skipped because it ran on a feature branch. Run #19 ran on main after merge, published the scanned image, and correctly isolated an AI JSON/evidence validation error from the gate decision.

### Image comparison

| Severity | #15 Debian Slim | #17 Alpine |
|---|---:|---:|
| CRITICAL | 0 | 0 |
| HIGH | 54 | 1 |
| MEDIUM | 87 | 1 |
| LOW | 90 | 1 |
| UNKNOWN | 12 | 0 |
| Total | 243 | 3 |

The number of reported findings decreased by 240 (98.77%). The Dockerfile change also introduced package and pip updates; this comparison does not isolate the effect of changing distributions alone. Results depend on the image contents, package ecosystem and vulnerability database at scan time. They do not establish that one Linux distribution is universally more secure.

### AI evidence review

In run #15, the agent requested a summary, eight HIGH findings out of 54, and eight UNKNOWN findings out of 12. Its report produced five recommendations with 16 cited finding IDs; the cited records matched the supplied security report. Coverage was partial. The report omitted several findings with available fixed versions, demonstrating the need for human review and improved evidence selection.

## Regression checklist

The following scenarios should be checked when changing scanner rules, policy, CI orchestration or the agent. Unit tests cover controlled inputs; live scenarios require separate verification.

| Scenario | Expected behavior |
|---|---|
| Selected hardcoded credential / insecure Dockerfile | Corresponding rule finding and FAIL under default policy |
| 5 HIGH vs. 6 HIGH; other checks clean | PASS vs. FAIL |
| Any CRITICAL or UNKNOWN | FAIL |
| Invalid policy, missing scanner, scanner execution error | FAIL, no publication |
| Feature push or pull request | Gate runs; no Docker Hub publication |
| Trusted manual feature run | AI review may run for PASS or FAIL |
| Main gate PASS with both registry secrets | Authenticate and publish the exact scanned image |
| Main gate PASS with both registry secrets unset | Complete CI and skip publication |
| Main gate PASS with one registry secret unset | Fail the login step with a configuration message |
| Main gate FAIL | Skip publication |
| Missing AI key | Skipped AI report; gate unchanged |
| AI service failure or invalid output | Advisory error; gate unchanged |

Use fake credentials and isolated temporary test inputs for negative cases. Never publish a deliberately vulnerable test image. Record the commit, image ID, policy, scanner version, date, report and relevant workflow URL for new integration results. CI artifacts are retained for 14 days; preserve evidence needed for long-term evaluation separately.
