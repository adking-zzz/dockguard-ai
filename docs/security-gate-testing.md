# Security gate acceptance tests

Record actual results, commit SHA, workflow run URL, date, scanner version and policy version. These are test plans, not claims of completed GitHub runs.

| Case | Input | Expected |
|---|---|---|
| SG-01 | Unit tests | All tests OK |
| SG-02 | Current app and Dockerfile, local image | PASS only if all policy limits are met |
| SG-03 | Add fake `password = "demo-password-123"` in app.py | CODE-001 and FAIL; no image publication |
| SG-04 | Temporary Dockerfile uses latest or USER root | DOCKER-002 or DOCKER-001 and FAIL |
| SG-05 | Synthetic Trivy JSON with 1 CRITICAL | Policy FAIL |
| SG-06 | Synthetic Trivy results with 5 and 6 HIGH | PASS and FAIL, respectively, with other checks clean |
| SG-07 | Nonexistent image / failed Docker or Trivy | FAIL (scanner error) |
| SG-08 | Malformed policy | FAIL |
| SG-09 | Valid feature branch run | PASS if policy met; publication skipped by design |
| SG-10 | Main run after reviewed merge | Push exact scanned image only if PASS |

Use only fake credentials and do not publish intentionally vulnerable images. Restore app.py after the negative test and rebuild if changed. If a real scan exceeds the policy threshold, record the findings and fix the image/dependencies; do not misreport a result or loosen the policy solely to pass. The database changes over time; record the date, image ID and actual report.

## Evidence template

| Case | Actual result | Status | Screenshot / run URL |
|---|---|---|---|
| SG-01 | TBD | TBD | TBD |
| SG-02 | TBD | TBD | TBD |
| SG-03 | TBD | TBD | TBD |
| SG-04 | TBD | TBD | TBD |
| SG-05 | TBD | TBD | TBD |
| SG-06 | TBD | TBD | TBD |
| SG-07 | TBD | TBD | TBD |
| SG-08 | TBD | TBD | TBD |
| SG-09 | TBD | TBD | TBD |
| SG-10 | TBD | TBD | TBD |
