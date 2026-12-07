# AI Agent acceptance tests

The Security Gate is authoritative. The agent reads `reports/security-report.json`; it cannot execute shell commands, edit source, change policy or authorize publication. A missing key is skipped; API failures are reported without changing PASS/FAIL. The default Gemini model is configurable. API access and costs depend on the account, quota and provider terms.

## Local verification

1. Run `python -m unittest discover -s tests -v` (39 existing + 12 AI tests = 51).
2. Build/scan the demo image: `docker build -t dockguard-demo:local .` then `python main.py --image dockguard-demo:local`. Save the exit code before running another command. A FAIL still generates the JSON report.
3. Run `python -m agent.ai_agent` without `GEMINI_API_KEY`. Expect AI status skipped, unchanged security decision, and `reports/ai-report.md`.
4. Set `GEMINI_API_KEY` securely in the current shell and run again. Expect AI status success and actual tool trace if API access works. Verify each recommendation against its cited evidence and verify that JSON is unchanged.
5. Remove the key. To exercise the API error path, use a deliberately invalid temporary credential (not a real secret) or use the mocked unit test. The gate report must remain unchanged.
6. On a trusted branch, introduce a fake hardcoded secret, rebuild, run gate and agent, and verify FAIL plus CODE-001 evidence. Restore the file before commit. Never publish a deliberately vulnerable image.

## CI verification

Push `feature/ai-agent`; the workflow runs the security gate on pushes and PRs, with AI deliberately skipped. After reviewing your branch, run Docker CI manually on that branch to enable AI analysis with the repository secret. Inspect the job summary and `dockguard-ai-report` artifact. AI must run even if the security gate fails; login/push are still skipped on the feature branch. On main, publication remains conditional on the gate and cannot be made successful by AI.

## Record actual evidence

| Case | Expected | Actual / run URL |
|---|---|---|
| AI-01 | Unit tests pass | TBD |
| AI-02 | Missing key => skipped; gate unchanged | TBD |
| AI-03 | Real function calls and grounded recommendations | TBD |
| AI-04 | API error => advisory error; gate unchanged | TBD |
| AI-05 | FAIL report explained with evidence | TBD |
| AI-06 | CI summary and artifact on trusted manual run/main | TBD |
| AI-07 | Successful gate cannot be overwritten by AI | TBD |

Bounded agent: five API rounds, eight calls, at most twelve findings per page and six recommendations. It reviews samples rather than every CVE. Validate the reasoning and proposed changes manually; evidence IDs do not prove the semantic correctness of recommendations. The agent sends selected package metadata to the API (which may reveal private dependency names), not raw source or raw secret values. Do not use it on confidential data without authorization and appropriate provider terms. Live API operation is not proven by mocked unit tests.

References: https://ai.google.dev/api/generate-content ; https://ai.google.dev/gemini-api/docs/function-calling ; https://ai.google.dev/gemini-api/docs/api-key ; https://docs.github.com/en/actions
