# AI agent

The optional Gemini agent explains existing security findings and suggests remediation. The Security Gate remains authoritative. The agent cannot approve a release, change the policy or edit the scanned image.

## Configuration

| Environment variable | Required | Purpose |
|---|---|---|
| `GEMINI_API_KEY` | For AI analysis | API authentication; use environment variables or GitHub Secrets |
| `GEMINI_MODEL` | No | Model override; default `gemini-3.5-flash-lite` |

Model access, quotas, costs and availability depend on the Gemini account. The client uses the Gemini `generateContent` REST endpoint through Python's standard library; no extra SDK is required.

Run the security gate first, then:

```sh
python -m agent.ai_agent --report reports/security-report.json --output reports/ai-report.md
```

The report and output paths must be different. The default input is `reports/security-report.json`; the default output is `reports/ai-report.md`.

## Python logic review

`python -m agent.code_review` is a separate, optional CLI for functional correctness. It needs no gate report. Run it from the repository root on a Git-tracked Python file. The working copy, including any uncommitted edits, is the input. Select one uniquely named function or method with `--function` to limit context. Whole files must fit within 128 KiB and the chosen text within 400 lines and 16 KiB. Use UTF-8 with LF or CRLF endings and a simple repository-relative path.

### Model and offline modes

Only `--send-source` calls Gemini. It sends numbered lines including docstrings, literals and comments. It does not send a filename, neighbouring functions outside the selected span or a security report. Inspect your file first. The local checks reject some possible secrets, including the existing Python credential rules, but cannot identify all sensitive data. Do not send private source without permission.

```sh
python -m agent.code_review examples/shipping.py --function shipping_fee --send-source
```

This uses the same Gemini environment variables as the advisory command. To load them from a local `.env` with the development dependencies installed, prefix the command with `python -m dotenv -f .env run --`.

To reproduce the example without a network call, supply the [handwritten response](../examples/shipping-review.json) instead. This exercises validation and diff generation. It does not measure the model's ability to detect the defect.

```sh
python -m agent.code_review examples/shipping.py --function shipping_fee --response examples/shipping-review.json
```

### Reviewing a proposed change

The model looks for contradictions between the implementation and its intended behaviour. Each hypothesis needs a concrete example, a predicted result, an expected result and exact source lines. An empty list means no issue was reported. Limited context can cause missed issues and false positives.

The CLI accepts up to five findings, checks line numbers and original text, then builds each proposed edit against the same original snapshot. It rejects mismatched evidence and checks for changes during the review. Each independent suggestion can replace up to 12 lines with up to 20 lines. A missing or invalid replacement leaves the finding available for manual review.

For a patch, DockGuard parses and compiles the proposed text without executing it, checks for import changes and possible sensitive literals, then runs `git apply --check`. A function-scoped patch must leave the surrounding syntax tree and function signature unchanged. These checks establish syntax and applicability only. They cannot establish safe behaviour or correctness.

Each successful run creates a fresh ignored directory under `reports/code-review-*/` with `review.md` and any `fix-N.patch` files. The diff can include nearby source lines. Keep these artifacts private. Review each patch, reproduce the stated example, test neighbouring cases and run the relevant suite before accepting a change. No changes are applied automatically. Exit code 0 means review completed, including when findings exist. Exit code 2 means the review could not complete.

## Reading the advisory

The Vietnamese recommendations separate the likely cause and impact, the proposed action, and a verification step. Treat causal explanations as hypotheses to review. The evidence lines display the actual scanner values even when the model is unavailable.

The coverage table groups Python and Dockerfile findings by rule and image findings by Trivy severity. It distinguishes the total, distinct IDs returned by tools and distinct IDs cited by the model. For example, six HIGH findings and one citation leave five findings to review. The report flags blocking groups with zero citations. A citation establishes that the agent saw a finding. It does not prove the recommendation is correct.

## Local Dockerfile preview

Run the CLI from the same working directory as the gate. Pass the same Dockerfile path and an explicit numeric UID suitable for the application.

```sh
python -m agent.ai_agent --report reports/security-report.json --dockerfile Dockerfile --preview-uid 10001
```

This optional CLI feature works offline and supports `DOCKER-001` only. It reads the explicitly selected file (up to 256 KiB, no symlink), compares rule IDs, severity, paths and lines against the report, then tries appending a final `USER` instruction in memory. This check compares findings and does not establish file identity. Re-scan if the file has changed.

The advisory shows an insertion with no surrounding source lines only when the target finding disappears and all other findings match. The model never receives the Dockerfile or the proposed UID. No files are patched, no commands from the model are run, and no image is built. Check filesystem permissions and application startup, rebuild the image and rerun the full gate after applying any change.

## Function calling

```mermaid
sequenceDiagram
    participant A as Agent loop
    participant G as Gemini
    participant T as ReportTools
    A->>G: Prompt and tool declarations
    G-->>A: get_scan_summary request
    A->>T: Read authoritative summary
    T-->>A: Decision, counts, statuses
    A->>G: Tool response
    loop Bounded evidence lookup
        G-->>A: list_findings request
        A->>T: Filter and paginate findings
        T-->>A: Evidence IDs and metadata
        A->>G: Tool response
    end
    G-->>A: Final JSON
    A->>A: Validate schema and evidence IDs
    A->>A: Render advisory Markdown
```

The initial model round requires `get_scan_summary`. If findings exist, the loop requires an evidence lookup before accepting a final answer. Later rounds allow optional follow-up calls; the last round disables tools.

| Tool | Arguments | Result |
|---|---|---|
| `get_scan_summary` | None | Gate decision, reasons, scanner statuses, counts and blocking status by group |
| `list_findings` | `scanner`, `severity`, `offset`, `limit` | Matching evidence IDs and selected metadata, with pagination |

`list_findings` defaults to twelve results and accepts one to twelve results per call. Blocking findings come first. Within each priority tier the first example of each group precedes duplicates. For packages at the same severity, a reported fixed version takes priority. The agent only executes allowlisted tool names and supported arguments.

## Boundaries and validation

| Limit | Value |
|---|---:|
| Model rounds | 5 |
| Tool calls | 8 |
| Findings per page | 12 |
| Recommendations | 6 |
| Input report size | 8,000,000 bytes |
| HTTP response size | 1,000,000 bytes |
| HTTP request timeout | 45 seconds |

The prompt requests JSON containing exactly `summary`, `recommendations` and `limitations`. Each recommendation must have `finding_ids`, `root_cause`, `action` and `verification`. Referenced IDs must have been returned by an actual tool call. When the report contains blocking evidence, the response must cite at least one such finding. The advisory shows how many distinct findings the tools returned, including coverage of findings contributing to a policy block when present. A developer must review the substance of the advice.

In the report-only workflow, Gemini receives selected metadata including rule IDs, severity, line numbers, vulnerability identifiers, package names and versions, counts and restricted reasons. Custom risk scores must match the local rule profile. The agent uses the local rationale and never forwards free-form rationale text from a report. For image findings it includes up to three valid source/score pairs with canonical CVSS v3 base vectors where available. Missing or inconsistent optional assessments are omitted. Trivy severity still drives the image policy. The agent does not deliberately send raw source, raw secret values or source paths. Local paths are retained for rendering evidence in the local report. Package metadata may itself be confidential, so review data handling requirements before enabling the service.

## Reliability and failure behavior

The REST client retries HTTP 502, 503 and 504 at most twice across the entire agent run. The delay increases exponentially with a small random jitter. Other HTTP errors and invalid JSON are not retried by this mechanism. The client rejects redirects and bounds response size.

| AI status | Meaning | CLI exit code |
|---|---|---:|
| `success` | Model response passed validation | 0 |
| `skipped` | API key not configured | 0 |
| `error` | API, tool, response-validation or output failure | 2 |

An invalid or missing input report can fail before a review is written. For a valid input with findings, an unavailable Gemini key or failed model response produces a section titled **Gợi ý theo quy tắc từ kết quả quét** in the Markdown report. It selects up to six representative findings directly from scanner output, puts policy blockers first, and groups repeated source rules or affected package versions. Each item cites its finding ID. A fixed version is shown only when reported for that particular finding. The original report, gate decision, AI status and CLI exit codes keep their existing meaning.

GitHub Actions runs AI review on main (whether gate passes or fails) and manual runs of `feature/ai-agent`, excluding pull requests. AI review and its artifact upload use `continue-on-error: true`; inspect the actual `AI status` in logs or the report, not only the job's green status. On main, authorized registry publication precedes AI review.

## Known limitations

Bounded tool access can leave findings uninspected in large reports. The model may return malformed JSON or unsupported evidence references. The validator now reports which validation check failed while keeping raw model output out of the diagnostic. The available log for [workflow #19](https://github.com/adking-zzz/dockguard-ai/actions/runs/47984683441) predates these messages, so its exact cause remains unknown. Workflows [#15](https://github.com/adking-zzz/dockguard-ai/actions/runs/47973132825) and [#17](https://github.com/adking-zzz/dockguard-ai/actions/runs/47979684512) recorded successful Gemini responses.

See [Testing](testing.md) for verification and [Architecture](architecture.md) for the overall trust boundary.
