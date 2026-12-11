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
| `get_scan_summary` | None | Gate decision, reasons, scanner statuses, counts |
| `list_findings` | `scanner`, `severity`, `offset`, `limit` | Matching evidence IDs and selected metadata, with pagination |

`list_findings` defaults to eight results and accepts one to twelve results per call. It puts findings associated with a blocking rule or an exceeded image threshold first. Within each group it prioritizes code/Dockerfile findings and severity, then favors package findings with a reported fixed version at the same severity. The agent only executes allowlisted tool names and supported arguments.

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

The prompt requests JSON containing exactly `summary`, `recommendations` and `limitations`. Each recommendation must have `finding_ids`, `explanation` and `action`. Referenced IDs must have been returned by an actual tool call. When the report contains blocking evidence, the response must cite at least one such finding. The advisory shows how many distinct findings the tools returned, including coverage of findings contributing to a policy block when present. A developer must review the substance of the advice.

Only selected metadata is sent to Gemini: rule IDs, severity, line numbers, vulnerability identifiers, package names and versions, counts and restricted reasons. The agent does not deliberately send raw source, raw secret values or source paths. Local paths are retained for rendering evidence in the local report. Package metadata may itself be confidential, so review data handling requirements before enabling the service.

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
