# DockGuard AI

Student project: automated security review of Python source, Dockerfiles and Docker images before publication to Docker Hub using GitHub Actions.

## Components

- `scanners/code_scanner.py`: AST-based detection of selected hardcoded Python secrets.
- `scanners/docker_scanner.py`: selected Dockerfile security rules.
- `scanners/trivy_scanner.py`: exports a local image, scans it with a pinned official Trivy container, and normalizes vulnerability findings.
- `policy_engine.py`, `policy.yml`: deterministic security gate. Required scanner errors or invalid policy block release.
- `main.py`: CLI that scans Git-tracked Python files, Dockerfile and image and writes a JSON report.
- `.github/workflows/docker-ci.yml`: tests, build, security gate, report artifact, conditional publication on main only, optional AI analysis.
- `agent/`: bounded tool calling, evidence-validated AI advice and Markdown reports.

Read-only Gemini AI analysis is available through `agent/ai_agent.py`. The reusable Custom GitHub Action is planned, not implemented here. PASS means the configured checks passed, not that the application is completely secure.

## Local setup and scan

Requirements: Python 3.12 or newer (3.13 is fine), Git, Docker Desktop in Linux container mode / Docker Engine, Internet access for image pulls and Trivy database updates. From the Git repository root:

```sh
python -m pip install -r requirements-dockguard.txt
python -m unittest discover -s tests -v
docker build -t dockguard-demo:local .
python main.py --image dockguard-demo:local
```

Stage new Python files with `git add` before scanning them; the source scope is the Git index (the actual file contents are read from the working tree). The report is written to `reports/security-report.json`. Exit 0 = PASS; exit 1 = FAIL; unexpected execution/report errors also fail with nonzero exit. Trivy runs in Docker without mounting the Docker socket; the image archive is temporary and a named volume caches the vulnerability database. The first scan can be slow. No standalone Trivy installation is needed. Raw Trivy metadata/history and raw secret values from the code/Dockerfile scanners are not included in the report. Review reports before sharing them.

## Policy and limitations

`policy.yml` blocks all seven initial code/Dockerfile rules, any CRITICAL or UNKNOWN image finding, and more than five HIGH image findings. Counts are vulnerability findings, not distinct CVE IDs. Do not relax a policy simply to force a green result. Rules and thresholds are a project-specific demo policy. Code and Dockerfile scanners are limited heuristics, not complete analyzers. Dockerfile checks require an explicit non-root USER in the final stage; complex syntax may be rejected. The project supports tracked Python source and Linux-container images; other languages and unsupported scan targets are not certified. A missing or empty Trivy target list fails closed.

On GitHub, feature branches and pull requests are checked without Docker Hub publication; only a successful main run publishes the exact scanned image ID. Configure `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` as repository secrets, restrict write access and protect main against unreviewed changes. A user allowed to change the workflow or policy can alter the gate, so this is not an independent production security boundary.

## Demo Flask app

```sh
docker run -d -p 127.0.0.1:5000:5000 --name dockguard-demo dockguard-demo:local
```

Open http://localhost:5000/ or http://localhost:5000/health. The app uses the Flask development server for demonstrations only. Publishing the image does not deploy it to production.

```sh
docker stop dockguard-demo
docker rm dockguard-demo
```

See `docs/security-gate-testing.md` for the acceptance-test plan.

## AI Agent

The AI Agent is optional and advisory. It does not alter `main.py`, `policy.yml`, the gate exit status, or the scanned image. It uses Gemini function calling to read a bounded summary and selected findings from the existing JSON report; no shell execution or source editing tools are exposed. The API receives selected vulnerability metadata (package, ID, version), rule IDs, severities and line numbers, not raw source or paths. Review the provider data terms before sending private package metadata.

Run the security gate first (a FAIL still produces a report), then run:

```sh
python -m agent.ai_agent --report reports/security-report.json
```

Supply `GEMINI_API_KEY` via an environment variable, never in source. `GEMINI_MODEL` optionally overrides the default `gemini-3.1-flash-lite`. A missing key produces an honest skipped report. API failure produces an error report and does not change the gate. Output: `reports/ai-report.md`. No additional Python package is required.

In GitHub Actions configure the `GEMINI_API_KEY` repository secret and optionally the `GEMINI_MODEL` repository variable. AI runs after the gate/publication steps on main, even when the gate fails, and on manual runs of the trusted `feature/ai-agent` branch; it does not run on pull requests. Only run secret-bearing workflows from code you trust. AI report upload is non-blocking. Results are written to the job summary and artifact `dockguard-ai-report`.

See `docs/ai-agent-testing.md` for test instructions and known limitations.
