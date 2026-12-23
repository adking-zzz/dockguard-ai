# DockGuard AI

Automated security gate for Docker projects in GitHub Actions. DockGuard checks Dockerfiles, Linux container images, and Git-tracked Python source against a configurable policy before image publication. An optional Gemini agent explains findings and proposes remediation without changing the gate decision.

## Project 1 demo

[![Live Demo](docs/assets/live-demo.svg)](https://adking-zzz.github.io/dockguard-ai/)

Try the [interactive demo in Vietnamese](https://adking-zzz.github.io/dockguard-ai/) without installing Docker or configuring Gemini. Set the HIGH limit to zero to see the gate switch from PASS to FAIL.

[![DockGuard shows a passing gate with one HIGH finding and CVSS scores from NVD and Red Hat](docs/assets/dockguard-preview.png)](https://adking-zzz.github.io/dockguard-ai/)

[Demo walkthrough](docs/README.md) · [Offline HTML](docs/DockGuard-Demo.html) · [Testing and validation](docs/testing.md)

### Integration runs

- Open the [integration run](https://github.com/adking-zzz/dockguard-ai/actions/runs/48732847786) and download `dockguard-action-integration` from **Artifacts** while it is available.
- In `clean/`, `security-report.json` records `PASS` for the selected Python service. In `blocked/`, it records `FAIL` and the blocking rule `CODE-001`. The blocked SARIF report locates the synthetic credential at `services/api/config/settings.py:3`.
- In `node/`, the report shows `code_scanner: not_applicable` and successful Dockerfile and Trivy checks under the fixture policy.
- For the Gemini advisory, see the [separate historical run #15](https://github.com/adking-zzz/dockguard-ai/actions/runs/47973132825). The integration run exercises the gate without calling Gemini.

## Features

- AST-based checks for selected hardcoded Python credentials.
- Dockerfile checks for user configuration, base-image tags, file permissions, and embedded credentials.
- Container vulnerability scanning with Trivy.
- Deterministic, fail-closed policy evaluation and machine-readable reports.
- Conditional publication of the exact scanned image on the `main` branch.
- Bounded, read-only AI analysis with evidence references and separate advisory reports.

## Architecture

```mermaid
flowchart TD
    A[GitHub Actions] --> B[Unit tests]
    B --> C[Build image]
    C --> D[DockGuard CLI]
    D --> E[Python scanner]
    D --> F[Dockerfile scanner]
    D --> G[Trivy scanner]
    E --> H[Policy engine]
    F --> H
    G --> H
    P[policy.yml] --> H
    H --> R[Security report JSON]
    R --> I{Gate decision}
    I -->|PASS on main| J[Publish scanned image]
    I -->|FAIL| K[Block publication]
    R --> L[Optional AI review]
    L --> M[AI report Markdown]
```

The diagram shows logical dependencies. In the current CI workflow, publication (when authorized) runs before AI review. The AI review is not a release condition.

## Quick start

### Run the published demo with Docker

Start Docker in Linux container mode and run the published image. Docker pulls the public image automatically if it is missing locally.

```sh
docker run --rm --platform linux/amd64 -p 127.0.0.1:8080:5000 adkingnom/dockguard-demo:ed40ab502fa7eebbe85a717a20bc0a5a4122d4e5
```

Open [the demo](http://127.0.0.1:8080/) or [the health endpoint](http://127.0.0.1:8080/health). Press `Ctrl+C` to stop the container.

Install Git and Python 3.12. To build the demo image and run the full gate, start Docker Engine or Docker Desktop in Linux container mode. The install, image build, and Trivy database download need network access.

### 1. Clone and install

```sh
git clone https://github.com/adking-zzz/dockguard-ai.git
cd dockguard-ai
```

On macOS or Linux, run these commands:

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env
```

On Windows PowerShell, run these commands:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

The commands below use `python` from the active virtual environment. On PowerShell you can use `.\.venv\Scripts\python.exe` in its place without changing execution policy.

`requirements.txt` lists the demo application's dependencies. `requirements-dockguard.txt` lists the scanner dependencies used by the Action. `requirements-dev.txt` installs both sets and adds dotenv support for local commands.

### 2. Run the tests and Flask demo

```sh
python -m pip check
python -m unittest discover -s tests -v
python -m flask --app app --env-file .env run
```

Open `http://127.0.0.1:5000/` and `http://127.0.0.1:5000/health`. The health endpoint should return `{"status":"healthy"}`. If the port is busy, set `FLASK_RUN_PORT=8080` in `.env` and open `http://127.0.0.1:8080/health`. The demo serves both routes itself and needs no frontend, database, or CORS configuration. Stop the demo with `Ctrl+C` before using that same host port for Docker.

### 3. Build and scan the Docker image

Run from the repository root with the Docker daemon running:

```sh
docker info
docker build --pull -t dockguard-demo:local .
python main.py --image dockguard-demo:local --sarif-report reports/source-findings.sarif
```

The gate writes `reports/security-report.json` and returns `0` for PASS or `1` for FAIL. Scan errors fail the gate, and a newly reported package vulnerability can change the decision. Check the JSON report for the reason. Stage new Python files with `git add` before scanning. The Git index determines which files to scan, and scanners read their current contents from disk.

Start the built image and check the same endpoints:

```sh
docker run --rm -p 127.0.0.1:5000:5000 dockguard-demo:local
```

The container listens on port `5000`. To use a different host port, replace the mapping with `127.0.0.1:8080:5000`. Flask's built-in server is intended for the demo.

### CLI options

| Option | Default | Purpose |
|---|---|---|
| `--image` | Required | Local image ID or tag |
| `--root` | `.` | Git repository root |
| `--source-dir` | `.` | Directory to scan for Python source, relative to `--root` |
| `--source-mode` | `python` | `python` requires tracked Python files. `auto` also supports selected directories with no tracked Python files. |
| `--dockerfile` | `Dockerfile` | Dockerfile path |
| `--policy` | `policy.yml` | Policy path |
| `--report` | `reports/security-report.json` | Output JSON path |
| `--sarif-report` | Disabled | Optional SARIF output path for Python and Dockerfile findings |

Relative Dockerfile, policy and report paths are resolved from the current working directory, not from `--root`.

### Security policy

The default policy blocks all seven configured Python and Dockerfile rules, any CRITICAL or UNKNOWN image finding, and more than five HIGH image findings. A required scanner error or invalid policy also blocks release. MEDIUM and LOW findings are recorded but have no blocking threshold in version 1.

Custom rules calculate a baseline likelihood × impact risk score; image findings retain Trivy severity and include available CVSS v3 evidence in the JSON report. See [Security policy](docs/security-policy.md) for the rule catalog and configuration.

### Optional AI review

Set `GEMINI_API_KEY` in your local `.env` for Gemini analysis. `GEMINI_MODEL` is optional and defaults to `gemini-3.5-flash-lite`. Keep the key empty to generate a local advisory with `skipped` status and rule-based guidance when findings are available. Git ignores `.env`, and Docker excludes it from the build context.

```sh
python -m dotenv -f .env run -- python -m agent.ai_agent --report reports/security-report.json --output reports/ai-report.md
```

Each recommendation explains the likely cause, proposes an action and describes how to verify it. The advisory includes available risk scores and CVSS evidence. Its coverage table flags blocking groups that the model did not cite.

For a local `DOCKER-001` finding you can also preview a non-root UID. Replace the example UID with one suitable for your application. This command works without a Gemini key.

```sh
python -m agent.ai_agent --report reports/security-report.json --dockerfile Dockerfile --preview-uid 10001
```

The CLI shows an insertion and compares Dockerfile findings in memory. It leaves the file and gate decision unchanged. Rebuild and test the image separately after reviewing the proposed change.

The agent runs against both PASS and FAIL reports. A missing key produces a skipped report; API or response-validation failures produce an error report. Neither changes the security decision. See [AI agent](docs/ai-agent.md) for configuration and limitations.

### Python logic review and patch previews

From the repository root, try an offline example with a handwritten response. The [example](examples/shipping.py) promises free shipping at 500 but currently charges a fee at exactly 500.

```sh
python -m agent.code_review examples/shipping.py --function shipping_fee --response examples/shipping-review.json
```

Open the printed `reports/code-review-*/review.md` and inspect `fix-1.patch`. The offline command checks the supplied finding and creates the patch. To ask Gemini to find issues independently, set `GEMINI_API_KEY` and run the following command only with code you can share.

```sh
python -m agent.code_review examples/shipping.py --function shipping_fee --send-source
```

**`--send-source` sends the selected Python source to Gemini**, including comments and literals. Omit `--function` to review the whole file. The command checks syntax and patch applicability locally. Review the diff and test its behaviour before using it. The existing gate, GitHub Action and report-only AI review do not invoke this command. See [limits and verification](docs/ai-agent.md#python-logic-review).

## GitHub Actions

### Use DockGuard in another repository

Check out the caller's Git repository and build its image in the same job on a Linux runner with Docker. Call the composite action with the local image tag or ID. Copy [the workflow example](examples/dockguard.yml) into `.github/workflows/dockguard.yml` in your repository. The example uses the `v1.1.0` release. For a fixed reference, use the full commit SHA that the release tag points to. For a private repository, the caller must have access to the action under GitHub Actions sharing settings.

```yaml
name: DockGuard security check
on: [push, pull_request]

permissions:
  contents: read

jobs:
  security:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4.4.0
        with:
          persist-credentials: false
      - run: docker build -t my-app:local .
      - name: DockGuard security gate
        id: dockguard
        uses: adking-zzz/dockguard-ai@v1.1.0
        with:
          image: my-app:local
          source-mode: auto
      - name: Upload security report
        if: ${{ !cancelled() && steps.dockguard.outputs.security-report != '' }}
        uses: actions/upload-artifact@v7.0.2
        with:
          name: dockguard-security-report
          path: |
            ${{ steps.dockguard.outputs.security-report }}
            ${{ steps.dockguard.outputs.sarif-report }}
```

| Input | Default | Purpose |
|---|---|---|
| `image` | Required | Local image tag or ID |
| `source-root` | `.` | Git repository checkout directory relative to the workflow workspace |
| `source-dir` | `.` | Directory within the Git repository to scan for tracked Python files |
| `source-mode` | `python` | Use `auto` for Docker projects that may have no tracked Python files |
| `dockerfile` | `Dockerfile` | Dockerfile path relative to `source-root` |
| `policy` | DockGuard's bundled `policy.yml` | Optional custom policy path relative to `source-root` |
| `report-dir` | `reports` | Output directory in the caller workspace |
| `enable-ai` | `'false'` | Set to `'true'` to request optional Gemini review |
| `gemini-api-key` | Empty | Set to `${{ secrets.GEMINI_API_KEY }}` on trusted runs |
| `gemini-model` | Agent default | Optional model override |

The action scans the caller's source and resolves the image tag to a local `image-id` before scanning. The `security-report`, `sarif-report` and `ai-report` outputs point to the generated files when available. The gate step fails on a policy violation or a scan error. Keep the publication step conditional on gate success and use `image-id` to publish the scanned image.

When `actions/checkout` uses `path: app-src`, build from `app-src` and pass `source-root: app-src` to DockGuard. Python scanning covers the Git repository by default. The `report-dir` is relative to the workflow workspace.

For a monorepo, use one gate step per image. For example, after building `orders:ci`, scan the Python files in `services/orders` and its Dockerfile with the following step. Findings keep paths relative to the repository root so reviewers can find them in GitHub.

```yaml
- uses: adking-zzz/dockguard-ai@v1.1.0
  with:
    image: orders:ci
    source-dir: services/orders
    dockerfile: services/orders/Dockerfile
    report-dir: reports/orders
```

Select a directory that includes any shared Python code you want checked. For a Node.js, Go, or Java service, set `source-mode: auto`. If the selected directory has no Git-tracked Python files, the JSON report records `code_scanner: not_applicable`, and the gate still requires successful Dockerfile and Trivy scans. In both modes, an invalid source directory, Git error, or Python parse error fails the gate.

Enable Gemini only in workflows that run trusted code. The action skips AI review for `pull_request` and `pull_request_target` events. On eligible runs it can write `ai-report.md` for either a PASS or a FAIL result. Gemini errors leave the gate result unchanged.

### Send source findings to GitHub Code Scanning

The `source-findings.sarif` report points to findings in Python and Dockerfile files within the analyzed checkout. Container package findings, gate reasons and scanner statuses are in `security-report.json`.

If the repository supports code scanning, grant the job `security-events: write` alongside `contents: read` before adding this step. Private repositories also need `actions: read`. For a checkout in a subdirectory, set `checkout_path` to the same checkout path used by `source-root`. See [GitHub's SARIF upload guide](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file).

```yaml
- name: Upload DockGuard findings to code scanning
  if: ${{ !cancelled() && steps.dockguard.outputs.sarif-report != '' }}
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: ${{ steps.dockguard.outputs.sarif-report }}
    category: dockguard-source
```

### DockGuard's demo workflow

The workflow in `.github/workflows/docker-ci.yml` runs unit tests, builds the demo image, verifies `/` and `/health` inside the running container, then runs the local Action and uploads JSON and SARIF. Publication requires a successful gate on `main` outside pull-request events and both Docker Hub secrets. When both registry secrets are unset, CI skips publication and can still pass.

Configure optional integrations under **Settings > Secrets and variables > Actions**. The workflow reads these settings from GitHub.

| Name | Type | Purpose |
|---|---|---|
| `DOCKERHUB_USERNAME` | Secret | Docker Hub account for optional publication |
| `DOCKERHUB_TOKEN` | Secret | Docker Hub token for optional publication |
| `GEMINI_API_KEY` | Secret | Optional AI review |
| `GEMINI_MODEL` | Variable | Optional model override |

AI review runs on `main` and on manual runs of the trusted `feature/ai-agent` branch. It is skipped on pull requests and ordinary feature pushes. Review code before running any secret-bearing workflow. Reports are available as workflow artifacts for 14 days.

## Validation

The following recorded runs used policy version 1 on December 8, 2026. They compare observed vulnerability findings, not unique CVE IDs. The container base and package update steps changed between the runs.

| Run | Container | Findings | Gate | AI review | Registry push |
|---|---|---:|---|---|---|
| [#15](https://github.com/adking-zzz/dockguard-ai/actions/runs/47973132825) | Debian Slim | 243 | FAIL | Success | Skipped |
| [#17](https://github.com/adking-zzz/dockguard-ai/actions/runs/47979684512) | Alpine | 3 | PASS | Success | Skipped |
| [#19](https://github.com/adking-zzz/dockguard-ai/actions/runs/47984683441) | Alpine | 3 | PASS | Validation error | Success |

All three runs passed 61 automated tests. The observed finding count fell by 98.77% without changing the policy. This is a case-specific observation, not a general security ranking of distributions.

## Documentation

- [Architecture](docs/architecture.md): components, execution flow and report contract.
- [Security policy](docs/security-policy.md): supported rules and enforcement.
- [AI agent](docs/ai-agent.md): configuration, tools and failure handling.
- [Testing](docs/testing.md): automated tests and integration evidence.
- [Project 1 report (DOCX, earlier milestone)](docs/bao-cao-project-1-dockguard-ai.docx)

## Scope and limitations

DockGuard currently supports Git-tracked Python files, a limited set of Dockerfile constructs, and Linux container images. The custom scanners are heuristic checks, not comprehensive security analyzers. AI advice must be reviewed by a developer. The base image and application dependencies are not fully locked by digest and version; scan results may also change as vulnerability databases are updated. PASS is not a security certification.

Protect the main branch and review changes to the workflow and policy before merging. A repository writer who can change those files may alter enforcement.
