# Go Secure

MCP-native security scanning for AI-assisted code review. Exposes Semgrep, Trivy, OpenSSF Scorecard, and Go dependency checks as [MCP](https://modelcontextprotocol.io/) tools so an LLM agent can scan a repository, triage findings, and drive remediation.

A CLI and Docker image provide the same scan engine for local use and CI without an agent.

Repository: [github.com/w41ch0ng/go-secure](https://github.com/w41ch0ng/go-secure)

## How it works

| Surface | Role |
|---------|------|
| **`go-secure-mcp` (primary)** | MCP server for Cursor and other agent hosts — structured scan results for the host LLM to interpret |
| **`go-secure` CLI** | Standalone scan, status, and SBOM commands |
| **Docker / CI** | Reproducible scans with Semgrep and Trivy bundled in the image |

**With an LLM agent:** the host model orchestrates tools and does the explaining and fixing. Go Secure runs scanners and returns normalised findings. The agent should typically `scan_repository` → `list_findings` → read source and remediate.

**Without an agent:** `go-secure scan` or `docker run … scan` prints a markdown summary. Optional MCP tools (`explain_finding`, `suggest_remediation`, etc.) use built-in heuristics as a fallback when no capable host LLM is available — they are not required in Cursor-style workflows.

## Requirements

- Go 1.22+
- [Semgrep](https://semgrep.dev/) and [Trivy](https://trivy.dev/) on PATH (for MCP/CLI on the host). [OpenSSF Scorecard](https://scorecard.dev/) is optional.
- An MCP-compatible host (e.g. Claude Desktop) for agent-driven review
- [Docker](https://www.docker.com/) optional — for containerised scans and CI

## Install scanners

Semgrep and Trivy must be available where scans run. The Docker image includes both; for MCP/CLI on your machine, install them locally. OpenSSF Scorecard is optional and is not in the image.

### Semgrep — pipx (recommended)

[Semgrep's CLI docs](https://docs.semgrep.dev/getting-started/cli) recommend **pipx** on macOS, Linux, and Windows.

```bash
# one-time: install pipx — https://pipx.pypa.io/stable/installation/
python3 -m pip install --user pipx
pipx ensurepath
# restart your shell, then:

pipx install semgrep
semgrep --version
```

macOS users can use Homebrew instead: `brew install semgrep`.

### Trivy — official package manager or binary

Use an [official install method](https://trivy.dev/docs/latest/getting-started/installation/).

### OpenSSF Scorecard — optional

[Scorecard](https://scorecard.dev/) checks repository hygiene (branch protection, code review, pinned dependencies, signed releases). Go Secure skips it when `scorecard` is not on PATH. Upstream packages target macOS and Linux.

```bash
brew install scorecard
# or
go install github.com/ossf/scorecard/v5/cmd/scorecard@latest

scorecard version
```

The scanner runs `scorecard --local` on the git checkout at the scan path. Export `GITHUB_AUTH_TOKEN` (or `GITHUB_TOKEN`) so GitHub API checks are not rate-limited. Checks that cannot run show up as informational findings.

### Verify

```bash
semgrep --version
trivy --version
scorecard version   # optional
```

Go Secure also discovers pipx-installed tools in `~/.local/bin` when your MCP host has a shorter PATH than your shell.

## MCP setup (recommended)

**1. Build the MCP server**

```bash
go build -o go-secure-mcp ./cmd/go-secure-mcp
```

**2. Register it with your MCP host**

Copy [mcp.example.json](mcp.example.json) into your host's MCP configuration and replace the placeholders:

| Placeholder | Meaning |
|-------------|---------|
| `ABSOLUTE_PATH_TO/go-secure-mcp` | Path to the built binary |
| `ABSOLUTE_PATH_TO/your-project` | Default repository to scan (optional; omit `env` to set the path per tool call) |

```json
{
  "mcpServers": {
    "go-secure": {
      "command": "/path/to/go-secure-mcp",
      "args": [],
      "env": {
        "GO_SECURE_TARGET": "/path/to/your-project"
      }
    }
  }
}
```

Restart your MCP host after saving the configuration.

### MCP tools

**Core (scan and triage — use these with an agent):**

| Tool | Purpose |
|------|---------|
| `scan_repository` | Run all available scanners against a path |
| `list_findings` | List findings from the latest scan |
| `get_security_summary` | Factual posture summary from the latest scan |
| `list_scans` | List recent scans from the local history database |
| `check_scanner_status` | Report scanner availability on PATH |
| `generate_sbom` | CycloneDX SBOM via Trivy |

**Optional (heuristic fallback — host LLM usually does better):**

| Tool | Purpose |
|------|---------|
| `explain_finding` | Rule-aware explanation of a finding by ID |
| `prioritise_findings` | Rank findings by severity |
| `suggest_remediation` | Suggest a fix for a finding by ID |
| `analyse_posture` | Short risk headline from the last scan |

**Typical agent flow:** `scan_repository` → `list_findings` → agent reads code and fixes issues.

Heuristic explain/remediate tools are optional shortcuts; a capable agent can skip them and reason directly over `list_findings` output.

## Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `GO_SECURE_TARGET` | `.` | Default repository path |
| `GO_SECURE_SCAN_TIMEOUT` | `10m` | Per-scan timeout |
| `GO_SECURE_INCLUDE_SECRETS` | `true` | Include Trivy secret scanner |
| `GO_SECURE_DB` | user config directory, `go-secure/history.db` | SQLite file for scan history |

`scan_repository` and `go-secure scan` write each finished scan to that file. `list_findings` and the other follow-up tools read the newest scan from it when the process has no scan in memory. The file can contain secret-scanner excerpts, so it stays outside the repository.

## CLI (secondary)

For local scans without MCP:

```bash
go mod tidy
go test ./...
go build -o go-secure ./cmd/go-secure
go run ./cmd/go-secure scan .
go run ./cmd/go-secure status
go run ./cmd/go-secure history
go run ./cmd/go-secure sbom . -o sbom.json
```

Confirm scanners are available with `go-secure status`.

## Docker and CI (secondary)

The Docker image bundles go-secure with Semgrep and Trivy for reproducible pipeline scans. It runs the CLI scan path only — no MCP server or LLM. The image sets `GO_SECURE_DB=/tmp/go-secure/history.db`, so a container scan does not write the history file into the mounted repository.

```bash
docker build -t go-secure .
docker run --rm -v "${PWD}:/workspace" go-secure scan /workspace
docker run --rm go-secure status
```

GitHub Actions builds this image and scans the repository on every push and pull request to `main` (see [.github/workflows/ci.yml](.github/workflows/ci.yml)).

To run the same scan in another repository:

```yaml
- uses: actions/checkout@v4
- uses: ./.github/actions/scan
```

## How scanners are run

Go Secure invokes Semgrep, Trivy, and OpenSSF Scorecard as subprocesses and parses their JSON output. Semgrep and Trivy exit with code **1** when they report findings; Go Secure treats that as a completed scan with results. Scorecard exits **0** when checks finish, including low scores; a non-zero exit is a failed run. Scorecard is skipped when it is not on PATH.
