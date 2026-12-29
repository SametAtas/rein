# rein

[![PyPI](https://img.shields.io/pypi/v/rein-engine?label=PyPI)](https://pypi.org/project/rein-engine/)
[![CI](https://github.com/SametAtas/rein/actions/workflows/ci.yml/badge.svg)](https://github.com/SametAtas/rein/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

rein checks AI-written code for leaked secrets, unsafe calls, imports that do
not resolve, junk files, and commit-hygiene problems. It returns PASS, WARN, or
BLOCK with fix guidance, so a CI job, git hook, editor, or agent loop can stop
before that code runs. The checks are deterministic and make no LLM calls: the
same input yields the same verdict. Website: <https://rein.software>

Try it:

```bash
pipx install rein-engine
rein review .
```

## Example

This is real `rein review` output for a short Python file that assigns an AWS
access key ID and calls `eval`. Color codes are omitted.

```text
$ rein review app.py
[CRITICAL] secret.aws-access-key            app.py:3
           Possible AWS access key ID committed in source.
           AKIA************MPLE
[HIGH    ] security.eval-exec               app.py:6
           Use of eval/exec runs arbitrary code; avoid it or strictly validate input.
           eval(...)

2 finding(s).

Verdict: BLOCK
```

The verdict is `BLOCK`, so `rein` exits non-zero and the CI step, hook, or agent
loop stops until the code is fixed. `rein review --explain` prints fix guidance
for each finding.

The built-in checks make no network requests. Detection lives in pure functions
under `rein.core`. Policy, verdict, and remediation sit around those checks.
Optional adapters can also run bandit, gitleaks, ruff, and semgrep when those
tools are installed. The same engine is available as a CLI, an MCP server, a
git pre-commit hook, a GitHub Action, and a VS Code extension.

## Install

```bash
# End users: install the published package (the command stays `rein`)
pipx install rein-engine
# or: pip install rein-engine

# Developers: install from a clone with the dev extras
pip install -e ".[dev]"
```

## Usage

```bash
# Scan files or directories for leaked credentials
rein scan .
rein scan src/config.py

# Scan only added lines from a diff (reads stdin)
git diff | rein scan --diff

# Run lint rules over Python code
rein lint .
rein lint src/ --ruff

# Flag unsafe-code patterns
rein security .

# Run all guardrails and get a PASS/WARN/BLOCK verdict
rein review .
# Run all guardrails plus external detectors (installed separately)
# Detectors can also be enabled declaratively via .rein.toml
rein review --bandit --gitleaks --semgrep .
# Show how to fix each finding
rein review --explain .
# Review only changed lines (reads working tree and stdin diff)
git diff | rein review --diff

# Machine-readable findings for CI or agents
rein scan --format json .
rein lint --format json src/

# Check a commit message and the staged files
rein commit-check -m "feat(auth): add token refresh"
rein commit-check                 # uses the last commit message and staged files
```

`rein review` exits non-zero on a BLOCK verdict. `rein scan`, `rein lint`,
`rein security`, and `rein commit-check` exit non-zero on any finding at HIGH
severity or above.

`commit-check` and the pre-commit hook report changes to rein's own config
files as HIGH. They also warn (MEDIUM or LOW) on junk paths such as
`.DS_Store` or `temp.py`.

### GitHub Action

The action reviews a path and writes SARIF. With upload left on, findings
appear in the GitHub Security tab:

```yaml
name: CI
on: [push, pull_request]

jobs:
  rein:
    runs-on: ubuntu-latest
    permissions:
      contents: read          # checkout the repository
      security-events: write  # upload SARIF to the Security tab
      actions: read           # upload-sarif reads run metadata (private repos)
    steps:
      - uses: actions/checkout@v4
      - name: Run rein review
        uses: SametAtas/rein@v0.4.0
        with:
          path: src/
          output: rein.sarif
```

Code scanning (the Security tab) needs GitHub Advanced Security on private
repositories. Where it is unavailable, set `upload: false` to produce the SARIF
file as a build artifact instead of uploading it.

## Integrations

rein can gate code from agents and editors. The check is the same engine as
the CLI.

### aider

aider lints every file it edits. Point its lint command at rein:

```bash
aider --lint-cmd "rein review"
```

After each edit aider runs `rein review <file>`. On a BLOCK it feeds rein's
findings back to the model to fix before continuing.

### Strands

[`rein-strands`](https://github.com/SametAtas/rein-strands)
([PyPI](https://pypi.org/project/rein-strands/)) is a Strands hook. It reviews
the code or command a tool is about to run and cancels the call before the tool
executes when the verdict is HIGH or above:

```bash
pip install rein-strands
```

```python
from rein_strands import ReinToolGuard

agent = Agent(
    model=model,
    tools=[shell, file_write, python_repl],
    hooks=[ReinToolGuard()],
)
```

### OpenHands

[`rein-openhands`](https://github.com/SametAtas/rein-openhands)
([PyPI](https://pypi.org/project/rein-openhands/)) is a deterministic
`SecurityAnalyzer` for OpenHands. It grades the code or command an action would
run, in place of the built-in `LLMSecurityAnalyzer`:

```bash
pip install rein-openhands
```

```python
from openhands.sdk import Conversation
from openhands.sdk.security import ConfirmRisky, SecurityRisk

from rein_openhands import ReinSecurityAnalyzer

conversation = Conversation(agent=agent, workspace=".")
conversation.set_security_analyzer(ReinSecurityAnalyzer())
conversation.set_confirmation_policy(ConfirmRisky(threshold=SecurityRisk.HIGH))
```

### Coven

[`coven-rein`](https://github.com/SametAtas/coven-rein) watches a Coven session
and runs `rein review --diff` on each change. On BLOCK it can feed the findings
back to the agent or kill the session.

### VS Code

The [rein VS Code extension](https://marketplace.visualstudio.com/items?itemName=sametatas.rein)
shows findings inline as you edit, and reviews the workspace, the staged git
diff, or a commit message on demand. Source:
[SametAtas/rein-vscode](https://github.com/SametAtas/rein-vscode). Also on
[Open VSX](https://open-vsx.org/extension/sametatas/rein). The extension needs
the `rein` command on PATH (`pipx install rein-engine`).

### MCP

Install the MCP extra, then start the stdio server:

```bash
pip install "rein-engine[mcp]"
rein-mcp
```

From a clone: `pip install -e ".[mcp]"`.

Client config (Claude Desktop or any MCP client):

```json
{
  "mcpServers": {
    "rein": {
      "command": "rein-mcp",
      "transport": "stdio"
    }
  }
}
```

The server exposes eight tools: `scan_secrets`, `check_commit`, `lint_code`,
`scan_diff`, `check_security`, `review_code`, `suggest_fixes`, and
`review_diff`. `review_code` and `review_diff` accept an optional `config`
object with the same shape as `.rein.toml`.

## Configuration

A `.rein.toml` file at the project root sets the `rein review` verdict policy,
disables rules, adds custom regex rules, and enables external detectors:

```toml
[policy]
fail_at = "high"          # severity at/above which a finding blocks
warn_at = "low"           # severity at/above which a finding warns

[policy.category_fail_at]
lint = "low"              # override fail threshold per category (secret/lint/security/commit/ruff)
secret = "critical"

[rules]
disabled = ["lint.todo-comment", "secret.jwt"]   # rule_ids to drop entirely

[[rules.custom]]
id = "no-print"
pattern = "\\bprint\\("
severity = "low"
message = "Avoid print() in production code"

[detectors]
# External detectors must be installed separately.
# semgrep is multi-language and heavier, so it stays opt-in.
bandit = true
gitleaks = true
ruff = true
semgrep = true
```

Override the path with `rein review --config path/to.toml .`.

## Layout

```text
src/rein/
  core/      pure checks: findings, secrets, security, lint, commits, review,
             remediation, import resolution, names, plus optional detector parsers
  report.py  shared output formatting and exit codes
  loop.py    agent steering loop (pure; agent injected)
  cli/       command-line adapter
  mcp/       MCP server adapter (stdio)
  hooks/     git pre-commit adapter
tests/       pytest, one file per module
examples/    runnable agent integrations
```

## Steering an agent

Agents can use rein to check and correct their own code before committing. The
reference implementation is `rein.loop.run_loop` (pure, bounded, agent injected).

1. An agent generates a patch.
2. The loop runs `review()` or `review_diff()`.
3. If the verdict is `BLOCK`, the loop fetches `suggest_fixes()` and feeds the
   findings and guidance back to the agent.
4. The agent revises the code. The loop repeats until the verdict passes or the
   iteration bound is hit.

See `examples/guarded_agent.py` for a runnable demonstration.

## Adopting on an existing repo

Record the current findings so CI only blocks on new issues:

```bash
rein baseline              # writes .rein-baseline.json
git add .rein-baseline.json
rein review --baseline .rein-baseline.json .
```

Findings already in the baseline are suppressed; only new ones trigger a BLOCK.

## Test

```bash
pytest -q
```

## License

Apache-2.0 (see `LICENSE`). Contributions require a Developer Certificate of
Origin sign-off; see `CONTRIBUTING.md`.
