# CI and GitHub Code Scanning

Use the `vcqa` CLI in CI to block pull requests on critical/high findings and publish results to
GitHub Code Scanning through SARIF.

## Use the GitHub Action

The repository root is a composite action:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: stratonflorentin-dot/vibe-coding-qa@v0.8.0
    with:
      fail-on: high
      output: vcqa-reports
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: vcqa-reports/vcqa-report.sarif
```

`fail-on` accepts `high`, `critical`, `medium`, `low`, `info` (finding threshold) or `gate` (the
authoritative release gate). Use a pre-commit hook from the same repository:

```yaml
repos:
  - repo: https://github.com/stratonflorentin-dot/vibe-coding-qa
    rev: v0.8.0
    hooks:
      - id: vcqa
```

## Install and run

Install the wheel (or `pip install .` from a checkout), then run a static gate. Test execution is
opt-in and requires Docker plus a pre-pulled image, so a static gate reports `NOT VERIFIED` when
tests are not executed.

```bash
vcqa gate --repo . --no-execution --output vcqa-reports
```

Use `--fail-on high` (or another severity) when you want CI to fail only on findings without
executing tests; otherwise the gate returns exit code 3 (`NOT VERIFIED`) when tests are skipped.

The command writes `vcqa-reports/vcqa-report.{md,json,html,sarif}` and exits with:

| Exit code | Decision |
|---|---|
| 0 | PASS |
| 1 | FAIL |
| 2 | BLOCKED |
| 3 | NOT VERIFIED |

## GitHub Actions example

```yaml
name: Vibe Coding QA

on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  vcqa:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install Vibe Coding QA
        run: python -m pip install .
      - name: Run release gate
        id: gate
        continue-on-error: true
        run: vcqa gate --repo . --no-execution --output vcqa-reports
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vcqa-reports/vcqa-report.sarif
          category: vcqa
      - name: Enforce gate decision
        if: steps.gate.outcome == 'failure'
        run: exit 1
```

Notes:

- Findings appear in the repository's **Security → Code scanning** alerts. Duplicate findings are
  deduplicated by the SARIF `partialFingerprints` value.
- `--no-execution` never counts skipped tests as a pass; to let the gate pass, run with
  `--explicit-permission` in an environment with a Docker daemon and a locally available image.
- AI review is advisory and never changes the SARIF severity or the release gate.
- Static findings are review prompts, not proof of exploitability.
