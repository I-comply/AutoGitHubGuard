# AutoGitHubGuard — PR Secret and Ship-Ready Scan

© Daniel Ron Stevens. All rights reserved.

A **deterministic, report-only** GitHub Action that scans a repository
— typically a pull-request checkout — for hard-coded secrets and
committed `.env` files, reports what it finds in the job summary, and
can fail the check so a leaky PR does not merge unnoticed.

It is plain pattern-matching software: Python 3, standard library
only, **no LLM, no API key, no network calls**. The same input always
produces the same output, and the output is a report you can audit.

## What it does

On each run it walks the scanned tree (skipping `.git`,
`node_modules`, virtualenvs, build output, and binary or oversized
files) and applies a fixed rule set:

| Rule | What it catches |
|---|---|
| `private-key-block` | `-----BEGIN … PRIVATE KEY-----` blocks |
| `aws-access-key-id` | AWS access key IDs (`AKIA…` / `ASIA…`) |
| `github-token` | GitHub tokens (`ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_`) |
| `github-fine-grained-pat` | `github_pat_` fine-grained personal access tokens |
| `sk-api-key` | Anthropic / OpenAI-style `sk-` keys (incl. `sk-ant-`, `sk-proj-`) |
| `slack-token` | Slack tokens (`xoxb-`, `xoxp-`, …) |
| `google-api-key` | Google API keys (`AIza…`) |
| `generic-credential-assignment` | `password` / `api_key` / `secret` / `token` / … assigned a literal value that is not an obvious placeholder |
| `committed-env-file` | A committed `.env` / `.env.*` file (`.env.example`, `.env.sample`, `.env.template` are not flagged) |

Findings are reported as **file, line number, rule name, and a redacted
preview of at most the first 4 characters**. The full secret value is
never printed — not in the log, not in the summary, not in the JSON.

An optional allowlist file, `.agg-allowlist` (one substring or path
per line), suppresses findings whose file path or line content
contains a listed entry. Use it sparingly, and review it like code:
every entry is a secret-shaped thing you have decided is not a secret.

## What it does NOT do

- **It is not an LLM reviewer.** There is no AI in this Action. (The
  original AutoGitHubGuard v1 was an autonomous LLM fix-pass; v2
  deliberately replaces it — see `examples/autonomous-fix-pass.yml.example`,
  kept for reference only, with warnings.)
- **It does not fix anything.** It never modifies a file, never
  commits, never pushes, never comments, never approves or merges.
- **It is not a guarantee.** Pattern scanning catches the shapes
  above. It does not catch every possible secret, split or encoded
  secrets, or secrets in git history that are no longer in the tree.
- **Removing a secret is not remediation.** If a real secret is found,
  it is compromised: **rotate it immediately**, then purge history if
  the repository is sensitive. Deleting the line changes nothing about
  the copies already in history, clones, and CI logs.

## Use it in your repository

Add a workflow file to your repository, e.g.
`.github/workflows/pr-scan.yml`:

```yaml
name: PR Secret Scan

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]

permissions:
  contents: read

jobs:
  secret-scan:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Checkout pull request
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          persist-credentials: false

      - name: AutoGitHubGuard scan
        uses: I-comply/AutoGitHubGuard@v2
        with:
          path: "."
          fail-on-secrets: "true"
```

The same file ships in this repo at `examples/pr-scan.yml`. To make
the scan a *required* gate, mark the `secret-scan` job as a required
status check in your branch protection settings — that part is yours
to switch on; the Action itself only reports and sets its exit code.

### Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `"."` | Path to scan, relative to the workspace. |
| `fail-on-secrets` | `"true"` | When `"true"`, the step fails if any finding is reported. When `"false"`, findings are reported but the step passes. |
| `allowlist-path` | `".agg-allowlist"` | Allowlist file, resolved relative to the scanned path. |
| `max-file-size-kb` | `"1024"` | Files larger than this many KiB are skipped. |

### Outputs

| Output | Description |
|---|---|
| `findings-count` | Number of findings reported. |
| `clean` | `"true"` when no findings were reported, else `"false"`. |
| `summary-json` | Path (on the runner) of the machine-readable JSON summary. |

The report is also written to the workflow **job summary**
(`$GITHUB_STEP_SUMMARY`), so it is readable on the run page without
digging through logs.

## Permissions — least privilege

The example workflow grants exactly one permission:
**`contents: read`**. The Action needs nothing else. It does not
request `pull-requests: write`, `issues: write`, or `id-token: write`,
and it runs no code from the scanned tree — it only reads files as
text.

## Cost

**Free.** The Action is open source under the MIT licence (below),
needs no API key and makes no network calls. The only cost is the
GitHub Actions runner minutes of your own workflow run — a scan of a
typical repository takes seconds.

## Run it locally

```bash
python3 scanner/scan.py --path . --fail-on-secrets true \
    --output-json /tmp/agg-findings.json
```

Exit code is `1` when findings exist and `--fail-on-secrets true`,
else `0`. Tests: `python3 -m unittest discover -s tests -v`
(23 tests, standard library only; all planted secrets in the tests
are fake values assembled at runtime).

## Deliberate design choices

- **No high-entropy heuristic.** A Shannon-entropy rule was considered
  and omitted: on real repositories it floods findings with commit
  hashes, lockfile digests, minified assets and snapshot data, which
  trains people to ignore the report. The fixed rule set above is the
  whole detector — what it catches and what it misses is knowable.
- **Placeholders are not findings.** Values like
  `your-api-key-here-example`, `${ENV_VAR}` or `os.environ[...]` reads
  are recognised as indirection, not secrets.

## Licence

This free Action is released under the **MIT License** — see
`LICENSE` (Copyright © 2026 Daniel Ron Stevens). It is the open-terms
item in the AutoGitHubGuard line: anyone may use, change, and share
it under MIT.

AutoGitHubGuard's **paid** products — the v1 autonomous fix-pass
template and its hardening pack — remain commercial products under
their own licence and are not covered by this MIT grant.

© Daniel Ron Stevens. All rights reserved.
