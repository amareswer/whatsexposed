# Output formats and exit codes

`whatsexposed scan` prints text by default. Add one of:

| Flag | Output |
|---|---|
| `--json` | One JSON document, described by [`whatsexposed-report.schema.json`](whatsexposed-report.schema.json). |
| `--sarif` | SARIF 2.1.0, for GitHub code scanning and other SARIF tools. |

`--json` and `--sarif` cannot be combined. Both are written to stdout. Secrets are never printed in full in any format.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (default `high`). |
| 1 | At least one finding at or above `--fail-on`. |
| 2 | Could not scan (bad path, unreadable baseline, ...). |

`--min-severity` only hides findings in the output; it does not change the exit code. `--fail-on` does.

## SARIF mapping

| SARIF | whatsexposed |
|---|---|
| `ruleId` | `rule` (for example `cred.github_token`, `hook.suspicious`) |
| `level` | critical, high -> `error`; medium -> `warning`; low, info -> `note` |
| `properties.security-severity` (rule) | critical 9.5, high 8.0, medium 5.5, low 3.0, info 1.0 (GitHub ranks alerts by it) |
| `message.text` | finding title and detail |
| `locations[0].physicalLocation` | `path` (relative) and `line` when known |
| `partialFingerprints["whatsexposed/v1"]` | hash of rule, path and the secret fingerprint (or evidence). Stable when a line moves, so code scanning keeps one alert |
| `properties` | `severity`, `tool`, `provider`, `evidence` (already redacted) |

Drift findings (`--baseline`) are ordinary results with `drift.*` rule ids. The response checklist is not part of SARIF; use `--json` for it.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # only for the SARIF upload

jobs:
  whatsexposed:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
        with:
          persist-credentials: false
      - uses: amareswer/whatsexposed@<sha-or-tag>
        with:
          fail-on: high
```

Pin the action to a commit SHA. The action runs the Python source that ships in this repository at that ref: nothing is installed
and nothing is downloaded when it runs.

| Input | Default | |
|---|---|---|
| `path` | `.` | Folder to scan. |
| `fail-on` | `high` | Fail the job at or above this severity. |
| `min-severity` | `low` | Hide findings below this in the SARIF file and summary. |
| `baseline` | empty | A baseline file, to also report drift. |
| `upload-sarif` | `true` | Upload to code scanning. Needs `security-events: write` and code scanning to be available (public repositories, or private ones with GitHub Advanced Security). Set `false` to only keep the file and the job summary. |
| `sarif-file` | `whatsexposed.sarif` | Where the SARIF file is written. |
| `category` | `whatsexposed` | Code scanning category. |

Outputs: `sarif-file` and `exit-code`. The job summary shows the text report. A repository you scan is untrusted input: the scan only
reads files and never runs them, and text taken from them is redacted and has control characters and backticks removed before it
reaches the summary.

Not covered here: `whatsexposed webcheck` output (it has its own `--json`).
