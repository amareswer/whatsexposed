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

`--min-severity` only hides findings in the list; it does not change the exit code, the Exposure line, the summary or the response
checklist, which always cover ALL findings (`findings_total` vs `findings_shown` in JSON). `--fail-on` sets the exit-code threshold.
`--require-complete` also exits 1 when the scan could not inspect something relevant (see Coverage).
`--fail-on-credentials` also exits 1 when the Exposure line counts any credential. A token in a known credential store (`~/.npmrc`,
`~/.aws/credentials`) is `low` severity by design, so `--fail-on high` alone exits 0 for it; this flag is the way to fail on it.
Fixtures (`test`, `example`, `client` context) and allowlisted values are not counted.

## Coverage

Completeness is reported separately from severity: `coverage.complete` is false (and the text report says `Coverage: INCOMPLETE`) when a
recognised config file or config folder could not be inspected (a symlink that cannot be followed, an oversized, binary or unreadable
file or folder, or a truncated scan). Such a scan is not a clean result. In SARIF it is `runs[0].properties.coverageComplete`.

## Allowlist (`--allowlist FILE`)

Intentional fixtures, for example a test token or test private key that you have reviewed, can be accepted by fingerprint:

```json
{"version": 1, "allow": [{"fingerprint": "<from the finding>", "reason": "test certificate used by tests/tls", "path": "tests/certs/server.key"}]}
```

`fingerprint` (8+ characters of the truncated hash shown in `--json`) and a non-empty `reason` are required; `path` is optional and, when
present, must match. An accepted finding is still listed (severity `info`, `context` `allowed`, the reason in the title) but is kept out
of the exposure count and the revoke checklist. The file holds hashes, never secrets. Review it like code.

## SARIF mapping

| SARIF | whatsexposed |
|---|---|
| `ruleId` | `rule` (for example `cred.github_token`, `hook.suspicious`) |
| `level` | critical, high -> `error`; medium -> `warning`; low, info -> `note` |
| `properties.security-severity` (rule) | critical 9.5, high 8.0, medium 5.5, low 3.0, info 1.0 (GitHub ranks alerts by it) |
| `message.text` | finding title and detail |
| `locations[0].physicalLocation` | `path` and `line` when known. The path is percent-encoded (a `#` in a file name must not become a URI fragment) and, with `--repo-root DIR` (the Action passes the workspace), relative to the repository root, because GitHub resolves relative locations from the root and not from the folder you scanned. Without `--repo-root` it is relative to the scanned folder. If the final path still contains something redaction would change (a token in a directory name above the scanned folder), the redacted path is written instead (GitHub shows only results that have a location) and `properties.locationRedacted` says it does not point at the real file |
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
| `allowlist` | empty | An allowlist file accepting reviewed fixtures (see above). |
| `require-complete` | `false` | `true` also fails the job when something relevant could not be inspected. |
| `fail-on-credentials` | `false` | `true` also fails the job when any credential is counted, even a low-severity one in a known credential store. |
| `upload-sarif` | `true` | Upload to code scanning. Needs `security-events: write` and code scanning to be available (public repositories, or private ones with GitHub Advanced Security). Set `false` to only keep the file and the job summary. |
| `sarif-file` | `whatsexposed.sarif` | Where the SARIF file is written. |
| `category` | `whatsexposed` | Code scanning category. |

The Action starts the scanner with `python3 -I` and a launcher script, never `python3 -m`: isolated mode keeps the scanned workspace (and `PYTHON*` variables) off the import path, so a `whatsexposed.py`, `json.py` or similar file in the repository being scanned cannot replace the scanner or the standard library. A test covers this.

Outputs: `sarif-file` and `exit-code`. The job summary shows the text report. A repository you scan is untrusted input: the scan only
reads files and never runs them, and text taken from them is redacted and has control characters and backticks removed before it
reaches the summary.

Not covered here: `whatsexposed webcheck` output (it has its own `--json`).
