# whatsexposed

**What would an infostealer or a malicious package find on this machine, and what should you do first?**

A zero-dependency (Python standard library only), offline, read-only audit for developer machines and repos.
Recent npm and PyPI worms steal tokens from developer machines and then plant auto-running hooks so the theft
survives removing the package. whatsexposed finds both halves and tells you the order to act in.

## What it does

1. **Credentials at rest, with redacted evidence.** AI-tool tokens and API keys, `.env` files, cloud and
   package-registry credentials, in tool credential stores *and* in source files, plus credential files that other
   users on the machine can read. Every report opens with an **Exposure line**:
   `Exposure: 2 credential(s) (anthropic 1, github 1) | 1 file(s) readable by other users | 1 auto-running entry`.
2. **Anything that runs automatically.** Claude Code hooks, VS Code tasks set to run when a folder opens, MCP servers
   (unpinned `npx`, shell wrappers, credentials written into config), and invisible Unicode in agent instruction files.
3. **A containment-first response checklist.** Remove the auto-running persistence *first*, then revoke and reissue
   credentials provider by provider (with the revoke page for each). Rotating before removing persistence can hand the
   replacement credentials to whatever planted it.
4. **Drift against a baseline** (new hooks, tasks, MCP servers, files and credentials). Baselines store hashes and
   fingerprints, never secrets.

Hooks, MCP and Unicode checks overlap with other tools (see below). They are here because the checklist needs them,
not because they are the point.

## How it compares

Measured once, on 2026-11-26, against a small fixture with seven seeded issues that **the author wrote**, so it favours
whatsexposed. Treat it as a map of who covers what, not a benchmark. The underlying research notes are not published yet.

| Tool (all run offline in containers) | Seeded issues found (of 7) | Notes |
|---|---|---|
| gitleaks | 2 | secrets only; strict token formats |
| trufflehog (no verification) | 1 | secrets only |
| detect-secrets | 0 | |
| ecc-agentshield 1.6.0 | 4 | hooks, MCP, hidden Unicode, **baseline + gate**; scans Claude config folders, so it saw no `.env` or source tokens, no run-on-open task, no file-permission check; its remediation plan starts with auto-fix |
| whatsexposed | 7 | no secret verification, no git-history scan, no Actions workflow analysis |

**Use it alongside** gitleaks or trufflehog (history and verification) and ecc-agentshield (hook rules, score, CI gate).
What whatsexposed adds: credentials at rest across tool stores and source in one inventory, permission exposure,
run-on-open tasks, and an ordered contain-then-revoke checklist. It is a single file-tree walk with no dependencies,
so it also suits locked-down machines and CI images.

## Safety guarantees

- **Read-only.** It never edits, moves, chmods or deletes anything. The one file it writes is the baseline you ask for,
  and an old baseline is kept, never overwritten.
- **Offline.** No network calls and no telemetry (except the optional, separate `webcheck`, which only contacts the one
  site you point it at).
- **Never prints a full secret.** Output and baselines hold redacted previews and short hash fingerprints, and
  free-text fields (commands, labels, names) are redacted and stripped of terminal control characters.
- **Never leaves the folder you point it at.** Symlinks are not followed, and a path whose real location is outside the
  root is skipped and reported. It never opens named pipes, sockets or devices.
- **Never silently skips what matters.** An agent or credential config that is oversized, binary, unreadable or
  outside the root becomes a finding, because hiding persistence in a file the scanner skips is an obvious evasion.
- `--home` reads only a fixed list of known agent and credential locations, not your whole home folder.

## Usage

```
python -m whatsexposed scan PATH                 # scan a repo or folder
python -m whatsexposed scan --home               # known agent/credential locations in your home folder
python -m whatsexposed scan PATH --json          # machine-readable, includes the exposure summary
python -m whatsexposed baseline PATH --out base.json
python -m whatsexposed scan PATH --baseline base.json   # also report drift
```

Exit code: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` usage error.

## What it checks

| Area | Examples |
|---|---|
| Credentials | Anthropic, OpenAI, GitHub, GitLab, npm, AWS, Google, Hugging Face, Slack (tokens and webhooks), PyPI, Stripe live, SendGrid, Telegram and Discord bot, Azure storage, Vault and Twilio API keys; private keys; passwords inside URLs; `Authorization: Bearer` headers; labelled `password:` / `secret_key =` values in config-like files (YAML, TOML, JSON, Terraform, shell, `.env`) but not in source code |
| Permissions | credential files, private keys (`~/.ssh/id_*`), `.pgpass`, `.git-credentials`, `.kube/config`, `.my.cnf`, Vault tokens and env files readable by other users (only when the file actually holds a credential) |
| Auto-run | Claude Code hooks, `statusLine` and helper commands (`apiKeyHelper`, `awsCredentialExport`, ...), `enableAllProjectMcpServers`, bypassed permissions, the settings `env` block (API base-URL or proxy redirects, `LD_PRELOAD` / `NODE_OPTIONS` injection), VS Code tasks with `runOn: folderOpen` (OS overrides, dependencies, `.code-workspace`), dev container lifecycle commands, and malicious-looking lines in `.envrc` and husky / `.githooks` scripts |
| MCP | servers without an exact pinned version, shell wrappers, malicious-looking launch commands, plain-HTTP or remote servers, credentials written into config (JSON and Codex TOML), unpinned container images, scripts or packages fetched from a URL or git |
| Instructions | invisible Unicode in `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.clinerules`, Windsurf / Roo / Continue rules, `.github/instructions`, skills and commands (emoji sequences are not flagged) |
| Drift | new or changed hooks, tasks, MCP servers, files and credentials versus a baseline |
| Coverage gaps | skipped or unreadable agent configs, unreadable folders, truncated scans |

## webcheck (optional, separate): a minimal hygiene report for a site you own

**Not a vulnerability scanner.** It makes at most two requests (an ownership-proof file and one page), follows no
redirects, probes no paths, crawls nothing and tests no application logic. It reports observations: security headers,
cookie flags (values are never recorded), version banners, risky CORS values, third-party scripts without Subresource
Integrity, mixed content and certificate expiry. Every report ends with a **NOT ASSESSED** list.

```
python -m whatsexposed webcheck token                                   # prints a 24-hour proof token
# serve that exact line at https://YOUR-HOST/.well-known/whatsexposed-verify.txt, then:
python -m whatsexposed webcheck scan https://YOUR-HOST/ --confirm-authorized
```

Safety design: https and port 443 only; hostnames only (no IPs, no `user:pass@`); the name is resolved **once**, every
address must be public, and the connection goes to that validated address (no second DNS lookup, so DNS rebinding
cannot swap the target); response size, time and headers are capped; no compression is requested; proxies are not
used. There is deliberately **no switch** to relax any of this, and no exposed-file probes (`/.env`, `/.git`, backups).
**The proof file shows control of a web root, not legal permission.** Scan only sites you own or are authorised in
writing to test. This is not legal advice. Its value is low next to Mozilla Observatory, ZAP and SSL Labs; it exists for
dependency-free, local, CI-friendly checks of your own site.

## Run the tests safely (Docker)

```
./scripts/docker-test.sh           # unit tests in a no-network, read-only, no-capabilities container
./scripts/docker-demo.sh           # sample output on a synthetic compromised project
./scripts/docker-webcheck-demo.sh  # webcheck's refusals and token output (no network)
```

Scripts only copy files into the image; no host folder is mounted. webcheck is tested only against a fake vulnerable
site on loopback inside the container; the code under test is never pointed at a real site.

## Limits

- Pattern-based: it finds known token formats and risky config shapes, so it will miss novel formats and can flag
  legitimate setups. Findings are leads, not proof of compromise.
- False positives were measured on 25 public repos in three rounds (research notes not yet published). Round one found
  7, round two 1 new class, and round three (config-heavy repos, after broader secret scanning) found 36 false positives among 51
  non-test findings; they are fixed (51 -> 17 non-test medium+ findings, 10 of them hardcoded CI test passwords, 5 legitimate
  hooks/MCP review items, 2 doc/public-key look-alikes), but those fixes were tuned on the same repos. Expect new classes on
  unfamiliar config-heavy repos. Credentials in test paths and, for guessed shapes, in docs/example files are demoted to medium
  (still shown, kept out of the exposure count and revoke list). Rule-definition files that contain example secrets will still be
  flagged. A repo-shipped hook is flagged for review because a malicious one looks the same.
- It does not check whether a token is still valid (that needs the network) and does not scan git history.
- A seeded false-negative test (101 synthetic items, research notes not yet published): 89 of 96 seeded items found after
  three rounds of fixes (64 at the start); secrets 34 of 37 shapes (gitleaks 30, trufflehog 20 on the same shapes).
  Still not covered: JWTs, split-string secrets, labelled passwords in source code, npm lifecycle scripts, and hidden
  Unicode in README/docs/source code (Trojan Source). The heuristics for labelled, URL and Bearer values require a letter
  and a digit and reject identifier-shaped values, so letters-only passwords and passphrases are missed on purpose.
- Codex `config.toml` is parsed with a light text parser, not a full TOML parser.
- Demand is unproven: no real users have run it yet.

## Roadmap ideas

CI mode and SARIF output, more agents and editors, pinned-release packaging for pipx/brew, a user-reviewed allowlist,
and a measured false-positive rate on real repositories.
