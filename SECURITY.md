# Security policy

whatsexposed is an offline audit tool with no dependencies. `scan` only reads files and prints
redacted results. The one thing it writes is a baseline snapshot (hashes and fingerprints, never
secrets) when you explicitly run `baseline`; an existing snapshot is moved aside, never deleted.
The optional `webcheck` command is the only part that touches the network.

## Reporting a vulnerability

Please report privately, not in a public issue:

1. Go to the **Security** tab of this repository and choose **Report a vulnerability**
   (GitHub private vulnerability reporting).
2. Describe what you found and how to reproduce it. Use made-up secrets in any example.

Please do not send real credentials, real scan output, or anything from a machine you do not own.

I will reply within 7 days and aim to fix confirmed issues within 30 days. This is a one-person
project, so these are goals, not guarantees. Credit is given in the fix unless you prefer not.

## What counts as a security issue here

- The tool prints, stores or transmits a full secret (it should only show redacted values).
- The tool writes to, changes or deletes anything outside its own baseline file.
- A crafted repository or config file makes the scanner run code, follow a symlink out of the
  scanned folder, hang, or crash.
- `webcheck` connects somewhere other than the validated target (redirects, private or
  link-local addresses, non-HTTPS, non-443).
- A way to make the tool report "no exposure" when a known credential format is plainly present
  (a detection bypass). The README lists known limits; items outside that list are welcome.

## Out of scope

- Findings the README already lists as limits.
- Reports that need physical access to an already-compromised machine.
- Missing features (open a normal issue instead).

## Supported versions

Only the latest release on `main` is supported.
