from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .baseline import diff, load_snapshot, make_snapshot, write_snapshot
from .models import SEVERITIES, sev_rank
from .allowlist import apply_allowlist, load_allowlist
from .report import coverage, exposure, to_json, to_sarif, to_text
from .scanner import scan


def _target(args: argparse.Namespace) -> Optional[str]:
    if args.home:
        if args.path:
            print("error: give either PATH or --home, not both", file=sys.stderr)
            return None
        return str(Path.home())
    if not args.path:
        print("error: give a PATH to scan, or use --home for known agent locations in your home folder", file=sys.stderr)
        return None
    if not Path(args.path).is_dir():
        print("error: %s is not a directory" % args.path, file=sys.stderr)
        return None
    return args.path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="whatsexposed",
        description="What would an infostealer or malicious package find on this machine, and what should you do first? "
                    "Zero-dependency, offline, read-only audit of credentials at rest and auto-running agent config.",
    )
    p.add_argument("--version", action="version", version="whatsexposed " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a directory (or --home) and print findings")
    s.add_argument("path", nargs="?", help="directory to scan")
    s.add_argument("--home", action="store_true", help="check only known agent/credential locations in your home folder")
    fmt = s.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="machine-readable output")
    fmt.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 output (GitHub code scanning and other tools)")
    s.add_argument("--baseline", metavar="FILE", help="also report drift against a saved baseline")
    s.add_argument("--repo-root", metavar="DIR",
                   help="with --sarif: write file locations relative to this repository root (GitHub resolves them from the root)")
    s.add_argument("--require-complete", action="store_true",
                   help="also exit 1 when relevant files could not be inspected (an incomplete scan is not a clean scan)")
    s.add_argument("--fail-on-credentials", action="store_true",
                   help="also exit 1 when any credential is counted in the Exposure line, even low severity in a known "
                        "credential store such as ~/.npmrc (fixtures and allowlisted values are not counted)")
    s.add_argument("--allowlist", metavar="FILE",
                   help="JSON file of reviewed fixtures to accept, by credential fingerprint and reason (see docs/OUTPUT.md)")
    s.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this level")
    s.add_argument("--fail-on", choices=SEVERITIES, default="high",
                   help="exit 1 if a finding at or above this level exists (default: high)")

    b = sub.add_parser("baseline", help="save a snapshot (hashes and fingerprints only, no secrets)")
    b.add_argument("path", nargs="?", help="directory to snapshot")
    b.add_argument("--home", action="store_true")
    b.add_argument("--out", required=True, metavar="FILE", help="where to write the baseline")
    b.add_argument("--update", action="store_true", help="replace an existing baseline (the old one is kept)")

    w = sub.add_parser("webcheck", help="minimal HTTP/TLS hygiene report for a site YOU OWN (opt-in, not a vulnerability scan)")
    ws = w.add_subparsers(dest="wcmd", required=True)
    ws.add_parser("token", help="print an ownership-proof token and instructions (valid 24 hours)")
    s2 = ws.add_parser("scan", help="make 2 requests (proof file + one page) and report observations")
    s2.add_argument("url", help="https://your-host/ (https only, default port, hostname only)")
    s2.add_argument("--confirm-authorized", action="store_true",
                    help="state that you own this site or have the owner's written permission to test it (required)")
    s2.add_argument("--json", action="store_true")
    s2.add_argument("--fail-on", choices=SEVERITIES, default="high")
    return p


def _webcheck(args: argparse.Namespace) -> int:
    from . import webcheck as wc

    if args.wcmd == "token":
        sys.stdout.write(wc.TOKEN_HELP % (wc.PROOF_PATH, wc.make_token()))
        return 0
    if not args.confirm_authorized:
        print("error: refusing to scan. Pass --confirm-authorized to state that you own this site or have the "
              "owner's written permission to test it.", file=sys.stderr)
        return 2
    try:
        res = wc.run_scan(args.url)
    except wc.WebcheckError as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 2
    sys.stdout.write(wc.to_json(res) if args.json else wc.to_text(res))
    return 1 if any(sev_rank(f.severity) >= sev_rank(args.fail_on) for f in res.findings) else 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "webcheck":
        return _webcheck(args)
    root = _target(args)
    if root is None:
        return 2
    res = scan(root, home_mode=args.home)

    if args.cmd == "baseline":
        try:
            note = write_snapshot(args.out, make_snapshot(res), update=args.update)
        except (OSError, ValueError) as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        print("Baseline written to %s (%d files, %d credentials tracked by fingerprint)" % (
            args.out, len(res.files), len(res.credentials)))
        if note:
            print(note)
        return 0

    findings = list(res.findings)
    if args.baseline:
        try:
            findings.extend(diff(load_snapshot(args.baseline), res))
        except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
            print("error: cannot use baseline: %s" % (exc if isinstance(exc, (OSError, ValueError)) else "malformed baseline file"),
                  file=sys.stderr)
            return 2
        findings.sort(key=lambda f: (-sev_rank(f.severity), f.path, f.line))

    if args.allowlist:
        try:
            apply_allowlist(findings, load_allowlist(args.allowlist))
        except (OSError, ValueError) as exc:
            print("error: cannot use allowlist: %s" % exc, file=sys.stderr)
            return 2
    if args.sarif:
        out = to_sarif(res, findings, args.min_severity, args.repo_root or "")
    elif args.json:
        out = to_json(res, findings, args.min_severity)
    else:
        out = to_text(res, findings, args.min_severity)
    sys.stdout.write(out)
    if args.require_complete and not coverage(findings)["complete"]:
        return 1
    if args.fail_on_credentials and exposure(findings)["credentials"] > 0:
        return 1
    return 1 if any(sev_rank(f.severity) >= sev_rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
