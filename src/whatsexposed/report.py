from __future__ import annotations

import hashlib
import json
import os
from urllib.parse import quote
from collections import Counter
from typing import Dict, List

from . import __version__
from .models import SEVERITIES, Finding, clean_text, sev_rank
from .revoke import build_checklist
from .scanner import ScanResult


def _filter(findings: List[Finding], min_sev: str) -> List[Finding]:
    return [f for f in findings if sev_rank(f.severity) >= sev_rank(min_sev)]


# Findings that mean "something relevant was NOT inspected". A scan with any of these is incomplete, whatever the severities say.
# "Read" is not "analysed": a config that could not be parsed or whose analyser failed was not inspected for hooks or servers.
COVERAGE_RULES = ("scan.config_skipped", "scan.truncated", "scan.unreadable_dir", "cfg.unparseable", "cfg.analyzer_error",
                 "hook.unsupported_type")


def coverage(findings: List[Finding]) -> Dict[str, object]:
    """Completeness, reported separately from severity: a scan that could not inspect relevant files is not a clean scan."""
    n = len([f for f in findings if f.rule in COVERAGE_RULES])
    return {"complete": n == 0, "not_inspected": n}


def summary(findings: List[Finding]) -> Dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {s: counts.get(s, 0) for s in reversed(SEVERITIES)}


def exposure(findings: List[Finding]) -> Dict[str, object]:
    """The headline answer: what an infostealer or malicious package could take, and what runs automatically."""
    by_provider: Dict[str, set] = {}
    for f in findings:
        if f.fingerprint and f.provider and not f.context and f.rule != "drift.credential_removed":
            by_provider.setdefault(f.provider, set()).add(f.fingerprint)
    return {
        "credentials": sum(len(v) for v in by_provider.values()),
        "credentials_by_provider": {k: len(v) for k, v in sorted(by_provider.items())},
        "files_readable_by_others": len([f for f in findings if f.rule == "perm.loose"]),
        "auto_running_entries": len([f for f in findings if f.rule.startswith(("hook.", "task.", "env.")) and sev_rank(f.severity) >= sev_rank("medium")]),
        "test_fixture_findings": len([f for f in findings if f.context in ("test", "example", "client")]),
        "accepted_findings": len([f for f in findings if f.context == "allowed"]),
    }


def exposure_line(findings: List[Finding]) -> str:
    e = exposure(findings)
    prov = ", ".join("%s %d" % kv for kv in e["credentials_by_provider"].items())  # type: ignore[union-attr]
    line = "Exposure: %d credential(s)%s | %d file(s) readable by other users | %d auto-running entr%s" % (
        e["credentials"], " (%s)" % prov if prov else "", e["files_readable_by_others"], e["auto_running_entries"],
        "y" if e["auto_running_entries"] == 1 else "ies")
    if e["test_fixture_findings"]:
        line += " | %d test/example finding(s) demoted to medium" % e["test_fixture_findings"]
    if e["accepted_findings"]:
        line += " | %d finding(s) accepted by the allowlist" % e["accepted_findings"]
    return line


def to_json(res: ScanResult, findings: List[Finding], min_sev: str = "info") -> str:
    shown = _filter(findings, min_sev)
    return json.dumps(
        {
            "tool": "whatsexposed",
            "version": __version__,
            "root": clean_text(res.root),
            "home_mode": res.home_mode,
            "files_scanned": res.scanned,
            "skipped": res.skipped,
            "coverage": coverage(findings),
            "min_severity": min_sev,
            "findings_total": len(findings),
            "findings_shown": len(shown),
            "exposure": exposure(findings),  # always from ALL findings: --min-severity only changes what is listed
            "summary": summary(findings),
            "findings": [f.to_dict() for f in shown],
            "checklist": build_checklist(findings),
        },
        indent=2,
    )


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning ranks alerts by this 0-10 score (critical > 9, high 7-8.9, medium 4-6.9, low < 4).
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def sarif_location(path: str, scan_root: str, repo_root: str = "") -> "tuple[str, bool]":
    """(percent-encoded artifact URI, exact). Relative to the repository root when one is given, because GitHub reads relative
    locations from the repository root, not the scanned folder; percent-encoded so a '#' or '?' in a file name cannot become a
    fragment or query.

    `exact` is False when the final path contains something redaction changes (a token in a directory name above the scanned
    folder). The redacted path then does not point at the file, but the real one must not be written into the file, and GitHub
    shows only results that have a location, so the redacted path is kept and the result is marked."""
    p = path.replace("\\", "/")
    if repo_root:
        try:
            full = os.path.realpath(os.path.join(scan_root, path))
            rel = os.path.relpath(full, os.path.realpath(repo_root))
            if not rel.startswith(".."):
                p = rel.replace(os.sep, "/")
        except (OSError, ValueError):
            pass
    safe = clean_text(p)
    # A path redacted earlier (the scanner redacts names when it creates a finding) already carries the marker.
    return quote(safe, safe="/"), safe == p and "[redacted" not in p


def sarif_uri(path: str, scan_root: str, repo_root: str = "") -> str:
    return sarif_location(path, scan_root, repo_root)[0]


def to_sarif(res: ScanResult, findings: List[Finding], min_sev: str = "info", repo_root: str = "") -> str:
    """SARIF 2.1.0. Uses only already-redacted Finding text, so no secret reaches the file."""
    shown = _filter(findings, min_sev)
    rules: Dict[str, dict] = {}
    results = []
    for f in shown:
        if f.rule not in rules:
            rules[f.rule] = {
                "id": f.rule,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                "properties": {"security-severity": _SARIF_SCORE[f.severity], "tags": ["security"]},
            }
        msg = f.title + (" " + f.detail if f.detail else "")
        r: dict = {
            "ruleId": f.rule,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": msg},
            # Stable across runs and line moves, so code scanning tracks the same alert instead of reopening it.
            "partialFingerprints": {"whatsexposed/v1": hashlib.sha256(
                "|".join((f.rule, f.path, f.fingerprint or f.evidence)).encode("utf-8", "replace")).hexdigest()[:32]},
            "properties": {"severity": f.severity, "tool": f.tool, "provider": f.provider, "evidence": f.evidence},
        }
        if f.path:
            uri, exact = sarif_location(f.path, res.root, repo_root)
            loc: dict = {"artifactLocation": {"uri": uri}}
            if f.line > 0:
                loc["region"] = {"startLine": f.line}
            r["locations"] = [{"physicalLocation": loc}]
            if not exact:
                r["properties"]["locationRedacted"] = ("the path contains a credential-looking name, so it is redacted here "
                                                       "and does not point at the real file")
        results.append(r)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "whatsexposed", "version": __version__,
                "informationUri": "https://github.com/amareswer/whatsexposed",
                "rules": list(rules.values()),
            }},
            "invocations": [{"executionSuccessful": True}],
            "properties": {"coverageComplete": coverage(findings)["complete"], "findingsTotal": len(findings)},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)


def to_text(res: ScanResult, findings: List[Finding], min_sev: str = "info") -> str:
    shown = _filter(findings, min_sev)
    lines = ["whatsexposed %s  (read-only, offline; secrets are never printed in full)" % __version__]
    mode = "known agent/credential locations only" if res.home_mode else "full tree walk"
    lines.append("Root: %s [%s]" % (clean_text(res.root), mode))
    skipped = ", ".join("%d %s" % (v, k) for k, v in res.skipped.items() if v)
    lines.append("Scanned %d files%s" % (res.scanned, " (skipped: %s)" % skipped if skipped else ""))
    cov = coverage(findings)
    lines.append(exposure_line(findings))  # from ALL findings: hiding low severities must not hide a credential
    lines.append("Summary (all findings): " + ", ".join("%s %d" % (k, v) for k, v in summary(findings).items()))
    if len(shown) != len(findings):
        lines.append("Showing %d of %d findings (at or above '%s'; --min-severity only changes the list)" % (
            len(shown), len(findings), min_sev))
    lines.append("Coverage: complete" if cov["complete"] else
                 "Coverage: INCOMPLETE, %d item(s) could NOT be inspected (see the scan.* findings): this is not a clean result" %
                 cov["not_inspected"])
    lines.append("")
    if not shown:
        lines.append("No findings at or above '%s'%s." % (
            min_sev, "" if cov["complete"] else ", but the scan was incomplete"))
    current = None
    for f in shown:
        if f.severity != current:
            current = f.severity
            lines.append("== %s ==" % current.upper())
        loc = f.path + (":%d" % f.line if f.line else "")
        lines.append("[%s] %s" % (f.rule, f.title))
        lines.append("    at %s" % loc)
        if f.detail:
            lines.append("    why: %s" % f.detail)
        if f.evidence:
            lines.append("    evidence: %s" % f.evidence)
    steps = build_checklist(findings)
    if steps:
        lines.append("")
        lines.append("RESPONSE CHECKLIST (do in this order)")
        for i, step in enumerate(steps, 1):
            lines.append("%d. %s" % (i, step["title"]))
            lines.append("   %s" % step["why"])
            for item in step["items"]:
                lines.append("   - %s" % item)
    return "\n".join(lines) + "\n"
