from __future__ import annotations

import json
from collections import Counter
from typing import Dict, List

from . import __version__
from .models import SEVERITIES, Finding, clean_text, sev_rank
from .revoke import build_checklist
from .scanner import ScanResult


def _filter(findings: List[Finding], min_sev: str) -> List[Finding]:
    return [f for f in findings if sev_rank(f.severity) >= sev_rank(min_sev)]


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
        "test_fixture_findings": len([f for f in findings if f.context]),
    }


def exposure_line(findings: List[Finding]) -> str:
    e = exposure(findings)
    prov = ", ".join("%s %d" % kv for kv in e["credentials_by_provider"].items())  # type: ignore[union-attr]
    line = "Exposure: %d credential(s)%s | %d file(s) readable by other users | %d auto-running entr%s" % (
        e["credentials"], " (%s)" % prov if prov else "", e["files_readable_by_others"], e["auto_running_entries"],
        "y" if e["auto_running_entries"] == 1 else "ies")
    if e["test_fixture_findings"]:
        line += " | %d test/example finding(s) demoted to medium" % e["test_fixture_findings"]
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
            "exposure": exposure(shown),
            "summary": summary(shown),
            "findings": [f.to_dict() for f in shown],
            "checklist": build_checklist(shown),
        },
        indent=2,
    )


def to_text(res: ScanResult, findings: List[Finding], min_sev: str = "info") -> str:
    shown = _filter(findings, min_sev)
    lines = ["whatsexposed %s  (read-only, offline; secrets are never printed in full)" % __version__]
    mode = "known agent/credential locations only" if res.home_mode else "full tree walk"
    lines.append("Root: %s [%s]" % (clean_text(res.root), mode))
    skipped = ", ".join("%d %s" % (v, k) for k, v in res.skipped.items() if v)
    lines.append("Scanned %d files%s" % (res.scanned, " (skipped: %s)" % skipped if skipped else ""))
    lines.append(exposure_line(shown))
    lines.append("Summary: " + ", ".join("%s %d" % (k, v) for k, v in summary(shown).items()))
    lines.append("")
    if not shown:
        lines.append("No findings at or above '%s'." % min_sev)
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
    steps = build_checklist(shown)
    if steps:
        lines.append("")
        lines.append("RESPONSE CHECKLIST (do in this order)")
        for i, step in enumerate(steps, 1):
            lines.append("%d. %s" % (i, step["title"]))
            lines.append("   %s" % step["why"])
            for item in step["items"]:
                lines.append("   - %s" % item)
    return "\n".join(lines) + "\n"
