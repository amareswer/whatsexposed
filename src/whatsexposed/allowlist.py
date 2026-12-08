"""A user-reviewed allowlist for intentional fixtures (for example a test token or a test private key kept in a repo).

Entries name a credential by its fingerprint (a truncated hash, never the secret) and must say why it is accepted.
An accepted finding is still listed, at "info", marked "allowed", and kept out of the exposure count and revoke list.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from .models import Finding, clean_text

ALLOWLIST_VERSION = 1


def load_allowlist(path: str) -> List[Dict[str, str]]:
    """Format: {"version": 1, "allow": [{"fingerprint": "...", "reason": "why this is a fixture", "path": "optional"}]}."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("version") != ALLOWLIST_VERSION or not isinstance(data.get("allow"), list):
        raise ValueError("unsupported allowlist file (expected {\"version\": 1, \"allow\": [...]})")
    out: List[Dict[str, str]] = []
    for i, e in enumerate(data["allow"]):
        if not isinstance(e, dict):
            raise ValueError("allowlist entry %d is not an object" % i)
        fp, reason, p = e.get("fingerprint"), e.get("reason"), e.get("path", "")
        if not isinstance(fp, str) or len(fp) < 8 or not isinstance(reason, str) or not reason.strip() or not isinstance(p, str):
            raise ValueError("allowlist entry %d needs a fingerprint (8+ characters) and a non-empty reason" % i)
        out.append({"fingerprint": fp, "reason": reason.strip(), "path": p})
    return out


def apply_allowlist(findings: List[Finding], entries: List[Dict[str, str]]) -> int:
    """Mark matching credential findings as accepted. Returns how many were accepted."""
    n = 0
    for f in findings:
        if not f.fingerprint or f.context == "allowed":
            continue
        for e in entries:
            if f.fingerprint == e["fingerprint"] and (not e["path"] or e["path"] == f.path):
                f.severity, f.context = "info", "allowed"
                f.title += " (accepted by the allowlist: %s)" % clean_text(e["reason"])[:80]
                n += 1
                break
    return n
