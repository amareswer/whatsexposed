"""Baseline snapshots and drift detection. Snapshots hold hashes and fingerprints, never secrets."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from .models import Finding
from .scanner import ScanResult

SNAPSHOT_VERSION = 1


def make_snapshot(res: ScanResult) -> Dict[str, Any]:
    return {
        "version": SNAPSHOT_VERSION,
        "created": datetime.now(timezone.utc).isoformat(),
        "files": {
            rel: {k: v for k, v in entry.items()} for rel, entry in sorted(res.files.items())
        },
        "credentials": dict(sorted(res.credentials.items())),
    }


def write_snapshot(path: str, snapshot: Dict[str, Any], update: bool = False) -> str:
    """Write the snapshot. An existing file is moved aside (never deleted), and only with update=True."""
    note = ""
    if os.path.exists(path):
        if not update:
            raise FileExistsError("%s already exists; pass --update to replace it (the old one is kept)" % path)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup, n = "%s.prev-%s" % (path, stamp), 0
        while os.path.exists(backup):  # never overwrite an earlier backup, even within the same second
            n += 1
            backup = "%s.prev-%s-%d" % (path, stamp, n)
        os.rename(path, backup)
        note = "previous baseline kept as %s" % backup
    with open(path, "x", encoding="utf-8") as fh:
        json.dump(snapshot, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return note


def load_snapshot(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("version") != SNAPSHOT_VERSION:
        raise ValueError("unsupported baseline file")
    files, creds = data.get("files"), data.get("credentials")
    if not isinstance(files, dict) or not isinstance(creds, dict):
        raise ValueError("malformed baseline file (files/credentials must be objects)")
    for rel, entry in files.items():
        if not isinstance(rel, str) or not isinstance(entry, dict):
            raise ValueError("malformed baseline file (bad file entry)")
        for key in ("hooks", "mcp", "tasks"):
            sub = entry.get(key, {})
            if not isinstance(sub, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in sub.items()):
                raise ValueError("malformed baseline file (bad %s entry for %r)" % (key, rel[:60]))
        if not isinstance(entry.get("sha256", ""), str) or not isinstance(entry.get("kinds", []), list):
            raise ValueError("malformed baseline file (bad file entry)")
    for fp, info in creds.items():
        if not isinstance(fp, str) or not isinstance(info, dict) or any(
                not isinstance(info.get(k, ""), str) for k in ("path", "rule", "provider")):
            raise ValueError("malformed baseline file (bad credential entry)")
    return data


def diff(snapshot: Dict[str, Any], res: ScanResult) -> List[Finding]:
    out: List[Finding] = []
    old_files = snapshot.get("files", {})
    new_files = res.files

    def label(entry: dict) -> str:
        return ",".join(entry.get("kinds", [])) or "credential holder"

    for rel, new in new_files.items():
        old = old_files.get(rel)
        if old is None:
            out.append(Finding("drift.file_added", "medium", "New agent/credential file since baseline", rel,
                               detail=label(new)))
            old = {"hooks": {}, "mcp": {}, "tasks": {}}
        elif old.get("sha256") != new.get("sha256"):
            out.append(Finding("drift.file_changed", "medium", "File changed since baseline", rel, detail=label(new)))
        for sha, text in new.get("hooks", {}).items():
            if sha not in old.get("hooks", {}):
                out.append(Finding("drift.hook_added", "high", "New auto-running agent hook since baseline", rel,
                                   evidence=text))
        for sha, text in new.get("tasks", {}).items():
            if sha not in old.get("tasks", {}):
                out.append(Finding("drift.task_added", "high", "New run-on-open task since baseline", rel,
                                   evidence=text))
        for name, sha in new.get("mcp", {}).items():
            before = old.get("mcp", {}).get(name)
            if before is None:
                out.append(Finding("drift.mcp_added", "high", "New MCP server since baseline", rel, evidence=name))
            elif before != sha:
                out.append(Finding("drift.mcp_changed", "high", "MCP server definition changed since baseline", rel,
                                   evidence=name))
    for rel in old_files:
        if rel not in new_files:
            out.append(Finding("drift.file_removed", "low", "Agent/credential file removed since baseline", rel))
    old_creds = snapshot.get("credentials", {})
    for fp, info in res.credentials.items():
        if fp not in old_creds:
            out.append(Finding("drift.credential_added", "high", "New credential appeared since baseline",
                               info.get("path", ""), provider=info.get("provider", ""), fingerprint=fp))
    for fp, info in old_creds.items():
        if fp not in res.credentials:
            out.append(Finding("drift.credential_removed", "info", "Credential from baseline is gone (rotated or removed)",
                               info.get("path", ""), provider=info.get("provider", ""), fingerprint=fp))
    return out
