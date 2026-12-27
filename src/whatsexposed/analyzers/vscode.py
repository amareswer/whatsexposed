"""VS Code tasks (run on folder open), workspaces and settings."""

from __future__ import annotations

import json
from typing import Any, List, Tuple

from ..models import Finding
from .patterns import suspicious_reasons
from .util import Facts, _line_of, _list, _new_facts, _sha, _short, _unparseable, load_json


def _arg_text(a: Any) -> str:
    if isinstance(a, str):
        return a
    if isinstance(a, dict) and isinstance(a.get("value"), str):
        return a["value"]
    return ""


def _cmd_of(o: Any) -> str:
    """The command text of a task or of an OS-specific override."""
    if not isinstance(o, dict):
        return ""
    parts = []
    if isinstance(o.get("command"), str):
        parts.append(o["command"])
    elif isinstance(o.get("command"), dict):
        parts.append(_arg_text(o["command"]))
    parts += [_arg_text(a) for a in _list(o.get("args"))]
    opts = o.get("options")
    if isinstance(opts, dict) and isinstance(opts.get("shell"), dict):
        sh = opts["shell"]
        parts.append(str(sh.get("executable", "")))
        parts += [_arg_text(a) for a in _list(sh.get("args"))]
    return " ".join(p for p in parts if p).strip()


def _all_commands(t: dict) -> List[str]:
    cmds = [_cmd_of(t)]
    for os_key in ("windows", "linux", "osx"):
        cmds.append(_cmd_of(t.get(os_key)))
    return [c for c in cmds if c]


def _vscode_task_list(data: dict) -> List[dict]:
    tasks = data.get("tasks")
    if isinstance(tasks, dict):  # .code-workspace files nest them: {"tasks": {"tasks": [...]}}
        tasks = tasks.get("tasks")
    return [t for t in _list(tasks) if isinstance(t, dict)]


def _depends(t: dict) -> List[str]:
    dep = t.get("dependsOn")
    items = dep if isinstance(dep, list) else [dep]
    out = []
    for d in items:
        if isinstance(d, str):
            out.append(d)
        elif isinstance(d, dict) and isinstance(d.get("task"), str):
            out.append(d["task"])
    return out


def analyze_vscode_tasks(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    tool = "vscode"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts
    found.extend(_vscode_settings_findings(data.get("settings"), rel))
    tasks = _vscode_task_list(data)
    by_label = {str(t.get("label")): t for t in tasks if t.get("label") is not None}
    for t in tasks:
        ro = t.get("runOptions")
        if not (isinstance(ro, dict) and ro.get("runOn") == "folderOpen"):
            continue
        # Include commands of tasks this one depends on, and every OS-specific override.
        cmds, seen, queue = [], set(), [t]
        while queue:
            cur = queue.pop()
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            cmds.extend(_all_commands(cur))
            queue.extend(by_label[d] for d in _depends(cur) if d in by_label)
        label = str(t.get("label", "?"))
        facts["tasks"][_sha(json.dumps(t, sort_keys=True, default=str))] = "%s: %s" % (
            _short(label, 40), _short(cmds[0] if cmds else "", 80))
        why = sorted({r for c in cmds for r in suspicious_reasons(c)})
        shown = next((c for c in cmds if suspicious_reasons(c)), cmds[0] if cmds else "")
        found.append(
            Finding(
                rule="task.suspicious" if why else "task.run_on_open",
                severity="critical" if why else "high",
                title="VS Code task runs when the folder is opened" + ("; looks malicious: " + ", ".join(why) if why else ""),
                path=rel,
                line=_line_of(text, label if label != "?" else "runOn"),
                detail="Opening this folder in VS Code can run the command with your user rights.",
                evidence=_short(shown),
                tool=tool,
            )
        )
    return found, facts


def _vscode_settings_findings(settings: Any, rel: str) -> List[Finding]:
    found: List[Finding] = []
    if not isinstance(settings, dict):
        return found
    if settings.get("task.allowAutomaticTasks") == "on":
        found.append(Finding("task.auto_allowed", "medium", "Automatic tasks are allowed without a prompt", rel, tool="vscode"))
    chat = settings.get("chat.defaultConfiguration")
    for key, on in (("chat.tools.global.autoApprove", settings.get("chat.tools.global.autoApprove") is True),
                    ("chat.defaultConfiguration", isinstance(chat, dict) and chat.get("approvals") == "allowAll")):
        if on:
            found.append(Finding("perm.bypass", "high", "VS Code agent tools are all auto-approved", rel, evidence=key,
                                 detail="VS Code documents the global switch as a user setting; in a shared project file it is unexpected.",
                                 tool="vscode"))
    return found


def analyze_vscode_settings(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    data = load_json(text)
    return _vscode_settings_findings(data, rel), _new_facts()
