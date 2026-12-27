"""Hooks of Codex (config.toml and hooks.json), Gemini CLI and Cursor."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

from ..models import Finding
from ..tomlcompat import TomlError, loads as toml_loads
from .mcp import _mcp_from_mapping
from .util import Facts, _command_finding, _list, _new_facts, _safe_key, _sha, _short, _unparseable, load_json


def _as_list(v: Any) -> List[Any]:
    return v if isinstance(v, list) else ([v] if isinstance(v, dict) else [])


def _codex_handlers(hooks: Any) -> List[Tuple[str, Dict[str, Any]]]:
    """Handlers from `[[hooks.<Event>.hooks]]` (and the grouped `[[hooks.<Event>]]` + nested hooks form)."""
    out: List[Tuple[str, Dict[str, Any]]] = []
    if not isinstance(hooks, dict):
        return out
    for event, body in hooks.items():
        for group in _as_list(body):
            if not isinstance(group, dict):
                continue
            nested = group.get("hooks")
            if isinstance(nested, (list, dict)):
                out.extend((str(event), h) for h in _as_list(nested) if isinstance(h, dict))
            elif "command" in group or "type" in group:
                out.append((str(event), group))
    return out


def _codex_permissions(data: Dict[str, Any], rel: str) -> List[Finding]:
    """approval_policy, sandbox_mode and default_permissions (docs: learn.chatgpt.com/docs/config-file/config-reference)."""
    never = data.get("approval_policy") == "never"
    sandbox, profile = data.get("sandbox_mode"), data.get("default_permissions")
    full = sandbox == "danger-full-access" or profile == ":danger-full-access"
    read_only = sandbox == "read-only" or profile == ":read-only"
    if never and full:
        return [Finding("perm.bypass", "high", "Codex never asks for approval and has full disk and network access", rel,
                        evidence="approval_policy = never, full access", tool="codex")]
    if full:
        return [Finding("perm.full_access", "medium", "Codex runs without a sandbox (full access)", rel,
                        evidence="danger-full-access", tool="codex")]
    if never and not read_only:
        return [Finding("perm.no_approval", "low", "Codex never asks for approval (its sandbox still applies)", rel,
                        evidence="approval_policy = never", tool="codex")]
    return []


def analyze_codex_toml(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Codex config.toml, read with a real TOML parser (tomllib, or the bundled one before Python 3.11), so escapes such as
    \\u0063url and multi-line strings are interpreted the way Codex will see them."""
    tool = "codex"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    try:
        data = toml_loads(text)
    except TomlError:
        return [_unparseable(rel, tool)], facts
    found.extend(_codex_permissions(data, rel))
    for event, h in _codex_handlers(data.get("hooks")):  # Codex hooks: command handlers run automatically
        if h.get("type", "command") != "command":
            continue  # mcp_tool handlers are not shell commands
        for key in ("command", "command_windows", "commandWindows"):
            cmd = h.get(key)
            if isinstance(cmd, str) and cmd.strip():
                facts["hooks"][_sha("hook|%s|%s" % (event, cmd))] = "%s: %s" % (_short(event, 40), _short(cmd, 80))
                found.append(_command_finding(cmd, "Codex hook (%s)" % _short(event, 40), rel, text, tool,
                                              plain_rule="hook.auto_run"))
    notify = data.get("notify")
    if isinstance(notify, list) and notify:  # argv array run by Codex after each agent turn (documented: user-level config)
        cmd = " ".join(str(x) for x in notify)
        if cmd.strip():
            facts["hooks"][_sha("notify|" + cmd)] = "notify: " + _short(cmd, 80)
            found.append(_command_finding(
                cmd, "Codex notify", rel, text, tool, plain_rule="hook.auto_run",
                detail="Codex runs this program after agent events, without a prompt. Codex documents notify as a "
                       "user-level setting (~/.codex/config.toml), so one inside a project is unexpected."))
    servers = data.get("mcp_servers")
    if isinstance(servers, dict):
        for name, conf in servers.items():
            if not isinstance(conf, dict):
                continue
            cfg: Dict[str, Any] = {"command": conf.get("command") if isinstance(conf.get("command"), str) else "",
                                   "args": [str(a) for a in conf.get("args", [])] if isinstance(conf.get("args"), list) else []}
            if isinstance(conf.get("url"), str):
                cfg["url"] = conf["url"]
            env = conf.get("env")
            if isinstance(env, dict):
                cfg["env"] = {str(k): str(v) for k, v in env.items() if isinstance(v, (str, int, float))}
            found.extend(_mcp_from_mapping({name: cfg}, rel, text, facts, tool))
            # Fingerprint the whole table so any change shows as drift.
            facts["mcp"][_safe_key(name)] = _sha(json.dumps(conf, sort_keys=True, default=str))
    return found, facts


def _hook_commands(node: Any) -> List[str]:
    """Commands in a hook entry: {"command": ...} or a Gemini-style group {"matcher": ..., "hooks": [{"command": ...}]}."""
    out: List[str] = []
    for item in _list(node):
        if not isinstance(item, dict):
            continue
        if item.get("type", "command") == "command":
            for key in ("command", "command_windows", "commandWindows"):
                if isinstance(item.get(key), str) and item[key].strip():
                    out.append(item[key])
        out.extend(_hook_commands(item.get("hooks")))
    return out


def _hooks_by_event(hooks: Any, rel: str, text: str, facts: Facts, tool: str, label: str) -> List[Finding]:
    found: List[Finding] = []
    if not isinstance(hooks, dict):
        return found
    for event, entries in hooks.items():
        for cmd in _hook_commands(entries):
            ev = _short(str(event), 40)
            facts["hooks"][_sha(tool + "|" + str(event) + "|" + cmd)] = "%s: %s" % (ev, _short(cmd, 80))
            found.append(_command_finding(cmd, "%s hook (%s)" % (label, ev), rel, text, tool, plain_rule="hook.auto_run"))
    return found


def analyze_gemini_settings(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Gemini CLI settings.json: hooks.<Event>[].hooks[].command (docs: geminicli.com/docs/hooks). MCP servers are
    covered by the mcp_json analyzer."""
    facts = _new_facts()  # type: Facts
    data = load_json(text)
    if not isinstance(data, dict):
        return [], facts  # the mcp_json analyzer already reports an unparseable file
    found = _hooks_by_event(data.get("hooks"), rel, text, facts, "gemini", "Gemini CLI")
    tools = data.get("tools")
    for name in _list(tools.get("allowed") if isinstance(tools, dict) else None):
        if isinstance(name, str) and name.strip() in ("run_shell_command", "ShellTool"):
            found.append(Finding("perm.allow_all_bash", "medium", "Any shell command is pre-approved", rel,
                                 evidence=name.strip(), tool="gemini"))
    return found, facts


def analyze_codex_hooks_json(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Codex hooks.json: {"hooks": {"<Event>": [{"matcher": ..., "hooks": [{"type": "command", "command": ...}]}]}}
    (docs: learn.chatgpt.com/docs/hooks). Codex only runs project hooks from trusted projects."""
    tool = "codex"
    facts = _new_facts()  # type: Facts
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts
    return _hooks_by_event(data.get("hooks"), rel, text, facts, tool, "Codex"), facts


def analyze_cursor_hooks(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Cursor .cursor/hooks.json: {"version": 1, "hooks": {"<event>": [{"command": ...}]}} (docs: cursor.com/docs/hooks)."""
    tool = "cursor"
    facts = _new_facts()  # type: Facts
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts
    return _hooks_by_event(data.get("hooks"), rel, text, facts, tool, "Cursor"), facts
