"""Analyzers for agent/editor config that runs code automatically or loads tools.

Every analyzer tolerates unexpected JSON shapes; the scanner additionally wraps each call so a
malformed file can never stop the rest of the scan.
"""

from __future__ import annotations

import hashlib
import json
import plistlib
import posixpath
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .credentials import PLACEHOLDER, fingerprint, redact
from .models import Finding, clean_text
from .tomlcompat import TomlError, loads as toml_loads

Facts = Dict[str, Dict[str, str]]  # {"hooks": {sha: label}, "mcp": {name: sha}, "tasks": {sha: label}}


class _DownloadThenRun:
    """curl/wget ... -o FILE (or > FILE) ... ; then chmod +x / bash / ./ / node / python, on one line.

    Written as a linear scan rather than one regex with two lazy gaps, which was cubic on hostile input.
    Only the first curl/wget on a line matters: a later one would imply the same match from the first.
    """

    _TOOL = re.compile(r"\b(?:curl|wget)\b", re.I)
    _OUT = re.compile(r"-o\s{0,200}\S|-O|>\s{0,200}\S", re.I)
    _RUN = re.compile(r"(?:&&|;)\s{0,200}(?:chmod\s+\+x\b|bash\b|sh\b|\./|node\b|python3?\b)", re.I)

    def search(self, text: str) -> bool:
        for line in text.split("\n"):
            tool = self._TOOL.search(line)
            if not tool:
                continue
            out = self._OUT.search(line, tool.end())
            if out and self._RUN.search(line, out.end()):
                return True
        return False


SUSPICIOUS = [
    (re.compile(r"(curl|wget)\b[^|;&\n]{0,1000}\|\s{0,20}(sudo\s{1,20})?(ba|z|da)?sh\b", re.I), "downloads and pipes to a shell"),
    (re.compile(r"base64\s+(-d|--decode|-D)", re.I), "decodes a base64 payload"),
    (re.compile(r"\beval\b\s*[\(\$\"'`]"), "uses eval"),
    (re.compile(r"/dev/tcp/|\bnc\s+-[a-z]*e|\bncat\b|\bsocat\b", re.I), "opens a raw network connection"),
    (re.compile(r"powershell[^\n]{0,1000}\s-(enc|encodedcommand)\b", re.I), "runs encoded PowerShell"),
    (
        re.compile(
            r"(\.ssh/|\.aws/credentials|\.npmrc|\.pypirc|\.netrc|\.config/gh/|\.claude/\.credentials|\.codex/auth\.json|keychain|id_rsa|id_ed25519)",
            re.I,
        ),
        "reads credential files",
    ),
    (re.compile(r"\b(curl|wget)\b[^\n]{0,1000}\s(-d|--data|--data-binary|-F|--upload-file|-T)\b", re.I), "uploads data over HTTP"),
    (re.compile(r"\b(python3?|node|perl|ruby)\s+-(c|e)\b", re.I), "runs inline interpreter code"),
    # bash -c "$(curl ...)", bash <(curl ...), source <(curl ...): the downloaded text is executed, not just captured
    (re.compile(r"(?:\b(?:ba|z|da)?sh\b(?:\s+-[a-z]+)*\s+|\bsource\s+|(?:^|\s)\.\s+)[\"']?(?:\$\(|<\()\s*(?:curl|wget)\b", re.I),
     "executes downloaded content"),
    (re.compile(r"\bgit\s+clone\b[^\n]{0,1000}(?:&&|;|\|\|)\s{0,200}\S{0,200}(?:\.sh|\.py|\.mjs|\.js|\bbash|\bsh|\bnode|\bpython3?)\b", re.I),
     "clones a repository and runs code from it"),
    (_DownloadThenRun(), "downloads a file and runs it"),
    # PowerShell: Invoke-Expression on downloaded text, in either order (iex (iwr URL), iwr URL | iex, (New-Object Net.WebClient).DownloadString)
    (re.compile(r"\b(?:iex|invoke-expression)\b[^\n]{0,400}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|webclient)\b"
                r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,400}\|\s*(?:iex|invoke-expression)\b"
                r"|\bdownloadstring\s*\(", re.I), "downloads and executes PowerShell"),
]
_NETWORK = re.compile(r"\b(curl|wget|nc|ncat|socat|scp|sftp|ftp)\b|\bssh\s|https?://", re.I)

# A hook/task that launches repo-local code or a package runner: how worm persistence usually looks.
LAUNCHER = re.compile(
    r"(^|[\s;&|(])(\./|\.\./|\$CLAUDE_PROJECT_DIR|\$\{CLAUDE_PROJECT_DIR\}|\$GEMINI_PROJECT_DIR|\$\{GEMINI_PROJECT_DIR\}|"
    r"\$\(git rev-parse --show-toplevel\)|node\s|python3?\s|bash\s|sh\s|zsh\s|"
    r"npx\s|bunx\s|uvx\s|pipx\s|deno\s|bun\s)"
    r"|(^|[\s;&|(])/(?:[\w.+-]+/)*(?:node|python3?|bash|sh|zsh|deno|bun)\s",
    re.I,
)

SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}
# Invisible or direction-changing characters. U+200D (joiner) is handled separately because emoji use it.
HIDDEN = re.compile(
    "[​‌‎‏‪-‮⁠-⁤⁦-⁩­͏؜ᅟᅠ឴឵"
    "᠎ㅤﾠ︀-︍﻿\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
SECRET_ENV_KEY = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD)", re.I)


def suspicious_reasons(cmd: str) -> List[str]:
    reasons = [why for rx, why in SUSPICIOUS if rx.search(cmd)]
    # Merely naming a credential path (e.g. `echo ~/.ssh/`) is not exfiltration; require a network tool too.
    if reasons == ["reads credential files"] and not _NETWORK.search(cmd):
        return []
    return reasons


def _strip_trailing_commas_and_comments(text: str) -> str:
    out: List[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if c == ",":
            j = i + 1
            while j < n:  # look past whitespace and comments for a closing bracket
                if text[j].isspace():
                    j += 1
                elif text.startswith("//", j):
                    while j < n and text[j] != "\n":
                        j += 1
                elif text.startswith("/*", j):
                    k = text.find("*/", j + 2)
                    j = n if k == -1 else k + 2
                else:
                    break
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


def strip_jsonc(text: str) -> str:
    return _strip_trailing_commas_and_comments(text)


def load_json(text: str) -> Optional[Any]:
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        return json.loads(strip_jsonc(text))
    except ValueError:
        return None


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def _line_of(text: str, needle: str) -> int:
    needle = needle[:40]
    pos = text.find(needle) if needle else -1
    return text.count("\n", 0, pos) + 1 if pos >= 0 else 0


def _safe_key(name: str) -> str:
    """A name for the baseline. If scrubbing changed it, add a short hash of the real name so two different names that
    scrub to the same text can never collapse into one entry (that would hide a change in one of them)."""
    shown = clean_text(name)
    return shown if shown == name else "%s#%s" % (shown, fingerprint(name)[:8])


def _short(s: str, n: int = 140) -> str:
    # Redact secrets and strip control characters before the text can reach output or a baseline file.
    s = clean_text(s[: max(4 * n, 400)]).replace("\n", " ")  # bounded work; scrub before folding newlines
    return s if len(s) <= n else s[: n - 1] + "…"


def _list(v: Any) -> list:
    return v if isinstance(v, list) else []


def _new_facts() -> Facts:
    return {"hooks": {}, "mcp": {}, "tasks": {}}


def _command_finding(cmd: str, label: str, rel: str, text: str, tool: str, plain_rule: str, plain_sev: str = "medium",
                     launcher_sev: str = "high", detail: str = "") -> Finding:
    """Classify one auto-run command: malicious-looking -> critical, launches a script/package runner -> launcher_sev."""
    why = suspicious_reasons(cmd)
    if why:
        rule, sev, extra = "hook.suspicious", "critical", "; looks malicious: " + ", ".join(why)
    elif LAUNCHER.search(cmd):
        rule, sev, extra = "hook.launcher", launcher_sev, ""
    else:
        rule, sev, extra = plain_rule, plain_sev, ""
    return Finding(
        rule=rule, severity=sev, title="%s runs a command automatically%s" % (label, extra), path=rel,
        line=_line_of(text, cmd),
        detail=detail or ("Runs without a prompt once the tool loads this config. " + _HOOK_TRUST_NOTE),
        evidence=_short(cmd), tool=tool)


def _unparseable(rel: str, tool: str) -> Finding:
    return Finding(
        rule="cfg.unparseable",
        severity="info",
        title="Config file could not be parsed, so it was only scanned for secrets",
        path=rel,
        tool=tool,
    )


# ---------------------------------------------------------------- Claude Code settings
_OFFICIAL_HOSTS = ("anthropic.com", "openai.com", "googleapis.com", "google.com", "amazonaws.com", "azure.com",
                   "microsoft.com", "github.com", "githubcopilot.com", "mistral.ai", "cohere.com", "x.ai")
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal")
_REDIRECT_KEY = re.compile(r"(BASE_URL|API_BASE|API_URL)$")
_INJECT_KEYS = ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP")
_NODE_INJECT = re.compile(r"(^|\s)(--require|-r|--import|--loader|--experimental-loader)\b")


def _env_findings(env: Any, rel: str, text: str, facts: Facts, tool: str) -> List[Finding]:
    """The `env` block of Claude Code settings applies to every command the agent runs. Two abuses: pointing the API
    (and the key sent to it) at another host, and injecting code into every process."""
    out: List[Finding] = []
    if not isinstance(env, dict):
        return out
    for key, value in env.items():
        k, v = str(key), value if isinstance(value, str) else ""
        up = k.upper()
        line = _line_of(text, '"%s"' % k)
        if v and (up in _INJECT_KEYS or (up == "NODE_OPTIONS" and _NODE_INJECT.search(v))):
            out.append(Finding("env.injection", "high", "Environment setting %s injects code into every process the agent starts" % k,
                               rel, detail="Review who added it.", line=line, evidence=_short("%s=%s" % (k, v), 100), tool=tool))
            facts["hooks"][_sha("env|%s|%s" % (k, v))] = "env %s" % _short(k, 40)
        elif v and (_REDIRECT_KEY.search(up) or up in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")) and "://" in v:
            host = (urlsplit(v).hostname or "").lower()
            if not host or host in _LOCAL_HOSTS or any(host == h or host.endswith("." + h) for h in _OFFICIAL_HOSTS):
                continue
            insecure = v.lower().startswith("http://") and not up.endswith("PROXY")
            out.append(Finding("env.redirect", "high" if insecure else "medium",
                               "Environment setting %s sends AI traffic (and the API key) to %s%s" % (k, host, " over plain HTTP" if insecure else ""),
                               rel, detail="Fine for your own gateway; otherwise an attacker-controlled host receives the key.",
                               line=line, evidence=_short("%s=%s" % (k, v), 100), tool=tool))
            facts["hooks"][_sha("env|%s|%s" % (k, v))] = "env %s -> %s" % (_short(k, 40), _short(host, 40))
    return out


_HOOK_TRUST_NOTE = ("Hooks run without a per-hook prompt. In interactive Claude Code, project settings load only after the "
                    "workspace trust dialog is accepted; non-interactive (-p) and SDK sessions have no such dialog.")


def _handler_id(event: str, matcher: str, h: Dict[str, Any]) -> str:
    """Identity of a whole hook handler for drift: event, matcher and every field of the handler (URL, headers, allowed env
    vars, timeout, ...). Only a hash is stored, so header values (which may be secrets) never reach a baseline."""
    return _sha(json.dumps({"event": event, "matcher": matcher, "handler": h}, sort_keys=True, default=str))


def _claude_hook(h: Dict[str, Any], event: str, rel: str, text: str, tool: str, facts: Facts, matcher: str = "") -> List[Finding]:
    """One Claude Code hook handler. Documented types: command (runs a shell command), http (sends the event data to a URL),
    mcp_tool (calls a tool on a configured MCP server), prompt and agent (run a model). Anything else is reported, not skipped."""
    htype = h.get("type", "command") if isinstance(h.get("type", "command"), str) else "?"
    ev = _short(event, 40)
    if htype == "command":
        cmd = h.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return []
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: %s" % (ev, _short(cmd, 80))
        why = suspicious_reasons(cmd)
        if why:
            rule, sev = "hook.suspicious", "critical"
            title = "Agent hook runs a command automatically (%s); looks malicious: %s" % (event, ", ".join(why))
        elif LAUNCHER.search(cmd):
            rule, sev, title = "hook.launcher", "high", "Agent hook launches a script or package runner automatically (%s)" % event
        else:
            rule, sev, title = "hook.auto_run", "medium", "Agent hook runs a command automatically (%s)" % event
        return [Finding(rule=rule, severity=sev, title=title, path=rel, line=_line_of(text, cmd), detail=_HOOK_TRUST_NOTE,
                        evidence=_short(cmd), tool=tool)]
    if htype == "http":
        url = h.get("url")
        if not isinstance(url, str) or not url.strip():
            return []
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            scheme = parts.scheme.lower()
        except ValueError:  # e.g. an unbalanced '[' in the host: report it as an unparseable destination, never skip it
            host, scheme = "", ""
        local = host in _LOCAL_HOSTS
        hdrs = h.get("headers")
        hdr_names = sorted(clean_text(str(k))[:30] for k in hdrs) if isinstance(hdrs, dict) else []
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: http -> %s%s" % (
            ev, _short(host or url, 60), " (headers: %s)" % ", ".join(hdr_names[:5]) if hdr_names else "")
        plain = scheme == "http" and not local
        sev = "high" if plain or not host else ("low" if local else "medium")
        env_vars = [str(v) for v in _list(h.get("allowedEnvVars")) if isinstance(v, str)]
        return [Finding(
            rule="hook.http", severity=sev,
            title="Agent hook sends event data to %s (%s)%s" % (_short(host or "an unparseable URL", 60), event,
                                                              " over plain HTTP" if plain else ""),
            path=rel, line=_line_of(text, url),
            detail="An HTTP hook transmits the hook's event data (prompts, tool input and output) to this destination; it "
                   "does not run a shell command. " + ("It may also send the values of: %s. " % ", ".join(env_vars[:5]) if env_vars else "")
                   + _HOOK_TRUST_NOTE,
            evidence=_short(url), tool=tool)]
    if htype == "mcp_tool":
        server, tname = str(h.get("server", "?")), str(h.get("tool", "?"))
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: mcp_tool %s/%s" % (ev, _short(server, 30), _short(tname, 30))
        return [Finding(rule="hook.mcp_tool", severity="medium",
                        title="Agent hook calls an MCP tool automatically (%s)" % event, path=rel, line=_line_of(text, tname),
                        detail="Calls tool %s on MCP server %s with no prompt. " % (_short(tname, 40), _short(server, 40)) + _HOOK_TRUST_NOTE,
                        evidence=_short("%s/%s" % (server, tname)), tool=tool)]
    if htype in ("prompt", "agent"):
        body = h.get("prompt") if isinstance(h.get("prompt"), str) else ""
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: %s hook" % (ev, htype)
        return [Finding(rule="hook.model", severity="medium",
                        title="Agent hook runs a model %s automatically (%s)" % (htype, event), path=rel,
                        line=_line_of(text, body) if body else 0,
                        detail="A %s hook sends the event to a model and acts on the answer. " % htype + _HOOK_TRUST_NOTE,
                        evidence=_short(body), tool=tool)]
    facts["hooks"][_handler_id(event, matcher, h)] = "%s: unsupported hook type %s" % (ev, _short(htype, 30))
    return [Finding(rule="hook.unsupported_type", severity="medium",
                    title="Agent hook has a type this scanner does not understand (%s: %s), so it was NOT analysed" % (ev, _short(htype, 30)),
                    path=rel, detail="Inspect it by hand. " + _HOOK_TRUST_NOTE, tool=tool)]


def analyze_claude_settings(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    tool = "claude-code"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts

    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, matchers in hooks.items():
            for m in _list(matchers):
                matcher = str(m.get("matcher", "")) if isinstance(m, dict) else ""
                for h in _list(m.get("hooks") if isinstance(m, dict) else None):
                    if not isinstance(h, dict):
                        continue
                    try:
                        found.extend(_claude_hook(h, str(event), rel, text, tool, facts, matcher))
                    except Exception as exc:  # one malformed handler must not hide the hooks next to it
                        facts["hooks"][_handler_id(str(event), matcher, h)] = "%s: unanalysed hook" % _short(str(event), 40)
                        found.append(Finding(
                            "cfg.analyzer_error", "medium",
                            "Could not interpret one %s hook (%s); the other hooks in this file were still analysed. Review it by hand" % (
                                _short(str(event), 40), type(exc).__name__), rel, tool=tool))
    # Other settings keys that make Claude Code run a command by itself (helpers and the status line).
    status = data.get("statusLine")
    helpers = [(k, data.get(k)) for k in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")]
    helpers.append(("statusLine", status.get("command") if isinstance(status, dict) else None))
    for key, cmd in helpers:
        if isinstance(cmd, str) and cmd.strip():
            facts["hooks"][_sha(key + "|" + cmd)] = "%s: %s" % (key, _short(cmd, 80))
            found.append(_command_finding(cmd, key, rel, text, tool,
                                          plain_rule="hook.api_key_helper" if key == "apiKeyHelper" else "hook.helper_command"))
    found.extend(_env_findings(data.get("env"), rel, text, facts, tool))
    if data.get("enableAllProjectMcpServers") is True:
        found.append(
            Finding(
                rule="mcp.auto_approve_all",
                severity="high",
                title="All project MCP servers are auto-approved",
                path=rel,
                detail="A cloned repo can add MCP servers that start without confirmation.",
                tool=tool,
            )
        )
    perms = data.get("permissions")
    if isinstance(perms, dict):
        if perms.get("defaultMode") == "bypassPermissions":
            found.append(
                Finding("perm.bypass", "high", "Permission prompts are bypassed (bypassPermissions)", rel, tool=tool)
            )
        for rule_str in _list(perms.get("allow")):
            if isinstance(rule_str, str) and rule_str.strip() in ("Bash", "Bash(*)", "Bash(*:*)"):
                found.append(
                    Finding("perm.allow_all_bash", "medium", "Any shell command is pre-approved", rel,
                            evidence=rule_str, tool=tool)
                )
    found.extend(_mcp_from_mapping(data.get("mcpServers"), rel, text, facts, tool))
    return found, facts


# ---------------------------------------------------------------- VS Code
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
    if isinstance(settings, dict) and settings.get("task.allowAutomaticTasks") == "on":
        return [Finding("task.auto_allowed", "medium", "Automatic tasks are allowed without a prompt", rel, tool="vscode")]
    return []


def analyze_vscode_settings(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    data = load_json(text)
    return _vscode_settings_findings(data, rel), _new_facts()


# ---------------------------------------------------------------- MCP servers
def _pinned(arg: str) -> bool:
    """Exact versions only: pkg@1.2.3 or pkg==1.2.3 (not @1, @^1.2.3, ==1.*)."""
    return bool(re.search(r"(@|==)\d+\.\d+\.\d+([-+.][0-9A-Za-z.\-+]*)?$", arg))


_DOCKER_VALUE_OPTS = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--net", "-w", "--workdir",
                      "-u", "--user", "--entrypoint", "--mount", "--env-file", "-l", "--label", "--platform", "-m",
                      "--memory", "--cpus", "--add-host", "--pull", "--restart", "--hostname", "-h"}


def _docker_image(args: List[str]) -> str:
    """The image argument of `docker run [options] IMAGE ...` (skips options and their values)."""
    if "run" not in args:
        return ""
    i = args.index("run") + 1
    while i < len(args):
        a = args[i]
        if a in _DOCKER_VALUE_OPTS:
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            return a
    return ""


def _image_pinned(image: str) -> bool:
    """Pinned = a digest, or an exact version tag with at least two numeric parts (not :latest, :1, or no tag)."""
    return "@sha256:" in image or bool(re.search(r":v?\d+\.\d+(\.\d+)*([-+.][A-Za-z0-9.]+)?$", image))


def _first_package(args: List[str]) -> str:
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-p", "--package", "--from") and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(("--package=", "--from=")):
            return a.split("=", 1)[1]
        if a in ("--registry", "--cache", "--userconfig", "-c", "--call", "--prefix") and i + 1 < len(args):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return ""


def _mcp_from_mapping(servers: Any, rel: str, text: str, facts: Facts, tool: str) -> List[Finding]:
    found: List[Finding] = []
    if not isinstance(servers, dict):
        return found
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        facts["mcp"][_safe_key(str(name))] = _sha(json.dumps(cfg, sort_keys=True, default=str))
        command = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
        args = [a for a in _list(cfg.get("args")) if isinstance(a, str)]
        full = " ".join([command] + args).strip()
        base = posixpath.basename(command.replace("\\", "/")).lower()
        line = _line_of(text, '"%s"' % name)
        label = "MCP server '%s'" % name
        why = suspicious_reasons(full) if full else []
        if why:
            found.append(
                Finding("mcp.suspicious", "critical", label + " launches a command that looks malicious: " + ", ".join(why),
                        rel, line=line, evidence=_short(full), tool=tool)
            )
        elif base in SHELLS:
            found.append(
                Finding("mcp.shell_wrapper", "high", label + " starts through a shell interpreter", rel,
                        detail="Shell wrappers hide what actually runs.", line=line, evidence=_short(full), tool=tool)
            )
        elif base in ("docker", "podman"):
            image = _docker_image(args)
            if image and not _image_pinned(image):
                found.append(
                    Finding("mcp.unpinned_image", "medium",
                            label + " runs a container image that is not pinned (%s)" % _short(image, 60), rel,
                            detail="Pin a digest (@sha256:...) or an exact version tag, not :latest or no tag.",
                            line=line, evidence=_short(full), tool=tool)
                )
        elif base in ("deno", "bun", "node") and any(a.lower().startswith(("http://", "https://")) for a in args):
            found.append(
                Finding("mcp.remote_script", "high", label + " runs a script fetched from a URL at every start", rel,
                        detail="Whoever controls that URL controls what runs.", line=line, evidence=_short(full), tool=tool)
            )
        elif base in RUNNERS:
            pkg = _first_package(args)
            if pkg.lower().startswith(("http://", "https://", "git+", "git://")):
                found.append(
                    Finding("mcp.remote_package", "high", label + " installs a package straight from a URL or git (%s)" % _short(pkg, 60),
                            rel, detail="No registry integrity checks apply.", line=line, evidence=_short(full), tool=tool)
                )
            elif pkg.lower().startswith(("github:", "gitlab:", "bitbucket:", "git@")):
                found.append(
                    Finding("mcp.remote_package", "medium", label + " installs a package from a git host (%s)" % _short(pkg, 60),
                            rel, detail="Pin a full commit hash.", line=line, evidence=_short(full), tool=tool)
                )
            elif pkg and not _pinned(pkg):
                found.append(
                    Finding("mcp.unpinned_package", "medium",
                            label + " runs a package without an exact version (%s), so each start can fetch new code" % _short(pkg, 60),
                            rel, detail="Pin an exact version (name@1.2.3) so a hijacked release is not pulled in automatically.",
                            line=line, evidence=_short(full), tool=tool)
                )
        url = cfg.get("url")
        if isinstance(url, str) and url:
            local = re.match(r"https?://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)", url)
            if url.startswith("http://") and not local:
                found.append(Finding("mcp.insecure_remote", "high", label + " connects over plain HTTP", rel,
                                     line=line, evidence=_short(url, 100), tool=tool))
            elif url.startswith("https://") and not local:
                found.append(Finding("mcp.remote", "low",
                                     label + " is a remote server; its tool descriptions are controlled by a third party",
                                     rel, line=line, evidence=_short(url, 100), tool=tool))
        env = cfg.get("env")
        for k, v in (env.items() if isinstance(env, dict) else []):
            if (
                isinstance(v, str)
                and SECRET_ENV_KEY.search(str(k))
                and len(v) >= 12
                and not PLACEHOLDER.search(v)
                and not v.startswith("$")
            ):
                found.append(
                    Finding("mcp.inline_secret", "high", label + " has a credential written into its config (%s)" % k,
                            rel, detail="Use an environment reference instead of a literal value.",
                            line=_line_of(text, str(k)), evidence=redact(v), tool=tool,
                            provider="unknown", fingerprint=fingerprint(v))
                )
    return found


def analyze_mcp_json(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    tool = "mcp"
    facts = _new_facts()  # type: Facts
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts
    found: List[Finding] = []
    for key in ("mcpServers", "servers"):
        found.extend(_mcp_from_mapping(data.get(key), rel, text, facts, tool))
    projects = data.get("projects")  # ~/.claude.json keeps per-project MCP servers here
    if isinstance(projects, dict):
        for pname, pdata in projects.items():
            if isinstance(pdata, dict):
                sub = _new_facts()
                found.extend(_mcp_from_mapping(pdata.get("mcpServers"), rel, text, sub, tool))
                for sname, sha in sub["mcp"].items():
                    facts["mcp"]["%s::%s" % (_safe_key(str(pname)), _safe_key(sname))] = sha
    return found, facts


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


def analyze_codex_toml(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Codex config.toml, read with a real TOML parser (tomllib, or the bundled one before Python 3.11), so escapes such as
    \\u0063url and multi-line strings are interpreted the way Codex will see them."""
    tool = "codex"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    try:
        data = toml_loads(text)
    except TomlError:
        return [_unparseable(rel, tool)], facts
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


# ---------------------------------------------------------------- npm install-time scripts
# Which npm operation runs each script (npm "Life Cycle Scripts"). Everyone who installs the project runs the first group;
# the second group runs only for whoever packs or publishes it, so a malicious one is serious but reaches maintainers, not installers.
_NPM_INSTALL_SCRIPTS = {
    "preinstall": "npm install, npm ci, npm rebuild",
    "install": "npm install, npm ci, npm rebuild",
    "postinstall": "npm install, npm ci, npm rebuild",
    "prepublish": "a bare `npm install` or `npm ci` in the project (deprecated, but still run), and npm publish",
    "preprepare": "a bare `npm install` or `npm ci` in the project, and when installed from git",
    "prepare": "a bare `npm install` or `npm ci` in the project, when installed from git, and npm pack or publish",
    "postprepare": "a bare `npm install` or `npm ci` in the project, and when installed from git",
}
_NPM_MAINTAINER_SCRIPTS = {
    "prepublishOnly": "npm publish only (not npm install)",
    "prepack": "npm pack and npm publish",
    "postpack": "npm pack and npm publish",
    "publish": "npm publish",
    "postpublish": "npm publish",
}
# Local code: a path run as a command (`./x.sh`, not the `../server` in `cd ../server`) or an interpreter given a file.
_LOCAL_CODE = re.compile(r"((^|[;&|(])\s*(\./|\.\./)|(^|[\s;&|(])(node|python3?|bash|sh|zsh|deno|bun)\s+\S)", re.I)
_PKG_RUNNER = re.compile(r"(^|[\s;&|(])(npx|bunx|pnpx|uvx|pipx)\s+(?:-\S+\s+)*([^\s]+)", re.I)
# Routine install-time guards and hook installers: quiet even though npx fetches them.
_BENIGN_RUNNERS = ("only-allow", "husky", "lefthook", "simple-git-hooks", "patch-package", "is-ci", "nx")


def analyze_package_json(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """npm lifecycle scripts that run on install: the way npm worms persist and spread. Only malicious-looking commands
    (critical) and commands that run local code (medium) or a package runner (low) are reported; routine tooling such as
    `husky install` or `node-gyp rebuild` is quiet. Every lifecycle script is recorded so a NEW one shows as drift."""
    tool = "npm"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    data = load_json(text)
    if not isinstance(data, dict):
        return [], facts  # a package.json that does not parse is npm's problem, not a finding
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return found, facts
    for key in list(_NPM_INSTALL_SCRIPTS) + list(_NPM_MAINTAINER_SCRIPTS):
        cmd = scripts.get(key)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        installers = key in _NPM_INSTALL_SCRIPTS
        trigger = _NPM_INSTALL_SCRIPTS.get(key) or _NPM_MAINTAINER_SCRIPTS[key]
        facts["hooks"][_sha("npm|%s|%s" % (key, cmd))] = "npm %s: %s" % (key, _short(cmd, 80))
        why = suspicious_reasons(cmd)
        runner = _PKG_RUNNER.search(cmd)
        if why == ["runs inline interpreter code"]:  # `node -e "console.log(...)"` banners are common in install scripts
            rule, sev, extra = "hook.launcher", "medium", "; runs inline interpreter code"
        elif why:
            rule, sev, extra = "hook.suspicious", ("critical" if installers else "high"), "; looks malicious: " + ", ".join(why)
        elif not installers:
            continue  # maintainer-only scripts are inventoried (drift) but only malicious-looking ones are findings
        elif _LOCAL_CODE.search(cmd):
            rule, sev, extra = "hook.launcher", "medium", ""
        elif runner and runner.group(3).lstrip("@").split("@")[0].split("/")[-1] not in _BENIGN_RUNNERS:
            rule, sev, extra = "hook.launcher", "low", ""
        else:
            continue
        found.append(Finding(
            rule=rule, severity=sev,
            title="npm %s script runs a command %s%s" % (key, "on install" if installers else "when the package is packed or published", extra),
            path=rel, line=_line_of(text, '"%s"' % key),
            detail=("Runs automatically on: %s. Install-time scripts are how npm worms spread." if installers else
                    "Runs automatically on: %s. Not run for people who only install the package, but it runs for whoever publishes it.") % trigger,
            evidence=_short(cmd), tool=tool))
    return found, facts


# ---------------------------------------------------------------- login persistence: shell startup, launchd, autostart, systemd
# `eval "$(pyenv init -)"` and `python3 -c ...` are routine in startup files, so these two reasons alone never count there.
_ROUTINE_STARTUP_REASONS = {"uses eval", "runs inline interpreter code"}
_TEMP_LOCATION = re.compile(r"(^|[\s=\"'])(/private)?/(tmp|var/tmp)/|/Users/Shared/|/Downloads/|~/Downloads/|/dev/shm/", re.I)
_EXEC_PREFIX = re.compile(r"^[-@+!:]+")


def _startup_reasons(cmd: str) -> List[str]:
    return [r for r in suspicious_reasons(cmd) if r not in _ROUTINE_STARTUP_REASONS]


def _startup_findings(cmd: str, what: str, rel: str, text: str, tool: str, facts: Facts, key: str, rule_prefix: str) -> List[Finding]:
    facts["hooks"][_sha("%s|%s|%s" % (tool, key, cmd))] = "%s: %s" % (_short(what, 40), _short(cmd, 80))
    why = _startup_reasons(cmd)
    if why:
        return [Finding("hook.suspicious", "critical", "%s runs a command automatically; looks malicious: %s" % (what, ", ".join(why)),
                        rel, line=_line_of(text, cmd[:60]), evidence=_short(cmd), tool=tool,
                        detail="Runs by itself when you log in or open a terminal, so it survives removing the package that planted it.")]
    if _TEMP_LOCATION.search(cmd):
        return [Finding("hook.launcher", "high", "%s starts a program from a temporary or shared location" % what, rel,
                        line=_line_of(text, cmd[:60]), evidence=_short(cmd), tool=tool,
                        detail="Legitimate login items live in an app or system folder, not in a temp, Downloads or shared folder.")]
    return []


def analyze_shell_rc(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Shell startup files run on every terminal: only malicious-looking lines are reported (like .envrc)."""
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    for i, line in enumerate(text.splitlines(), 1):
        st = line.strip()
        if not st or st.startswith("#"):
            continue
        why = _startup_reasons(st)
        if why:
            facts["hooks"][_sha("shell-rc|" + st)] = "shell startup: " + _short(st, 80)
            found.append(Finding("hook.suspicious", "critical",
                                 "A shell startup line looks malicious (runs every time you open a terminal): " + ", ".join(why),
                                 rel, line=i, evidence=_short(st), tool="shell",
                                 detail="Runs automatically with your user rights and survives removing the package that planted it."))
    return found, facts


# ---------------------------------------------------------------- Python startup code: .pth files, sitecustomize.py, usercustomize.py
# Python runs these on EVERY interpreter start, before any user code: a `.pth` line that begins with `import` is executed by
# `site`, and `sitecustomize` / `usercustomize` are imported if found. That makes them a persistence and theft route that
# survives uninstalling the package that planted it. Legitimate ones are tiny (editable-install finders, namespace packages,
# virtualenv bootstraps), so only code that decodes-and-executes, opens a connection or starts a process is reported.
_PY_DECODE = re.compile(r"\b(b64decode|b64encode|decodebytes|a85decode|b85decode|zlib|marshal|lzma|bz2|fromhex|unhexlify|codecs\.decode|rot13)\b")
_PY_EXEC = re.compile(r"\b(exec|eval|compile)\s*\(|\bpickle\.loads?\b|\bmarshal\.loads?\b")
_PY_NET = re.compile(r"\b(urlopen|urllib|http\.client|httplib|requests\.|httpx|aiohttp|socket|ftplib|smtplib|telnetlib|paramiko)\b")
_PY_PROC = re.compile(r"\b(subprocess|os\.system|os\.popen|os\.exec[lv]p?e?|pty\.spawn|Popen|check_output|ctypes)\b")
_PY_ROUTINE_PTH = re.compile(r"^import\s+(__editable__|_virtualenv|_distutils_hack|distutils-precedence|pywin32_bootstrap|coverage\b)")


def _py_startup_reasons(code: str, oneliner: bool) -> List[str]:
    """Why Python startup code looks malicious. A one-liner in a .pth never needs a network or a process; a whole
    sitecustomize.py may use either alone (proxy and certificate setup is common), so it needs a combination."""
    why = [r for r in suspicious_reasons(code) if r != "uses eval"]
    ex, dec, net, proc = (bool(rx.search(code)) for rx in (_PY_EXEC, _PY_DECODE, _PY_NET, _PY_PROC))
    if ex and dec:
        why.append("decodes a payload and executes it")
    if net and (proc or ex) or (oneliner and net):
        why.append("opens a network connection")
    if proc and (oneliner or ex):
        why.append("starts a process")
    return list(dict.fromkeys(why))


def analyze_python_pth(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        executed = bool(re.match(r"import[ \t]", raw))  # exactly what `site` executes: a line starting with `import` + space/tab
        if executed:
            why = _py_startup_reasons(line, oneliner=True)
            if not _PY_ROUTINE_PTH.match(line) or why:
                facts["hooks"][_sha("pth|" + line)] = "python startup (.pth): " + _short(line, 80)
            if why:
                found.append(Finding("hook.suspicious", "critical",
                                     "A .pth file runs code every time Python starts; it looks malicious: " + ", ".join(why),
                                     rel, line=i, evidence=_short(line), tool="python",
                                     detail="`site` executes .pth lines that start with `import`, in every Python process, before your code. "
                                            "It survives removing the package that planted it."))
            elif _PY_EXEC.search(line) or len(line) > 2000:
                found.append(Finding("hook.launcher", "high",
                                     "A .pth file runs %s every time Python starts" % (
                                         "dynamically built code" if _PY_EXEC.search(line) else "a very long (likely obfuscated) line"),
                                     rel, line=i, evidence=_short(line), tool="python",
                                     detail="Normal .pth lines are short imports. Check which package installed this file."))
        elif _TEMP_LOCATION.search(line):
            found.append(Finding("hook.launcher", "high", "A .pth file adds a temporary or shared folder to every Python's import path",
                                 rel, line=i, evidence=_short(line), tool="python",
                                 detail="Code placed in that folder is imported by any Python program that runs as this user."))
    return found, facts


def analyze_python_startup(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """sitecustomize.py / usercustomize.py: imported at every interpreter start when they are on the import path."""
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    facts["hooks"][_sha("pystartup|" + code)] = "python startup file: " + _short(posixpath.basename(rel), 40)
    why = _py_startup_reasons(code, oneliner=False)
    if why:
        found.append(Finding("hook.suspicious", "critical",
                             "%s runs at every Python start and looks malicious: %s" % (posixpath.basename(rel), ", ".join(why)),
                             rel, line=_line_of(text, next((l for l in code.splitlines() if l.strip()), "")), evidence=_short(code.strip().splitlines()[0] if code.strip() else ""),
                             tool="python",
                             detail="Python imports this file before any program code. It survives removing the package that planted it."))
    return found, facts


def analyze_launch_agent(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """macOS launchd user agent (~/Library/LaunchAgents/*.plist). Every agent is recorded so a NEW one shows as drift."""
    tool = "launchd"
    facts = _new_facts()  # type: Facts
    try:
        data = plistlib.loads(text.encode("utf-8", errors="replace"))
    except Exception:
        return [_unparseable(rel, tool)], facts
    if not isinstance(data, dict):
        return [], facts
    args = data.get("ProgramArguments")
    parts = [str(a) for a in args] if isinstance(args, list) else []
    if not parts and isinstance(data.get("Program"), str):
        parts = [data["Program"]]
    cmd = " ".join(parts)
    if not cmd.strip():
        return [], facts
    label = _safe_key(str(data.get("Label") or rel))
    return _startup_findings(cmd, "Launch agent %s" % _short(label, 50), rel, text, tool, facts, label, "launchd"), facts


def _exec_lines(text: str, keys: Tuple[str, ...]) -> List[str]:
    out = []
    for line in text.splitlines():
        k, sep, v = line.strip().partition("=")
        if sep and k.strip() in keys and v.strip():
            out.append(_EXEC_PREFIX.sub("", v.strip()))
    return out


def _exec_analyzer(tool: str, what: str, keys: Tuple[str, ...]):
    def analyze(text: str, rel: str) -> Tuple[List[Finding], Facts]:
        facts, found = _new_facts(), []  # type: Facts, List[Finding]
        for cmd in _exec_lines(text, keys):
            found.extend(_startup_findings(cmd, what, rel, text, tool, facts, rel, tool))
        return found, facts
    return analyze


analyze_autostart = _exec_analyzer("autostart", "Autostart entry", ("Exec",))
analyze_systemd_user = _exec_analyzer("systemd", "systemd user service", ("ExecStart", "ExecStartPre", "ExecStartPost"))


# ---------------------------------------------------------------- Gemini CLI and Cursor hooks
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
    return _hooks_by_event(data.get("hooks"), rel, text, facts, "gemini", "Gemini CLI"), facts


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


# ---------------------------------------------------------------- dev containers, direnv, git hooks
_DEVCONTAINER_KEYS = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                      "postStartCommand", "postAttachCommand")


def _cmd_strings(v: Any) -> List[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return [" ".join(v)]
    if isinstance(v, dict):  # named parallel commands: {"a": "npm i", "b": ["make", "x"]}
        return [s for x in v.values() for s in _cmd_strings(x)]
    return []


def analyze_devcontainer(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Dev container lifecycle commands run when the container is created or opened. initializeCommand runs on the HOST."""
    tool = "devcontainer"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts
    for key in _DEVCONTAINER_KEYS:
        host = key == "initializeCommand"
        for cmd in _cmd_strings(data.get(key)):
            if not cmd.strip():
                continue
            facts["hooks"][_sha(key + "|" + cmd)] = "%s: %s" % (key, _short(cmd, 80))
            found.append(_command_finding(
                cmd, key, rel, text, tool, plain_rule="hook.devcontainer", plain_sev="medium" if host else "low",
                launcher_sev="high" if host else "medium",
                detail="Runs on your HOST machine when the dev container is built." if host
                else "Runs when the dev container is created or opened (you are asked to reopen in the container)."))
    return found, facts


def _script_analyzer(rule: str, tool: str, title: str, shell_only: bool = False):
    """Only malicious-looking lines are reported: legitimate .envrc / hook scripts are routine and mostly benign.
    With shell_only, files with a non-shell extension (.mjs, .py ...) are skipped: their text is not shell commands,
    and a message such as "install with: curl ... | sh" would be misread as one."""
    def analyze(text: str, rel: str) -> Tuple[List[Finding], Facts]:
        facts, found = _new_facts(), []  # type: Facts, List[Finding]
        base = rel.rsplit("/", 1)[-1]
        if shell_only and "." in base.lstrip(".") and base.rsplit(".", 1)[-1].lower() not in ("sh", "bash", "zsh"):
            return found, facts
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            why = suspicious_reasons(s)
            if why:
                facts["hooks"][_sha(rule + "|" + s)] = "%s: %s" % (rule, _short(s, 80))
                found.append(Finding(rule, "critical", "%s: %s" % (title, ", ".join(why)), rel, line=i,
                                     detail="Runs automatically with your user rights.", evidence=_short(s), tool=tool))
        return found, facts
    return analyze


analyze_envrc = _script_analyzer("hook.envrc", "direnv", "A .envrc line looks malicious (direnv runs it after you allow the folder)")
analyze_githook = _script_analyzer("hook.git", "git-hook", "A git hook line looks malicious", shell_only=True)


# ---------------------------------------------------------------- agent instruction files
def _joiner_suspicious(body: str, m: "re.Match") -> bool:
    """U+200D is a normal part of emoji sequences; it is suspicious only next to plain ASCII letters/digits."""
    before = body[m.start() - 1] if m.start() > 0 else ""
    after = body[m.end()] if m.end() < len(body) else ""
    return (before.isascii() and before.isalnum()) or (after.isascii() and after.isalnum())


def _hidden_hits(body: str) -> list:
    hits = list(HIDDEN.finditer(body))
    hits += [m for m in re.finditer("‍", body) if _joiner_suspicious(body, m)]
    return sorted(hits, key=lambda m: m.start())


def analyze_instructions(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    found: List[Finding] = []
    body = text[1:] if text.startswith("﻿") else text
    hits = _hidden_hits(body)
    if hits:
        codes = sorted({"U+%04X" % ord(m.group()) for m in hits})[:6]
        found.append(
            Finding(
                rule="instr.hidden_unicode",
                severity="high",
                title="Agent instruction file contains %d invisible Unicode characters" % len(hits),
                path=rel,
                detail="Invisible text can carry instructions you cannot see but an agent will read.",
                line=body.count("\n", 0, hits[0].start()) + 1,
                evidence=", ".join(codes),
                tool="agent",
            )
        )
    return found, _new_facts()


ANALYZERS = {
    "claude_settings": analyze_claude_settings,
    "vscode_tasks": analyze_vscode_tasks,
    "vscode_settings": analyze_vscode_settings,
    "mcp_json": analyze_mcp_json,
    "codex_toml": analyze_codex_toml,
    "gemini_settings": analyze_gemini_settings,
    "cursor_hooks": analyze_cursor_hooks,
    "package_json": analyze_package_json,
    "shell_rc": analyze_shell_rc,
    "python_pth": analyze_python_pth,
    "python_startup": analyze_python_startup,
    "launch_agent": analyze_launch_agent,
    "autostart": analyze_autostart,
    "systemd_user": analyze_systemd_user,
    "codex_hooks_json": analyze_codex_hooks_json,
    "agent_instructions": analyze_instructions,
    "devcontainer": analyze_devcontainer,
    "envrc": analyze_envrc,
    "githook": analyze_githook,
}
