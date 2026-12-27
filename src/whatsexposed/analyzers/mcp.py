"""MCP server definitions in .mcp.json and similar files."""

from __future__ import annotations

import json
import posixpath
import re
from typing import Any, List, Tuple

from ..credentials import PLACEHOLDER, fingerprint, redact
from ..models import Finding
from .patterns import RUNNERS, SECRET_ENV_KEY, SHELLS, suspicious_reasons
from .util import Facts, _line_of, _list, _new_facts, _safe_key, _sha, _short, _unparseable, load_json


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


_RUNS_OR_WRITES = re.compile(r"exec|shell|command|terminal|bash|write|delete|^run", re.I)


def _auto_approve_findings(cfg: Any, label: str, rel: str, text: str, tool: str) -> List[Finding]:
    """Tools a server entry lets the agent call without asking: `autoApprove` (Cline) and `alwaysAllow` (Roo Code; "*" = all),
    and Gemini CLI's `trust: true` (every tool of that server)."""
    found: List[Finding] = []
    for key in ("autoApprove", "alwaysAllow"):
        names = [n for n in _list(cfg.get(key)) if isinstance(n, str) and n.strip()]
        if not names:
            continue
        risky = [n for n in names if _RUNS_OR_WRITES.search(n)]
        if "*" in names:
            rule, severity, title = "mcp.auto_approve_all", "high", label + " has every tool pre-approved"
        else:
            rule, severity = "mcp.auto_approve_tools", "medium" if risky else "low"
            title = label + " has tools pre-approved" + (", including ones that sound able to run or change things" if risky else "")
        found.append(Finding(rule, severity, title, rel, detail="The agent calls these without asking you.",
                             line=_line_of(text, key), evidence=_short("%s: %s" % (key, ", ".join(risky or names))), tool=tool))
    if cfg.get("trust") is True and posixpath.basename(posixpath.dirname(rel)) == ".gemini":
        found.append(Finding("mcp.auto_approve_server", "medium", label + " is trusted, so its tools run without confirmation", rel,
                             line=_line_of(text, "trust"), evidence="trust: true", tool=tool))
    return found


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
        found.extend(_auto_approve_findings(cfg, label, rel, text, tool))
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
