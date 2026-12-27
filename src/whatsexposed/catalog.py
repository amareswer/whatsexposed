"""Where AI agents and dev tools keep credentials and auto-running configuration."""

from __future__ import annotations

import posixpath
from typing import List

# Credential stores (matched as a path suffix, so they work under any scanned root).
CRED_STORES = (
    ".claude/.credentials.json",
    ".codex/auth.json",
    ".gemini/oauth_creds.json",
    ".config/gh/hosts.yml",
    ".config/github-copilot/hosts.json",
    ".config/github-copilot/apps.json",
    ".npmrc",
    ".pypirc",
    ".aws/credentials",
    ".docker/config.json",
    ".netrc",
    ".config/gcloud/application_default_credentials.json",
    ".huggingface/token",
    ".cache/huggingface/token",
    # Private keys and database/git/cloud credential files that must not be readable by other users.
    ".ssh/id_rsa",
    ".ssh/id_dsa",
    ".ssh/id_ecdsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa_sk",
    ".ssh/id_ed25519_sk",
    ".pgpass",
    ".git-credentials",
    ".my.cnf",
    ".kube/config",
    ".terraform.d/credentials.tfrc.json",
    ".vault-token",
)

MCP_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json", ".claude.json",
             "cline_mcp_settings.json"}
INSTRUCTION_NAMES = {
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
    "skill.md",
}
# Directories whose files are rules/instructions for an agent: (parent dir, grandparent dir)
INSTRUCTION_DIRS = {
    ("rules", ".cursor"), ("rules", ".windsurf"), ("rules", ".roo"), ("rules", ".continue"),
    ("instructions", ".github"), ("commands", ".claude"), ("agents", ".claude"),
}

# Directories whose contents are agent, editor or hook configuration. A symlink in their place is reported, not followed.
CONFIG_DIRS = {".claude", ".cursor", ".codex", ".gemini", ".vscode", ".devcontainer", ".husky", ".githooks",
               ".windsurf", ".continue", ".roo", ".clinerules"}

SHELL_RC_NAMES = {".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile"}

# Used by `scan --home`: only these known locations are read (no full home walk).
HOME_PATHS = (
    ".env",
    ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/CLAUDE.md",
    ".claude.json",
    ".cline/data/settings/cline_mcp_settings.json",
    ".cursor/mcp.json",
    ".cursor/hooks.json",
    ".codex/config.toml",
    ".codex/hooks.json",
    ".codex/AGENTS.md",
    ".gemini/settings.json",
    ".codeium/windsurf/mcp_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Code/User/mcp.json",
    "Library/Application Support/Code/User/settings.json",
    ".config/Code/User/mcp.json",
    ".config/Code/User/settings.json",
) + CRED_STORES
HOME_GLOBS = (
    ".claude/commands/*.md",
    ".claude/agents/*.md",
    ".claude/skills/*/SKILL.md",
    ".codex/skills/*/SKILL.md",
    "Library/LaunchAgents/*.plist",
    ".config/autostart/*.desktop",
    ".config/systemd/user/*.service",
) + tuple(
    "%s/%s" % (site, pat)
    for site in (".local/lib/python*/site-packages",              # Linux user site
                 "Library/Python/*/lib/python/site-packages",     # macOS user site
                 "AppData/Roaming/Python/Python*/site-packages",  # Windows user site
                 ".venv/lib/python*/site-packages", "venv/lib/python*/site-packages")
    for pat in ("*.pth", "sitecustomize.py", "usercustomize.py")
)
PY_SITE_DIRS = ("site-packages", "dist-packages")
PY_STARTUP_NAMES = ("sitecustomize.py", "usercustomize.py")


def classify(rel: str) -> List[str]:
    rel = rel.replace("\\", "/")
    low = rel.lower()
    name = posixpath.basename(low)
    parent = posixpath.basename(posixpath.dirname(low))
    grand = posixpath.basename(posixpath.dirname(posixpath.dirname(low)))
    kinds: List[str] = []
    if parent == ".claude" and name in ("settings.json", "settings.local.json"):
        kinds.append("claude_settings")
    if (parent == ".vscode" and name == "tasks.json") or name.endswith(".code-workspace"):
        kinds.append("vscode_tasks")
    if name == "settings.json" and parent in (".vscode", "user") and "code" in low:
        kinds.append("vscode_settings")
    if name in MCP_NAMES or (parent == ".gemini" and name == "settings.json"):
        kinds.append("mcp_json")
    if parent == ".gemini" and name == "settings.json":
        kinds.append("gemini_settings")
    if name in SHELL_RC_NAMES:
        kinds.append("shell_rc")
    if parent == "launchagents" and name.endswith(".plist"):
        kinds.append("launch_agent")
    if parent == "autostart" and name.endswith(".desktop"):
        kinds.append("autostart")
    if parent == "user" and grand == "systemd" and name.endswith(".service"):
        kinds.append("systemd_user")
    if name.endswith(".pth") and parent in PY_SITE_DIRS:
        kinds.append("python_pth")
    if name in PY_STARTUP_NAMES:
        kinds.append("python_startup")
    if parent == "workflows" and grand == ".github" and name.endswith((".yml", ".yaml")):
        kinds.append("workflow")
    if name == "setup.py":
        kinds.append("python_setup")
    if name == "package.json":
        kinds.append("package_json")
    if parent == ".codex" and name == "hooks.json":
        kinds.append("codex_hooks_json")
    if parent == ".cursor" and name == "hooks.json":
        kinds.append("cursor_hooks")
    if parent == ".codex" and name == "config.toml":
        kinds.append("codex_toml")
    if (name in INSTRUCTION_NAMES or (parent, grand) in INSTRUCTION_DIRS or parent == ".clinerules") \
            and not name.startswith(".gitignore"):
        kinds.append("agent_instructions")
    if name in ("devcontainer.json", ".devcontainer.json"):
        kinds.append("devcontainer")
    if name == ".envrc":
        kinds.append("envrc")
    segs = low.split("/")[:-1]
    if any(s in (".husky", ".githooks") for s in segs) and "_" not in segs and not name.startswith(".git"):
        kinds.append("githook")
    if any(low == c.lower() or low.endswith("/" + c.lower()) for c in CRED_STORES):
        kinds.append("cred_store")
    if name == ".env" or name.endswith(".env") or (
        name.startswith(".env.") and not name.endswith((".example", ".sample", ".template", ".dist"))
    ):
        kinds.append("env_file")
    return kinds
