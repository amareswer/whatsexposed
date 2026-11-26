"""Ordered response checklist. Order matters: remove persistence before rotating credentials."""

from __future__ import annotations

from collections import OrderedDict
from typing import Dict, List

from .models import Finding, sev_rank

# Plain text only: whatsexposed never opens these links.
PROVIDERS = {
    "anthropic": ("Anthropic", "https://console.anthropic.com/settings/keys"),
    "openai": ("OpenAI", "https://platform.openai.com/api-keys"),
    "github": ("GitHub", "https://github.com/settings/tokens"),
    "npm": ("npm", "https://www.npmjs.com/settings/~/tokens"),
    "aws": ("AWS", "IAM console > Users > Security credentials (deactivate, then delete the key)"),
    "google": ("Google Cloud", "https://console.cloud.google.com/apis/credentials"),
    "huggingface": ("Hugging Face", "https://huggingface.co/settings/tokens"),
    "slack": ("Slack", "https://api.slack.com/apps (regenerate or revoke the token)"),
    "pypi": ("PyPI", "https://pypi.org/manage/account/token/"),
    "stripe": ("Stripe", "https://dashboard.stripe.com/apikeys (roll the key)"),
    "sendgrid": ("SendGrid", "https://app.sendgrid.com/settings/api_keys"),
    "gitlab": ("GitLab", "https://gitlab.com/-/user_settings/personal_access_tokens"),
    "telegram": ("Telegram bot", "message @BotFather and use /revoke for the bot"),
    "discord": ("Discord bot", "https://discord.com/developers/applications > Bot > Reset Token"),
    "azure": ("Azure storage", "Azure portal > Storage account > Access keys > Rotate key"),
    "vault": ("HashiCorp Vault", "vault token revoke (or revoke the token's lease) and reissue"),
    "twilio": ("Twilio", "https://console.twilio.com/ > Account > API keys & tokens"),
    "private_key": ("Private key", "generate a new key pair and remove the old public key from every host and service"),
    "unknown": ("Unrecognised secret", "identify which service issued it, then revoke it there"),
}

AUTO_RULES = ("hook.", "task.", "env.", "mcp.suspicious", "mcp.shell_wrapper", "mcp.auto_approve_all",
              "mcp.remote_script", "mcp.remote_package", "drift.hook_added", "drift.task_added", "drift.mcp_added",
              "drift.mcp_changed")
_IN_CONTAINMENT_STEP = ("mcp.suspicious", "mcp.shell_wrapper", "mcp.auto_approve_all", "mcp.remote_script", "mcp.remote_package")


def build_checklist(findings: List[Finding]) -> List[Dict]:
    steps: List[Dict] = []

    auto = [f for f in findings if f.rule.startswith(AUTO_RULES) and sev_rank(f.severity) >= sev_rank("high")]
    if auto:
        steps.append({
            "title": "Contain first: remove or review auto-running entries",
            "why": "If something here is malicious it can capture the replacement credentials you create next. "
                   "Fix persistence before rotating anything.",
            "items": ["%s: %s" % (f.path, f.title) for f in auto],
        })

    by_provider: "OrderedDict[str, List[Finding]]" = OrderedDict()
    for f in findings:
        if f.provider and f.fingerprint and not f.context and f.rule != "drift.credential_removed":
            by_provider.setdefault(f.provider, []).append(f)
    if by_provider:
        items = []
        for prov, fs in sorted(by_provider.items(), key=lambda kv: -max(sev_rank(f.severity) for f in kv[1])):
            name, where = PROVIDERS.get(prov, PROVIDERS["unknown"])
            paths = sorted({f.path for f in fs})
            items.append("%s: %d credential(s) in %s. Revoke at: %s" % (name, len({f.fingerprint for f in fs}),
                                                                      ", ".join(paths[:4]) + (" ..." if len(paths) > 4 else ""),
                                                                      where))
        steps.append({
            "title": "Revoke, then reissue, the credentials listed here",
            "why": "A credential that was readable on this machine should be treated as exposed if the machine "
                   "or a package you installed was compromised. Revoke the old one before creating its replacement.",
            "items": items,
        })

    mcp = [f for f in findings if f.rule.startswith("mcp.") and not (f.rule in _IN_CONTAINMENT_STEP and sev_rank(f.severity) >= sev_rank("high"))]
    if mcp:
        steps.append({
            "title": "Review MCP servers",
            "why": "MCP servers run code or feed tool descriptions to your agent.",
            "items": ["%s: %s" % (f.path, f.title) for f in mcp],
        })

    if steps:
        steps.append({
            "title": "Check for misuse and verify",
            "why": "Revoking stops future use only.",
            "items": [
                "Review each provider's audit or usage log for activity you did not do.",
                "Re-run whatsexposed, confirm the findings are gone, then save a new baseline.",
            ],
        })
    return steps
