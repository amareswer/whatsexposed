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
    "supabase": ("Supabase", "https://supabase.com/dashboard/project/_/settings/api-keys (rotate the service_role / secret key)"),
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

    auto_all = [f for f in findings if f.rule.startswith(AUTO_RULES) and sev_rank(f.severity) >= sev_rank("high")]
    # Containment guidance rests on evidence of malicious behaviour (a "suspicious" rule or critical severity), not on the
    # mere fact that something runs automatically. A launcher, an HTTP hook or a new hook is a review item: the scanner
    # knows it runs, not that it is harmful.
    auto = [f for f in auto_all if f.severity == "critical" or ".suspicious" in f.rule or f.rule == "env.injection"]
    review = [f for f in auto_all if f not in auto]

    by_provider: "OrderedDict[str, List[Finding]]" = OrderedDict()
    for f in findings:
        if f.provider and f.fingerprint and not f.context and f.rule != "drift.credential_removed":
            by_provider.setdefault(f.provider, []).append(f)
    cred_items = []
    for prov, fs in sorted(by_provider.items(), key=lambda kv: -max(sev_rank(f.severity) for f in kv[1])):
        name, where = PROVIDERS.get(prov, PROVIDERS["unknown"])
        paths = sorted({f.path for f in fs})
        cred_items.append("%s: %d credential(s) in %s. Revoke at: %s" % (
            name, len({f.fingerprint for f in fs}), ", ".join(paths[:4]) + (" ..." if len(paths) > 4 else ""), where))

    # When something that runs automatically looks dangerous, the machine may be compromised. Sources disagree on the
    # order, so the checklist reconciles them: stop using the machine, revoke the exposed credentials promptly from a
    # clean device (waiting only helps an attacker), remove the persistence, and create replacements only somewhere
    # trusted (anything created or typed on a machine that still runs the entries can be captured again).
    if auto:
        steps.append({
            "title": "Isolate: treat this machine as suspect",
            "why": "Something here runs automatically and looks dangerous. Until it is removed, assume anything you type or "
                   "create on this machine can be captured.",
            "items": ["Stop using it for sensitive work and, if you can, disconnect it from the network.",
                      "Do the revoke step below from a different, clean device."],
        })
    if cred_items:
        if auto:
            steps.append({
                "title": "Revoke the exposed credentials (from a clean device)",
                "why": "Revoking promptly limits what a thief can do. Do not create replacements on this machine yet. "
                       "One advisory reports that some worms delete local files when their stolen tokens are revoked "
                       "(single source, unconfirmed): copy off anything you cannot lose first.",
                "items": cred_items,
            })
        else:
            steps.append({
                "title": "Revoke, then reissue, the credentials listed here",
                "why": "A credential that was readable on this machine should be treated as exposed if the machine "
                       "or a package you installed was compromised. Revoke the old one before creating its replacement.",
                "items": cred_items,
            })
    if auto:
        steps.append({
            "title": "Remove the suspicious auto-running entries",
            "why": "These look malicious: they can capture the replacement credentials you create next.",
            "items": ["%s: %s" % (f.path, f.title) for f in auto],
        })
        if cred_items:
            steps.append({
                "title": "Reissue credentials only from a trusted environment",
                "why": "Create new keys only after the entries above are removed and this machine is verified, or from "
                       "a clean device. Never create them on the suspect machine before that.",
                "items": ["Re-create each revoked credential, then update the services that used it."],
            })

    if review:
        steps.append({
            "title": "Review the automatic executions",
            "why": "These run without a prompt. Nothing here shows malicious behaviour (this scanner only knows they run), "
                   "so no containment is advised: confirm each is expected and comes from a source you trust. If one is "
                   "not, treat it as a compromise and start from the isolate step.",
            "items": ["%s: %s" % (f.path, f.title) for f in review],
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
