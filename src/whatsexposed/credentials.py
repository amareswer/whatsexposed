"""Credential detection and redaction. Full secret values are never returned or printed."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from typing import List, Tuple

from .models import Finding

# Loose filter for key=value style values (reject obvious placeholders and non-secrets).
PLACEHOLDER = re.compile(
    r"(example|x{4,}|your[_\-]?|placeholder|changeme|<[^>\n]{0,200}>|\*{4,}|\.{3,}|dummy|sample|\$\{|\{\{)",
    re.I,
)
# Strict filter for values that already match a known token format: only unmistakable placeholders,
# because real tokens can contain short words such as "sample" or "your" by chance.
PLACEHOLDER_STRICT = re.compile(
    r"(example|x{6,}|placeholder|changeme|dummy|fake|invalid|redacted|<[^>\n]{0,200}>|\*{4,}|\.{3,}|\$\{|\{\{)", re.I
)

# Public, documented emulator keys (Azurite, the Cosmos DB emulator): published in the vendors' docs, so not secrets.
PUBLIC_EMULATOR_KEYS = ("Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw",
                        "C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw")

# (rule, provider, label, regex). Order matters: earlier patterns win overlapping spans.
PATTERNS = [
    ("cred.anthropic_key", "anthropic", "Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("cred.openai_key", "openai", "OpenAI-style API key (sk-...)", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}")),
    ("cred.github_token", "github", "GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("cred.npm_token", "npm", "npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("cred.aws_key_id", "aws", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("cred.google_api_key", "google", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("cred.huggingface_token", "huggingface", "Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("cred.slack_token", "slack", "Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("cred.pypi_token", "pypi", "PyPI upload token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}")),
    # Precise, distinctive formats only. Publishable keys (pk_live_) and test keys (sk_test_) are not secrets.
    ("cred.stripe_key", "stripe", "Stripe live secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{24,}\b")),
    ("cred.sendgrid_key", "sendgrid", "SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("cred.gitlab_token", "gitlab", "GitLab personal access token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("cred.slack_webhook", "slack", "Slack incoming-webhook URL",
     re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}")),
    ("cred.telegram_bot", "telegram", "Telegram bot token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b")),
    ("cred.azure_storage_key", "azure", "Azure storage account key", re.compile(r"AccountKey=[A-Za-z0-9+/]{86}==")),
    ("cred.vault_token", "vault", "HashiCorp Vault token", re.compile(r"\bhvs\.[A-Za-z0-9_\-]{24,}\b")),
    ("cred.twilio_api_key", "twilio", "Twilio API key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("cred.discord_bot", "discord", "Discord bot token",
     re.compile(r"\b[MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}\b")),
    # Supabase: the legacy service_role key is a JWT (filtered below: only role=service_role is a secret; the anon
    # key is public by design). The newer secret key has the sb_secret_ prefix; sb_publishable_ is public.
    ("cred.supabase_service_role", "supabase", "Supabase service_role key (JWT)",
     re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}")),
    ("cred.supabase_secret_key", "supabase", "Supabase secret key", re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}")),
    (
        "cred.private_key",
        "private_key",
        "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
]

# A real PEM block has base64 (or legacy "Proc-Type:"/"DEK-Info:" lines, then base64) right after the header, either on
# the next line or after a literal "\n" in a JSON/source string. Code that merely mentions the header does not.
# Done by hand, not with nested regex quantifiers, so a hostile file cannot trigger catastrophic backtracking.
_PEM_HDR = re.compile(r"[A-Za-z-]{1,40}: ")
_PEM_B64 = re.compile(r"[A-Za-z0-9+/=]{40,}")


def _has_pem_body(s: str) -> bool:
    n = len(s)

    def skip_ws(i: int) -> int:
        while i < n:
            if s[i].isspace():
                i += 1
            elif s.startswith("\\n", i) or s.startswith("\\r", i):
                i += 2
            else:
                break
        return i

    i = skip_ws(0)
    for _ in range(6):  # at most a few "Proc-Type: ..." / "DEK-Info: ..." header lines
        m = _PEM_HDR.match(s, i)
        if not m:
            break
        j = m.end()
        while j < n and s[j] != "\n" and not s.startswith("\\n", j) and not s.startswith("\\r", j):
            j += 1
        i = skip_ws(j)
    return bool(_PEM_B64.match(s, i))


# The keyword must end the word: "token" and "secretKey" match, "tokenizer", "author" and "secretary" do not.
# (`(?-i:...)` makes the lookahead case-sensitive, so the capital K of "secretKey" is allowed.)
_KEYWORDS = r"(?:api[_\-]?key|secret|token|passw(?:or)?d|auth)(?-i:(?![a-z]))"

# "key": "value"  /  key = "value"  (quoted values)
ASSIGN_QUOTED = re.compile(
    r"""(?<![A-Za-z0-9_\-])["']?(?P<key>[A-Za-z0-9_\-]{0,64}""" + _KEYWORDS + r"""[A-Za-z0-9_\-]{0,64})["']?\s{0,20}[:=]\s{0,20}["'](?P<val>[^"'\s]{12,20000})["']""",
    re.I,
)
# KEY=value  (bare values, .env / ini style); a trailing "# comment" is allowed
ASSIGN_BARE = re.compile(
    r"""^[ \t]*(?:export[ \t]+)?(?P<key>[A-Za-z0-9_.\-/:@]{0,120}""" + _KEYWORDS + r"""[A-Za-z0-9_]{0,64})[ \t]{0,20}[:=][ \t]{0,20}(?P<val>[^\s"'#]{12,20000})[ \t]*(?:\#.*)?$""",
    re.I | re.M,
)
# .netrc style: "machine host login name password VALUE"
ASSIGN_NETRC = re.compile(r"\b(?:password|passwd)[ \t]+(?P<val>[^\s\"'#]{6,})", re.I)
# .pgpass: host:port:database:user:password
ASSIGN_PGPASS = re.compile(r"^[^#\s:][^\s:]*:(?:\*|\d+):[^\s:]+:[^\s:]+:(?P<val>\S{6,})[ \t]*$", re.M)
# scheme://user:PASSWORD@host  (any file; placeholders and short passwords are filtered by _looks_like_secret_value)
ASSIGN_URL = re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@'\"]{1,64}:(?P<val>[^/\s@'\"]{12,128})@[A-Za-z0-9.\-]+", re.I)
# Authorization: Bearer TOKEN  (any file)
ASSIGN_BEARER = re.compile(r"authorization[\"']?\s*[:=]\s*[\"']?bearer\s+(?P<val>[A-Za-z0-9._~+/=\-]{20,})", re.I)

# A value that is ALREADY redacted by redact(): "abc…[redacted, 40 chars]". It must match exactly and end at a
# delimiter, so neither the bare word "[redacted" nor a forged marker followed by more secret text switches scrubbing off.
_MARK = r"[^\s\"'…]{0,6}…\[redacted, \d{1,6} chars\](?=[\s\"'),;\]}>]|$)"

# Names that mark a value as secret when scrubbing free text. Wider than the detection list on purpose: this layer
# only hides things, so a false positive costs a masked word and a miss leaks a secret.
_SCRUB_KEYS = (r"(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|passphrase|pwd|pass|pw|auth|credential|cookie|"
               r"session[_\-]?id|private[_\-]?key|access[_\-]?key)(?-i:(?![a-z]))")
_MK = r"…\[redacted, \d{1,6} chars\]"
_VAL = r"(?:" + _MK + r"|[^\s\"'])+"  # a value; an embedded marker does not end it
_NAMEPART = r"[A-Za-z0-9_\-]{0,64}"
_SECRET_FLAG = r"--?[A-Za-z0-9_\-]{0,24}(?:token|secret|passw(?:or)?d|passphrase|pwd|pass|api[_\-]?key|apikey|auth|credential|key|cookie)[A-Za-z0-9_\-]{0,12}"

# Used to scrub free text (commands, labels, names, paths, titles) before it is shown or stored.
_QUOTED = re.compile(
    r"((?:" + _SECRET_FLAG + r"(?:=|[ \t]+)|" + _SCRUB_KEYS + _NAMEPART + r"[\"']?\s{0,20}[=:]\s{0,20}))"
    r"(?:\"((?:[^\"\\\n]|\\.){1,500})\"|'([^'\\\n]{1,500})')", re.I)
_GENERIC_ASSIGN = re.compile(
    r"(" + _SCRUB_KEYS + _NAMEPART + r"[\"']?\s{0,20}[=:]\s{0,20})([\"']?)(?!" + _MARK + r")(" + _VAL + r")", re.I
)
_HEADER = re.compile(
    r"((?:set-)?cookie|x-[a-z\-]{0,30}(?:token|key|auth|secret)[a-z\-]{0,10}|(?:proxy-)?authorization)([\"']?[ \t]{0,5}:[ \t]{0,5}"
    r"(?:(?:basic|digest|token)[ \t]+)?)(?![ \t])(?!" + _MARK + r")([^\n\"']{1,500})", re.I)
_YAML_HEAD = re.compile(r"(" + _SCRUB_KEYS + _NAMEPART + r"[\"']?[ \t]{0,20}:[ \t]{0,20}[|>][+-]?[ \t]*\n)", re.I)
_TOML_HEAD = re.compile(r"(" + _SCRUB_KEYS + _NAMEPART + r"\s{0,20}=\s{0,20})(\"\"\"|''')", re.I)
_URL_CRED = re.compile(r"(://[^/\s:@]+:)(?!" + _MARK + r")([^@\s/]+)(@)")
_BEARER = re.compile(r"(\bbearer\s+)(?!" + _MARK + r")(" + _VAL + r")", re.I)
_FLAG_EQ = re.compile(r"(" + _SECRET_FLAG + r"=)([\"']?)(?!" + _MARK + r")(" + _VAL + r")", re.I)
_FLAG_SP = re.compile(r"(" + _SECRET_FLAG + r"[ \t]+)([\"']?)(?!-)(?!" + _MARK + r")(" + _VAL + r")", re.I)
# ?token=VALUE&sig=VALUE in URLs and command lines
_QUERY = re.compile(
    r"([?&;][A-Za-z0-9_.\-]{0,32}(?:token|secret|passw(?:or)?d|passphrase|pwd|pass|api[_\-]?key|apikey|auth|credential|key|sig|signature|session)"
    r"[A-Za-z0-9_.\-]{0,16}=)(?!" + _MARK + r")((?:" + _MK + r"|[^&\s\"'#])+)", re.I
)
_PEM_HEADER = re.compile(r"-----BEGIN (?:[A-Z]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----")
_RUN = re.compile(r"[A-Za-z0-9_+=\-]{16,}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _random_looking(run: str) -> bool:
    """Default-deny layer: a long token-like run that looks random is treated as a secret, whatever surrounds it.

    Cannot catch a secret made only of ordinary words or of letters alone; that is a documented limit.
    """
    core = run.strip("-_=+")
    if len(core) < 16 or _UUID.fullmatch(core):
        return False
    segs = [x for x in re.split(r"[-_]", core) if x]
    if len(segs) >= 3 and sum(1 for x in segs if re.fullmatch(r"[a-z]{3,}", x)) >= 3:
        return False  # kebab/snake-case identifier such as a package name
    if re.fullmatch(r"[0-9a-fA-F]+", core):
        return len(core) >= 32  # digest-sized hex (md5 and up)
    lower, upper, digit = (bool(re.search(p, core)) for p in ("[a-z]", "[A-Z]", "[0-9]"))
    ent = _entropy(core)
    if lower and upper and digit and ent >= 3.3:
        return True
    if lower and digit and not upper and len(core) >= 20 and ent >= 3.5:
        return True
    if lower and upper and not digit and len(core) >= 20 and ent >= 4.1:
        return True
    return bool(digit and (lower or upper) and len(core) >= 24 and ent >= 3.8)


def _redact_pem(text: str) -> str:
    """Replace a whole private-key block (header, body and footer), however long, not just its header line."""
    if "PRIVATE KEY" not in text:
        return text
    out: List[str] = []
    pos = 0
    for m in _PEM_HEADER.finditer(text):
        if m.start() < pos:
            continue
        end = text.find("-----END", m.end())
        if end == -1:
            stop = len(text)  # no footer: everything after the header is key material
        else:
            close = text.find("-----", end + 8)
            stop = close + 5 if close != -1 else len(text)
        out.append(text[pos:m.start()])
        out.append("[private key redacted, %d chars]" % (stop - m.start()))
        pos = stop
    out.append(text[pos:])
    return "".join(out)


def _redact_toml_blocks(text: str) -> str:
    """password = \"\"\"...\"\"\" : the whole multi-line value, however long (an unterminated one runs to the end)."""
    if '"""' not in text and "'''" not in text:
        return text
    out: List[str] = []
    pos = 0
    for m in _TOML_HEAD.finditer(text):
        if m.start() < pos:
            continue
        close = text.find(m.group(2), m.end())
        stop = len(text) if close == -1 else close
        body = text[m.end():stop]
        out.append(text[pos:m.end()])
        out.append(body if re.fullmatch(r"[^\s\"'…]{0,6}" + _MK, body) else redact(body))
        pos = stop
    out.append(text[pos:])
    return "".join(out)


def _redact_yaml_blocks(text: str) -> str:
    """password: |  followed by every indented (or blank) line, however many."""
    if "|" not in text and ">" not in text:
        return text
    out: List[str] = []
    pos = 0
    n = len(text)
    for m in _YAML_HEAD.finditer(text):
        if m.start() < pos:
            continue
        end = m.end()
        while end < n:
            nl = text.find("\n", end)
            line = text[end: n if nl == -1 else nl]
            if line.strip() == "" or line[:1] in (" ", "\t"):
                end = n if nl == -1 else nl + 1
            else:
                break
        if end > m.end():
            out.append(text[pos:m.end()])
            out.append("  …[redacted block]\n")
            pos = end
    out.append(text[pos:])
    return "".join(out)


def _relax(rx: "re.Pattern[str]") -> "re.Pattern[str]":
    """Same pattern, but a leading/trailing \\b becomes 'not next to a letter or digit'. Over-redacting is safe."""
    p = rx.pattern
    if p.startswith(r"\b"):
        p = "(?<![A-Za-z0-9])" + p[2:]
    if p.endswith(r"\b"):
        p = p[:-2] + "(?![A-Za-z0-9])"
    return re.compile(p, rx.flags)


_REDACT_PATTERNS = [_relax(_rx) for _r, _p, _l, _rx in PATTERNS]
_UNICODE_ESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _decode_unicode_escapes(text: str) -> str:
    """Turn \\uXXXX into the character so an escaped key name ("pass\\u0077ord") cannot dodge scrubbing."""
    if "\\u" not in text:
        return text

    def one(m: "re.Match[str]") -> str:
        cp = int(m.group(1), 16)
        return m.group(0) if 0xD800 <= cp <= 0xDFFF else chr(cp)

    return _UNICODE_ESC.sub(one, text)


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:12]


def redact(secret: str) -> str:
    n = len(secret)
    keep = 0 if n < 16 else min(6, n // 8)
    return "%s…[redacted, %d chars]" % (secret[:keep], n)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log(c / n, 2) for c in counts.values())


# Values that are encrypted or are references to a secret, not the secret: SOPS (ENC[AES256_GCM,...]), Jasypt (ENC(...)),
# Ansible Vault ($ANSIBLE_VAULT;), 1Password (op://), helmfile/vals (ref+...), and "scheme:" references to secret managers.
_ENCRYPTED_OR_REF = re.compile(
    r"(?i)^(?:ENC\[|ENC\(|\$ANSIBLE_VAULT;|op://|ref\+|refs?://|vault:|sops:|aws-?(?:ssm|sm|secretsmanager):|gcp-?sm:|azure-?kv:|"
    r"secretref:|keyvault:|secret://|kms:|-----BEGIN PGP MESSAGE)")
# A property/index/call expression in code or IaC (`random_password.db[0].result`, `sys.argv[11]`, `var.password`, `config.get()`), not a literal.
_EXPRESSION = re.compile(
    r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\[[^\]\s]{0,24}\])+(?:\([^)]{0,40}\))?$|^[A-Za-z_]\w*\([^)]{0,40}\)$")
_EXPR_ROOTS = ("var", "local", "module", "data", "self", "this", "args", "argv", "env", "config", "settings", "secrets",
               "vars", "inputs", "steps", "github", "context", "each", "count", "os", "sys", "process", "params", "opts")


def _is_reference_or_expression(val: str) -> bool:
    if _ENCRYPTED_OR_REF.match(val):
        return True
    if _EXPRESSION.match(val):
        root = re.split(r"[.\[(]", val, 1)[0].lower()
        return "[" in val or "(" in val or root in _EXPR_ROOTS
    return False


def _looks_like_secret_value(val: str, in_url: bool = False) -> bool:
    if _is_reference_or_expression(val):
        return False
    if PLACEHOLDER.search(val):
        return False
    if val.startswith(("http://", "https://", "/", ".", "~")):
        return False
    if val[:1] in ("$", "{", "<", "%"):  # variable reference or template, not a literal value
        return False
    if val.lower().startswith("encrypted:"):  # dotenvx and similar tools store ENCRYPTED values in the file
        return False
    if re.match(r"(?i)(?:env|secret|vault|ssm|file)\(", val) or re.search(r"(?i)process\.env|os\.environ|getenv\(|ENV\[", val):
        return False  # a reference to where the secret lives, not the secret
    if re.search(r"\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}", val) or "!=" in val:  # timestamps and selectors
        return False
    if re.fullmatch(r"[A-Za-z0-9_.\-]+:\d{2,5}", val):  # host:port (registry:5000), not a credential
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]{4,}", val):  # an environment variable NAME (e.g. MY_API_TOKEN), not a secret
        return False
    # Real secrets contain both letters and digits (a 32-char base62 token has none with probability < 1%); identifiers
    # such as "db-credentials" or "HarnessRouteTokenName" and plain numeric IDs do not. Known token FORMATS are exempt:
    # they are matched by PATTERNS, not by this heuristic.
    if not (re.search(r"[0-9]", val) and re.search(r"[A-Za-z]", val)):
        return False
    # CamelCase / PascalCase identifier with an occasional version digit ("HarnessRouteV2Name"): every lowercase run
    # follows a capital. A random token almost always has a digit followed by a lowercase letter, so it never fits.
    # (Not applied to a password inside a URL: there the position says it is a credential, and a random value can look like this.)
    if not in_url and re.search(r"[a-z]", val) and re.fullmatch(r"[a-z]*(?:[A-Z][a-z]*[0-9]{0,3}){3,}", val):
        return False
    if re.fullmatch(r"[a-z0-9]+(?:[-_.][a-z0-9]+)+", val):  # kebab/snake-case identifier such as "azure-client-secret-2"
        return False
    return _entropy(val) >= 3.0


_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# A key whose LAST word says what the value is (a date, a URL, a name, a selector...) does not hold a secret, even if an
# earlier word is "password" or "token" (passwordChangeDate, secretFieldSelector, tokenUrl, clientSecretName).
_BENIGN_KEY_WORDS = {
    "date", "time", "timestamp", "at", "url", "uri", "name", "names", "type", "field", "fields", "count", "length",
    "expiry", "expires", "expiration", "selector", "label", "hint", "policy", "pattern", "format", "path", "file",
    "prefix", "scheme", "algorithm", "status", "version", "regex", "mask", "placeholder", "description", "title",
    "text", "message", "header", "headers",
}
# Keys that hold values meant to be public (client-side analytics, publishable and anonymous keys).
_PUBLIC_KEY_NAME = re.compile(r"public|publishable|anon|posthog|analytics|dsn|sentry|segment|mixpanel|amplitude", re.I)
_EXAMPLE_CTX = re.compile(r"(?:e\.g\.|example|placeholder|sample|dummy|fake)[^\n]{0,20}$", re.I)


def _key_is_benign(key: str) -> bool:
    words = [w.lower() for w in _WORD.findall(key)]
    if not words:
        return False
    # "client_id", "app_id", "account_id" are public identifiers; "secret_id", "token_id", "api_id" can be secrets.
    if words[-1] == "id" and (len(words) < 2 or words[-2] not in ("secret", "token", "password", "passwd", "key", "api", "auth")):
        return True
    return words[-1] in _BENIGN_KEY_WORDS or bool(_PUBLIC_KEY_NAME.search(key))


def _in_comment(text: str, pos: int) -> bool:
    """True if the match sits on a commented-out line (commented examples are not live configuration)."""
    start = text.rfind("\n", 0, pos) + 1
    return text[start:pos].lstrip().startswith(("#", "//", "--", ";", "*", "/*", "<!--"))


def _example_context(text: str, start: int, end: int) -> bool:
    if text[start - 1: start] == "<" and text[end: end + 1] == ">":
        return True
    return bool(_EXAMPLE_CTX.search(text[max(0, start - 30): start]))


# Only the Firebase client config file formats are treated as client-side. A variable called `apiKey` or a Maps URL proves
# nothing about how a Google key is restricted, so those stay as reported. Whether a key is restricted is unknown offline.
_CLIENT_KEY_FILES = ("google-services.json", "googleservice-info.plist")


def _is_client_google_key(relpath: str, text: str, start: int) -> bool:
    return relpath.lower().endswith(_CLIENT_KEY_FILES)


def _jwt_role_is_service_role(token: str) -> bool:
    """True if the JWT payload (second segment) decodes to a JSON object with role == "service_role"."""
    try:
        seg = token.split(".")[1]
        if len(seg) > 2000:
            return False
        payload = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)).decode("utf-8"))
        return isinstance(payload, dict) and payload.get("role") == "service_role"
    except Exception:
        return False


_SYNTH_WORDS = re.compile(
    r"(test|fake|dummy|example|sample|mock|placeholder|redacted|notreal|not_real|invalid|demo|todo|changeme|your[_-]?(key|token)|"
    r"foobar|abcdef|abc123|xxxx|0000|1111|1234)", re.I)
_ALPHA = "abcdefghijklmnopqrstuvwxyz"
_DIGITS = "0123456789"


def looks_synthetic(value: str) -> bool:
    """True when a token value reads like a made-up fixture: placeholder words, a repeated or sequential pattern, or too
    little randomness. Used only to decide whether a known-format token inside a test path may be demoted; a random-looking
    value is treated as possibly real, because real keys do end up in tests. Offline and conservative: it cannot prove a key is fake."""
    v = value.strip()
    body = re.sub(r"[^A-Za-z0-9]", "", v)
    if len(body) < 12:
        return True
    if _SYNTH_WORDS.search(v):
        return True
    low = body.lower()
    if any(run in low for run in [c * 6 for c in set(low)] ):
        return True  # one character six or more times in a row
    for seq in (_ALPHA, _DIGITS):
        for i in range(len(seq) - 5):
            if seq[i:i + 6] in low:
                return True  # abcdef / 123456 style runs
    for period in range(1, 13):
        if len(body) >= period * 3 and body == (body[:period] * (len(body) // period + 1))[:len(body)]:
            return True  # the same short block repeated
    counts: Dict[str, int] = {}
    for ch in body[4:]:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(sum(counts.values()))
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values()) if n else 0.0
    return entropy < 3.4


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(
    text: str, relpath: str, severity: str, tool: str = "", assignments: bool = False, netrc: bool = False,
    pgpass: bool = False,
) -> List[Finding]:
    """Find credentials in text. `assignments` also checks key=value style secrets."""
    findings: List[Finding] = []
    taken: List[Tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(a < e and s < b for s, e in taken)

    for rule, provider, label, rx in PATTERNS:
        for m in rx.finditer(text):
            if overlaps(m.start(), m.end()) or PLACEHOLDER_STRICT.search(m.group(0)):
                continue
            if rule == "cred.private_key" and not _has_pem_body(text[m.end(): m.end() + 400]):
                continue  # a header string in code (e.g. a PEM parser or a regex), not an actual key block
            if rule == "cred.supabase_service_role" and not _jwt_role_is_service_role(m.group(0)):
                continue  # an anon/other JWT is not a secret
            if any(k in m.group(0) for k in PUBLIC_EMULATOR_KEYS):
                continue
            if rule == "cred.slack_token" and not re.search(r"\d{6,}", m.group(0)):
                continue  # real Slack tokens carry long numeric ids; "xoxb-fake-invalid-123" does not
            if rule != "cred.private_key" and _example_context(text, m.start(), m.end()):
                continue  # <placeholder>, "e.g. hvs...", "example: ..." : documentation, not a leak
            taken.append((m.start(), m.end()))
            secret = m.group(0)
            if rule == "cred.private_key":
                secret = text[m.start() : m.start() + 160]
                evidence = "private key header (body not shown)"
            else:
                evidence = redact(secret)
            found = Finding(
                rule=rule,
                severity=severity,
                title="%s found" % label,
                path=relpath,
                line=_line_of(text, m.start()),
                evidence=evidence,
                tool=tool,
                provider=provider,
                fingerprint=fingerprint(secret),
            )
            found._synthetic = rule != "cred.private_key" and looks_synthetic(secret)  # transient: never serialised
            if rule == "cred.google_api_key" and _is_client_google_key(relpath, text, m.start()):
                found.context = "client"
                if found.severity in ("critical", "high"):
                    found.severity = "medium"
                found.title += " (Firebase client config: Firebase treats these keys as public identifiers, but this scanner cannot tell whether this key is restricted; check the Google console)"
            findings.append(found)

    # Shapes that are distinctive in any file: a password inside a URL, and an Authorization: Bearer header.
    for rule, label, rx in (("cred.url_password", "Password embedded in a URL", ASSIGN_URL),
                            ("cred.bearer_token", "Bearer token in an Authorization header", ASSIGN_BEARER)):
        for m in rx.finditer(text):
            val = m.group("val")
            if overlaps(m.start("val"), m.end("val")) or not _looks_like_secret_value(val, in_url=(rule == "cred.url_password")) \
                    or _in_comment(text, m.start("val")):
                continue
            taken.append((m.start("val"), m.end("val")))
            findings.append(Finding(rule=rule, severity=severity, title=label, path=relpath,
                                    line=_line_of(text, m.start("val")), evidence=redact(val), tool=tool,
                                    provider="unknown", fingerprint=fingerprint(val)))

    if assignments:
        rxs = [ASSIGN_QUOTED, ASSIGN_BARE] + ([ASSIGN_NETRC] if netrc else []) + ([ASSIGN_PGPASS] if pgpass else [])
        for rx in rxs:
            for m in rx.finditer(text):
                if overlaps(m.start("val"), m.end("val")):
                    continue
                val = m.group("val")
                key = m.groupdict().get("key") or "password"
                if rx not in (ASSIGN_NETRC, ASSIGN_PGPASS):
                    if not _looks_like_secret_value(val) or _key_is_benign(key) or _in_comment(text, m.start("val")):
                        continue
                taken.append((m.start("val"), m.end("val")))
                findings.append(
                    Finding(
                        rule="cred.assigned_secret",
                        severity=severity,
                        title="Secret-looking value assigned to '%s'" % key[:40],
                        path=relpath,
                        line=_line_of(text, m.start("val")),
                        evidence=redact(val),
                        tool=tool,
                        provider="unknown",
                        fingerprint=fingerprint(val),
                    )
                )
    return findings


def _sub_quoted(m: "re.Match[str]") -> str:
    body, q = (m.group(2), '"') if m.group(2) is not None else (m.group(3), "'")
    return m.group(1) + q + redact(body) + q


def redact_text(text: str) -> str:
    """Scrub credential-looking substrings from free text (commands, labels, names, paths, titles).

    This is a backstop, so it errs on the side of hiding too much: a harmless long identifier may be masked,
    but a secret must not get through.
    """
    text = _decode_unicode_escapes(text)
    text = _redact_pem(text)
    for rx in _REDACT_PATTERNS:
        text = rx.sub(lambda m: redact(m.group(0)), text)
    text = _redact_toml_blocks(text)
    text = _redact_yaml_blocks(text)
    text = _QUOTED.sub(_sub_quoted, text)
    text = _URL_CRED.sub(lambda m: m.group(1) + redact(m.group(2)) + m.group(3), text)
    text = _BEARER.sub(lambda m: m.group(1) + redact(m.group(2)), text)
    text = _HEADER.sub(lambda m: m.group(1) + m.group(2) + redact(m.group(3)), text)
    for rx in (_FLAG_EQ, _FLAG_SP, _GENERIC_ASSIGN):
        text = rx.sub(lambda m: m.group(1) + m.group(2) + redact(m.group(3)), text)
    text = _QUERY.sub(lambda m: m.group(1) + redact(m.group(2)), text)
    return _RUN.sub(lambda m: redact(m.group(0)) if _random_looking(m.group(0)) else m.group(0), text)
