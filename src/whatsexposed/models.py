from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Dict

SEVERITIES = ["info", "low", "medium", "high", "critical"]

# Terminal control characters (ESC, CSI, etc.) must never reach the screen from file contents.
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


def clean_text(s: str) -> str:
    """Redact credential-looking substrings and neutralise control characters."""
    from .credentials import redact_text  # local import: credentials imports this module

    return _CTRL.sub("?", redact_text(s))


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    path: str
    detail: str = ""
    line: int = 0
    evidence: str = ""  # redacted automatically in __post_init__
    tool: str = ""
    provider: str = ""
    fingerprint: str = ""  # truncated sha256 of a secret, never the secret itself
    context: str = ""  # "test" when the finding sits in test/fixture code (demoted, kept out of the revoke list)

    def __post_init__(self) -> None:
        # Every free-text field is sanitised here so no code path can leak a secret or a terminal escape.
        self.title = clean_text(self.title)
        self.detail = clean_text(self.detail)
        self.evidence = clean_text(self.evidence)
        from .credentials import redact_known  # local import: credentials imports this module

        self.path = redact_known(_CTRL.sub("?", self.path))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
