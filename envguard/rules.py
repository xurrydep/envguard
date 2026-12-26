"""Detection rules, entropy scoring and secret redaction."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    """A regular-expression rule for one class of credential."""

    id: str
    description: str
    severity: str  # "high" or "medium"
    pattern: re.Pattern
    group: int = 0
    requires_entropy: bool = False


DEFAULT_RULES: tuple[Rule, ...] = (
    Rule(
        id="private-key",
        description="PEM private key header",
        severity="high",
        pattern=re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    Rule(
        id="aws-access-key-id",
        description="AWS access key ID",
        severity="high",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    Rule(
        id="github-token",
        description="GitHub personal, OAuth, app or fine-grained token",
        severity="high",
        pattern=re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"
            r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"
        ),
    ),
    Rule(
        id="google-api-key",
        description="Google API key",
        severity="high",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    Rule(
        id="slack-token",
        description="Slack API token",
        severity="high",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    Rule(
        id="stripe-secret-key",
        description="Stripe live secret or restricted key",
        severity="high",
        pattern=re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    ),
    Rule(
        id="generic-secret",
        description="High-entropy value assigned to a secret-like key",
        severity="medium",
        pattern=re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|secret|token|passwd|password|"
            r"access[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key)\b"
            r"\s*[:=]\s*[\"']?([^\s\"';,#]{12,})"
        ),
        group=1,
        requires_entropy=True,
    ),
)

_PLACEHOLDER_MARKERS = (
    "changeme",
    "change_me",
    "example",
    "placeholder",
    "your_",
    "my_",
    "dummy",
    "fake",
    "sample",
    "test_",
    "_test",
    "xxx",
    "todo",
    "none",
    "null",
    "true",
    "false",
    "insert",
    "replace",
    "notset",
    "unset",
    "default",
    "<",
    ">",
    "${",
    "{{",
    "****",
)


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def is_placeholder(value: str) -> bool:
    """Return True for obvious dummy/placeholder values."""
    lowered = value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def has_mixed_classes(value: str) -> bool:
    """Require at least two of: lowercase, uppercase, digit, symbol."""
    classes = (
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    )
    return sum(classes) >= 2


def redact(value: str) -> str:
    """Mask a secret so logs and reports never expose the full value."""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * 6}{value[-4:]}"


def list_rules() -> list[Rule]:
    """Return a copy of the built-in rule list."""
    return list(DEFAULT_RULES)
