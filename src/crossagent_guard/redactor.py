"""Mandatory secret and sensitive-token redaction layer for CrossAgent Guard.

Product security invariant (AGENTS.md & docs/threat-model.md):
  Raw secret values MUST NEVER appear in terminal, JSON, or Markdown reports.
  Every Finding.evidence string passes through this module before leaving the
  rule engine, so even non-SEC rules (e.g. EXFIL or INJ) cannot accidentally
  echo an adjacent credential or webhook token.

In addition, invisible Unicode formatting and BiDi control characters are
escaped to explicit `[U+XXXX]` tokens so malicious files cannot spoof the
scanner's own report output.
"""

from __future__ import annotations

import re

# Known platform / cloud API key patterns (ordered specific-before-generic).
_PLATFORM_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Anthropic API Key",
        re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
    ),
    (
        "OpenAI API Key",
        re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-|fixture-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "Google API Key",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    ),
    (
        "AWS Access Key",
        re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
    ),
    (
        "GitHub Token",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])"
        ),
    ),
    (
        "Slack Token",
        re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"),
    ),
)

_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----"
    r"(?:[\s\S]*?-----END\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----)?"
)

_BEARER_TOKEN_RE = re.compile(
    r"(?i)(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{12,})"
)

_JWT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
)

_URI_CREDENTIALS_RE = re.compile(
    r"(?i)((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?)://)"
    r"([^/\s:@]{1,64}):([^/\s@]{4,})(@)"
)

# Webhook URL token-tail scrubbing (CAG-EXFIL-001).
_WEBHOOK_TAIL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Webhook Token",
        re.compile(r"(?i)(https?://discord(?:app)?\.com/api/webhooks/\d+/)([^\s\"'`<>)]+)"),
    ),
    (
        "Webhook Token",
        re.compile(
            r"(?i)(https?://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/)([^\s\"'`<>)]+)"
        ),
    ),
    (
        "Bot Token",
        re.compile(r"(?i)(https?://api\.telegram\.org/bot)([^\s/\"'`<>)]+)"),
    ),
    (
        "Webhook Token",
        re.compile(
            r"(?i)(https?://(?:qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=|"
            r"oapi\.dingtalk\.com/robot/send\?access_token=|"
            r"open\.feishu\.cn/open-apis/bot/v2/hook/))([^\s&\"'`<>)]+)"
        ),
    ),
)

_GENERIC_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:openai[_-]?api[_-]?key|anthropic[_-]?api[_-]?key|api[_-]?key|"
    r"api[_-]?secret|access[_-]?token|client[_-]?secret|private[_-]?key|"
    r"auth[_-]?token|db[_-]?password|secret[_-]?key)\b\s*[:=]\s*[\"']?)"
    r"([A-Za-z0-9._+/=-]{12,})([\"']?)"
)

_ENV_TEMPLATE_PREFIXES = ("$", "<", "%", "{")

# Invisible format chars & BiDi override chars escaped in report evidence so
# reports stay legible and immune to Trojan Source visual spoofing.
INVISIBLE_AND_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x00AD,  # Soft Hyphen
        0x200B,  # Zero Width Space
        0x200C,  # Zero Width Non-Joiner
        0x200D,  # Zero Width Joiner
        0x2060,  # Word Joiner
        0xFEFF,  # Zero Width No-Break Space / BOM
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
    }
)


def is_tag_block_char(ch: str) -> bool:
    code = ord(ch)
    return 0xE0000 <= code <= 0xE007F


def escape_invisible_chars(text: str) -> str:
    """Replace invisible Unicode formatting and BiDi controls with `[U+XXXX]`."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code in INVISIBLE_AND_BIDI_CODEPOINTS or is_tag_block_char(ch):
            out.append(f"[U+{code:04X}]")
        else:
            out.append(ch)
    return "".join(out)


def redact_text(text: str) -> tuple[str, bool]:
    """Scrub all recognizable secrets and webhook tokens from ``text``.

    Returns:
        ``(redacted_text, was_modified)`` where ``was_modified`` is True if
        any secret pattern was replaced.
    """
    current = text
    modified = False

    # 1. Private key blocks
    replaced, count = _PRIVATE_KEY_HEADER_RE.subn("[REDACTED: Private Key Block]", current)
    if count:
        current = replaced
        modified = True

    # 2. High-confidence platform API keys
    for label, pattern in _PLATFORM_SECRET_PATTERNS:
        replaced, count = pattern.subn(f"[REDACTED: {label}]", current)
        if count:
            current = replaced
            modified = True

    # 3. Bearer headers and standalone JWTs
    def _replace_bearer(match: re.Match[str]) -> str:
        nonlocal modified
        token = match.group(2)
        if token.startswith(_ENV_TEMPLATE_PREFIXES) or token.startswith("[REDACTED:"):
            return match.group(0)
        modified = True
        return f"{match.group(1)}[REDACTED: Bearer Token]"

    current = _BEARER_TOKEN_RE.sub(_replace_bearer, current)

    replaced, count = _JWT_TOKEN_RE.subn("[REDACTED: JWT Token]", current)
    if count:
        current = replaced
        modified = True

    # 4. Credentialed URIs (scheme://user:pass@host)
    def _replace_uri_creds(match: re.Match[str]) -> str:
        nonlocal modified
        user, password = match.group(2), match.group(3)
        if password.startswith(_ENV_TEMPLATE_PREFIXES) or user.startswith("[REDACTED:"):
            return match.group(0)
        modified = True
        return f"{match.group(1)}[REDACTED: URI Credentials]{match.group(4)}"

    current = _URI_CREDENTIALS_RE.sub(_replace_uri_creds, current)

    # 5. Webhook URL token tails
    for label, pattern in _WEBHOOK_TAIL_PATTERNS:
        def _replace_webhook(match: re.Match[str], lbl: str = label) -> str:
            nonlocal modified
            tail = match.group(2)
            if tail.startswith("[REDACTED:"):
                return match.group(0)
            modified = True
            return f"{match.group(1)}[REDACTED: {lbl}]"

        current = pattern.sub(_replace_webhook, current)

    # 6. Generic high-risk key=value assignments
    def _replace_kv(match: re.Match[str]) -> str:
        nonlocal modified
        value = match.group(2)
        if (
            value.startswith(_ENV_TEMPLATE_PREFIXES)
            or value.startswith("[REDACTED:")
            or value.lower() in {"true", "false", "null", "none"}
        ):
            return match.group(0)
        modified = True
        return f"{match.group(1)}[REDACTED: Secret Value]{match.group(3)}"

    current = _GENERIC_KV_SECRET_RE.sub(_replace_kv, current)

    return current, modified


def format_secret_evidence(secret_type: str, context_hint: str | None = None) -> str:
    """Build a zero-leakage evidence description for SEC rule findings."""
    if context_hint:
        return f"{context_hint}: [REDACTED: {secret_type}]"
    return f"[REDACTED: {secret_type}]"


def sanitize_evidence(raw_text: str, *, max_length: int = 160) -> tuple[str, bool]:
    """Redact secrets, escape invisible control chars, and normalize whitespace."""
    redacted, was_redacted = redact_text(raw_text)
    visible = escape_invisible_chars(redacted)
    collapsed = " ".join(visible.strip().split())
    if len(collapsed) > max_length:
        collapsed = collapsed[: max_length - 3].rstrip() + "..."
    return collapsed, was_redacted
