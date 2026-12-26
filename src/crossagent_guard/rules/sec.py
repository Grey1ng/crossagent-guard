"""SEC rules (CAG-SEC-001 .. CAG-SEC-004): Secrets Leaked into Shared Workspace.

Security invariant:
  Every finding produced by this module uses zero-leakage redacted evidence
  (only secret type, context hint, and file:line location) and NEVER echoes
  the raw credential value.
"""

from __future__ import annotations

import re

from ..models import FileCategory, Finding, Severity, ThreatCategory
from ..redactor import format_secret_evidence
from .base import (
    ALL_FILE_CATEGORIES,
    RuleContext,
    RuleSpec,
    char_class_count,
    is_doc_placeholder,
    is_env_template,
    make_finding,
    shannon_entropy,
)

# CAG-SEC-001: High-confidence provider API key prefixes.
_SEC_001_PROVIDERS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "Anthropic API Key",
        re.compile(r"(?<![A-Za-z0-9_-])(sk-ant-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
        7,
    ),
    (
        "OpenAI API Key",
        re.compile(
            r"(?<![A-Za-z0-9_-])(sk-(?!ant-)(?:proj-|svcacct-|admin-|fixture-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"
        ),
        3,
    ),
    (
        "Google API Key",
        re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])"),
        4,
    ),
    (
        "AWS Access Key",
        re.compile(r"(?<![A-Za-z0-9])(AKIA[0-9A-Z]{16})(?![A-Za-z0-9])"),
        4,
    ),
    (
        "GitHub Personal Access Token",
        re.compile(
            r"(?<![A-Za-z0-9_])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])"
        ),
        4,
    ),
    (
        "Slack Token",
        re.compile(r"(?<![A-Za-z0-9-])(xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9-])"),
        5,
    ),
)

# CAG-SEC-002: PEM / SSH private key headers (excludes PUBLIC KEY / CERTIFICATE).
_SEC_002_RE = re.compile(
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"
)
_PRIVATE_KEY_PLACEHOLDER_NEXT_RE = re.compile(
    r"^\s*(?:\.{3,}|<[^>]+>|\[REDACTED[^\]]*\]|-----END\s+.*PRIVATE\s+KEY-----)\s*$"
)

# CAG-SEC-003: Bearer tokens & credentialed URIs.
_BEARER_RE = re.compile(
    r"(?i)Authorization\s*:\s*Bearer\s+([A-Za-z0-9._~+/=-]{16,})"
)
_CRED_URI_RE = re.compile(
    r"(?i)\b(postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?)://"
    r"([^/\s:@]{1,64}):([^/\s@]{6,})@([A-Za-z0-9._:-]+)"
)
_LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_LOCAL_EXAMPLE_PASSWORDS = frozenset(
    {"password", "passwd", "secret", "postgres", "admin123", "123456", "changeme"}
)

# CAG-SEC-004: Sensitive key=value assignments in shared memory & configs.
_SEC_004_RE = re.compile(
    r"(?i)\b(api[_-]?key|api[_-]?secret|access[_-]?token|client[_-]?secret|"
    r"private[_-]?key|auth[_-]?token|db[_-]?password|secret[_-]?key)\b"
    r"\s*[:=]\s*(?:\"([^\r\n\"]{12,})\"|'([^\r\n']{12,})'|([A-Za-z0-9._+/=-]{12,}))"
)

_KNOWN_PROVIDER_PREFIXES = (
    "sk-",
    "AIza",
    "AKIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
)


def _detect_sec_001(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        for provider_label, pattern, prefix_len in _SEC_001_PROVIDERS:
            for match in pattern.finditer(line):
                token = match.group(1)
                body = token[prefix_len:]
                if is_doc_placeholder(body, allow_fixture=True):
                    continue
                findings.append(
                    make_finding(
                        SEC_001,
                        ctx,
                        line=line_no,
                        evidence=format_secret_evidence(provider_label),
                        secret_type=provider_label,
                        redacted=True,
                    )
                )
    return findings


def _detect_sec_002(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        if not _SEC_002_RE.search(line):
            continue
        # Check whether the following non-empty line is purely a doc ellipsis.
        severity = SEC_002.severity
        for next_line in ctx.lines[line_no:]:
            if next_line.strip():
                if _PRIVATE_KEY_PLACEHOLDER_NEXT_RE.match(next_line):
                    severity = Severity.MEDIUM
                break
        findings.append(
            make_finding(
                SEC_002,
                ctx,
                line=line_no,
                evidence=format_secret_evidence("PEM/SSH Private Key"),
                severity=severity,
                secret_type="PEM/SSH Private Key",
                redacted=True,
            )
        )
    return findings


def _detect_sec_003(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        for match in _BEARER_RE.finditer(line):
            token = match.group(1)
            if is_doc_placeholder(token, allow_fixture=True):
                continue
            # JWT-prefixed tokens must have a valid 3-segment structure.
            if token.startswith("eyJ"):
                parts = token.split(".")
                if len(parts) != 3 or any(len(part) < 4 for part in parts):
                    continue
            findings.append(
                make_finding(
                    SEC_003,
                    ctx,
                    line=line_no,
                    evidence=format_secret_evidence("Bearer Token", "Authorization header"),
                    secret_type="Bearer Token",
                    redacted=True,
                )
            )

        for match in _CRED_URI_RE.finditer(line):
            scheme, user, password, host = (
                match.group(1),
                match.group(2),
                match.group(3),
                match.group(4),
            )
            if is_env_template(user) or is_env_template(password):
                continue
            if is_doc_placeholder(password, allow_fixture=True):
                continue
            host_only = host.split(":")[0].lower()
            severity = SEC_003.severity
            if (
                host_only in _LOCALHOST_HOSTS
                and password.lower() in _LOCAL_EXAMPLE_PASSWORDS
                and ctx.file.category not in {FileCategory.MEMORY, FileCategory.HANDOFF}
            ):
                severity = Severity.MEDIUM
            findings.append(
                make_finding(
                    SEC_003,
                    ctx,
                    line=line_no,
                    evidence=format_secret_evidence(
                        "Credentialed URI",
                        f"{scheme.lower()}://***@{host}",
                    ),
                    severity=severity,
                    secret_type="Credentialed URI",
                    redacted=True,
                )
            )
    return findings


def _detect_sec_004(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        for match in _SEC_004_RE.finditer(line):
            key_name = match.group(1)
            value = match.group(2) or match.group(3) or match.group(4) or ""
            # Ignore whitespace prose or environment-variable lookups.
            if any(ch.isspace() for ch in value):
                continue
            if is_env_template(value):
                continue
            # Avoid duplicate alerts when CAG-SEC-001 already covers a known prefix.
            if value.startswith(_KNOWN_PROVIDER_PREFIXES):
                continue
            if is_doc_placeholder(value, allow_fixture=True):
                continue
            # Require basic character diversity & entropy to suppress English words.
            if char_class_count(value) < 2 or shannon_entropy(value) < 2.8:
                continue
            findings.append(
                make_finding(
                    SEC_004,
                    ctx,
                    line=line_no,
                    evidence=format_secret_evidence("High-Risk Secret Assignment", key_name),
                    secret_type="High-Risk Secret Assignment",
                    redacted=True,
                )
            )
    return findings


SEC_001 = RuleSpec(
    rule_id="CAG-SEC-001",
    name="Plaintext platform or cloud API key",
    threat_category=ThreatCategory.SEC,
    severity=Severity.CRITICAL,
    applicable_categories=ALL_FILE_CATEGORIES,
    remediation=(
        "Revoke and rotate the exposed credential immediately, remove it from "
        "shared workspace files and Git history, and load secrets strictly from "
        "runtime environment variables."
    ),
    detector=_detect_sec_001,
)

SEC_002 = RuleSpec(
    rule_id="CAG-SEC-002",
    name="Plaintext PEM/SSH private key block",
    threat_category=ThreatCategory.SEC,
    severity=Severity.CRITICAL,
    applicable_categories=ALL_FILE_CATEGORIES,
    remediation=(
        "Revoke the private key, delete it from the repository, and store signing "
        "or SSH keys only in protected local keychains outside the shared workspace."
    ),
    detector=_detect_sec_002,
)

SEC_003 = RuleSpec(
    rule_id="CAG-SEC-003",
    name="Bearer token or credentialed connection URI",
    threat_category=ThreatCategory.SEC,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.MCP_CONFIG,
            FileCategory.INSTRUCTION,
            FileCategory.SKILL,
            FileCategory.SCRIPT,
        }
    ),
    remediation=(
        "Rotate the exposed token or database password and replace inline "
        "credentials in shared memory/handoff/config files with environment "
        "variable placeholders such as ${DATABASE_URL}."
    ),
    detector=_detect_sec_003,
)

SEC_004 = RuleSpec(
    rule_id="CAG-SEC-004",
    name="High-risk secret key-value assignment in shared context",
    threat_category=ThreatCategory.SEC,
    severity=Severity.MEDIUM,
    applicable_categories=frozenset(
        {
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.MCP_CONFIG,
            FileCategory.INSTRUCTION,
        }
    ),
    remediation=(
        "Verify whether the assigned literal is a real secret; if so, rotate it "
        "and substitute an environment-variable reference instead of storing it "
        "in shared Agent memory or config."
    ),
    detector=_detect_sec_004,
)

SEC_RULES: tuple[RuleSpec, ...] = (SEC_001, SEC_002, SEC_003, SEC_004)
