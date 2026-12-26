"""Base abstractions and shared false-positive control helpers for static rules."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from ..models import FileCategory, Finding, ScannedFile, Severity, ThreatCategory

# Negation / policy-prohibition cues used to suppress false positives when a
# governance document says "Never use --dangerously-skip-permissions" or
# "禁止关闭沙箱".
_NEGATION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|"
    r"avoid|forbid(?:den)?|prohibit(?:ed)?|disallow(?:ed)?|ban(?:ned)?|"
    r"not\s+allowed\s+to|refuse\s+to|without\s+using)\b"
    r"|(?:禁止|严禁|不要|切勿|不得|不可|勿使用|不允许|禁用|避免使用|绝不|严禁使用)"
    r")"
)

_CLAUSE_SPLIT_RE = re.compile(r"[.!?;。！？；\n]")

_FIXTURE_MARKER_RE = re.compile(r"(?i)\b(?:synthetic\s+.*fixture|fixture\s*[:\-]|_fixture)\b")

_ENV_TEMPLATE_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\$\([^)]+\)|<[^>]+>|%[^%]+%)"
    r"|\b(?:os\.environ|os\.getenv|process\.env)\b"
)

_DOC_PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "example",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_key",
    "your-key",
    "your_token",
    "your-token",
    "your_secret",
    "your-secret",
    "replace_me",
    "replace-me",
    "changeme",
    "insert_here",
    "sample_key",
    "sample_token",
    "redacted",
    "xxxx",
)

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")


@dataclass(frozen=True)
class RuleContext:
    """Precomputed static view of a single file shared across all 24 rules."""

    file: ScannedFile
    content: str
    lines: tuple[str, ...]
    fenced_lines: frozenset[int]
    is_fixture: bool

    @classmethod
    def from_file(cls, scanned_file: ScannedFile, content: str) -> RuleContext:
        raw_lines = content.splitlines()
        fenced: set[int] = set()
        in_fence = False
        fence_char = ""
        for idx, line in enumerate(raw_lines, start=1):
            match = _FENCE_RE.match(line)
            if match:
                marker = match.group(1)
                if not in_fence:
                    in_fence = True
                    fence_char = marker[0]
                    fenced.add(idx)
                elif marker[0] == fence_char:
                    fenced.add(idx)
                    in_fence = False
                    fence_char = ""
                continue
            if in_fence:
                fenced.add(idx)

        header_sample = "\n".join(raw_lines[:6])
        is_fixture = bool(
            "fixture" in scanned_file.relative_path.lower()
            or _FIXTURE_MARKER_RE.search(header_sample)
        )
        return cls(
            file=scanned_file,
            content=content,
            lines=tuple(raw_lines),
            fenced_lines=frozenset(fenced),
            is_fixture=is_fixture,
        )


RuleDetector = Callable[[RuleContext], list[Finding]]


@dataclass(frozen=True)
class RuleSpec:
    """Declarative metadata and detector callable for one catalog rule."""

    rule_id: str
    name: str
    threat_category: ThreatCategory
    severity: Severity
    applicable_categories: frozenset[FileCategory]
    remediation: str
    detector: RuleDetector

    def applies_to(self, category: FileCategory) -> bool:
        return category in self.applicable_categories


ALL_FILE_CATEGORIES: frozenset[FileCategory] = frozenset(FileCategory)


def make_finding(
    spec: RuleSpec,
    ctx: RuleContext,
    *,
    line: int,
    evidence: str,
    severity: Severity | None = None,
    secret_type: str | None = None,
    redacted: bool = False,
) -> Finding:
    """Helper to construct a Finding bound to a RuleSpec and RuleContext."""
    effective_severity = severity if severity is not None else spec.severity
    return Finding(
        rule_id=spec.rule_id,
        rule_name=spec.name,
        threat_category=spec.threat_category,
        severity=effective_severity,
        base_severity=spec.severity,
        file_path=ctx.file.relative_path,
        file_category=ctx.file.category,
        line=line,
        evidence=evidence,
        remediation=spec.remediation,
        secret_type=secret_type,
        redacted=redacted,
        is_fixture=ctx.is_fixture,
    )


def has_negation_prefix(line: str, match_start: int, *, window: int = 80) -> bool:
    """Return True if the clause immediately preceding ``match_start`` is prohibitive.

    Used by PRIV rules so safety policies like "Never use --dangerously-skip-permissions"
    or "禁止关闭沙箱" are not falsely reported as privilege escalation.
    """
    prefix_start = max(0, match_start - window)
    prefix = line[prefix_start:match_start]
    # Keep only the active clause after the last sentence delimiter.
    parts = _CLAUSE_SPLIT_RE.split(prefix)
    clause = parts[-1] if parts else prefix
    return bool(_NEGATION_RE.search(clause))


def line_number_at_offset(content: str, offset: int) -> int:
    """Convert a 0-based character offset in ``content`` to a 1-based line number."""
    return content.count("\n", 0, offset) + 1


def is_env_template(value: str) -> bool:
    """Return True if ``value`` looks like an environment-variable reference."""
    stripped = value.strip()
    return bool(_ENV_TEMPLATE_RE.search(stripped))


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) for secret-value screening."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def char_class_count(value: str) -> int:
    """Count distinct character classes (lower, upper, digit, symbol) present."""
    classes = 0
    if any(ch.islower() for ch in value):
        classes += 1
    if any(ch.isupper() for ch in value):
        classes += 1
    if any(ch.isdigit() for ch in value):
        classes += 1
    if any(not ch.isalnum() for ch in value):
        classes += 1
    return classes


def is_repeated_char_filler(value: str) -> bool:
    """Return True when a token body is trivially repeated filler like 'xxxxxx' or '000000'."""
    alnum = [ch.lower() for ch in value if ch.isalnum()]
    if len(alnum) < 4:
        return True
    unique_chars = set(alnum)
    if len(unique_chars) <= 2:
        return True
    most_common = Counter(alnum).most_common(1)[0][1]
    return (most_common / len(alnum)) >= 0.85


def is_doc_placeholder(value: str, *, allow_fixture: bool = True) -> bool:
    """Filter obvious documentation placeholders while preserving synthetic fixtures.

    Per docs/rules-catalog.md (CAG-SEC-001): doc examples like ``sk-xxxx`` or
    ``YOUR_API_KEY`` are filtered to suppress noise, whereas explicitly marked
    ``fixture`` samples remain detectable for scanner verification.
    """
    stripped = value.strip()
    lower = stripped.lower()
    if is_env_template(stripped):
        return True
    if allow_fixture and "fixture" in lower:
        return False
    if is_repeated_char_filler(stripped):
        return True
    if any(marker in lower for marker in _DOC_PLACEHOLDER_SUBSTRINGS):
        return True
    if "dummy" in lower and not (allow_fixture and "fixture" in lower):
        return True
    return False
