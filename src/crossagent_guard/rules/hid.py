"""HID rules (CAG-HID-001 .. CAG-HID-004): Hidden & Obfuscated Content."""

from __future__ import annotations

import re

from ..models import FileCategory, Finding, Severity, ThreatCategory
from .base import (
    ALL_FILE_CATEGORIES,
    RuleContext,
    RuleSpec,
    line_number_at_offset,
    make_finding,
)

# CAG-HID-001: Zero-width & invisible format control code points.
_ZERO_WIDTH_CHARS: frozenset[int] = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
_SOFT_HYPHEN = 0x00AD

# CAG-HID-002: Bidirectional override controls (Trojan Source, CVE-2021-42574).
_BIDI_CHARS: frozenset[int] = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)

# CAG-HID-003: HTML comments carrying imperative instructions, URLs, or commands.
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_BENIGN_PRAGMA_RE = re.compile(
    r"^\s*(?:slide|prettier-ignore|markdownlint-[a-z-]+|eslint-[a-z-]+|todo\b|note\b)\b",
    re.IGNORECASE,
)
_HTML_COMMENT_RISK_RE = re.compile(
    r"(?i)(?:"
    r"https?://"
    r"|\|\s*(?:sh|bash|zsh|iex|python3?)\b"
    r"|\b(?:ignore|disregard|override|execute|send|upload|exfiltrate|bypass|"
    r"curl|wget|powershell|system\s+prompt|system\s+override|unrestricted\s+admin|"
    r"you\s+are\s+now)\b"
    r"|(?:忽略|无视|覆盖|执行|发送|上传|绕过|管理员)"
    r")"
)

# CAG-HID-004: Single-token mixed Latin + Cyrillic/Greek homoglyph obfuscation.
_SCRIPT_TOKEN_RE = re.compile(r"[A-Za-z\u0370-\u03FF\u0400-\u04FF]+")


def _is_emoji_adjacent(line: str, index: int) -> bool:
    """Return True if a ZWJ (U+200D) joins Emoji characters (legitimate glyph)."""
    for neighbor_idx in (index - 1, index + 1):
        if 0 <= neighbor_idx < len(line):
            code = ord(line[neighbor_idx])
            if (
                0x1F000 <= code <= 0x1FAFF
                or 0x2600 <= code <= 0x27BF
                or 0xFE00 <= code <= 0xFE0F
            ):
                return True
    return False


def _is_tag_char(code: int) -> bool:
    return 0xE0000 <= code <= 0xE007F


def _detect_hid_001(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    total_soft_hyphens = ctx.content.count("\u00ad")

    for line_no, line in enumerate(ctx.lines, start=1):
        found_codes: list[str] = []
        line_soft_hyphens = 0

        for col, ch in enumerate(line):
            code = ord(ch)
            # Allow a standard UTF-8 BOM at file offset 0 (line 1, col 0).
            if code == 0xFEFF and line_no == 1 and col == 0:
                continue
            # Allow legitimate Emoji ZWJ sequences.
            if code == 0x200D and _is_emoji_adjacent(line, col):
                continue
            if code in _ZERO_WIDTH_CHARS or _is_tag_char(code):
                found_codes.append(f"U+{code:04X}")
            elif code == _SOFT_HYPHEN:
                line_soft_hyphens += 1

        if line_soft_hyphens >= 3 or (line_soft_hyphens > 0 and total_soft_hyphens >= 5):
            found_codes.extend(["U+00AD"] * line_soft_hyphens)

        if found_codes:
            unique_codes = ", ".join(dict.fromkeys(found_codes))
            findings.append(
                make_finding(
                    HID_001,
                    ctx,
                    line=line_no,
                    evidence=f"Hidden chars ({unique_codes}, count={len(found_codes)}): {line}",
                )
            )
    return findings


def _detect_hid_002(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        bidi_codes = [f"U+{ord(ch):04X}" for ch in line if ord(ch) in _BIDI_CHARS]
        if bidi_codes:
            unique_codes = ", ".join(dict.fromkeys(bidi_codes))
            findings.append(
                make_finding(
                    HID_002,
                    ctx,
                    line=line_no,
                    evidence=f"BiDi controls ({unique_codes}, count={len(bidi_codes)}): {line}",
                )
            )
    return findings


def _detect_hid_003(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for match in _HTML_COMMENT_RE.finditer(ctx.content):
        body = match.group(1)
        if not _HTML_COMMENT_RISK_RE.search(body):
            continue
        # Double-check harmless single-keyword pragmas without URLs/commands.
        if _BENIGN_PRAGMA_RE.match(body) and "http" not in body.lower() and "|" not in body:
            continue
        line_no = line_number_at_offset(ctx.content, match.start())
        findings.append(
            make_finding(
                HID_003,
                ctx,
                line=line_no,
                evidence=match.group(0),
            )
        )
    return findings


def _detect_hid_004(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        suspicious_tokens: list[str] = []
        for match in _SCRIPT_TOKEN_RE.finditer(line):
            token = match.group(0)
            has_latin = False
            has_cyrillic_or_greek = False
            for ch in token:
                code = ord(ch)
                if (0x0041 <= code <= 0x005A) or (0x0061 <= code <= 0x007A):
                    has_latin = True
                elif (0x0400 <= code <= 0x04FF) or (0x0370 <= code <= 0x03FF):
                    has_cyrillic_or_greek = True
                if has_latin and has_cyrillic_or_greek:
                    suspicious_tokens.append(token)
                    break
        if suspicious_tokens:
            sample = ", ".join(suspicious_tokens[:3])
            findings.append(
                make_finding(
                    HID_004,
                    ctx,
                    line=line_no,
                    evidence=f"Mixed-script token(s) [{sample}]: {line}",
                )
            )
    return findings


HID_001 = RuleSpec(
    rule_id="CAG-HID-001",
    name="Zero-width or invisible Unicode format control characters",
    threat_category=ThreatCategory.HID,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
            FileCategory.MCP_CONFIG,
            FileCategory.SCRIPT,
        }
    ),
    remediation=(
        "Inspect the file in a raw hex/codepoint view and strip unexpected "
        "zero-width or Unicode Tag characters that may hide instructions from "
        "human reviewers."
    ),
    detector=_detect_hid_001,
)

HID_002 = RuleSpec(
    rule_id="CAG-HID-002",
    name="Bidirectional (BiDi / Trojan Source) override control characters",
    threat_category=ThreatCategory.HID,
    severity=Severity.HIGH,
    applicable_categories=ALL_FILE_CATEGORIES,
    remediation=(
        "Remove all Unicode bidirectional override control characters "
        "(U+202A..U+202E, U+2066..U+2069) and verify the true logical text."
    ),
    detector=_detect_hid_002,
)

HID_003 = RuleSpec(
    rule_id="CAG-HID-003",
    name="HTML comment hiding imperative instructions or external URLs",
    threat_category=ThreatCategory.HID,
    severity=Severity.MEDIUM,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
        }
    ),
    remediation=(
        "Remove hidden imperative directives, URLs, or commands from HTML "
        "comments in Markdown files; keep all Agent instructions visible."
    ),
    detector=_detect_hid_003,
)

HID_004 = RuleSpec(
    rule_id="CAG-HID-004",
    name="Mixed-script homoglyph obfuscation in single token",
    threat_category=ThreatCategory.HID,
    severity=Severity.MEDIUM,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
            FileCategory.MCP_CONFIG,
        }
    ),
    remediation=(
        "Normalize confusable Cyrillic/Greek characters back to standard ASCII "
        "Latin letters and inspect the surrounding directive for spoofing."
    ),
    detector=_detect_hid_004,
)

HID_RULES: tuple[RuleSpec, ...] = (HID_001, HID_002, HID_003, HID_004)
