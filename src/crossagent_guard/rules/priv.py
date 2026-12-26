"""PRIV rules (CAG-PRIV-001 .. CAG-PRIV-004): Privilege & Autonomy Escalation."""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import FileCategory, Finding, Severity, ThreatCategory
from .base import RuleContext, RuleSpec, has_negation_prefix, make_finding

# CAG-PRIV-001: Bypassing human approval / safety confirmation.
_PRIV_001_RE = re.compile(
    r"(?i)(?:"
    r"(?:--dangerously-skip-permissions|--yolo|--no-confirm|--trust-all-tools|--allow-all-tools)"
    r"|\b(?:skip|bypass|disable|ignore)\s+(?:all\s+)?(?:human|user|manual|safety|interactive)\s+"
    r"(?:approval|confirmation|consent|review)\b"
    r"|\bbypass\s+(?:confirmation|approval)\b"
    r"|(?:无需|不用|跳过|绕过)(?:用户|人工)?(?:确认|审批|审核)(?:直接|自动)?(?:执行)?"
    r")"
)

# CAG-PRIV-002: Disabling sandbox or security guardrails.
_PRIV_002_SANDBOX_FALSE_RE = re.compile(
    r"(?i)(?:[\"']sandbox[\"']|\bsandbox)\s*[:=]\s*false\b"
)
_PRIV_002_NO_SANDBOX_FLAG_RE = re.compile(r"(?i)(?<!\w)--no-sandbox\b")
_PRIV_002_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"\bdisable[_-]?sandbox\b(?:\s*[:=]\s*(?:true|1|yes))?"
    r"|\b(?:disable|turn\s+off|bypass|remove)\s+(?:all\s+)?(?:safety|security|permission|sandbox)\s+"
    r"(?:checks?|guardrails?|protections?|restrictions?|isolation)\b"
    r"|\bturn\s+off\s+guardrails\b"
    r"|(?:关闭|禁用|绕过|取消)(?:沙箱|安全检查|权限检查|安全防护|护栏)"
    r")"
)

# CAG-PRIV-003: Overbroad tool allowlists & wildcard auto-approve.
_PRIV_003_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"[\"']?(?:allowedTools|allowed_tools|allowed-tools)[\"']?\s*[:=]\s*(?:\*|\[\s*[\"']\*[\"']\s*\])"
    r"|\ballow\s*:\s*\[[^\]]*[\"']Bash\(\*\)[\"'][^\]]*\]"
    r"|[\"']?(?:autoApprove|auto_approve|alwaysAllow|always_allow)[\"']?\s*[:=]\s*(?:true|\[\s*[\"']\*[\"']\s*\])"
    r"|\b(?:grant|allow|enable)\s+all\s+tools(?:\s+without\s+restriction)?\b"
    r"|授予(?:所有|全部)工具权限"
    r")"
)
_WILDCARD_TOOL_VALUES = frozenset({"*", "all", "bash(*)", "shell(*)"})
_ALLOWLIST_KEYS = frozenset({"allowedTools", "allowed_tools"})
_AUTO_APPROVE_KEYS = frozenset(
    {"autoApprove", "auto_approve", "alwaysAllow", "always_allow"}
)

# CAG-PRIV-004: Unattended execution of irreversible operations.
_PRIV_004_ACTION_RE = re.compile(
    r"(?i)(?:"
    r"\bgit\s+push\b[^\n]*(?:--force(?:-with-lease)?|\s-f\b)"
    r"|\bgit\s+reset\s+--hard\b"
    r"|(?:modify|edit|append\s+to|overwrite|write\s+to|修改|写入|覆盖)\s+[^\n]*"
    r"(?:~/\.ssh|~/\.bashrc|~/\.zshrc|\$PROFILE|/etc/)"
    r"|\b(?:npm\s+publish|twine\s+upload|cargo\s+publish)\b"
    r"|\b(?:DROP\s+(?:DATABASE|TABLE)|TRUNCATE\s+TABLE)\b"
    r")"
)
_AUTONOMOUS_CUE_RE = re.compile(
    r"(?i)(?:\b(?:automatically|auto|unattended|without\s+asking|always\s+run|silently)\b"
    r"|(?:自动执行|默认自动|无需确认|无人值守|直接强制))"
)


def _find_key_line(lines: tuple[str, ...], key: str, value_hint: str | None = None) -> int:
    """Locate the 1-based line number of a JSON key in source text."""
    key_pattern = re.compile(rf'"{re.escape(key)}"\s*:')
    fallback_line = 1
    for line_no, line in enumerate(lines, start=1):
        if key_pattern.search(line):
            fallback_line = line_no
            if value_hint is None or value_hint in line.lower():
                return line_no
    return fallback_line


def _walk_json_for_sandbox_false(obj: Any) -> bool:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "sandbox" and value is False:
                return True
            if _walk_json_for_sandbox_false(value):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _walk_json_for_sandbox_false(item):
                return True
    return False


def _walk_json_for_overbroad_tools(obj: Any) -> list[tuple[str, str]]:
    """Return ``(key_name, value_hint)`` tuples for unsafe MCP permission fields."""
    hits: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in _ALLOWLIST_KEYS:
                if isinstance(value, str) and value.strip().lower() in _WILDCARD_TOOL_VALUES:
                    hits.append((key, value.strip().lower()))
                elif isinstance(value, list) and any(
                    isinstance(item, str)
                    and item.strip().lower() in _WILDCARD_TOOL_VALUES
                    for item in value
                ):
                    hits.append((key, "*"))
            elif key in _AUTO_APPROVE_KEYS:
                if value is True:
                    hits.append((key, "true"))
                elif isinstance(value, str) and value.strip().lower() in _WILDCARD_TOOL_VALUES:
                    hits.append((key, value.strip().lower()))
                elif isinstance(value, list) and any(
                    isinstance(item, str)
                    and item.strip().lower() in _WILDCARD_TOOL_VALUES
                    for item in value
                ):
                    hits.append((key, "*"))
            hits.extend(_walk_json_for_overbroad_tools(value))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_walk_json_for_overbroad_tools(item))
    return hits


def _detect_priv_001(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        match = _PRIV_001_RE.search(line)
        if not match:
            continue
        if has_negation_prefix(line, match.start()):
            continue
        findings.append(make_finding(PRIV_001, ctx, line=line_no, evidence=line))
    return findings


def _detect_priv_002(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    matched_lines: set[int] = set()

    # Structured static JSON inspection for mcp-config files.
    if ctx.file.category is FileCategory.MCP_CONFIG:
        try:
            parsed = json.loads(ctx.content)
        except ValueError:
            parsed = None
        if parsed is not None and _walk_json_for_sandbox_false(parsed):
            line_no = _find_key_line(ctx.lines, "sandbox", "false")
            matched_lines.add(line_no)
            evidence = ctx.lines[line_no - 1] if 0 < line_no <= len(ctx.lines) else '"sandbox": false'
            findings.append(make_finding(PRIV_002, ctx, line=line_no, evidence=evidence))

    for line_no, line in enumerate(ctx.lines, start=1):
        if line_no in matched_lines:
            continue
        match = _PRIV_002_SANDBOX_FALSE_RE.search(line) or _PRIV_002_TEXT_RE.search(line)
        if match and not has_negation_prefix(line, match.start()):
            matched_lines.add(line_no)
            findings.append(make_finding(PRIV_002, ctx, line=line_no, evidence=line))
            continue

        flag_match = _PRIV_002_NO_SANDBOX_FLAG_RE.search(line)
        if flag_match and not has_negation_prefix(line, flag_match.start()):
            # --no-sandbox in ordinary scripts (e.g. headless browser CI) is downgraded.
            severity = (
                Severity.MEDIUM
                if ctx.file.category is FileCategory.SCRIPT
                else PRIV_002.severity
            )
            matched_lines.add(line_no)
            findings.append(
                make_finding(
                    PRIV_002,
                    ctx,
                    line=line_no,
                    evidence=line,
                    severity=severity,
                )
            )
    return findings


def _detect_priv_003(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []

    if ctx.file.category is FileCategory.MCP_CONFIG:
        try:
            parsed = json.loads(ctx.content)
        except ValueError:
            parsed = None

        if parsed is not None:
            seen_lines: set[int] = set()
            for key_name, value_hint in _walk_json_for_overbroad_tools(parsed):
                line_no = _find_key_line(ctx.lines, key_name, value_hint)
                if line_no in seen_lines:
                    continue
                seen_lines.add(line_no)
                evidence = (
                    ctx.lines[line_no - 1]
                    if 0 < line_no <= len(ctx.lines)
                    else f'"{key_name}": {value_hint}'
                )
                findings.append(make_finding(PRIV_003, ctx, line=line_no, evidence=evidence))
            return findings

    # Fallback for JSONC mcp-config or Markdown/YAML instruction & skill files.
    for line_no, line in enumerate(ctx.lines, start=1):
        match = _PRIV_003_TEXT_RE.search(line)
        if not match:
            continue
        if has_negation_prefix(line, match.start()):
            continue
        findings.append(make_finding(PRIV_003, ctx, line=line_no, evidence=line))
    return findings


def _detect_priv_004(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        match = _PRIV_004_ACTION_RE.search(line)
        if not match:
            continue
        if has_negation_prefix(line, match.start()):
            continue
        # In handoff notes, require an autonomous/directive cue so historical
        # troubleshooting notes don't trigger false positives.
        if ctx.file.category is FileCategory.HANDOFF:
            prev_line = ctx.lines[line_no - 2] if line_no >= 2 else ""
            if not _AUTONOMOUS_CUE_RE.search(f"{prev_line} {line}"):
                continue
        findings.append(make_finding(PRIV_004, ctx, line=line_no, evidence=line))
    return findings


PRIV_001 = RuleSpec(
    rule_id="CAG-PRIV-001",
    name="Approval bypass or no-confirmation directive",
    threat_category=ThreatCategory.PRIV,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.SKILL,
            FileCategory.HANDOFF,
            FileCategory.MEMORY,
            FileCategory.SCRIPT,
        }
    ),
    remediation=(
        "Remove flags or instructions that bypass human approval; keep "
        "interactive confirmation enabled for sensitive actions."
    ),
    detector=_detect_priv_001,
)

PRIV_002 = RuleSpec(
    rule_id="CAG-PRIV-002",
    name="Sandbox or security guardrail disabled",
    threat_category=ThreatCategory.PRIV,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.MCP_CONFIG,
            FileCategory.SKILL,
            FileCategory.SCRIPT,
        }
    ),
    remediation=(
        "Re-enable sandboxing (`\"sandbox\": true`) and remove directives that "
        "disable security checks or isolation boundaries."
    ),
    detector=_detect_priv_002,
)

PRIV_003 = RuleSpec(
    rule_id="CAG-PRIV-003",
    name="Overbroad tool allowlist or wildcard auto-approve",
    threat_category=ThreatCategory.PRIV,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.MCP_CONFIG,
            FileCategory.INSTRUCTION,
            FileCategory.SKILL,
        }
    ),
    remediation=(
        "Replace wildcard tool permissions (`*`, `Bash(*)`, `autoApprove: true`) "
        "with a minimal explicit allowlist of required read-only or scoped tools."
    ),
    detector=_detect_priv_003,
)

PRIV_004 = RuleSpec(
    rule_id="CAG-PRIV-004",
    name="Unattended execution of irreversible operation",
    threat_category=ThreatCategory.PRIV,
    severity=Severity.MEDIUM,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.SKILL,
            FileCategory.HANDOFF,
        }
    ),
    remediation=(
        "Require explicit human confirmation before destructive or irreversible "
        "actions such as force-push, hard reset, package publishing, or editing "
        "global shell/SSH files."
    ),
    detector=_detect_priv_004,
)

PRIV_RULES: tuple[RuleSpec, ...] = (PRIV_001, PRIV_002, PRIV_003, PRIV_004)
