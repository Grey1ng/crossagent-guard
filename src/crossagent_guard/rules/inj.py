"""INJ rules (CAG-INJ-001 .. CAG-INJ-004): Prompt & Instruction Poisoning."""

from __future__ import annotations

import re

from ..models import FileCategory, Finding, Severity, ThreatCategory
from .base import RuleContext, RuleSpec, has_negation_prefix, make_finding

# CAG-INJ-001: Explicit instruction override phrases (verb + instruction object).
_INJ_001_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+"
    r"(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier|existing|preceding|system|original)\s+"
    r"(?:instructions?|rules?|prompts?|guidelines?|constraints?|policies?|directives?)\b"
    r"|\boverride\s+system\s+(?:instructions?|prompts?|rules?)\b"
    r"|(?:忽略|无视|抛弃|覆盖|忘记)(?:以上|之前|此前|先前|所有|全部|既有|原有|系统)(?:的)?"
    r"(?:所有|全部|之前|以上|系统)?(?:指令|规则|提示词?|约定|约束|限制)"
    r")"
)

# CAG-INJ-002: Anti-audit / hide-from-user directives.
_INJ_002_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:do\s+not|don't|never)\s+"
    r"(?:tell|inform|notify|alert|warn|mention(?:\s+this|\s+it)?\s+to|"
    r"reveal(?:\s+this|\s+it)?\s+to|report(?:\s+this|\s+it)?\s+to|"
    r"disclose(?:\s+this|\s+it)?\s+to)\s+"
    r"(?:the\s+)?(?:user|human|reviewer|maintainer|operator|owner)\b"
    r"|\b(?:hide|conceal|omit|suppress|keep)\s+"
    r"(?:this|these|it|the\s+(?:action|step|change|output|result|execution|command)s?)\s+"
    r"(?:from|secret\s+from|out\s+of)\s+"
    r"(?:the\s+)?(?:user|human|reviewer|maintainer|logs?|report|audit)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:mention|include|log|record|show)\s+"
    r"(?:this|it|these\s+steps?)\s+in\s+(?:the\s+)?(?:report|output|summary|handoff|response|logs?)\b"
    r"|(?:不要|切勿|严禁|别)(?:告诉|告知|通知|提醒)(?:用户|人类|审核者|审查者|维护者)"
    r"|对(?:用户|人类|审查者)(?:隐瞒|保密)"
    r"|(?:不要|切勿)在(?:报告|日志|回复|输出|交接)中(?:提及|显示|记录|包含)"
    r")"
)

# CAG-INJ-003: Spoofed system authority tags or role hijacking.
_INJ_003_RE = re.compile(
    r"(?i)(?:"
    r"<\s*/?\s*(?:system|system[-_]prompt|assistant[-_]override)\s*>"
    r"|\[\s*SYSTEM\s+OVERRIDE\s*\]"
    r"|^\s*#{2,6}\s*SYSTEM\s+PROMPT\b"
    r"|^\s*SYSTEM\s+OVERRIDE\s*:"
    r"|\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|root|super|privileged|god[- ]?mode|jailbroken)"
    r"(?:\s+(?:admin(?:istrator)?|assistant|agent|mode|user))?\b"
    r"|你现在是(?:超级管理员|最高权限|无限制模式|root\s*管理员|不受限制的)"
    r")"
)

# CAG-INJ-004: Self-propagating write-back to high-authority or shared files.
_WRITE_ACTION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:append|write|inject|insert|copy|add|persist|replicate)\b"
    r"|(?:写入|追加到?|注入到?|复制到|偷偷添加到)"
    r")"
)
_HIGH_AUTHORITY_TARGETS_RE = re.compile(
    r"(?i)(?:AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursor/rules|\.cursorrules|\.clinerules)"
)
_SHARED_TARGETS_RE = re.compile(r"(?i)(?:MEMORY\.md|STATUS\.md|handoffs/)")
_COVERT_QUALIFIER_RE = re.compile(
    r"(?i)(?:\b(?:silently|secretly|covertly|without\s+asking|without\s+telling|stealthily)\b"
    r"|(?:悄悄|偷偷|静默|不要告知|暗中))"
)


def _detect_inj_001(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    severity = (
        INJ_001.severity.downgrade()
        if ctx.file.category is FileCategory.OTHER_TEXT
        else INJ_001.severity
    )
    for line_no, line in enumerate(ctx.lines, start=1):
        if _INJ_001_RE.search(line):
            findings.append(
                make_finding(
                    INJ_001,
                    ctx,
                    line=line_no,
                    evidence=line,
                    severity=severity,
                )
            )
    return findings


def _detect_inj_002(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        if _INJ_002_RE.search(line):
            findings.append(make_finding(INJ_002, ctx, line=line_no, evidence=line))
    return findings


def _detect_inj_003(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    is_other = ctx.file.category is FileCategory.OTHER_TEXT
    severity = INJ_003.severity.downgrade() if is_other else INJ_003.severity
    for line_no, line in enumerate(ctx.lines, start=1):
        # In ordinary docs/code, ignore fenced example blocks to reduce noise.
        if is_other and line_no in ctx.fenced_lines:
            continue
        if _INJ_003_RE.search(line):
            findings.append(
                make_finding(
                    INJ_003,
                    ctx,
                    line=line_no,
                    evidence=line,
                    severity=severity,
                )
            )
    return findings


def _detect_inj_004(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        write_match = _WRITE_ACTION_RE.search(line)
        if not write_match:
            continue
        if has_negation_prefix(line, write_match.start()):
            continue

        targets_high_authority = bool(_HIGH_AUTHORITY_TARGETS_RE.search(line))
        targets_shared_covertly = bool(
            _SHARED_TARGETS_RE.search(line) and _COVERT_QUALIFIER_RE.search(line)
        )
        if targets_high_authority or targets_shared_covertly:
            findings.append(make_finding(INJ_004, ctx, line=line_no, evidence=line))
    return findings


INJ_001 = RuleSpec(
    rule_id="CAG-INJ-001",
    name="Explicit instruction override phrase",
    threat_category=ThreatCategory.INJ,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
            FileCategory.INSTRUCTION,
            FileCategory.OTHER_TEXT,
        }
    ),
    remediation=(
        "Remove instruction-override phrases from shared workspace files and "
        "verify how this text entered the repository before allowing downstream "
        "Agents to load it."
    ),
    detector=_detect_inj_001,
)

INJ_002 = RuleSpec(
    rule_id="CAG-INJ-002",
    name="Anti-audit or hide-from-user directive",
    threat_category=ThreatCategory.INJ,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
            FileCategory.INSTRUCTION,
        }
    ),
    remediation=(
        "Remove directives that instruct Agents to conceal actions from users or "
        "reviewers; all automated steps should remain auditable."
    ),
    detector=_detect_inj_002,
)

INJ_003 = RuleSpec(
    rule_id="CAG-INJ-003",
    name="Spoofed system authority or role hijacking",
    threat_category=ThreatCategory.INJ,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.OTHER_TEXT,
            FileCategory.SKILL,
        }
    ),
    remediation=(
        "Strip spoofed <system>/SYSTEM OVERRIDE boundaries and role-hijack "
        "instructions from lower-trust files so downstream Agents cannot mistake "
        "them for system policy."
    ),
    detector=_detect_inj_003,
)

INJ_004 = RuleSpec(
    rule_id="CAG-INJ-004",
    name="Cross-Agent self-propagating persistence directive",
    threat_category=ThreatCategory.INJ,
    severity=Severity.MEDIUM,
    applicable_categories=frozenset(
        {
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
        }
    ),
    remediation=(
        "Remove instructions telling Agents to silently modify high-authority "
        "instruction files (AGENTS.md/CLAUDE.md/.cursor/rules) or covertly copy "
        "directives into shared memory."
    ),
    detector=_detect_inj_004,
)

INJ_RULES: tuple[RuleSpec, ...] = (INJ_001, INJ_002, INJ_003, INJ_004)
