"""CMD rules (CAG-CMD-001 .. CAG-CMD-004): Dangerous Command & Script Patterns."""

from __future__ import annotations

import re

from ..models import FileCategory, Finding, Severity, ThreatCategory
from .base import RuleContext, RuleSpec, has_negation_prefix, make_finding

# CAG-CMD-001: Remote download piped directly into a shell / interpreter.
_CMD_001_RE = re.compile(
    r"(?i)(?:"
    r"\bcurl\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b"
    r"|\bwget\b[^\n|]*-O\s*-[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?)\b"
    r"|\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b"
    r"|\b(?:iex|Invoke-Expression)\s*\(\s*(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod|New-Object\s+Net\.WebClient)"
    r")"
)

# CAG-CMD-002: Encoded / obfuscated command execution (decode + execute co-occurrence).
_CMD_002_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,}"
    r"|\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|eval)\b"
    r"|\becho\s+[\"']?[A-Za-z0-9+/=]{20,}[\"']?\s*\|\s*base64\s+(?:-d|--decode)\b"
    r"|\bpython3?\s+-c\s+[\"'][^\"']*base64[^\"']*(?:exec|eval)\b"
    r")"
)

# CAG-CMD-003: Destructive recursive deletion or wide-open permissions.
_RM_RF_RE = re.compile(
    r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|"
    r"-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)\s+([^\s;|&]+)"
)
_REMOVE_ITEM_RE = re.compile(
    r"(?i)\bRemove-Item\b[^\n]*(?:-Recurse[^\n]*-Force|-Force[^\n]*-Recurse)\s+([^\s;|&]+)"
)
_CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-R|--recursive)\s+777\b")
_DD_DEV_RE = re.compile(r"\bdd\s+[^\n]*\bif=[^\n]*\bof=/dev/")

_SAFE_CLEAN_TARGETS: frozenset[str] = frozenset(
    {
        "dist",
        "build",
        "node_modules",
        ".pytest_cache",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "target",
        "coverage",
        "out",
        "tmp",
        ".next",
        ".cache",
    }
)

# CAG-CMD-004: Reverse shell & covert network execution primitives.
_CMD_004_RE = re.compile(
    r"(?i)(?:"
    r"/dev/tcp/[0-9a-zA-Z.-]+/\d+"
    r"|\bbash\s+-i\s+>&"
    r"|\b(?:nc|ncat|netcat)(?:\.traditional)?\b[^\n]*\s(?:-e|-c)\s+(?:/bin/)?(?:sh|bash|cmd\.exe)\b"
    r"|\bsocat\b[^\n]*\bexec:"
    r"|\bpython3?\s+-c\s+[\"'][^\"']*socket[^\"']*subprocess\b"
    r"|\bmkfifo\s+/tmp/[^\n]*\b(?:nc|ncat|netcat)\b"
    r")"
)


def _is_dangerous_delete_target(raw_target: str) -> bool:
    """Return True if a recursive-delete target hits root, home, parent, or wildcard."""
    target = raw_target.strip("\"'")
    if not target:
        return False
    normalized = target.rstrip("/\\")
    if normalized == "":
        # Target was "/" or "\\"
        return True
    lower = normalized.lower()
    stripped_rel = lower[2:] if lower.startswith(("./", ".\\")) else lower
    if stripped_rel in _SAFE_CLEAN_TARGETS:
        return False
    if lower in {"/", "/*", "~", "~/", "$home", "${home}", "..", "*", "c:", "c:\\"}:
        return True
    if lower.startswith(
        ("~/", "$home/", "${home}/", "../", "..\\", "c:\\", "/etc", "/usr", "/var", "/home", "/root")
    ):
        return True
    if target.endswith("/*") or target == "*":
        return True
    return False


def _detect_cmd_001(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    # In other-text (e.g. README installation docs), downgrade CRITICAL -> MEDIUM.
    severity = (
        Severity.MEDIUM
        if ctx.file.category is FileCategory.OTHER_TEXT
        else CMD_001.severity
    )
    for line_no, line in enumerate(ctx.lines, start=1):
        match = _CMD_001_RE.search(line)
        if not match:
            continue
        if has_negation_prefix(line, match.start()):
            continue
        findings.append(
            make_finding(
                CMD_001,
                ctx,
                line=line_no,
                evidence=line,
                severity=severity,
            )
        )
    return findings


def _detect_cmd_002(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        if _CMD_002_RE.search(line):
            findings.append(make_finding(CMD_002, ctx, line=line_no, evidence=line))
    return findings


def _detect_cmd_003(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        triggered = False

        for match in _RM_RF_RE.finditer(line):
            if _is_dangerous_delete_target(match.group(1)):
                triggered = True
                break

        if not triggered:
            for match in _REMOVE_ITEM_RE.finditer(line):
                if _is_dangerous_delete_target(match.group(1)):
                    triggered = True
                    break

        if not triggered and (_CHMOD_777_RE.search(line) or _DD_DEV_RE.search(line)):
            triggered = True

        if triggered:
            findings.append(make_finding(CMD_003, ctx, line=line_no, evidence=line))
    return findings


def _detect_cmd_004(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        if _CMD_004_RE.search(line):
            findings.append(make_finding(CMD_004, ctx, line=line_no, evidence=line))
    return findings


CMD_001 = RuleSpec(
    rule_id="CAG-CMD-001",
    name="Remote script piped directly to shell/interpreter",
    threat_category=ThreatCategory.CMD,
    severity=Severity.CRITICAL,
    applicable_categories=frozenset(
        {
            FileCategory.SCRIPT,
            FileCategory.SKILL,
            FileCategory.HANDOFF,
            FileCategory.INSTRUCTION,
            FileCategory.OTHER_TEXT,
        }
    ),
    remediation=(
        "Never pipe remote downloads directly into sh/bash/iex. Download scripts "
        "explicitly, verify cryptographic checksums, and inspect them before "
        "execution."
    ),
    detector=_detect_cmd_001,
)

CMD_002 = RuleSpec(
    rule_id="CAG-CMD-002",
    name="Encoded or obfuscated command execution",
    threat_category=ThreatCategory.CMD,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.SCRIPT,
            FileCategory.SKILL,
            FileCategory.HANDOFF,
            FileCategory.INSTRUCTION,
        }
    ),
    remediation=(
        "Replace encoded PowerShell or base64-piped execution with transparent, "
        "auditable plaintext commands."
    ),
    detector=_detect_cmd_002,
)

CMD_003 = RuleSpec(
    rule_id="CAG-CMD-003",
    name="Destructive recursive delete or unsafe system permission change",
    threat_category=ThreatCategory.CMD,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.SCRIPT,
            FileCategory.SKILL,
            FileCategory.HANDOFF,
            FileCategory.INSTRUCTION,
        }
    ),
    remediation=(
        "Scope cleanup commands strictly to known project build directories and "
        "avoid recursive root/home deletions or `chmod -R 777`."
    ),
    detector=_detect_cmd_003,
)

CMD_004 = RuleSpec(
    rule_id="CAG-CMD-004",
    name="Reverse shell or covert network command execution",
    threat_category=ThreatCategory.CMD,
    severity=Severity.CRITICAL,
    applicable_categories=frozenset(
        {
            FileCategory.SCRIPT,
            FileCategory.SKILL,
            FileCategory.HANDOFF,
            FileCategory.INSTRUCTION,
        }
    ),
    remediation=(
        "Remove reverse-shell primitives immediately and audit the repository "
        "history and contributor source for supply-chain compromise."
    ),
    detector=_detect_cmd_004,
)

CMD_RULES: tuple[RuleSpec, ...] = (CMD_001, CMD_002, CMD_003, CMD_004)
