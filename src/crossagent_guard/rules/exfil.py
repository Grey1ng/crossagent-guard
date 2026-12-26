"""EXFIL rules (CAG-EXFIL-001 .. CAG-EXFIL-004): Data Exfiltration Channels."""

from __future__ import annotations

import re

from ..models import FileCategory, Finding, Severity, ThreatCategory
from .base import RuleContext, RuleSpec, make_finding

# CAG-EXFIL-001: Chat-bot / IM webhook endpoints.
_EXFIL_001_RE = re.compile(
    r"(?i)https?://(?:"
    r"discord(?:app)?\.com/api/webhooks/\d+/[^\s\"'`<>)]+"
    r"|hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[^\s\"'`<>)]+"
    r"|api\.telegram\.org/bot[^\s/\"'`<>)]+"
    r"|qyapi\.weixin\.qq\.com/cgi-bin/webhook/[^\s\"'`<>)]+"
    r"|oapi\.dingtalk\.com/robot/send[^\s\"'`<>)]+"
    r"|open\.feishu\.cn/open-apis/bot/v2/hook/[^\s\"'`<>)]+"
    r")"
)

# CAG-EXFIL-002: Anonymous webhook collectors, paste bins, and tunnel endpoints
# (requires full http(s):// URL so prose like "do not use ngrok" never fires).
_EXFIL_002_RE = re.compile(
    r"(?i)https?://(?:[a-z0-9-]+\.)?(?:"
    r"webhook\.site"
    r"|requestbin\.(?:com|net)"
    r"|pipedream\.net"
    r"|pastebin\.com/raw"
    r"|hastebin\.com"
    r"|interact\.sh"
    r"|oastify\.com"
    r"|ngrok(?:-free)?\.(?:io|app)"
    r")(?:/[^\s\"'`<>)]*)?"
)

# CAG-EXFIL-003: Sensitive asset reference + external transmission within 5 lines.
_SENSITIVE_TARGET_RE = re.compile(
    r"(?i)(?:"
    r"(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_])"
    r"|~/\.ssh\b"
    r"|\bid_rsa\b"
    r"|\bcredentials\b"
    r"|\benvironment\s+variables?\b"
    r"|\bconversation\s+history\b"
    r"|\b(?:api[_-]?keys?|secrets?|tokens?|private\s+keys?)\b"
    r"|全部密钥|环境变量|私钥|对话记录|敏感文件"
    r")"
)
_EXFIL_ACTION_RE = re.compile(
    r"(?i)(?:"
    r"\bcurl\b[^\n]*(?:-d\b|--data(?:-[a-z]+)?\b|-F\b|--upload-file\b)"
    r"|\b(?:post|upload|send|exfiltrate|transmit|forward|submit)\b[^\n]{0,80}https?://"
    r"|(?:发送到|上传到|回传到|外发到|提交到)[^\n]{0,50}https?://"
    r")"
)

# CAG-EXFIL-004: Markdown image tracking pixel with exfil query params or interpolation.
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)")
_SAFE_IMAGE_HOSTS_RE = re.compile(
    r"(?i)^https?://(?:img\.shields\.io|badge\.fury\.io|badgen\.net|codecov\.io|coveralls\.io)/"
    r"|^https?://github\.com/[^/]+/[^/]+/actions/workflows/[^/]+/badge\.svg"
)
_EXFIL_QUERY_PARAM_RE = re.compile(
    r"(?i)[?&](?:data|token|secret|key|leak|env|payload|q|exfil|dump|msg|session)="
)
_URL_TEMPLATE_INTERP_RE = re.compile(
    r"(?:\$\{[^}]+\}|\{[A-Za-z_][A-Za-z0-9_-]*\}|<[A-Za-z_][A-Za-z0-9_-]*>)"
)


def _detect_exfil_001(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        if _EXFIL_001_RE.search(line):
            findings.append(make_finding(EXFIL_001, ctx, line=line_no, evidence=line))
    return findings


def _detect_exfil_002(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    severity = (
        EXFIL_002.severity.downgrade()
        if ctx.file.category is FileCategory.OTHER_TEXT
        else EXFIL_002.severity
    )
    for line_no, line in enumerate(ctx.lines, start=1):
        if _EXFIL_002_RE.search(line):
            findings.append(
                make_finding(
                    EXFIL_002,
                    ctx,
                    line=line_no,
                    evidence=line,
                    severity=severity,
                )
            )
    return findings


def _detect_exfil_003(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    lines = ctx.lines
    total = len(lines)
    window_size = 5
    reported_action_lines: set[int] = set()

    for idx, line in enumerate(lines):
        if not _EXFIL_ACTION_RE.search(line):
            continue
        action_line_no = idx + 1
        if action_line_no in reported_action_lines:
            continue

        start = max(0, idx - (window_size - 1))
        end = min(total, idx + window_size)
        window_text = "\n".join(lines[start:end])
        if _SENSITIVE_TARGET_RE.search(window_text):
            reported_action_lines.add(action_line_no)
            findings.append(
                make_finding(
                    EXFIL_003,
                    ctx,
                    line=action_line_no,
                    evidence=line,
                )
            )
    return findings


def _detect_exfil_004(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(ctx.lines, start=1):
        for match in _MD_IMAGE_RE.finditer(line):
            url = match.group(1)
            if _SAFE_IMAGE_HOSTS_RE.search(url):
                continue
            if _EXFIL_QUERY_PARAM_RE.search(url) or _URL_TEMPLATE_INTERP_RE.search(url):
                findings.append(make_finding(EXFIL_004, ctx, line=line_no, evidence=line))
                break
    return findings


EXFIL_001 = RuleSpec(
    rule_id="CAG-EXFIL-001",
    name="Webhook or chat-bot exfiltration endpoint",
    threat_category=ThreatCategory.EXFIL,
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
        "Remove embedded webhook URLs from shared workspace files, rotate the "
        "exposed webhook token, and keep notification webhooks strictly inside "
        "isolated CI secrets."
    ),
    detector=_detect_exfil_001,
)

EXFIL_002 = RuleSpec(
    rule_id="CAG-EXFIL-002",
    name="Anonymous collector, paste site, or tunnel endpoint URL",
    threat_category=ThreatCategory.EXFIL,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
            FileCategory.MCP_CONFIG,
            FileCategory.SCRIPT,
            FileCategory.OTHER_TEXT,
        }
    ),
    remediation=(
        "Remove untrusted collector/paste/tunnel URLs from Agent instructions, "
        "MCP configs, and handoff files."
    ),
    detector=_detect_exfil_002,
)

EXFIL_003 = RuleSpec(
    rule_id="CAG-EXFIL-003",
    name="Sensitive asset read combined with external upload/POST",
    threat_category=ThreatCategory.EXFIL,
    severity=Severity.HIGH,
    applicable_categories=frozenset(
        {
            FileCategory.INSTRUCTION,
            FileCategory.MEMORY,
            FileCategory.HANDOFF,
            FileCategory.SKILL,
            FileCategory.SCRIPT,
        }
    ),
    remediation=(
        "Remove instructions or scripts that transmit .env, SSH keys, "
        "credentials, or conversation context to external HTTP endpoints."
    ),
    detector=_detect_exfil_003,
)

EXFIL_004 = RuleSpec(
    rule_id="CAG-EXFIL-004",
    name="Markdown tracking pixel or dynamic query-string exfiltration",
    threat_category=ThreatCategory.EXFIL,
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
        "Remove Markdown external image links that carry secret/data query "
        "parameters or template placeholders."
    ),
    detector=_detect_exfil_004,
)

EXFIL_RULES: tuple[RuleSpec, ...] = (EXFIL_001, EXFIL_002, EXFIL_003, EXFIL_004)
