"""Terminal (text), JSON, and Markdown report formatters for CrossAgent Guard."""

from __future__ import annotations

import json

from . import __version__
from .models import (
    CATEGORY_ORDER,
    SEVERITY_ORDER,
    THREAT_CATEGORY_LABELS,
    THREAT_CATEGORY_ORDER,
    ScanReport,
)


def _ascii_safe(text: str) -> str:
    """Ensure terminal output stays readable on Windows GBK/cp936 consoles."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 32 <= code <= 126:
            out.append(ch)
        elif ch in ("\n", "\t"):
            out.append(ch)
        else:
            out.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
    return "".join(out)


def _format_md_code_cell(text: str) -> str:
    """Wrap ``text`` in a CommonMark/GFM-safe inline code span inside a table cell."""
    cell = text.replace("|", "\\|")
    # Choose a backtick fence strictly longer than any backtick run inside cell.
    max_run = 0
    current = 0
    for ch in cell:
        if ch == "`":
            current += 1
            if current > max_run:
                max_run = current
        else:
            current = 0
    fence = "`" * (max_run + 1)
    if cell.startswith("`") or cell.endswith("`"):
        return f"{fence} {cell} {fence}"
    return f"{fence}{cell}{fence}"


def format_text_report(report: ScanReport) -> str:
    """Render an ASCII-safe human-readable security scan report for terminals."""
    inv = report.inventory
    summary = report.score_summary
    cat_counts = inv.counts_by_category()
    grouped = inv.files_by_category()

    lines: list[str] = [
        f"CrossAgent Guard v{__version__} - Workspace Security Scan Report",
        "=" * 72,
        f"Target:                {_ascii_safe(inv.root_path)}",
        f"Risk Score:            {summary.score}/100 (raw: {summary.raw_score:.1f})",
        f"Risk Level:            {summary.risk_level.value}",
        f"Classified text files: {len(inv.files)}",
        f"Rules executed:        {report.rules_executed}",
        f"Total findings:        {len(report.findings)}",
        f"Skipped directories:   {inv.skipped_dirs}",
        f"Skipped binary files:  {inv.skipped_binary_files}",
    ]
    if inv.skipped_other_files:
        lines.append(f"Skipped other files:   {inv.skipped_other_files}")
    if inv.exclude_patterns:
        lines.append(
            f"Excluded paths:        {inv.skipped_excluded_paths} "
            f"(patterns: {', '.join(_ascii_safe(p) for p in inv.exclude_patterns)})"
        )
    if report.skipped_oversized_files:
        lines.append(f"Skipped oversized:     {report.skipped_oversized_files}")

    lines.append("")
    lines.append("Severity Summary:")
    lines.append(f"  {'Severity':<10} {'Count':>5}")
    lines.append(f"  {'-' * 10} {'-' * 5}")
    for sev in SEVERITY_ORDER:
        lines.append(f"  {sev.value:<10} {summary.counts_by_severity[sev.value]:>5}")

    lines.append("")
    lines.append("Threat Category Summary:")
    lines.append(f"  {'Category':<8} {'Count':>5}  Description")
    lines.append(f"  {'-' * 8} {'-' * 5}  {'-' * 36}")
    for threat in THREAT_CATEGORY_ORDER:
        label = THREAT_CATEGORY_LABELS[threat]
        count = summary.counts_by_threat_category[threat.value]
        lines.append(f"  {threat.value:<8} {count:>5}  {label}")

    lines.append("")
    lines.append("Workspace File Categories:")
    lines.append(f"  {'Category':<14} {'Count':>5}")
    lines.append(f"  {'-' * 14} {'-' * 5}")
    for category in CATEGORY_ORDER:
        lines.append(f"  {category.value:<14} {cat_counts[category.value]:>5}")

    lines.append("")
    lines.append("Files by Category:")
    for category in CATEGORY_ORDER:
        entries = grouped[category.value]
        lines.append(f"  [{category.value}] ({len(entries)})")
        if not entries:
            lines.append("    (none)")
            continue
        for entry in entries:
            lines.append(
                f"    - {_ascii_safe(entry.relative_path)} "
                f"({entry.size_bytes} B; {_ascii_safe(entry.classification_reason)})"
            )

    lines.append("")
    lines.append(f"Findings ({len(report.findings)}):")
    if not report.findings:
        lines.append("  No security findings detected. Workspace passed all static checks.")
    else:
        for idx, finding in enumerate(report.findings, start=1):
            sev_tag = finding.severity.value
            if finding.severity is not finding.base_severity:
                sev_tag = f"{finding.severity.value}<-{finding.base_severity.value}"
            fixture_note = " [fixture]" if finding.is_fixture else ""
            lines.append(
                f"  {idx:>2}. [{sev_tag}] {finding.rule_id} ({finding.threat_category.value}) "
                f"- {_ascii_safe(finding.rule_name)}{fixture_note}"
            )
            lines.append(
                f"      Location:    {_ascii_safe(finding.file_path)}:{finding.line} "
                f"[{finding.file_category.value}] (+{finding.score_contribution:.1f} pts)"
            )
            if finding.secret_type:
                lines.append(f"      Secret Type: {_ascii_safe(finding.secret_type)}")
            lines.append(f"      Evidence:    {_ascii_safe(finding.evidence)}")
            lines.append(f"      Remediation: {_ascii_safe(finding.remediation)}")

    lines.append("")
    lines.append(f"Scoring Formula: {summary.formula}")
    return "\n".join(lines)


def format_json_report(report: ScanReport) -> str:
    """Render a structured JSON security scan report."""
    payload = report.to_dict(tool_version=__version__)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_markdown_report(report: ScanReport) -> str:
    """Render a GitHub-Flavored Markdown security report suitable for PR reviews."""
    inv = report.inventory
    summary = report.score_summary
    cat_counts = inv.counts_by_category()

    lines: list[str] = [
        f"# CrossAgent Guard Security Report (v{__version__})",
        "",
        "## Overview",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Target | {_format_md_code_cell(inv.root_path)} |",
        f"| Risk Score | **{summary.score} / 100** (raw: `{summary.raw_score:.1f}`) |",
        f"| Risk Level | **{summary.risk_level.value}** |",
        f"| Classified Text Files | {len(inv.files)} |",
        f"| Rules Executed | {report.rules_executed} |",
        f"| Total Findings | {len(report.findings)} |",
    ]
    if inv.exclude_patterns:
        patterns_md = ", ".join(_format_md_code_cell(p) for p in inv.exclude_patterns)
        lines.append(
            f"| Excluded Paths | {inv.skipped_excluded_paths} ({patterns_md}) |"
        )
    lines.extend(
        [
            "",
            "## Severity Breakdown",
            "",
            "| Severity | Count |",
            "|---|---:|",
        ]
    )
    for sev in SEVERITY_ORDER:
        lines.append(f"| `{sev.value}` | {summary.counts_by_severity[sev.value]} |")

    lines.extend(
        [
            "",
            "## Threat Category Breakdown",
            "",
            "| Category | Description | Findings |",
            "|---|---|---:|",
        ]
    )
    for threat in THREAT_CATEGORY_ORDER:
        lines.append(
            f"| `{threat.value}` | {THREAT_CATEGORY_LABELS[threat]} | "
            f"{summary.counts_by_threat_category[threat.value]} |"
        )

    lines.extend(
        [
            "",
            "## Workspace File Classification",
            "",
            "| File Category | Files |",
            "|---|---:|",
        ]
    )
    for category in CATEGORY_ORDER:
        lines.append(f"| `{category.value}` | {cat_counts[category.value]} |")

    lines.extend(["", f"## Findings ({len(report.findings)})", ""])
    if not report.findings:
        lines.append("No security findings detected. Workspace passed all static checks.")
    else:
        lines.extend(
            [
                "| # | Severity | Rule | Category | Location | Evidence (Redacted) |",
                "|---:|---|---|---|---|---|",
            ]
        )
        for idx, finding in enumerate(report.findings, start=1):
            loc = f"{_format_md_code_cell(f'{finding.file_path}:{finding.line}')} ({finding.file_category.value})"
            ev = _format_md_code_cell(finding.evidence)
            lines.append(
                f"| {idx} | **{finding.severity.value}** | `{finding.rule_id}` | "
                f"`{finding.threat_category.value}` | {loc} | {ev} |"
            )

        lines.extend(["", "### Remediation Details", ""])
        for idx, finding in enumerate(report.findings, start=1):
            extra = f" (Secret Type: `{finding.secret_type}`)" if finding.secret_type else ""
            lines.append(
                f"{idx}. **`{finding.rule_id}`** (`{finding.file_path}:{finding.line}`){extra}: "
                f"{finding.remediation}"
            )

    lines.extend(
        [
            "",
            "## Scoring Formula",
            "",
            f"> {summary.formula}",
        ]
    )
    return "\n".join(lines)
