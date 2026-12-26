"""Deterministic risk scoring and CI exit-code gate for CrossAgent Guard.

Scoring formula (aligned with docs/rules-catalog.md):
  1. Severity base weights:
       CRITICAL = 30, HIGH = 15, MEDIUM = 7, LOW = 3
  2. File-category weights (reflecting multi-Agent trust hierarchy):
       instruction / mcp-config / memory / handoff / skill / script = 1.0
       other-text = 0.5  (suppresses noise from ordinary README/docs files)
  3. Per-finding contribution:
       contribution(f) = SEVERITY_WEIGHTS[f.severity] * FILE_CATEGORY_WEIGHTS[f.file_category]
  4. Workspace score:
       raw_score = sum(contribution(f) for f in findings)
       score     = min(100, round(raw_score))
  5. Risk level (Score Threshold + Severity Floor):
       CRITICAL : score >= 70 OR critical_count >= 1
       HIGH     : score >= 35 OR high_count >= 1
       MEDIUM   : score >= 10 OR medium_count >= 1
       LOW      : otherwise

Why Severity Floor matters:
  A single leaked production API key (1 x CRITICAL = 30 points) would be
  misleadingly labeled MEDIUM if risk level depended purely on a 0-100 sum.
  Combining the weighted sum with a severity floor guarantees both:
    - single severe findings always escalate appropriately, and
    - accumulated medium findings (e.g. 5 x MEDIUM = 35 points) also escalate
      to HIGH for CI gating.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from .models import (
    SEVERITY_ORDER,
    THREAT_CATEGORY_ORDER,
    FileCategory,
    Finding,
    RiskLevel,
    ScanReport,
    ScoreSummary,
    Severity,
)

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
}

FILE_CATEGORY_WEIGHTS: dict[FileCategory, float] = {
    FileCategory.INSTRUCTION: 1.0,
    FileCategory.MCP_CONFIG: 1.0,
    FileCategory.MEMORY: 1.0,
    FileCategory.HANDOFF: 1.0,
    FileCategory.SKILL: 1.0,
    FileCategory.SCRIPT: 1.0,
    FileCategory.OTHER_TEXT: 0.5,
}

RISK_SCORE_THRESHOLDS: dict[RiskLevel, int] = {
    RiskLevel.CRITICAL: 70,
    RiskLevel.HIGH: 35,
    RiskLevel.MEDIUM: 10,
    RiskLevel.LOW: 0,
}

SCORING_FORMULA_DESCRIPTION = (
    "score = min(100, round(sum(severity_weight * file_category_weight))); "
    "weights: CRITICAL=30, HIGH=15, MEDIUM=7, LOW=3; "
    "file_category_weight: core(6)=1.0, other-text=0.5; "
    "risk_level uses score thresholds (CRITICAL>=70, HIGH>=35, MEDIUM>=10) "
    "with severity floor (any CRITICAL->CRITICAL, any HIGH->at least HIGH, "
    "any MEDIUM->at least MEDIUM)."
)

FAIL_ON_CHOICES: tuple[str, ...] = ("critical", "high", "medium", "low", "none")


def calculate_finding_contribution(finding: Finding) -> float:
    """Compute the weighted risk score contribution for a single finding."""
    base = SEVERITY_WEIGHTS[finding.severity]
    multiplier = FILE_CATEGORY_WEIGHTS[finding.file_category]
    return base * multiplier


def classify_risk_level(
    score: int, counts_by_severity: dict[str, int]
) -> RiskLevel:
    """Determine workspace RiskLevel from normalized score + severity floor."""
    if (
        score >= RISK_SCORE_THRESHOLDS[RiskLevel.CRITICAL]
        or counts_by_severity[Severity.CRITICAL.value] > 0
    ):
        return RiskLevel.CRITICAL
    if (
        score >= RISK_SCORE_THRESHOLDS[RiskLevel.HIGH]
        or counts_by_severity[Severity.HIGH.value] > 0
    ):
        return RiskLevel.HIGH
    if (
        score >= RISK_SCORE_THRESHOLDS[RiskLevel.MEDIUM]
        or counts_by_severity[Severity.MEDIUM.value] > 0
    ):
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def score_findings(
    findings: Sequence[Finding],
) -> tuple[tuple[Finding, ...], ScoreSummary]:
    """Attach score contributions to findings and compute workspace ScoreSummary."""
    counts_by_severity = {sev.value: 0 for sev in SEVERITY_ORDER}
    counts_by_threat = {cat.value: 0 for cat in THREAT_CATEGORY_ORDER}

    scored_list: list[Finding] = []
    raw_score = 0.0

    for finding in findings:
        contribution = calculate_finding_contribution(finding)
        raw_score += contribution
        counts_by_severity[finding.severity.value] += 1
        counts_by_threat[finding.threat_category.value] += 1
        scored_list.append(replace(finding, score_contribution=contribution))

    normalized_score = min(100, int(round(raw_score)))
    risk_level = classify_risk_level(normalized_score, counts_by_severity)

    summary = ScoreSummary(
        score=normalized_score,
        raw_score=raw_score,
        risk_level=risk_level,
        counts_by_severity=counts_by_severity,
        counts_by_threat_category=counts_by_threat,
        formula=SCORING_FORMULA_DESCRIPTION,
    )
    return tuple(scored_list), summary


def determine_exit_code(report: ScanReport, *, fail_on: str = "high") -> int:
    """Return CI exit code (0 = pass, 1 = policy violation).

    Default policy (`fail_on="high"`): fail CI whenever workspace risk_level is
    HIGH or CRITICAL (which includes any HIGH/CRITICAL finding or score >= 35).
    """
    policy = fail_on.lower()
    if policy == "none":
        return 0
    if policy == "critical":
        return 1 if report.score_summary.risk_level is RiskLevel.CRITICAL else 0
    if policy == "high":
        return (
            1
            if report.score_summary.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}
            else 0
        )
    if policy == "medium":
        return (
            1
            if report.score_summary.risk_level
            in {RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}
            else 0
        )
    if policy == "low":
        return 1 if len(report.findings) > 0 else 0
    raise ValueError(f"Unsupported fail_on threshold: {fail_on}")
