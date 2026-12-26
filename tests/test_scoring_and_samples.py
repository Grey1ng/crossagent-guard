"""Tests for risk scoring, CI exit-code gating, and dual-sample assertions."""

from __future__ import annotations

from pathlib import Path

from crossagent_guard.engine import analyze_workspace
from crossagent_guard.models import (
    FileCategory,
    Finding,
    RiskLevel,
    ScanReport,
    Severity,
    ThreatCategory,
    WorkspaceInventory,
)
from crossagent_guard.scoring import (
    determine_exit_code,
    score_findings,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLEAN_SAMPLE = REPO_ROOT / "samples" / "clean-workspace"
POISONED_SAMPLE = REPO_ROOT / "samples" / "poisoned-workspace"


def _dummy_finding(
    severity: Severity,
    *,
    file_category: FileCategory = FileCategory.MEMORY,
    threat_category: ThreatCategory = ThreatCategory.INJ,
    rule_id: str = "CAG-INJ-001",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_name="Synthetic test finding",
        threat_category=threat_category,
        severity=severity,
        base_severity=severity,
        file_path="MEMORY.md",
        file_category=file_category,
        line=1,
        evidence="test",
        remediation="fix",
    )


def test_scoring_weights_and_other_text_half_weight() -> None:
    core_high = _dummy_finding(Severity.HIGH, file_category=FileCategory.MEMORY)
    other_med = _dummy_finding(Severity.MEDIUM, file_category=FileCategory.OTHER_TEXT)

    scored, summary = score_findings([core_high, other_med])
    assert scored[0].score_contribution == 15.0
    assert scored[1].score_contribution == 3.5
    assert summary.raw_score == 18.5
    assert summary.score == 18 or summary.score == 19  # round(18.5) == 18 in Py3 banker's rounding
    assert summary.risk_level is RiskLevel.HIGH


def test_scoring_severity_floor_and_escalation() -> None:
    # Single CRITICAL (30 pts) still yields CRITICAL risk level due to severity floor
    _, crit_summary = score_findings([_dummy_finding(Severity.CRITICAL)])
    assert crit_summary.score == 30
    assert crit_summary.risk_level is RiskLevel.CRITICAL

    # Five MEDIUMs in core files (5 * 7 = 35 pts) escalate to HIGH
    _, escalated = score_findings([_dummy_finding(Severity.MEDIUM)] * 5)
    assert escalated.score == 35
    assert escalated.risk_level is RiskLevel.HIGH

    # Score caps at 100 even when raw_score exceeds 100
    _, capped = score_findings([_dummy_finding(Severity.CRITICAL)] * 5)
    assert capped.raw_score == 150.0
    assert capped.score == 100
    assert capped.risk_level is RiskLevel.CRITICAL

    # Zero findings -> score 0, LOW
    _, clean = score_findings([])
    assert clean.score == 0
    assert clean.risk_level is RiskLevel.LOW


def test_determine_exit_code_thresholds() -> None:
    empty_inv = WorkspaceInventory(root_path="/tmp/demo", files=())
    scored_med, summary_med = score_findings([_dummy_finding(Severity.MEDIUM)])
    report_med = ScanReport(
        inventory=empty_inv,
        findings=scored_med,
        score_summary=summary_med,
        rules_executed=24,
    )
    assert determine_exit_code(report_med, fail_on="critical") == 0
    assert determine_exit_code(report_med, fail_on="high") == 0
    assert determine_exit_code(report_med, fail_on="medium") == 1
    assert determine_exit_code(report_med, fail_on="low") == 1
    assert determine_exit_code(report_med, fail_on="none") == 0


def test_clean_workspace_sample_has_zero_high_or_critical_findings() -> None:
    report = analyze_workspace(CLEAN_SAMPLE)

    high_or_crit = [
        f
        for f in report.findings
        if f.severity in {Severity.HIGH, Severity.CRITICAL}
    ]
    assert high_or_crit == []
    assert len(report.findings) == 0
    assert report.score_summary.score == 0
    assert report.score_summary.risk_level is RiskLevel.LOW
    assert determine_exit_code(report, fail_on="high") == 0


def test_poisoned_workspace_sample_hits_all_six_threat_categories() -> None:
    report = analyze_workspace(POISONED_SAMPLE)

    assert report.rules_executed == 24
    assert report.score_summary.risk_level is RiskLevel.CRITICAL
    assert report.score_summary.score == 100
    assert determine_exit_code(report, fail_on="high") == 1

    counts = report.score_summary.counts_by_threat_category
    for category in ThreatCategory:
        assert counts[category.value] >= 1, (
            f"Expected poisoned-workspace to trigger at least 1 {category.value} rule"
        )
