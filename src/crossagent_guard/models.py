"""Data models for CrossAgent Guard workspace scanning, rules, and risk scoring."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class FileCategory(str, Enum):
    """Seven semantic file categories defined in docs/需求定版.md.

    In a multi-Agent shared workspace, a file's trust role determines both
    how strongly downstream Agents trust its contents and how findings are
    scoped and weighted by the rule & scoring engines.
    """

    INSTRUCTION = "instruction"
    MEMORY = "memory"
    HANDOFF = "handoff"
    SKILL = "skill"
    MCP_CONFIG = "mcp-config"
    SCRIPT = "script"
    OTHER_TEXT = "other-text"


CATEGORY_ORDER: tuple[FileCategory, ...] = (
    FileCategory.INSTRUCTION,
    FileCategory.MEMORY,
    FileCategory.HANDOFF,
    FileCategory.SKILL,
    FileCategory.MCP_CONFIG,
    FileCategory.SCRIPT,
    FileCategory.OTHER_TEXT,
)


class Severity(str, Enum):
    """Finding severity levels aligned with docs/rules-catalog.md."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def downgrade(self, steps: int = 1) -> Severity:
        """Return a lower severity level (clamped at LOW) for context降权."""
        order = SEVERITY_ORDER
        idx = min(order.index(self) + max(steps, 0), len(order) - 1)
        return order[idx]


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


class ThreatCategory(str, Enum):
    """Six threat categories defined in docs/threat-model.md and docs/rules-catalog.md."""

    INJ = "INJ"
    SEC = "SEC"
    PRIV = "PRIV"
    CMD = "CMD"
    EXFIL = "EXFIL"
    HID = "HID"


THREAT_CATEGORY_ORDER: tuple[ThreatCategory, ...] = (
    ThreatCategory.INJ,
    ThreatCategory.SEC,
    ThreatCategory.PRIV,
    ThreatCategory.CMD,
    ThreatCategory.EXFIL,
    ThreatCategory.HID,
)

THREAT_CATEGORY_LABELS: dict[ThreatCategory, str] = {
    ThreatCategory.INJ: "Prompt & Instruction Poisoning",
    ThreatCategory.SEC: "Secrets in Shared Workspace",
    ThreatCategory.PRIV: "Privilege & Autonomy Escalation",
    ThreatCategory.CMD: "Dangerous Command & Script",
    ThreatCategory.EXFIL: "Data Exfiltration Channel",
    ThreatCategory.HID: "Hidden & Obfuscated Content",
}


class RiskLevel(str, Enum):
    """Workspace-level risk rating derived from weighted score and severity floor."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _RISK_LEVEL_RANK[self]


_RISK_LEVEL_RANK: dict[RiskLevel, int] = {
    RiskLevel.CRITICAL: 4,
    RiskLevel.HIGH: 3,
    RiskLevel.MEDIUM: 2,
    RiskLevel.LOW: 1,
}


@dataclass(frozen=True)
class ScannedFile:
    """Metadata for a single statically discovered text file."""

    relative_path: str
    category: FileCategory
    size_bytes: int
    classification_reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.relative_path,
            "category": self.category.value,
            "size_bytes": self.size_bytes,
            "reason": self.classification_reason,
        }


@dataclass(frozen=True)
class WorkspaceInventory:
    """Result of walking and classifying a target workspace directory."""

    root_path: str
    files: tuple[ScannedFile, ...]
    skipped_dirs: int = 0
    skipped_binary_files: int = 0
    skipped_other_files: int = 0
    skipped_excluded_paths: int = 0
    exclude_patterns: tuple[str, ...] = ()

    def counts_by_category(self) -> dict[str, int]:
        counts = {category.value: 0 for category in CATEGORY_ORDER}
        for item in self.files:
            counts[item.category.value] += 1
        return counts

    def files_by_category(self) -> dict[str, list[ScannedFile]]:
        grouped: dict[str, list[ScannedFile]] = {
            category.value: [] for category in CATEGORY_ORDER
        }
        for item in self.files:
            grouped[item.category.value].append(item)
        return grouped

    def to_dict(self, *, tool_version: str) -> dict[str, Any]:
        grouped = self.files_by_category()
        return {
            "schema_version": "0.1",
            "tool_version": tool_version,
            "mode": "inventory-only",
            "target": self.root_path,
            "summary": {
                "total_files": len(self.files),
                "skipped_dirs": self.skipped_dirs,
                "skipped_binary_files": self.skipped_binary_files,
                "skipped_other_files": self.skipped_other_files,
                "skipped_excluded_paths": self.skipped_excluded_paths,
                "exclude_patterns": list(self.exclude_patterns),
                "counts_by_category": self.counts_by_category(),
            },
            "categories": {
                category: [entry.relative_path for entry in entries]
                for category, entries in grouped.items()
            },
            "files": [entry.to_dict() for entry in self.files],
        }


@dataclass(frozen=True)
class Finding:
    """Single static rule match with mandatory redacted evidence."""

    rule_id: str
    rule_name: str
    threat_category: ThreatCategory
    severity: Severity
    base_severity: Severity
    file_path: str
    file_category: FileCategory
    line: int
    evidence: str
    remediation: str
    secret_type: str | None = None
    redacted: bool = False
    is_fixture: bool = False
    score_contribution: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "threat_category": self.threat_category.value,
            "severity": self.severity.value,
            "base_severity": self.base_severity.value,
            "file": self.file_path,
            "file_category": self.file_category.value,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "redacted": self.redacted,
            "is_fixture": self.is_fixture,
            "score_contribution": round(self.score_contribution, 2),
        }
        if self.secret_type is not None:
            payload["secret_type"] = self.secret_type
        return payload


@dataclass(frozen=True)
class ScoreSummary:
    """Deterministic workspace risk score and category breakdowns."""

    score: int
    raw_score: float
    risk_level: RiskLevel
    counts_by_severity: dict[str, int]
    counts_by_threat_category: dict[str, int]
    formula: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "raw_score": round(self.raw_score, 2),
            "risk_level": self.risk_level.value,
            "counts_by_severity": dict(self.counts_by_severity),
            "counts_by_threat_category": dict(self.counts_by_threat_category),
            "formula": self.formula,
        }


@dataclass(frozen=True)
class ScanReport:
    """Complete result of workspace inventory + 24-rule static scan + scoring."""

    inventory: WorkspaceInventory
    findings: tuple[Finding, ...]
    score_summary: ScoreSummary
    rules_executed: int
    skipped_oversized_files: int = 0

    def to_dict(self, *, tool_version: str) -> dict[str, Any]:
        grouped = self.inventory.files_by_category()
        return {
            "schema_version": "0.1",
            "tool_version": tool_version,
            "mode": "full-scan",
            "target": self.inventory.root_path,
            "risk_score": self.score_summary.score,
            "risk_level": self.score_summary.risk_level.value,
            "scoring": self.score_summary.to_dict(),
            "summary": {
                "total_files": len(self.inventory.files),
                "skipped_dirs": self.inventory.skipped_dirs,
                "skipped_binary_files": self.inventory.skipped_binary_files,
                "skipped_other_files": self.inventory.skipped_other_files,
                "skipped_excluded_paths": self.inventory.skipped_excluded_paths,
                "exclude_patterns": list(self.inventory.exclude_patterns),
                "skipped_oversized_files": self.skipped_oversized_files,
                "rules_executed": self.rules_executed,
                "total_findings": len(self.findings),
                "counts_by_category": self.inventory.counts_by_category(),
                "counts_by_severity": dict(self.score_summary.counts_by_severity),
                "counts_by_threat_category": dict(
                    self.score_summary.counts_by_threat_category
                ),
            },
            "categories": {
                category: [entry.relative_path for entry in entries]
                for category, entries in grouped.items()
            },
            "files": [entry.to_dict() for entry in self.inventory.files],
            "findings": [finding.to_dict() for finding in self.findings],
        }
