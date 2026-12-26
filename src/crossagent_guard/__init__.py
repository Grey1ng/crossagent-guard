"""CrossAgent Guard: static security scanner for multi-Agent shared workspaces.

Provides:
  - Symlink-safe, binary-filtered workspace walking (`scan_workspace`)
  - 7-category semantic file classification (`classify_file`)
  - 24 deterministic static rules across 6 threat categories (`ALL_RULES`)
  - Mandatory secret & token redaction (`redact_text`, `sanitize_evidence`)
  - Weighted risk scoring & CI exit-code gating (`score_findings`, `determine_exit_code`)
  - Full scan orchestration (`RuleEngine`, `analyze_workspace`)
"""

from __future__ import annotations

__version__ = "0.1.0"

from .classifier import classify_file
from .engine import RuleEngine, analyze_workspace
from .models import (
    CATEGORY_ORDER,
    SEVERITY_ORDER,
    THREAT_CATEGORY_ORDER,
    FileCategory,
    Finding,
    RiskLevel,
    ScannedFile,
    ScanReport,
    ScoreSummary,
    Severity,
    ThreatCategory,
    WorkspaceInventory,
)
from .redactor import redact_text, sanitize_evidence
from .rules import ALL_RULES, RULES_BY_ID
from .scoring import determine_exit_code, score_findings
from .walker import is_binary_file, scan_workspace

__all__ = [
    "__version__",
    "ALL_RULES",
    "RULES_BY_ID",
    "CATEGORY_ORDER",
    "SEVERITY_ORDER",
    "THREAT_CATEGORY_ORDER",
    "FileCategory",
    "Finding",
    "RiskLevel",
    "RuleEngine",
    "ScanReport",
    "ScannedFile",
    "ScoreSummary",
    "Severity",
    "ThreatCategory",
    "WorkspaceInventory",
    "analyze_workspace",
    "classify_file",
    "determine_exit_code",
    "is_binary_file",
    "redact_text",
    "sanitize_evidence",
    "scan_workspace",
    "score_findings",
]
