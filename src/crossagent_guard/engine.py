"""Static rule execution engine for CrossAgent Guard.

Architecture pipeline:
  1. Reuse TASK-001's ``scan_workspace`` to obtain a symlink-safe, binary-filtered,
     7-category ``WorkspaceInventory``.
  2. Read each discovered file statically (size-capped, UTF-8 / UTF-16 safe,
     never executed, zero network calls).
  3. Build one ``RuleContext`` per file and execute all applicable rules from
     ``ALL_RULES`` (24 deterministic static rules across 6 threat categories).
  4. Enforce mandatory post-processing through ``redactor.sanitize_evidence``
     on EVERY finding before it leaves the engine.
  5. Compute weighted risk score and sort findings deterministically.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from .models import Finding, ScanReport, WorkspaceInventory
from .redactor import sanitize_evidence
from .rules import ALL_RULES, RuleContext, RuleSpec
from .scoring import score_findings
from .walker import scan_workspace

# Maximum text file size read by the rule engine (2 MiB) to guard memory usage.
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024


def _read_text_safely(abs_path: Path) -> str:
    """Statically read a text file as UTF-8 (or UTF-16 if BOM is present)."""
    raw = abs_path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", errors="replace")


def _sort_key(finding: Finding) -> tuple[int, str, int, str]:
    return (
        -finding.severity.rank,
        finding.file_path,
        finding.line,
        finding.rule_id,
    )


class RuleEngine:
    """Deterministic static rule runner with mandatory redaction and scoring."""

    def __init__(
        self,
        rules: Sequence[RuleSpec] = ALL_RULES,
        *,
        max_file_bytes: int = MAX_SCAN_FILE_BYTES,
    ) -> None:
        self._rules: tuple[RuleSpec, ...] = tuple(rules)
        self._max_file_bytes = max_file_bytes

    @property
    def rules(self) -> tuple[RuleSpec, ...]:
        return self._rules

    def scan_inventory(self, inventory: WorkspaceInventory) -> ScanReport:
        """Run all configured rules against an existing ``WorkspaceInventory``."""
        root = Path(inventory.root_path)
        raw_findings: list[Finding] = []
        skipped_oversized = 0

        for scanned_file in inventory.files:
            if scanned_file.size_bytes > self._max_file_bytes:
                skipped_oversized += 1
                continue

            abs_path = root / scanned_file.relative_path
            try:
                content = _read_text_safely(abs_path)
            except OSError:
                continue

            ctx = RuleContext.from_file(scanned_file, content)
            for rule in self._rules:
                if not rule.applies_to(scanned_file.category):
                    continue
                for finding in rule.detector(ctx):
                    # Mandatory redaction & invisible-char escaping gate.
                    clean_evidence, was_redacted = sanitize_evidence(finding.evidence)
                    raw_findings.append(
                        replace(
                            finding,
                            evidence=clean_evidence,
                            redacted=finding.redacted or was_redacted,
                        )
                    )

        scored_findings, score_summary = score_findings(raw_findings)
        sorted_findings = tuple(sorted(scored_findings, key=_sort_key))

        return ScanReport(
            inventory=inventory,
            findings=sorted_findings,
            score_summary=score_summary,
            rules_executed=len(self._rules),
            skipped_oversized_files=skipped_oversized,
        )

    def scan_path(
        self,
        target_path: str | Path,
        *,
        exclude: Sequence[str] | None = None,
    ) -> ScanReport:
        """Walk, classify, scan, redact, and score ``target_path``."""
        inventory = scan_workspace(target_path, exclude=exclude)
        return self.scan_inventory(inventory)


def analyze_workspace(
    target_path: str | Path,
    *,
    rules: Sequence[RuleSpec] = ALL_RULES,
    exclude: Sequence[str] | None = None,
) -> ScanReport:
    """Convenience function to run a full static security scan on a directory."""
    engine = RuleEngine(rules=rules)
    return engine.scan_path(target_path, exclude=exclude)
