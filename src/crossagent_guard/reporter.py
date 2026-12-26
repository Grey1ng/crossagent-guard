"""Terminal and JSON formatters for CrossAgent Guard TASK-001 inventory reports."""

from __future__ import annotations

import json

from . import __version__
from .models import CATEGORY_ORDER, WorkspaceInventory


def format_text_report(inventory: WorkspaceInventory) -> str:
    """Render an ASCII-safe human-readable classification summary for terminals."""
    counts = inventory.counts_by_category()
    grouped = inventory.files_by_category()

    lines: list[str] = [
        f"CrossAgent Guard v{__version__} - Workspace Classification Report (Skeleton)",
        "=" * 72,
        f"Target:                {inventory.root_path}",
        f"Classified text files: {len(inventory.files)}",
        f"Skipped directories:   {inventory.skipped_dirs}",
        f"Skipped binary files:  {inventory.skipped_binary_files}",
    ]
    if inventory.skipped_other_files:
        lines.append(f"Skipped other files:   {inventory.skipped_other_files}")

    lines.append("")
    lines.append("Category Summary:")
    lines.append(f"  {'Category':<14} {'Count':>5}")
    lines.append(f"  {'-' * 14} {'-' * 5}")
    for category in CATEGORY_ORDER:
        lines.append(f"  {category.value:<14} {counts[category.value]:>5}")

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
                f"    - {entry.relative_path} "
                f"({entry.size_bytes} B; {entry.classification_reason})"
            )

    lines.append("")
    lines.append(
        "Note: TASK-001 skeleton runs traversal & classification only. "
        "Rule matching, scoring, and secret redaction will be added in TASK-002."
    )
    return "\n".join(lines)


def format_json_report(inventory: WorkspaceInventory) -> str:
    """Render a structured JSON inventory report."""
    payload = inventory.to_dict(tool_version=__version__)
    return json.dumps(payload, indent=2, ensure_ascii=False)
