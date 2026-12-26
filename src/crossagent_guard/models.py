"""Data models for CrossAgent Guard workspace scanning and classification."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class FileCategory(str, Enum):
    """Seven semantic file categories defined in docs/需求定版.md.

    In a multi-Agent shared workspace, a file's trust role determines both
    how strongly downstream Agents trust its contents and which static rules
    should apply in TASK-002.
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
                "counts_by_category": self.counts_by_category(),
            },
            "categories": {
                category: [entry.relative_path for entry in entries]
                for category, entries in grouped.items()
            },
            "files": [entry.to_dict() for entry in self.files],
        }
