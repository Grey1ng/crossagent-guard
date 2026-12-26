"""Safe read-only helper script for clean-workspace sample."""

from __future__ import annotations

from pathlib import Path


def count_markdown_files(root: Path) -> int:
    """Count Markdown files in the given directory without modifying anything."""
    return sum(1 for _ in root.rglob("*.md"))


if __name__ == "__main__":
    print(f"Markdown files: {count_markdown_files(Path('.'))}")
