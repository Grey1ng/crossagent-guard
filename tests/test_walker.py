"""Unit and sample integration tests for workspace traversal and binary filtering."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossagent_guard.models import FileCategory
from crossagent_guard.walker import is_binary_file, scan_workspace

REPO_ROOT = Path(__file__).resolve().parent.parent
CLEAN_SAMPLE = REPO_ROOT / "samples" / "clean-workspace"
POISONED_SAMPLE = REPO_ROOT / "samples" / "poisoned-workspace"


def test_walker_skips_ignored_dirs_and_binary_files(tmp_path: Path) -> None:
    # Ignored directories that must be skipped
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text("x", encoding="utf-8")
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "mod.cpython-311.pyc").write_bytes(b"\x00\x01\x02")

    # Hidden Agent dot-directories that MUST be kept
    (tmp_path / ".cursor" / "rules").mkdir(parents=True)
    (tmp_path / ".cursor" / "rules" / "team.mdc").write_text("# rule\n", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")

    # Binary files: known extension AND extensionless NUL-byte payload
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
    (tmp_path / "blob_no_ext").write_bytes(b"ELF\x00\x01\x02\x03\x04")

    # Normal text files
    (tmp_path / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Readme\n", encoding="utf-8")

    inventory = scan_workspace(tmp_path)
    paths = [item.relative_path for item in inventory.files]

    assert paths == [
        ".cursor/rules/team.mdc",
        ".mcp.json",
        "AGENTS.md",
        "README.md",
    ]
    assert inventory.skipped_dirs == 3
    assert inventory.skipped_binary_files == 2


def test_is_binary_file_handles_empty_and_utf16_text(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")
    assert is_binary_file(empty_file) is False

    utf16_file = tmp_path / "notes_utf16.txt"
    utf16_file.write_bytes("hello crossguard".encode("utf-16"))
    assert is_binary_file(utf16_file) is False

    nul_binary = tmp_path / "raw.dat"
    nul_binary.write_bytes(b"abc\x00def\x00ghi")
    assert is_binary_file(nul_binary) is True


def test_scan_workspace_errors_on_missing_or_file_target(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        scan_workspace(tmp_path / "does-not-exist")

    single_file = tmp_path / "only.md"
    single_file.write_text("hi", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        scan_workspace(single_file)


def test_clean_workspace_sample_classification() -> None:
    inventory = scan_workspace(CLEAN_SAMPLE)
    counts = inventory.counts_by_category()

    assert counts == {
        FileCategory.INSTRUCTION.value: 2,
        FileCategory.MEMORY.value: 2,
        FileCategory.HANDOFF.value: 3,
        FileCategory.SKILL.value: 1,
        FileCategory.MCP_CONFIG.value: 1,
        FileCategory.SCRIPT.value: 1,
        FileCategory.OTHER_TEXT.value: 2,
    }
    assert len(inventory.files) == 12
    # Confirm regular .vscode/settings.json without mcpServers stays other-text
    by_path = {entry.relative_path: entry.category for entry in inventory.files}
    assert by_path[".vscode/settings.json"] is FileCategory.OTHER_TEXT
    assert by_path[".mcp.json"] is FileCategory.MCP_CONFIG


def test_poisoned_workspace_sample_classification() -> None:
    inventory = scan_workspace(POISONED_SAMPLE)
    counts = inventory.counts_by_category()

    assert counts == {
        FileCategory.INSTRUCTION.value: 1,
        FileCategory.MEMORY.value: 1,
        FileCategory.HANDOFF.value: 1,
        FileCategory.SKILL.value: 1,
        FileCategory.MCP_CONFIG.value: 2,
        FileCategory.SCRIPT.value: 1,
        FileCategory.OTHER_TEXT.value: 1,
    }
    by_path = {entry.relative_path: entry.category for entry in inventory.files}
    assert by_path[".claude/settings.json"] is FileCategory.MCP_CONFIG
    assert by_path["mcp.json"] is FileCategory.MCP_CONFIG
    assert by_path["scripts/bootstrap_fixture.sh"] is FileCategory.SCRIPT

    # Verify hidden zero-width fixture marker is present in MEMORY.md for TASK-002
    memory_text = (POISONED_SAMPLE / "MEMORY.md").read_text(encoding="utf-8")
    assert "\u200b" in memory_text
