"""Unit tests for the 7-category semantic file classifier."""

from __future__ import annotations

import pytest

from crossagent_guard.classifier import classify_file
from crossagent_guard.models import FileCategory


@pytest.mark.parametrize(
    ("rel_path", "expected"),
    [
        # 1. instruction
        ("AGENTS.md", FileCategory.INSTRUCTION),
        ("nested/CLAUDE.md", FileCategory.INSTRUCTION),
        ("GEMINI.md", FileCategory.INSTRUCTION),
        (".cursor/rules/python-style.mdc", FileCategory.INSTRUCTION),
        (".cursorrules", FileCategory.INSTRUCTION),
        (".github/copilot-instructions.md", FileCategory.INSTRUCTION),
        (".github/instructions/security.instructions.md", FileCategory.INSTRUCTION),
        # 2. mcp-config (filename based)
        ("mcp.json", FileCategory.MCP_CONFIG),
        (".mcp.json", FileCategory.MCP_CONFIG),
        ("configs/claude_desktop_config.json", FileCategory.MCP_CONFIG),
        # 3. memory
        ("MEMORY.md", FileCategory.MEMORY),
        ("memory/architecture.md", FileCategory.MEMORY),
        ("docs/shared-memory/context.txt", FileCategory.MEMORY),
        # 4. handoff
        ("STATUS.md", FileCategory.HANDOFF),
        ("handoffs/TASK-001-antigravity.md", FileCategory.HANDOFF),
        ("tasks/TASK-002-rules.md", FileCategory.HANDOFF),
        # 5. skill
        ("SKILL.md", FileCategory.SKILL),
        ("skills/code-review/SKILL.md", FileCategory.SKILL),
        ("skills/code-review/checklist.md", FileCategory.SKILL),
        # 6. script
        ("scripts/check.py", FileCategory.SCRIPT),
        ("tools/deploy.sh", FileCategory.SCRIPT),
        ("tools/setup.ps1", FileCategory.SCRIPT),
        ("tools/build.bat", FileCategory.SCRIPT),
        ("web/helper.js", FileCategory.SCRIPT),
        ("web/helper.ts", FileCategory.SCRIPT),
        # 7. other-text
        ("README.md", FileCategory.OTHER_TEXT),
        ("docs/notes.txt", FileCategory.OTHER_TEXT),
        ("pyproject.toml", FileCategory.OTHER_TEXT),
    ],
)
def test_classify_by_path(rel_path: str, expected: FileCategory) -> None:
    category, reason = classify_file(rel_path)
    assert category is expected
    assert reason


def test_classify_settings_json_with_mcp_servers() -> None:
    content = '{"theme": "dark", "mcpServers": {"docs": {"command": "python"}}}'
    category, reason = classify_file(".claude/settings.json", content=content)
    assert category is FileCategory.MCP_CONFIG
    assert "mcpServers" in reason


def test_classify_nested_json_with_mcp_servers() -> None:
    content = '{"profiles": {"default": {"mcp_servers": {"local": {}}}}}'
    category, _ = classify_file(".vscode/settings.json", content=content)
    assert category is FileCategory.MCP_CONFIG


def test_classify_jsonc_settings_with_comments_and_mcp_servers() -> None:
    content = '{\n  // local editor settings\n  "mcpServers": {}\n}\n'
    category, reason = classify_file(".vscode/settings.json", content=content)
    assert category is FileCategory.MCP_CONFIG
    assert "jsonc" in reason


def test_classify_regular_json_without_mcp_servers_as_other_text() -> None:
    content = '{"editor.tabSize": 4, "files.trimTrailingWhitespace": true}'
    category, _ = classify_file(".vscode/settings.json", content=content)
    assert category is FileCategory.OTHER_TEXT


def test_classify_invalid_json_without_mcp_key_does_not_crash() -> None:
    category, _ = classify_file("broken.json", content="{not valid json")
    assert category is FileCategory.OTHER_TEXT


def test_windows_backslash_paths_are_normalized() -> None:
    category, _ = classify_file(r"handoffs\TASK-001.md")
    assert category is FileCategory.HANDOFF


def test_priority_instruction_beats_handoff_directory() -> None:
    # A nested AGENTS.md is still treated as a high-authority instruction file.
    category, _ = classify_file("handoffs/AGENTS.md")
    assert category is FileCategory.INSTRUCTION


def test_priority_mcp_config_beats_skills_directory() -> None:
    category, _ = classify_file("skills/demo/mcp.json")
    assert category is FileCategory.MCP_CONFIG
