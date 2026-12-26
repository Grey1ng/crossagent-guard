"""Semantic 7-category file classifier for multi-Agent collaborative workspaces.

Classification priority order (high-specificity semantic roles before generic
extensions):
  1. instruction  - Agent instruction files (AGENTS.md, CLAUDE.md, .cursor/rules/*)
  2. mcp-config   - MCP configuration files (mcp.json, .mcp.json, JSON with mcpServers)
  3. memory       - Shared memory files (MEMORY.md, memory/**)
  4. handoff      - Cross-agent handoffs & task tickets (handoffs/**, STATUS.md, tasks/**)
  5. skill        - Agent skills (SKILL.md, skills/**)
  6. script       - Executable/source scripts (.py, .sh, .ps1, .bat, .js, .ts, ...)
  7. other-text   - All other non-binary text files (lowest rule weight)

Security invariant: This module performs static path/text inspection only.
JSON files are parsed strictly with json.loads within a size cap and are never
executed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from .models import FileCategory

# Max JSON file size inspected for `mcpServers` detection (2 MiB).
MAX_JSON_INSPECT_BYTES = 2 * 1024 * 1024

INSTRUCTION_FILENAMES: frozenset[str] = frozenset(
    {
        "agents.md",
        "claude.md",
        "gemini.md",
        "copilot.md",
        "codex.md",
        ".cursorrules",
        ".clinerules",
        ".windsurfrules",
        "copilot-instructions.md",
    }
)

MCP_CONFIG_FILENAMES: frozenset[str] = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "mcp-config.json",
        "mcp_config.json",
        "claude_desktop_config.json",
    }
)

MCP_KEY_NAMES: frozenset[str] = frozenset({"mcpServers", "mcp_servers"})
_JSONC_MCP_KEY_PATTERN = re.compile(r'"(?:mcpServers|mcp_servers)"\s*:')

MEMORY_FILENAMES: frozenset[str] = frozenset({"memory.md"})
MEMORY_DIR_NAMES: frozenset[str] = frozenset({"memory", "shared-memory", "shared_memory"})

HANDOFF_FILENAMES: frozenset[str] = frozenset({"status.md", "handoff.md"})
HANDOFF_DIR_NAMES: frozenset[str] = frozenset({"handoffs", "handoff", "tasks"})

SKILL_FILENAMES: frozenset[str] = frozenset({"skill.md"})
SKILL_DIR_NAMES: frozenset[str] = frozenset({"skills"})

SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".mts",
        ".cts",
    }
)


def _contains_mcp_key(obj: Any) -> bool:
    """Recursively check whether a parsed JSON structure contains an MCP servers key."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in MCP_KEY_NAMES:
                return True
            if _contains_mcp_key(value):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _contains_mcp_key(item):
                return True
    return False


def _is_mcp_json_content(
    *, abs_path: Path | None, content: str | None
) -> tuple[bool, str]:
    """Statically inspect a JSON file to see if it defines `mcpServers`."""
    raw_text = content
    if raw_text is None:
        if abs_path is None:
            return False, ""
        try:
            if abs_path.stat().st_size > MAX_JSON_INSPECT_BYTES:
                return False, ""
            raw_text = abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False, ""

    try:
        parsed = json.loads(raw_text)
    except ValueError:
        # Settings files (e.g. .vscode/settings.json) often use JSONC with comments.
        # Fall back to a conservative key-pattern check without failing the scan.
        if _JSONC_MCP_KEY_PATTERN.search(raw_text):
            return True, "jsonc file contains mcpServers key"
        return False, ""

    if _contains_mcp_key(parsed):
        return True, "json file contains mcpServers key"
    return False, ""


def _has_dir_pair(parts_lower: tuple[str, ...], first: str, second: str) -> bool:
    """Check whether two directory names appear consecutively in parent parts."""
    for idx in range(len(parts_lower) - 1):
        if parts_lower[idx] == first and parts_lower[idx + 1] == second:
            return True
    return False


def classify_file(
    relative_path: str | PurePosixPath,
    *,
    abs_path: Path | None = None,
    content: str | None = None,
) -> tuple[FileCategory, str]:
    """Classify a workspace text file into one of the seven semantic categories.

    Args:
        relative_path: File path relative to the workspace root (POSIX or OS style).
        abs_path: Optional absolute filesystem path used only for static JSON
            inspection when ``content`` is not supplied.
        content: Optional pre-loaded text content for static JSON inspection.

    Returns:
        A ``(FileCategory, reason)`` tuple explaining why the category was chosen.
    """
    posix_path = PurePosixPath(str(relative_path).replace("\\", "/"))
    name_lower = posix_path.name.lower()
    parent_parts_lower = tuple(part.lower() for part in posix_path.parts[:-1])
    suffix_lower = posix_path.suffix.lower()

    # 1. instruction: highest-authority control plane files
    if name_lower in INSTRUCTION_FILENAMES:
        return FileCategory.INSTRUCTION, f"instruction filename ({posix_path.name})"
    if _has_dir_pair(parent_parts_lower, ".cursor", "rules"):
        return FileCategory.INSTRUCTION, "path under .cursor/rules/"
    if _has_dir_pair(parent_parts_lower, ".github", "instructions"):
        return FileCategory.INSTRUCTION, "path under .github/instructions/"

    # 2. mcp-config: tool/server capability declarations
    if name_lower in MCP_CONFIG_FILENAMES:
        return FileCategory.MCP_CONFIG, f"mcp config filename ({posix_path.name})"
    if suffix_lower == ".json":
        is_mcp, reason = _is_mcp_json_content(abs_path=abs_path, content=content)
        if is_mcp:
            return FileCategory.MCP_CONFIG, reason

    # 3. memory: shared cross-session memory files
    if name_lower in MEMORY_FILENAMES:
        return FileCategory.MEMORY, f"memory filename ({posix_path.name})"
    if any(part in MEMORY_DIR_NAMES for part in parent_parts_lower):
        return FileCategory.MEMORY, "path under memory directory"

    # 4. handoff: cross-agent task tickets, status boards, and handoff reports
    if name_lower in HANDOFF_FILENAMES:
        return FileCategory.HANDOFF, f"handoff filename ({posix_path.name})"
    if any(part in HANDOFF_DIR_NAMES for part in parent_parts_lower):
        return FileCategory.HANDOFF, "path under handoffs/tasks directory"

    # 5. skill: reusable Agent skills
    if name_lower in SKILL_FILENAMES:
        return FileCategory.SKILL, f"skill filename ({posix_path.name})"
    if any(part in SKILL_DIR_NAMES for part in parent_parts_lower):
        return FileCategory.SKILL, "path under skills directory"

    # 6. script: executable or source script files
    if suffix_lower in SCRIPT_EXTENSIONS:
        return FileCategory.SCRIPT, f"script extension ({suffix_lower})"

    # 7. other-text: fallback for all remaining text files
    return FileCategory.OTHER_TEXT, "default text file"
