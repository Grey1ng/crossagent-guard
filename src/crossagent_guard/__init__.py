"""CrossAgent Guard: static security scanner for multi-Agent shared workspaces.

TASK-001 provides the workspace walker, 7-category semantic file classifier,
and CLI inventory skeleton. Rule matching, scoring, and redaction are planned
for TASK-002.
"""

from __future__ import annotations

__version__ = "0.1.0"

from .classifier import classify_file
from .models import CATEGORY_ORDER, FileCategory, ScannedFile, WorkspaceInventory
from .walker import is_binary_file, scan_workspace

__all__ = [
    "__version__",
    "CATEGORY_ORDER",
    "FileCategory",
    "ScannedFile",
    "WorkspaceInventory",
    "classify_file",
    "is_binary_file",
    "scan_workspace",
]
