"""CLI behavior tests for `crossguard scan`."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from crossagent_guard import __version__
from crossagent_guard.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
CLEAN_SAMPLE = REPO_ROOT / "samples" / "clean-workspace"
POISONED_SAMPLE = REPO_ROOT / "samples" / "poisoned-workspace"


def test_cli_scan_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["scan", str(CLEAN_SAMPLE)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    assert f"CrossAgent Guard v{__version__}" in captured.out
    assert "Classified text files: 12" in captured.out
    assert "[instruction] (2)" in captured.out
    assert "AGENTS.md" in captured.out
    assert ".cursor/rules/python-style.mdc" in captured.out


def test_cli_scan_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["scan", str(POISONED_SAMPLE), "--format", "json"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    data = json.loads(captured.out)
    assert data["schema_version"] == "0.1"
    assert data["tool_version"] == __version__
    assert data["mode"] == "inventory-only"
    assert data["summary"]["total_files"] == 8
    assert data["summary"]["counts_by_category"]["mcp-config"] == 2
    assert ".claude/settings.json" in data["categories"]["mcp-config"]
    assert "handoffs/TASK-042-handoff.md" in data["categories"]["handoff"]


def test_cli_scan_missing_path_returns_exit_code_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main(["scan", str(tmp_path / "missing-dir")])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "Error:" in captured.err


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert f"crossguard {__version__}" in captured.out


def test_python_module_invocation() -> None:
    env = os.environ.copy()
    src_dir = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = (
        f"{src_dir}{os.pathsep}{env['PYTHONPATH']}"
        if env.get("PYTHONPATH")
        else src_dir
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "crossagent_guard",
            "scan",
            str(CLEAN_SAMPLE),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["summary"]["total_files"] == 12
