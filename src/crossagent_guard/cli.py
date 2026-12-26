"""Command-line entry point for CrossAgent Guard (`crossguard`).

Exit codes:
  0 - Scan completed and workspace passed the CI risk gate.
  1 - Scan completed and findings met/exceeded the CI risk gate (`--fail-on`).
  2 - CLI argument error or target path error (missing/unreadable/not a directory).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .engine import analyze_workspace
from .reporter import (
    format_json_report,
    format_markdown_report,
    format_text_report,
)
from .scoring import FAIL_ON_CHOICES, determine_exit_code
from .server import run_ui_server


def _write_stdout(text: str) -> None:
    """Print text to stdout without crashing on non-UTF-8 Windows consoles."""
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        safe = text.encode(encoding, errors="backslashreplace").decode(
            encoding, errors="replace"
        )
        print(safe)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crossguard",
        description=(
            "CrossAgent Guard: static security scanner for multi-AI-Agent "
            "collaborative workspaces."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"crossguard {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a collaborative workspace directory and output a security report.",
    )
    scan_parser.add_argument(
        "path",
        help="Path to the workspace directory to scan.",
    )
    scan_parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output report format (default: text).",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help=(
            "CI gate threshold returning exit code 1 when risk level reaches or "
            "exceeds this level (default: high; use 'none' to always exit 0)."
        ),
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help=(
            "Relative glob pattern to exclude from scanning (repeatable, e.g. "
            "--exclude 'samples/**' --exclude 'docs/')."
        ),
    )

    ui_parser = subparsers.add_parser(
        "ui",
        help="Launch the local-only Web UI bound to 127.0.0.1 with a random session token.",
    )
    ui_parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Optional workspace directory path to pre-fill in the Web UI.",
    )
    ui_parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="TCP port on 127.0.0.1 (default: 0 for a random available port).",
    )
    ui_parser.add_argument(
        "--no-open",
        action="store_true",
        help="Do not automatically open the browser after starting the server.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            report = analyze_workspace(args.path, exclude=args.exclude)
        except (FileNotFoundError, NotADirectoryError, PermissionError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            _write_stdout(format_json_report(report))
        elif args.format == "markdown":
            _write_stdout(format_markdown_report(report))
        else:
            _write_stdout(format_text_report(report))

        return determine_exit_code(report, fail_on=args.fail_on)

    if args.command == "ui":
        if not (0 <= args.port <= 65535):
            print(
                f"Error: --port must be between 0 and 65535, got {args.port}",
                file=sys.stderr,
            )
            return 2
        try:
            return run_ui_server(
                port=args.port,
                open_browser=not args.no_open,
                initial_path=args.path,
            )
        except OSError as exc:
            print(f"Error: failed to start local UI server: {exc}", file=sys.stderr)
            return 2

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
