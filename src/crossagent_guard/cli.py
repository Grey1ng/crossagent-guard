"""Command-line entry point for CrossAgent Guard (`crossguard`)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .reporter import format_json_report, format_text_report
from .walker import scan_workspace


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
        help="Walk a workspace directory, classify files, and print a report.",
    )
    scan_parser.add_argument(
        "path",
        help="Path to the workspace directory to scan.",
    )
    scan_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output report format (default: text).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            inventory = scan_workspace(args.path)
        except (FileNotFoundError, NotADirectoryError, PermissionError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            print(format_json_report(inventory))
        else:
            print(format_text_report(inventory))
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
