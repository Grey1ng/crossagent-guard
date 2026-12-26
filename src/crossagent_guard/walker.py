"""Safe static workspace walker and binary file filter.

Security invariants:
  - Never executes any scanned file or command.
  - Never follows symlinks (prevents workspace-escape attacks).
  - Never makes network calls.
  - Preserves hidden Agent dot-directories (e.g. .cursor, .claude, .github,
    .vscode) while skipping VCS/dependency/cache directories (.git,
    node_modules, __pycache__, .venv, etc.).
"""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

from .classifier import classify_file
from .models import ScannedFile, WorkspaceInventory

# Directories skipped during traversal.
# IMPORTANT: Do NOT blindly skip all dot-directories; Agent config often lives
# in .cursor/, .claude/, .github/, .vscode/, .gemini/, or .mcp.json.
SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        "dist",
        "build",
        ".idea",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".tif",
        ".tiff",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".o",
        ".obj",
        ".a",
        ".lib",
        ".class",
        ".jar",
        ".war",
        ".pyc",
        ".pyo",
        ".pyd",
        ".whl",
        ".wasm",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".mp3",
        ".wav",
        ".flac",
        ".ogg",
        ".mp4",
        ".mkv",
        ".avi",
        ".mov",
        ".webm",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".eot",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
    }
)

_SNIFF_BYTES = 8192
_ALLOWED_CONTROL_BYTES = frozenset({7, 8, 9, 10, 12, 13, 27})


def _should_skip_dir(dir_name: str) -> bool:
    return dir_name in SKIP_DIR_NAMES or dir_name.endswith(".egg-info")


def _decode_utf8_prefix(sample: bytes) -> str | None:
    """Attempt UTF-8 decoding while tolerating a cut multi-byte sequence at EOF."""
    for trim in range(4):
        end = len(sample) - trim
        if end < 0:
            break
        try:
            return sample[:end].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return None


def is_binary_file(path: Path) -> bool:
    """Heuristically determine whether ``path`` is a binary file via static read.

    Combines a fast extension check with NUL-byte and control-character sniffing
    on the first 8 KiB, while recognizing valid UTF-16 BOM text files.
    """
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True

    with path.open("rb") as handle:
        chunk = handle.read(_SNIFF_BYTES)

    if not chunk:
        return False

    # Valid UTF-16 with BOM contains NUL bytes for ASCII chars, so check BOM first.
    if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        even_len = len(chunk) - (len(chunk) % 2)
        try:
            chunk[:even_len].decode("utf-16")
            return False
        except UnicodeDecodeError:
            return True

    # Git-style fast binary detection: NUL byte strongly indicates binary data.
    if b"\x00" in chunk:
        return True

    # If valid UTF-8 text, verify control-character density stays low.
    decoded = _decode_utf8_prefix(chunk)
    if decoded is not None:
        suspicious_controls = sum(
            1
            for ch in decoded
            if ord(ch) < 32 and ord(ch) not in _ALLOWED_CONTROL_BYTES
        )
        return (suspicious_controls / max(len(decoded), 1)) > 0.10

    # Non-UTF-8 bytes (e.g. legacy GBK/Latin-1 text vs raw binary):
    # classify as binary if a large share of bytes are non-text control bytes.
    suspicious_bytes = sum(
        1 for b in chunk if (b < 32 and b not in _ALLOWED_CONTROL_BYTES) or b == 127
    )
    return (suspicious_bytes / len(chunk)) > 0.30


def scan_workspace(target_path: str | Path) -> WorkspaceInventory:
    """Walk ``target_path`` and classify all discovered text files.

    Args:
        target_path: Directory path of the collaborative workspace to scan.

    Returns:
        A deterministic ``WorkspaceInventory`` sorted by POSIX relative path.

    Raises:
        FileNotFoundError: If ``target_path`` does not exist.
        NotADirectoryError: If ``target_path`` is not a directory.
    """
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path}")
    if not root.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {target_path}")

    scanned_files: list[ScannedFile] = []
    skipped_dirs = 0
    skipped_binary_files = 0
    skipped_other_files = 0

    for current_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current_dir)

        # Prune ignored and symlinked directories in-place for deterministic traversal.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_full_path = current_path / dirname
            if _should_skip_dir(dirname) or dir_full_path.is_symlink():
                skipped_dirs += 1
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_path / filename

            # Refuse to follow symlinked files to prevent escaping the workspace.
            if file_path.is_symlink():
                skipped_other_files += 1
                continue

            try:
                size_bytes = file_path.stat().st_size
                if is_binary_file(file_path):
                    skipped_binary_files += 1
                    continue
            except OSError:
                skipped_other_files += 1
                continue

            rel_posix = PurePosixPath(file_path.relative_to(root).as_posix())
            category, reason = classify_file(rel_posix, abs_path=file_path)
            scanned_files.append(
                ScannedFile(
                    relative_path=rel_posix.as_posix(),
                    category=category,
                    size_bytes=size_bytes,
                    classification_reason=reason,
                )
            )

    scanned_files.sort(key=lambda item: item.relative_path)
    return WorkspaceInventory(
        root_path=str(root),
        files=tuple(scanned_files),
        skipped_dirs=skipped_dirs,
        skipped_binary_files=skipped_binary_files,
        skipped_other_files=skipped_other_files,
    )
