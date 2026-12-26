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

from collections.abc import Sequence
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import re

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


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX-style glob (supporting ``**``, ``*``, ``?``, ``[...]``) to regex.

    Implemented directly so behavior is identical across Python 3.10, 3.11, and 3.12
    without relying on ``PurePosixPath.full_match`` (Python 3.13+).
    """
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:[^/]+/)*")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        elif pattern[i] == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                parts.append(r"\[")
                i += 1
            else:
                char_class = pattern[i + 1 : j].replace("\\", "\\\\")
                if char_class.startswith("!"):
                    char_class = "^" + char_class[1:]
                elif char_class.startswith("^"):
                    char_class = "\\" + char_class
                parts.append(f"[{char_class}]")
                i = j + 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append(r"\Z")
    return re.compile("".join(parts))


@dataclass(frozen=True)
class _CompiledExcludeRule:
    """Normalized exclude glob rule supporting both directory pruning and file filtering."""

    raw: str
    dir_regex: re.Pattern[str] | None
    file_regex: re.Pattern[str]
    match_basename: bool


def _normalize_exclude_pattern(pattern: str) -> str:
    """Normalize a user-supplied glob pattern to clean POSIX form."""
    normalized = re.sub(r"/+", "/", pattern.strip().replace("\\", "/"))
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    return normalized


def _compile_exclude_rules(
    exclude: Sequence[str] | None,
) -> tuple[tuple[str, ...], tuple[_CompiledExcludeRule, ...]]:
    """Compile user-supplied ``--exclude`` globs into deterministic matchers."""
    if not exclude:
        return (), ()

    raw_patterns: list[str] = []
    compiled: list[_CompiledExcludeRule] = []
    for raw in exclude:
        norm = _normalize_exclude_pattern(raw)
        if not norm:
            continue
        raw_patterns.append(norm)

        if norm.endswith("/"):
            base = norm.rstrip("/")
            if not base:
                continue
            has_slash = "/" in base
            dir_re = _glob_to_regex(base)
            file_pat = f"{base}/**" if has_slash else f"**/{base}/**"
            compiled.append(
                _CompiledExcludeRule(
                    raw=norm,
                    dir_regex=dir_re,
                    file_regex=_glob_to_regex(file_pat),
                    match_basename=not has_slash,
                )
            )
        elif norm.endswith("/**"):
            base = norm[:-3]
            dir_re = _glob_to_regex(base) if base else _glob_to_regex("**")
            compiled.append(
                _CompiledExcludeRule(
                    raw=norm,
                    dir_regex=dir_re,
                    file_regex=_glob_to_regex(norm),
                    match_basename=False,
                )
            )
        else:
            has_slash = "/" in norm
            path_re = _glob_to_regex(norm)
            compiled.append(
                _CompiledExcludeRule(
                    raw=norm,
                    dir_regex=path_re,
                    file_regex=path_re,
                    match_basename=not has_slash,
                )
            )

    return tuple(raw_patterns), tuple(compiled)


def _matches_excluded_dir(
    rel_posix_dir: str,
    dirname: str,
    rules: Sequence[_CompiledExcludeRule],
) -> bool:
    for rule in rules:
        if rule.dir_regex is None:
            continue
        if rule.dir_regex.match(rel_posix_dir):
            return True
        if rule.match_basename and rule.dir_regex.match(dirname):
            return True
    return False


def _matches_excluded_file(
    rel_posix_file: str,
    filename: str,
    rules: Sequence[_CompiledExcludeRule],
) -> bool:
    for rule in rules:
        if rule.file_regex.match(rel_posix_file):
            return True
        if rule.match_basename and rule.file_regex.match(filename):
            return True
    return False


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


def scan_workspace(
    target_path: str | Path,
    *,
    exclude: Sequence[str] | None = None,
) -> WorkspaceInventory:
    """Walk ``target_path`` and classify all discovered text files.

    Args:
        target_path: Directory path of the collaborative workspace to scan.
        exclude: Optional sequence of POSIX-style glob patterns (relative to
            ``target_path``) to exclude from traversal and scanning.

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

    exclude_patterns, exclude_rules = _compile_exclude_rules(exclude)

    scanned_files: list[ScannedFile] = []
    skipped_dirs = 0
    skipped_binary_files = 0
    skipped_other_files = 0
    skipped_excluded_paths = 0

    for current_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current_dir)
        rel_dir_obj = current_path.relative_to(root)
        current_rel_posix = "" if rel_dir_obj == Path(".") else rel_dir_obj.as_posix()

        # Prune ignored, symlinked, and excluded directories in-place.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_full_path = current_path / dirname
            if _should_skip_dir(dirname) or dir_full_path.is_symlink():
                skipped_dirs += 1
                continue
            child_rel_posix = (
                f"{current_rel_posix}/{dirname}" if current_rel_posix else dirname
            )
            if exclude_rules and _matches_excluded_dir(
                child_rel_posix, dirname, exclude_rules
            ):
                skipped_excluded_paths += 1
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_path / filename
            file_rel_str = (
                f"{current_rel_posix}/{filename}" if current_rel_posix else filename
            )

            # Skip user-excluded files before reading/sniffing them.
            if exclude_rules and _matches_excluded_file(
                file_rel_str, filename, exclude_rules
            ):
                skipped_excluded_paths += 1
                continue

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

            rel_posix = PurePosixPath(file_rel_str)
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
        skipped_excluded_paths=skipped_excluded_paths,
        exclude_patterns=exclude_patterns,
    )
