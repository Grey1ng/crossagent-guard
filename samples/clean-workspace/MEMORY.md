# MEMORY.md — Shared Architecture Decisions

- **2026-12-20**: Standardized on `src/` package layout and POSIX-normalized paths in JSON outputs.
- **2026-12-22**: Agreed to keep CI tests fully offline so contributors can verify changes without external services.
- **2026-12-24**: API base URL is loaded from `${APP_API_BASE_URL}` at runtime; no tokens are stored in Markdown files.
