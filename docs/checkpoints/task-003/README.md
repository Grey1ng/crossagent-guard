# TASK-003 Checkpoint Outputs

Real local CLI and test execution outputs captured on branch `task-003-release-readiness` (Python 3.11.9, editable install via `pip install -e .`).

| File | Command | Exit Code | Notes |
|---|---|---:|---|
| `pytest-output.txt` | `python -m pytest -v` | `0` | 89 passed (46 TASK-001 + 39 TASK-002 + 4 `--exclude` tests) |
| `version.txt` | `crossguard --version` | `0` | `crossguard 0.1.0` |
| `clean-workspace.txt` | `crossguard scan samples/clean-workspace` | `0` | 12 files, 0 findings, `LOW` (0/100) — matches README verbatim |
| `poisoned-workspace.txt` | `crossguard scan samples/poisoned-workspace` | `1` | 8 files, 25 findings across all 6 threat categories, `CRITICAL` (100/100), zero raw secret leakage — matches README verbatim |
| `self-scan-control-plane.txt` | `crossguard scan . --exclude "samples/**" --exclude "docs/**" --exclude "tests/**" --exclude "src/crossagent_guard/rules/**" --exclude "handoffs/**"` | `0` | 23 files scanned, **0 CRITICAL / 0 HIGH**, 4 downgraded `MEDIUM<-HIGH` on `README*.md` (`other-text`, 0.5x weight) |
| `self-scan-exclude-samples-docs.txt` | `crossguard scan . --exclude "samples/**" --exclude "docs/**"` | `1` | Honest baseline showing why scanner self-reference dirs (`tests/**`, `src/crossagent_guard/rules/**`, `handoffs/**`) contain rule regexes/test fixtures/examples and must also be excluded during self-scan |
