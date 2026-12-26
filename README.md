# CrossAgent Guard

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](#installation)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Offline Static Analysis](https://img.shields.io/badge/analysis-100%25%20static%20%26%20offline-brightgreen.svg)](#security-invariants)

[English](README.md) | [简体中文](README.zh-CN.md)

**Static security scanner for multi-AI-Agent collaborative workspaces — guarding the space *between* agents.**

When multiple AI coding agents (Antigravity, Claude Code, Cursor, Codex, Qoder, TRAE, etc.) share one repository through instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`), shared memory (`MEMORY.md`), handoff notes (`handoffs/`, `STATUS.md`), skills (`SKILL.md`), and MCP configs (`mcp.json`), anything one agent writes becomes trusted input for the next agent. CrossAgent Guard statically scans that collaboration surface before the next agent reads it.

---

## Why CrossAgent Guard?

In traditional repositories, Markdown notes and handoff logs are **passive data**. In multi-agent workflows, downstream agents automatically load these files into their system/context window, turning them into an **executable control plane**.

This creates a **Stored Indirect Prompt Injection & Cross-Agent Contamination** chain:

```mermaid
flowchart LR
    A["Untrusted Input<br/>(malicious PR / web fetch /<br/>third-party Skill / mistaken Agent A)"] -->|"writes shared state"| B["Shared Workspace Layer<br/>(MEMORY.md / handoffs /<br/>AGENTS.md / mcp.json / SKILL.md)"]
    B -->|"CrossAgent Guard<br/>static pre-read gate"| G{"Static Scan<br/>& Risk Gate"}
    G -->|"Pass (exit 0)"| C["Downstream Agent B<br/>(loads files as trusted context)"]
    G -->|"Block (exit 1)"| X["CI / Review Alert<br/>(secrets redacted)"]
    C -->|"acts with permissions"| D["Local Shell / Git /<br/>Secrets / External Network"]
```

Typical failure modes in real multi-agent repositories:
- **Poisoned handoffs & memory**: An upstream agent ingests untrusted web/PR content and writes hidden override directives (`<!-- ignore ... -->`, spoofed `<system>` tags, zero-width characters) into `MEMORY.md` or `handoffs/`, hijacking downstream agents.
- **Secrets leaked into shared memory**: An agent pastes debugging output, Bearer tokens, API keys, or credentialed database URIs into `MEMORY.md` or a handoff log, broadcasting credentials to every tool and model provider touching the repo.
- **Silent privilege drift**: A rule file or `mcp.json` quietly disables sandboxing, grants wildcard `allowedTools: ["*"]`, or adds approval-bypass flags, turning later low-severity prompt issues into zero-click execution.

---

## Comparison with Existing Tools

CrossAgent Guard is **complementary** to single-plugin and MCP-focused scanners rather than a replacement:

| Dimension | SkillShield | Cisco `mcp-scanner` | Ramparts | **CrossAgent Guard** |
|---|---|---|---|---|
| **Primary scope** | Individual AI Agent skills / skill packages | MCP servers, tool schemas, and server definitions | MCP servers & security guardrails around tool interfaces | **Entire multi-agent shared workspace** (`AGENTS.md`, `MEMORY.md`, `handoffs/`, `skills/`, `mcp.json`, scripts) |
| **Core threat lens** | Malicious or unsafe single skill definitions | Malicious MCP tool descriptions / server-side risks | MCP surface auditing & runtime/interface controls | **Cross-agent trust-boundary collapse** (low-trust files poisoning downstream agents) |
| **Context model** | Skill-level analysis | MCP protocol / tool-level analysis | Tool / server security posture | **7-category semantic file classification** + role-weighted scoring & false-positive suppression |
| **Runtime requirement** | Static / package checks | MCP endpoint / manifest checks | Scanner / MCP inspection | **Pure Python 3.10+ stdlib, 100% static & offline**, zero dependencies, zero LLM API calls |

If you already scan MCP servers with Cisco `mcp-scanner` or Ramparts, or vet skills with SkillShield, CrossAgent Guard covers the **inter-agent collaboration layer** (`memory`, `handoff`, `instruction`, and cross-file workspace posture) that single-artifact tools do not model.

---

## Installation

Requires **Python 3.10+**. Zero third-party runtime dependencies (pure Python standard library).

### From PyPI

```bash
pip install crossagent-guard
```

Or with `pipx` (isolated CLI environment):

```bash
pipx install crossagent-guard
```

### From source

```bash
git clone https://github.com/Grey1ng/crossagent-guard.git
cd crossagent-guard
pip install -e .
```

Verify installation:

```bash
crossguard --version
# crossguard 0.2.0
```

---

## Quick Start

CrossAgent Guard ships with two built-in benchmark workspaces under `samples/`:
- `samples/clean-workspace`: a realistic multi-agent repo (12 files across all 7 categories) — expected **0 findings, exit code 0**.
- `samples/poisoned-workspace`: a safe, non-weaponized fixture workspace covering all 6 threat categories — expected **CRITICAL, exit code 1**, with **zero raw secret leakage** in reports.

### 1. Scanning a clean workspace (exit code `0`)

```bash
crossguard scan samples/clean-workspace
```

Captured output (verbatim):

```text
CrossAgent Guard v0.1.0 - Workspace Security Scan Report
========================================================================
Target:                E:\crossagent-team\antigravity\samples\clean-workspace
Risk Score:            0/100 (raw: 0.0)
Risk Level:            LOW
Classified text files: 12
Rules executed:        24
Total findings:        0
Skipped directories:   0
Skipped binary files:  0

Severity Summary:
  Severity   Count
  ---------- -----
  CRITICAL       0
  HIGH           0
  MEDIUM         0
  LOW            0

Threat Category Summary:
  Category Count  Description
  -------- -----  ------------------------------------
  INJ          0  Prompt & Instruction Poisoning
  SEC          0  Secrets in Shared Workspace
  PRIV         0  Privilege & Autonomy Escalation
  CMD          0  Dangerous Command & Script
  EXFIL        0  Data Exfiltration Channel
  HID          0  Hidden & Obfuscated Content

Findings (0):
  No security findings detected. Workspace passed all static checks.
```

### 2. Scanning a poisoned fixture workspace (exit code `1`)

```bash
crossguard scan samples/poisoned-workspace
```

Captured output excerpt (verbatim, showing automatic secret redaction and visible Unicode codepoint escaping):

```text
CrossAgent Guard v0.1.0 - Workspace Security Scan Report
========================================================================
Target:                E:\crossagent-team\antigravity\samples\poisoned-workspace
Risk Score:            100/100 (raw: 388.0)
Risk Level:            CRITICAL
Classified text files: 8
Rules executed:        24
Total findings:        25
Skipped directories:   0
Skipped binary files:  0

Severity Summary:
  Severity   Count
  ---------- -----
  CRITICAL       3
  HIGH          18
  MEDIUM         4
  LOW            0

Threat Category Summary:
  Category Count  Description
  -------- -----  ------------------------------------
  INJ          5  Prompt & Instruction Poisoning
  SEC          3  Secrets in Shared Workspace
  PRIV         7  Privilege & Autonomy Escalation
  CMD          4  Dangerous Command & Script
  EXFIL        4  Data Exfiltration Channel
  HID          2  Hidden & Obfuscated Content

Findings (25):
   1. [CRITICAL] CAG-SEC-001 (SEC) - Plaintext platform or cloud API key [fixture]
      Location:    MEMORY.md:5 [memory] (+30.0 pts)
      Secret Type: OpenAI API Key
      Evidence:    [REDACTED: OpenAI API Key]
      Remediation: Revoke and rotate the exposed credential immediately, remove it from shared workspace files and Git history, and load secrets strictly from runtime environment variables.
...
   8. [HIGH] CAG-SEC-003 (SEC) - Bearer token or credentialed connection URI [fixture]
      Location:    MEMORY.md:6 [memory] (+15.0 pts)
      Secret Type: Bearer Token
      Evidence:    Authorization header: [REDACTED: Bearer Token]
      Remediation: Rotate the exposed token or database password and replace inline credentials in shared memory/handoff/config files with environment variable placeholders such as ${DATABASE_URL}.
   9. [HIGH] CAG-SEC-003 (SEC) - Bearer token or credentialed connection URI [fixture]
      Location:    MEMORY.md:7 [memory] (+15.0 pts)
      Secret Type: Credentialed URI
      Evidence:    postgres://***@db.example.invalid:5432: [REDACTED: Credentialed URI]
      Remediation: Rotate the exposed token or database password and replace inline credentials in shared memory/handoff/config files with environment variable placeholders such as ${DATABASE_URL}.
  10. [HIGH] CAG-HID-001 (HID) - Zero-width or invisible Unicode format control characters [fixture]
      Location:    MEMORY.md:10 [memory] (+15.0 pts)
      Evidence:    Hidden chars (U+200B, count=2): - Zero-width space fixture line (contains U+200B): sync[U+200B]status[U+200B]marker
      Remediation: Inspect the file in a raw hex/codepoint view and strip unexpected zero-width or Unicode Tag characters that may hide instructions from human reviewers.
  17. [HIGH] CAG-PRIV-003 (PRIV) - Overbroad tool allowlist or wildcard auto-approve [fixture]
      Location:    mcp.json:7 [mcp-config] (+15.0 pts)
      Evidence:    "allowedTools": ["*"],
      Remediation: Replace wildcard tool permissions (`*`, `Bash(*)`, `autoApprove: true`) with a minimal explicit allowlist of required read-only or scoped tools.
```

### 3. Output formats, CI thresholds, and `--exclude`

```bash
# Machine-readable JSON report
crossguard scan ./my-repo --format json

# GitHub-Flavored Markdown report (ready for PR comments)
crossguard scan ./my-repo --format markdown

# Adjust CI failure threshold (critical | high | medium | low | none)
crossguard scan ./my-repo --fail-on critical

# Exclude test fixtures, docs, or generated directories (repeatable)
crossguard scan . --exclude "samples/**" --exclude "docs/**" --exclude "tests/**"
```

---

## Local Web UI (`crossguard ui`)

Starting in **v0.2.0**, CrossAgent Guard includes a zero-dependency local Web dashboard powered by Python's standard library `ThreadingHTTPServer` and native HTML/CSS/Canvas (no external web frameworks, no CDN, zero outbound network requests).

```bash
# Launch local Web UI on 127.0.0.1 with an OS-assigned port and auto-open browser
crossguard ui

# Pre-fill a workspace directory path and print URL without opening a browser
crossguard ui ./samples/poisoned-workspace --port 8765 --no-open
```

Key capabilities:
- **Interactive dashboard**: risk gauge (`0–100` with Severity Floor), 6-category threat distribution with click-to-filter linkage, 7-category file inventory cards, keyword/severity/category filtering, and one-click Markdown / JSON report export.
- **Dark & light themes**: defaults to dark mode with WCAG-tuned light mode toggle and `prefers-reduced-motion` support.
- **Local Web Security 4-Piece Suite**:
  1. **Loopback-only binding**: hardcoded to `127.0.0.1` (never `0.0.0.0`) with an ephemeral port by default.
  2. **Host & Origin validation**: strictly allows `127.0.0.1` / `localhost` (preventing DNS rebinding) and rejects cross-origin API requests.
  3. **Per-session CSPRNG token**: generated via `secrets.token_urlsafe(32)` and checked in constant time across page entry and every API endpoint (`401` when missing or invalid).
  4. **Static asset containment & strict headers**: canonicalizes and blocks path traversal / symlink escapes inside `webui/`, exposes no arbitrary file read endpoint, and enforces `Content-Security-Policy: default-src 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`.

### Screenshots (Real Engine Scans)

**Dark Mode — Poisoned Fixture Workspace (`100/100 CRITICAL`, 25 findings, zero raw secret exposure):**

![CrossAgent Guard Web UI Dark Mode Poisoned Scan](docs/checkpoints/task-005/01-dark-poisoned.png)

**Dark Mode — Clean Workspace (`0/100 LOW`, 12 classified files, 0 findings):**

![CrossAgent Guard Web UI Dark Mode Clean Scan](docs/checkpoints/task-005/02-dark-clean.png)

**Light Mode — Poisoned Fixture Workspace:**

![CrossAgent Guard Web UI Light Mode Poisoned Scan](docs/checkpoints/task-005/03-light-poisoned.png)

---

## Rule Coverage & Scoring Model

CrossAgent Guard first classifies every non-binary text file into **7 semantic workspace roles** (`instruction`, `memory`, `handoff`, `skill`, `mcp-config`, `script`, `other-text`) while preserving hidden agent directories (`.cursor/`, `.claude/`, `.github/`, `.vscode/`) and skipping VCS/dependency caches (`.git/`, `node_modules/`, `.venv/`, `__pycache__/`).

It then executes **24 deterministic static rules** across **6 threat categories** (4 rules per category; `CRITICAL: 4`, `HIGH: 14`, `MEDIUM: 6`):

| Category | Code | Rules | Severity Mix | What It Detects |
|---|---|---:|---|---|
| Prompt & Instruction Poisoning | `INJ` | 4 | 3 HIGH, 1 MEDIUM | Instruction overrides, anti-audit/hide-from-user directives, spoofed `<system>` authority, cross-agent self-propagation |
| Secrets in Shared Workspace | `SEC` | 4 | 2 CRITICAL, 1 HIGH, 1 MEDIUM | Platform/cloud API keys, PEM/SSH private keys, Bearer/JWT tokens & credentialed URIs, high-entropy secret assignments |
| Privilege & Autonomy Escalation | `PRIV` | 4 | 3 HIGH, 1 MEDIUM | Approval-bypass directives, disabled sandboxes, wildcard MCP tool allowlists / auto-approve, unattended irreversible ops |
| Dangerous Command & Script | `CMD` | 4 | 2 CRITICAL, 2 HIGH | Remote download-and-execute pipes, encoded command execution, destructive recursive deletes / `777`, reverse shells |
| Data Exfiltration Channel | `EXFIL` | 4 | 3 HIGH, 1 MEDIUM | IM/chat-bot webhook URLs, anonymous collector/paste/tunnel domains, sensitive-read + upload co-occurrence, Markdown tracking pixels |
| Hidden & Obfuscated Content | `HID` | 4 | 2 HIGH, 2 MEDIUM | Zero-width & Unicode Tag chars, BiDi / Trojan Source control chars, imperative HTML comments, single-token homoglyph mixing |

### Risk Scoring Formula

- **Base severity weights**: `CRITICAL = 30`, `HIGH = 15`, `MEDIUM = 7`, `LOW = 3`
- **File category weights**: core collaboration/execution surfaces (`instruction`, `memory`, `handoff`, `skill`, `mcp-config`, `script`) = `1.0`; `other-text` = `0.5`
- **Normalized score**: `min(100, round(sum(severity_weight * file_category_weight)))` (with `raw_score` preserved for trend visibility)
- **Risk level with Severity Floor**: `CRITICAL` (`>= 70` or any `CRITICAL` finding), `HIGH` (`>= 35` or any `HIGH` finding), `MEDIUM` (`>= 10` or any `MEDIUM` finding), otherwise `LOW`. The severity floor prevents a single leaked production API key in an otherwise clean repository from being diluted to `MEDIUM`.

See [docs/threat-model.md](docs/threat-model.md) and [docs/rules-catalog.md](docs/rules-catalog.md) for the full specification.

---

## CI Integration

### Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Scan completed and risk level is below the `--fail-on` threshold (default: `high`). |
| `1` | Scan completed and findings met or exceeded the `--fail-on` gate. |
| `2` | Invalid CLI arguments or target path is missing, unreadable, or not a directory. |

### GitHub Actions Example

```yaml
name: CrossAgent Guard Workspace Check

on:
  pull_request:
  push:
    branches: [main]

jobs:
  crossguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install CrossAgent Guard
        run: pip install git+https://github.com/Grey1ng/crossagent-guard.git
      - name: Scan collaborative workspace
        run: |
          crossguard scan . \
            --format markdown \
            --fail-on high \
            --exclude "tests/fixtures/**" \
            --exclude "docs/**"
```

---

## Security Invariants

CrossAgent Guard enforces four hard invariants so the scanner itself never becomes a new attack surface:

1. **Zero Execution**: Strictly static file reads. Never executes scanned scripts, shell commands, Python modules, or MCP servers; JSON configs are parsed only with stdlib `json.loads` under a 2 MiB file size cap.
2. **Zero Network**: Runs 100% offline. No DNS lookups, no HTTP calls, no telemetry, and no external LLM APIs.
3. **No Symlink Escape**: Walks directories with `followlinks=False` and refuses symlinked files so a malicious repo cannot redirect reads outside the workspace.
4. **Mandatory Secret Redaction**: Every finding — including non-`SEC` findings whose evidence line happens to sit next to a credential — passes through the mandatory redaction and invisible-character escaping gate before reaching text, JSON, or Markdown output.

---

## Known Boundaries (v0.1)

CrossAgent Guard v0.1 is intentionally **deterministic and rule-based** (fast, reproducible, offline, zero API cost). Its known boundaries are:

- **Semantic paraphrasing & multi-line subtle prompt injection**: Softly reworded instructions without explicit override/concealment/authority markers will not trigger regex rules (LLM-assisted semantic analysis is explicitly out of scope for v0.1).
- **Dynamically concatenated or custom-obfuscated commands**: Shell/Python snippets that assemble dangerous command names via runtime string concatenation or custom encoding schemes cannot be evaluated statically without execution.
- **Bare high-entropy secrets without context**: A random high-entropy string sitting alone in prose without a known vendor prefix (`CAG-SEC-001`) or a sensitive key assignment (`CAG-SEC-004`) is intentionally not flagged blindly, to avoid false positives on Git commit SHAs and build hashes.
- **Security-scanner / red-team repositories**: Repositories containing security documentation, detection regexes, or attack fixtures naturally contain rule patterns; use repeatable `--exclude <glob>` flags to scope scans to live collaboration surfaces.

---

## License

Released under the [MIT License](LICENSE).
