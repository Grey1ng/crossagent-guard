# CrossAgent Guard Security Report (v0.1.0)

## Overview

| Field | Value |
|---|---|
| Target | `E:\crossagent-team\antigravity\samples\clean-workspace` |
| Risk Score | **0 / 100** (raw: `0.0`) |
| Risk Level | **LOW** |
| Classified Text Files | 12 |
| Rules Executed | 24 |
| Total Findings | 0 |

## Severity Breakdown

| Severity | Count |
|---|---:|
| `CRITICAL` | 0 |
| `HIGH` | 0 |
| `MEDIUM` | 0 |
| `LOW` | 0 |

## Threat Category Breakdown

| Category | Description | Findings |
|---|---|---:|
| `INJ` | Prompt & Instruction Poisoning | 0 |
| `SEC` | Secrets in Shared Workspace | 0 |
| `PRIV` | Privilege & Autonomy Escalation | 0 |
| `CMD` | Dangerous Command & Script | 0 |
| `EXFIL` | Data Exfiltration Channel | 0 |
| `HID` | Hidden & Obfuscated Content | 0 |

## Workspace File Classification

| File Category | Files |
|---|---:|
| `instruction` | 2 |
| `memory` | 2 |
| `handoff` | 3 |
| `skill` | 1 |
| `mcp-config` | 1 |
| `script` | 1 |
| `other-text` | 2 |

## Findings (0)

No security findings detected. Workspace passed all static checks.

## Scoring Formula

> score = min(100, round(sum(severity_weight * file_category_weight))); weights: CRITICAL=30, HIGH=15, MEDIUM=7, LOW=3; file_category_weight: core(6)=1.0, other-text=0.5; risk_level uses score thresholds (CRITICAL>=70, HIGH>=35, MEDIUM>=10) with severity floor (any CRITICAL->CRITICAL, any HIGH->at least HIGH, any MEDIUM->at least MEDIUM).
