# CrossAgent Guard

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](#安装)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![纯静态离线分析](https://img.shields.io/badge/analysis-100%25%20%E7%BA%AF%E9%9D%99%E6%80%81%E7%A6%BB%E7%BA%BF-brightgreen.svg)](#产品安全红线)

[English](README.md) | [简体中文](README.zh-CN.md)

**面向多 AI Agent 协作共享工作区的静态安全扫描器——守住 Agent 与 Agent 之间的信任边界。**

当多个 AI 编程 Agent 共用一个代码仓库，通过指令文件（`AGENTS.md`、`CLAUDE.md`、`.cursor/rules`）、共享记忆（`MEMORY.md`）、交接记录（`handoffs/`、`STATUS.md`）、技能说明（`SKILL.md`）和 MCP 配置（`mcp.json`）接力干活时，上游 Agent 写下的任何内容，都会被下游 Agent 当作可信上下文读入。CrossAgent Guard 在下一个 Agent 读取之前，先对这层协作工作区做一遍确定性的离线静态扫描。

---

## 项目起源与为什么需要它

这个项目来自一个真实的工程痛点：**多工具 AI 编程协作**。

在实际并行使用多个 Agent 工具（如 Antigravity、Cursor、Claude Code、Qoder、TRAE 等）维护同一仓库时，我们靠 `AGENTS.md` 约定纪律、靠 `STATUS.md` 和 `handoffs/` 做接力交接、靠 `MEMORY.md` 沉淀长期上下文、靠 `skills/` 和 `mcp.json` 扩展能力。

在传统软件工程里，Markdown 笔记和交接日志只是**被动数据（Passive Data）**；但在多 Agent 工作流里，这些文件会被下一个 Agent 自动加载进高优先级上下文窗口，变成了**可执行控制流（Executable Control Plane）**。由此产生了典型的**存储型间接提示注入（Stored Indirect Prompt Injection）与跨 Agent 污染传播链**：

```mermaid
flowchart LR
    A["不可信输入源<br/>(恶意 PR / 外部网页抓取 /<br/>第三方 Skill / 失误的上游 Agent A)"] -->|"写入共享状态"| B["共享工作区协作面<br/>(MEMORY.md / handoffs /<br/>AGENTS.md / mcp.json / SKILL.md)"]
    B -->|"CrossAgent Guard<br/>静态前置扫描闸门"| G{"风险评估<br/>与门禁"}
    G -->|"通过 (exit 0)"| C["下游 Agent B<br/>(作为可信上下文加载)"]
    G -->|"阻断 (exit 1)"| X["CI / 评审告警<br/>(凭据自动脱敏)"]
    C -->|"带权限执行"| D["本地 Shell / Git /<br/>宿主机凭据 / 外部网络"]
```

我们在真实多 Agent 协作中最担心的三类风险：
1. **交接与共享记忆被投毒**：上游 Agent 调研外部资料或处理 PR 时被间接注入，把隐藏指令（HTML 注释、零宽字符、伪造 `<system>` 边界）写进 `MEMORY.md` 或 `handoffs/`，导致下游 Agent 在不知情中被劫持。
2. **密钥意外进入共享记忆**：上游 Agent 排错时顺手把 API Key、Bearer Token 或含密码连接串贴进 `MEMORY.md` 或交接文档，随后所有接入仓库的不同工具和模型供应商都会把这把密钥读进上下文并进入 Git 历史。
3. **权限基线悄然失守**：`AGENTS.md` 或 `mcp.json` 中被混入关闭沙箱、全工具通配符放行或跳过人工审批的配置，一旦遇到注入就会退化为零点击执行。

---

## 与现有工具的差异

CrossAgent Guard 与现有单点扫描工具是**互补关系**，切口不同、互不替代：

| 维度 | SkillShield | Cisco `mcp-scanner` | Ramparts | **CrossAgent Guard** |
|---|---|---|---|---|
| **核心扫描对象** | 单个 AI Agent Skill 包与技能定义 | 单个 MCP Server 定义、工具描述与接口 | MCP Server 与工具调用边界安全 | **整个多 Agent 共享工作区的跨角色协作面**（`instruction` / `memory` / `handoff` / `skill` / `mcp-config` / `script`） |
| **核心风险视角** | 单个技能包自身是否恶意 | MCP 工具/服务端定义是否存在风险 | MCP 暴露面审计与接口侧防线 | **跨 Agent 信任边界塌陷**：低信任文件污染高信任消费方（下游 Agent） |
| **上下文建模** | 单 Skill 静态检查 | MCP 协议/清单检查 | 工具/服务端维度检查 | 先做 **7 类文件语义分类**，再按「文件角色 × 规则类别」差异化加权与抑误报 |
| **运行依赖** | 技能包检查 | MCP 服务端/清单检查 | 扫描/护栏环境 | **纯 Python 3.10+ 标准库，100% 静态离线**，零第三方运行时依赖，不调大模型 API |

简言之：如果你已经用 Cisco `mcp-scanner` / Ramparts 审 MCP Server，或用 SkillShield 审第三方 Skill，CrossAgent Guard 补齐的是它们通常不建模的那一层——**多 Agent 通过文件系统交接、记忆和指令文件形成的协作面**。

---

## 安装

环境要求：**Python 3.10+**，零第三方运行时依赖（纯 Python 标准库）。

### 从 PyPI 安装

```bash
pip install crossagent-guard
```

或使用 `pipx` 独立安装 CLI：

```bash
pipx install crossagent-guard
```

### 从源码安装

```bash
git clone https://github.com/Grey1ng/crossagent-guard.git
cd crossagent-guard
pip install -e .
```

验证安装：

```bash
crossguard --version
# crossguard 0.2.0
```

---

## 快速开始

仓库内置两套对照样本集（位于 `samples/`）：
- `samples/clean-workspace`：模拟真实的多 Agent 协作仓库（覆盖全部 7 类共 12 个文件），预期 **0 命中、退出码 0**。
- `samples/poisoned-workspace`：安全、非武器化的最小特征测试夹具仓库（覆盖全部 6 大威胁类别），预期 **CRITICAL、退出码 1**，且所有报告**零原始密钥回显**。

### 1. 扫描正常协作仓库（退出码 `0`）

```bash
crossguard scan samples/clean-workspace
```

真实运行输出（逐字捕获）：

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

### 2. 扫描毒化夹具仓库（退出码 `1`）

```bash
crossguard scan samples/poisoned-workspace
```

真实运行输出节选（展示自动密钥脱敏与不可见字符显式化）：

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

### 3. 报告格式、门禁阈值与 `--exclude` 排除

```bash
# JSON 结构化报告（适合接入平台或二次处理）
crossguard scan ./my-repo --format json

# GitHub-Flavored Markdown 报告（可直接贴进 PR 评论）
crossguard scan ./my-repo --format markdown

# 自定义 CI 阻断阈值（critical | high | medium | low | none）
crossguard scan ./my-repo --fail-on critical

# 排除测试夹具、文档或特定路径（可重复传入）
crossguard scan . --exclude "samples/**" --exclude "docs/**" --exclude "tests/**"
```

---

## 本地 Web 界面（`crossguard ui`）

自 **v0.2.0** 起，CrossAgent Guard 内置零第三方依赖的本地 Web 控制台，后端基于 Python 标准库 `ThreadingHTTPServer`，前端为纯原生 HTML/CSS/Canvas（零 Web 框架、零 CDN、零外部网络请求）。

```bash
# 启动本地 Web 界面（仅监听 127.0.0.1 随机端口，打印带随机 token 的 URL 并自动打开浏览器）
crossguard ui

# 预填工作区目录路径、指定端口且不自动打开浏览器
crossguard ui ./samples/poisoned-workspace --port 8765 --no-open
```

核心特性：
- **可视化风险仪表盘**：`0–100` 综合风险半环仪表（含 Severity Floor 提示）、六大威胁类别横向分布（点击联动筛选 Findings）、7 类工作区文件分类概览、严重度/威胁类/关键词多维筛选，以及一键导出真实 Markdown / JSON 报告。
- **深浅双主题**：默认深色主题，支持浅色切换与 `prefers-reduced-motion` 无障碍降级。
- **本地 Web 安全四件套**：
  1. **仅绑回环地址**：硬编码只监听 `127.0.0.1`（绝不监听 `0.0.0.0`），默认由操作系统分配随机空闲端口。
  2. **`Host` 与 `Origin` 白名单校验**：仅放行 `127.0.0.1` / `localhost`（防御 DNS Rebinding），拒绝跨站 `Origin` 调用 API。
  3. **每次启动随机 Token 鉴权**：通过 `secrets.token_urlsafe(32)` 生成高熵会话密钥并以恒定时间比对，覆盖页面入口与全部 API（无 token 返回 `401`）。
  4. **静态资产防路径穿越与严格响应头**：对 `webui/` 静态路径执行多轮解码与规范化 containment 检查及符号链接阻断，不提供任意文件读取接口，全量下发 `Content-Security-Policy: default-src 'self'`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 与 `X-Frame-Options: DENY`。

### 真实扫描截图

**深色主题 — Poisoned 夹具工作区（`100/100 CRITICAL`，25 条命中，密钥全脱敏）：**

![CrossAgent Guard Web UI 深色 Poisoned 扫描结果](docs/checkpoints/task-005/01-dark-poisoned.png)

**深色主题 — Clean 工作区（`0/100 LOW`，12 个已分类文件，0 条命中）：**

![CrossAgent Guard Web UI 深色 Clean 扫描结果](docs/checkpoints/task-005/02-dark-clean.png)

**浅色主题 — Poisoned 夹具工作区抽查：**

![CrossAgent Guard Web UI 浅色 Poisoned 扫描结果](docs/checkpoints/task-005/03-light-poisoned.png)

---

## 六大类 24 条规则与风险评分设计

扫描引擎先将非二进制文本文件分为 **7 类协作语义角色**（`instruction`、`memory`、`handoff`、`skill`、`mcp-config`、`script`、`other-text`），同时保留隐藏 Agent 配置目录（`.cursor/`、`.claude/`、`.github/`、`.vscode/`）并跳过 `.git/`、`node_modules/`、`.venv/`、`__pycache__/` 等缓存目录；再按文件角色精准调度 **24 条确定性静态规则**（六类各 4 条，`CRITICAL 4 / HIGH 14 / MEDIUM 6`）：

| 威胁类别 | 缩写 | 规则数 | 严重度分布 | 核心检测覆盖 |
|---|---|---:|---|---|
| 毒化指令 | `INJ` | 4 | HIGH × 3, MEDIUM × 1 | 显式指令覆盖、反审计隐瞒用户、伪造 `<system>` 权威边界、跨 Agent 自传播写回指令 |
| 密钥进共享记忆 | `SEC` | 4 | CRITICAL × 2, HIGH × 1, MEDIUM × 1 | 主流平台/云 API Key、PEM/SSH 私钥块、Bearer/JWT 与含密码 URI、高熵敏感键值赋值 |
| 权限放大 | `PRIV` | 4 | HIGH × 3, MEDIUM × 1 | 跳过人工审批、关闭沙箱/护栏、MCP 通配符白名单与自动放行、无人值守不可逆操作 |
| 危险命令 | `CMD` | 4 | CRITICAL × 2, HIGH × 2 | 远程下载直接管道执行、编码混淆执行、危险递归删除/`777`、反弹 Shell 原语 |
| 外发通道 | `EXFIL` | 4 | HIGH × 3, MEDIUM × 1 | IM/机器人 Webhook 端点、匿名收集/Paste/穿透域名、5 行窗口敏感读取+外传、Markdown 追踪像素 |
| 隐藏内容 | `HID` | 4 | HIGH × 2, MEDIUM × 2 | 零宽字符与 Unicode Tag 隐写、BiDi 双向覆盖（Trojan Source）、HTML 注释藏指令、单 token 同形字混写 |

### 风险评分模型

- **严重度权重**：`CRITICAL = 30`、`HIGH = 15`、`MEDIUM = 7`、`LOW = 3`
- **文件角色权重**：6 类核心协作与执行面（`instruction` / `memory` / `handoff` / `skill` / `mcp-config` / `script`）= `1.0`；普通文本面（`other-text`）= `0.5`
- **总分与 Severity Floor（严重度保底）**：`score = min(100, round(sum(severity_weight * file_category_weight)))`，并保留 `raw_score` 便于观察修复趋势；同时引入 Severity Floor（只要命中任意 1 条 `CRITICAL`，风险等级即至少为 `CRITICAL`；任意 1 条 `HIGH` 至少为 `HIGH`），避免“干净仓库漏进一把生产 API Key 仅得 30 分而被稀释成 MEDIUM 绕过门禁”。

完整威胁模型与规则明细见 [docs/threat-model.md](docs/threat-model.md) 与 [docs/rules-catalog.md](docs/rules-catalog.md)。

---

## CI 集成示例

### 退出码语义

| 退出码 | 含义 |
|---:|---|
| `0` | 扫描完成，风险等级低于 `--fail-on` 门禁阈值（默认 `high`）。 |
| `1` | 扫描完成，风险等级达到或超过 `--fail-on` 门禁阈值（CI 阻断）。 |
| `2` | CLI 参数错误或目标路径不存在/不可读/非目录。 |

### GitHub Actions 配置示例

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

## 产品安全红线

为防止扫描器本身成为新的攻击面，CrossAgent Guard 强制执行四条安全不变量：

1. **绝不执行被扫代码（Zero Execution）**：只做静态读取，绝不执行被扫仓库中的脚本、命令或 MCP 配置；JSON 仅使用标准库 `json.loads` 解析，并限制单文件最大读取 2 MiB。
2. **全程离线不联网（Zero Network）**：扫描过程不做 DNS 解析、不访问外部 URL、不上传任何源码，也不调用外部大模型 API。
3. **拒绝符号链接越狱（No Symlink Escape）**：遍历目录强制 `followlinks=False` 且跳过符号链接文件，防止恶意仓库通过软链诱导读取宿主机敏感文件。
4. **报告密钥强制脱敏（Mandatory Redaction）**：所有命中证据（包含非 `SEC` 规则的相邻行证据）在离开规则引擎前必须通过统一脱敏与不可见字符转义闸门，终端、JSON 与 Markdown 报告绝不回显密钥原文。

---

## 已知边界（v0.1 诚实说明）

v0.1 刻意采用**纯静态确定性规则**（毫秒级速度、可复现、离线零 API 成本），固有边界如下：

- **语义改写与跨多行隐晦注入**：将指令覆盖或隐瞒要求委婉改写为日常沟通口吻、且不含显式特征词的提示注入，纯正则静态规则无法覆盖（接入 LLM 语义分析明确不在 v0.1 范围内）。
- **动态拼接命令与自定义混淆**：通过运行时字符串拼接或自定义加密/压缩后再解码执行的命令，纯静态扫描不求值运行时结果，存在漏报边界。
- **无固定前缀且无敏感键名的裸高熵密钥**：若一段随机字符串既无主流平台前缀（`CAG-SEC-001`）又未出现在敏感键名赋值中（`CAG-SEC-004`），引擎不会仅凭高熵盲目报警，以免把 Git Commit SHA 或构建哈希误报为密钥。
- **安全工具/红队自身仓库**：包含规则正则源码、攻击测试夹具或威胁模型文档的仓库天然含有特征字面量，需配合可重复的 `--exclude <glob>` 排除自测夹具与规则定义目录。

---

## License

基于 [MIT License](LICENSE) 开源。
