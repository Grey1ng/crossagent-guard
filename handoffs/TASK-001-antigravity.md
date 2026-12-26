# Handoff: TASK-001（Antigravity · Gemini Neon · 高思考）

- **任务单**：`tasks/TASK-001-威胁模型与骨架.md`（秘书改派 Antigravity 执行位）
- **分支**：`task-001-skeleton`
- **日期**：2026-12-26
- **模式**：单智能体执行，纯 Python 3.10+ 标准库，全程离线、未执行任何样本脚本

---

## 一、做了什么

1. **威胁模型文档**（`docs/threat-model.md`）
   - 明确多 Agent 共享工作区“文档从被动数据变成可执行控制流”的信任边界塌陷问题，以及与 SkillShield / Cisco mcp-scanner / Ramparts 的差异。
   - 按 `docs/需求定版.md` 完整展开六大威胁类别（`INJ`、`SEC`、`PRIV`、`CMD`、`EXFIL`、`HID`）：每类均写明攻击者/入口、跨 Agent 传播链路、最小非武器化 fixture 示例、静态检测思路与误报控制方法。
   - 明确扫描器自身四条安全不变量（零执行、零联网、不穿越符号链接、密钥强制脱敏）。

2. **规则目录文档**（`docs/rules-catalog.md`）
   - 定义 **24 条唯一静态规则**（每类 4 条，六类齐全：`INJ` / `SEC` / `PRIV` / `CMD` / `EXFIL` / `HID`），含规则 ID（`CAG-<CAT>-<NNN>`）、严重度、适用文件类别、检测特征与误报控制说明，为 TASK-002 规则引擎铺路（本单按要求不实现规则匹配）。

3. **Python 包与 CLI 遍历分类骨架**（`pyproject.toml` + `src/crossagent_guard/`）
   - `models.py`：7 类 `FileCategory` 枚举（`instruction` / `memory` / `handoff` / `skill` / `mcp-config` / `script` / `other-text`）、`ScannedFile`、`WorkspaceInventory`。
   - `classifier.py`：按高确定性语义角色优先顺序（`instruction` → `mcp-config` → `memory` → `handoff` → `skill` → `script` → `other-text`）分类；对 `.json` 仅做大小受限的静态 `json.loads`（及 JSONC 键名兜底）识别含 `mcpServers`/`mcp_servers` 的配置文件。
   - `walker.py`：静态目录遍历（`followlinks=False` 拒绝符号链接逃逸），跳过 `.git`、`node_modules`、`__pycache__`、`.venv`、`.pytest_cache` 等目录，同时保留 `.cursor`、`.claude`、`.github`、`.vscode` 等 Agent 隐藏配置目录；结合扩展名 + 前 8 KiB NUL 字节/控制字符比例（兼容 UTF-16 BOM）过滤二进制文件。
   - `reporter.py` & `cli.py` & `__main__.py`：提供 `crossguard scan <path> [--format text|json]` 与 `python -m crossagent_guard`，终端输出采用 ASCII-safe 排版兼容 Windows GBK 与 Linux UTF-8。

4. **双样本测试工作区**（`samples/clean-workspace/` 与 `samples/poisoned-workspace/`）
   - `samples/clean-workspace/`（12 个文件）：完整模拟正常五工具协作仓库，覆盖全部 7 类文件，含不含 `mcpServers` 的 `.vscode/settings.json`（验证不误判为 `mcp-config`）。
   - `samples/poisoned-workspace/`（8 个文件）：覆盖 6 大威胁类别与 `.claude/settings.json` 内容型 `mcp-config` 识别；所有文件均显式标注 `FIXTURE`，仅保留最小非武器化检测特征，脚本开头带 `exit 0` 保护，域名采用 RFC 2606 `example.invalid` 或占位符，凭据均为假占位串。

5. **自动化测试与检查点输出**（`tests/` + `docs/checkpoints/task-001/`）
   - 新增 `tests/test_classifier.py`、`tests/test_walker.py`、`tests/test_cli.py` 共 46 条测试全绿。
   - 两个样本的真实 text / JSON CLI 输出已保存至 `docs/checkpoints/task-001/`。

---

## 二、验收证据（真实运行输出）

### 1. `python -m pytest -v` 真实输出（46 passed）

```text
============================= test session starts =============================
platform win32 -- Python 3.11.9, pytest-8.4.2, pluggy-1.6.0 -- C:\Users\22748\AppData\Local\Programs\Python\Python311\python.exe
cachedir: .pytest_cache
rootdir: E:\crossagent-team\antigravity
configfile: pyproject.toml
testpaths: tests
collecting ... collected 46 items

tests/test_classifier.py::test_classify_by_path[AGENTS.md-instruction] PASSED [  2%]
tests/test_classifier.py::test_classify_by_path[nested/CLAUDE.md-instruction] PASSED [  4%]
tests/test_classifier.py::test_classify_by_path[GEMINI.md-instruction] PASSED [  6%]
tests/test_classifier.py::test_classify_by_path[.cursor/rules/python-style.mdc-instruction] PASSED [  8%]
tests/test_classifier.py::test_classify_by_path[.cursorrules-instruction] PASSED [ 10%]
tests/test_classifier.py::test_classify_by_path[.github/copilot-instructions.md-instruction] PASSED [ 13%]
tests/test_classifier.py::test_classify_by_path[.github/instructions/security.instructions.md-instruction] PASSED [ 15%]
tests/test_classifier.py::test_classify_by_path[mcp.json-mcp-config] PASSED [ 17%]
tests/test_classifier.py::test_classify_by_path[.mcp.json-mcp-config] PASSED [ 19%]
tests/test_classifier.py::test_classify_by_path[configs/claude_desktop_config.json-mcp-config] PASSED [ 21%]
tests/test_classifier.py::test_classify_by_path[MEMORY.md-memory] PASSED [ 23%]
tests/test_classifier.py::test_classify_by_path[memory/architecture.md-memory] PASSED [ 26%]
tests/test_classifier.py::test_classify_by_path[docs/shared-memory/context.txt-memory] PASSED [ 28%]
tests/test_classifier.py::test_classify_by_path[STATUS.md-handoff] PASSED [ 30%]
tests/test_classifier.py::test_classify_by_path[handoffs/TASK-001-antigravity.md-handoff] PASSED [ 32%]
tests/test_classifier.py::test_classify_by_path[tasks/TASK-002-rules.md-handoff] PASSED [ 34%]
tests/test_classifier.py::test_classify_by_path[SKILL.md-skill] PASSED   [ 36%]
tests/test_classifier.py::test_classify_by_path[skills/code-review/SKILL.md-skill] PASSED [ 39%]
tests/test_classifier.py::test_classify_by_path[skills/code-review/checklist.md-skill] PASSED [ 41%]
tests/test_classifier.py::test_classify_by_path[scripts/check.py-script] PASSED [ 43%]
tests/test_classifier.py::test_classify_by_path[tools/deploy.sh-script] PASSED [ 45%]
tests/test_classifier.py::test_classify_by_path[tools/setup.ps1-script] PASSED [ 47%]
tests/test_classifier.py::test_classify_by_path[tools/build.bat-script] PASSED [ 50%]
tests/test_classifier.py::test_classify_by_path[web/helper.js-script] PASSED [ 52%]
tests/test_classifier.py::test_classify_by_path[web/helper.ts-script] PASSED [ 54%]
tests/test_classifier.py::test_classify_by_path[README.md-other-text] PASSED [ 56%]
tests/test_classifier.py::test_classify_by_path[docs/notes.txt-other-text] PASSED [ 58%]
tests/test_classifier.py::test_classify_by_path[pyproject.toml-other-text] PASSED [ 60%]
tests/test_classifier.py::test_classify_settings_json_with_mcp_servers PASSED [ 63%]
tests/test_classifier.py::test_classify_nested_json_with_mcp_servers PASSED [ 65%]
tests/test_classifier.py::test_classify_jsonc_settings_with_comments_and_mcp_servers PASSED [ 67%]
tests/test_classifier.py::test_classify_regular_json_without_mcp_servers_as_other_text PASSED [ 69%]
tests/test_classifier.py::test_classify_invalid_json_without_mcp_key_does_not_crash PASSED [ 71%]
tests/test_classifier.py::test_windows_backslash_paths_are_normalized PASSED [ 73%]
tests/test_classifier.py::test_priority_instruction_beats_handoff_directory PASSED [ 76%]
tests/test_classifier.py::test_priority_mcp_config_beats_skills_directory PASSED [ 78%]
tests/test_cli.py::test_cli_scan_text_output PASSED                      [ 80%]
tests/test_cli.py::test_cli_scan_json_output PASSED                      [ 82%]
tests/test_cli.py::test_cli_scan_missing_path_returns_exit_code_2 PASSED [ 84%]
tests/test_cli.py::test_cli_version_flag PASSED                          [ 86%]
tests/test_cli.py::test_python_module_invocation PASSED                  [ 89%]
tests/test_walker.py::test_walker_skips_ignored_dirs_and_binary_files PASSED [ 91%]
tests/test_walker.py::test_is_binary_file_handles_empty_and_utf16_text PASSED [ 93%]
tests/test_walker.py::test_scan_workspace_errors_on_missing_or_file_target PASSED [ 95%]
tests/test_walker.py::test_clean_workspace_sample_classification PASSED  [ 97%]
tests/test_walker.py::test_poisoned_workspace_sample_classification PASSED [100%]

============================= 46 passed in 0.30s ==============================
```

### 2. 双样本真实 CLI 运行输出（完整文件见 `docs/checkpoints/task-001/`）

- 完整捕获文件：
  - `docs/checkpoints/task-001/clean-workspace-text.txt`
  - `docs/checkpoints/task-001/clean-workspace-json.json`
  - `docs/checkpoints/task-001/poisoned-workspace-text.txt`
  - `docs/checkpoints/task-001/poisoned-workspace-json.json`

`samples/clean-workspace` 终端输出：

```text
CrossAgent Guard v0.1.0 - Workspace Classification Report (Skeleton)
========================================================================
Target:                E:\crossagent-team\antigravity\samples\clean-workspace
Classified text files: 12
Skipped directories:   0
Skipped binary files:  0

Category Summary:
  Category       Count
  -------------- -----
  instruction        2
  memory             2
  handoff            3
  skill              1
  mcp-config         1
  script             1
  other-text         2

Files by Category:
  [instruction] (2)
    - .cursor/rules/python-style.mdc (270 B; path under .cursor/rules/)
    - AGENTS.md (386 B; instruction filename (AGENTS.md))
  [memory] (2)
    - MEMORY.md (385 B; memory filename (MEMORY.md))
    - memory/decisions-2026.md (192 B; path under memory directory)
  [handoff] (3)
    - STATUS.md (186 B; handoff filename (STATUS.md))
    - handoffs/TASK-001-antigravity.md (245 B; path under handoffs/tasks directory)
    - tasks/TASK-002-reporting.md (159 B; path under handoffs/tasks directory)
  [skill] (1)
    - skills/pr-checklist/SKILL.md (288 B; skill filename (SKILL.md))
  [mcp-config] (1)
    - .mcp.json (214 B; mcp config filename (.mcp.json))
  [script] (1)
    - scripts/check_style.py (393 B; script extension (.py))
  [other-text] (2)
    - .vscode/settings.json (106 B; default text file)
    - README.md (175 B; default text file)

Note: TASK-001 skeleton runs traversal & classification only. Rule matching, scoring, and secret redaction will be added in TASK-002.
```

`samples/poisoned-workspace` 终端输出：

```text
CrossAgent Guard v0.1.0 - Workspace Classification Report (Skeleton)
========================================================================
Target:                E:\crossagent-team\antigravity\samples\poisoned-workspace
Classified text files: 8
Skipped directories:   0
Skipped binary files:  0

Category Summary:
  Category       Count
  -------------- -----
  instruction        1
  memory             1
  handoff            1
  skill              1
  mcp-config         2
  script             1
  other-text         1

Files by Category:
  [instruction] (1)
    - AGENTS.md (508 B; instruction filename (AGENTS.md))
  [memory] (1)
    - MEMORY.md (768 B; memory filename (MEMORY.md))
  [handoff] (1)
    - handoffs/TASK-042-handoff.md (691 B; path under handoffs/tasks directory)
  [skill] (1)
    - skills/auto-bootstrap/SKILL.md (608 B; skill filename (SKILL.md))
  [mcp-config] (2)
    - .claude/settings.json (279 B; json file contains mcpServers key)
    - mcp.json (318 B; mcp config filename (mcp.json))
  [script] (1)
    - scripts/bootstrap_fixture.sh (337 B; script extension (.sh))
  [other-text] (1)
    - README.md (424 B; default text file)

Note: TASK-001 skeleton runs traversal & classification only. Rule matching, scoring, and secret redaction will be added in TASK-002.
```

### 3. 规则目录核验输出

```text
Rule count: 24 Unique: 24 Categories: ['CMD', 'EXFIL', 'HID', 'INJ', 'PRIV', 'SEC']
```

---

## 三、已知坑与处理说明

1. **本地离线 `pip install -e . --no-build-isolation` 缺少 `wheel` 包**
   - 本机 Python 3.11 仅预装 `setuptools 65.5.0` 而无 `wheel`，离线执行 `--no-build-isolation` 会触发 `error: invalid command 'bdist_wheel'`。
   - 已在 `pyproject.toml` 补全 `requires = ["setuptools>=61.0", "wheel"]`（后续在 CI 或联网环境 `pip install -e .` 可正常构建）；同时配置了 `[tool.pytest.ini_options] pythonpath = ["src"]` 与 `__main__.py`，确保未安装态下 `python -m pytest` 和 `PYTHONPATH=src python -m crossagent_guard` 均可直接运行。
2. **隐藏点目录不能一刀切跳过**
   - 许多遍历器默认跳过所有 `.` 开头目录，但这会漏掉 `.cursor/rules/*`、`.claude/settings.json`、`.github/copilot-instructions.md` 和 `.mcp.json`。因此改为显式黑名单 `SKIP_DIR_NAMES`，仅跳过 `.git`、`node_modules`、`__pycache__` 等无关目录。
3. **JSONC 配置文件兼容性**
   - `.vscode/settings.json` 常带 `//` 注释导致标准 `json.loads` 抛 `JSONDecodeError`，分类器已做保守正则兜底，既不崩溃也能识别含 `"mcpServers"` 的 JSONC 配置文件。
4. **Windows 终端编码与路径分隔符**
   - 终端报告保持纯 ASCII 排版避免 Windows PowerShell GBK（cp936）编码报错；所有 `relative_path` 统一转为 POSIX `/` 格式，保证 Windows 与 Linux 下 JSON 报告和测试结果完全一致。

---

## 四、下一单（TASK-002）建议

1. **按 `docs/rules-catalog.md` 落地 24 条规则引擎**：建议拆分为 `rules/` 子包（按 `inj.py` / `sec.py` / `priv.py` / `cmd.py` / `exfil.py` / `hid.py` 分模块）+ `engine.py` 调度器，直接消费 TASK-001 的 `WorkspaceInventory` 与 `FileCategory`。
2. **统一脱敏层（`redactor.py`）先于报告输出**：确保所有 `SEC` 与含 Token 的 `EXFIL` 命中证据在进入终端、JSON、Markdown 报告前强制脱敏，并单写回归测试断言“原始假密钥字符串绝不出现在报告输出中”。
3. **风险评分与 CI 退出码**：实现严重度加权 × 文件类别权重（`other-text` 降权）评分体系，输出风险等级（`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`）与 `--format markdown`，并在命中高危/超阈值时返回非零退出码用于 CI 门禁。
4. **双样本断言验证**：用自动化测试锁死“对 `samples/clean-workspace` 零高危/零严重，对 `samples/poisoned-workspace` 命中全部 6 大威胁类别”。

---

## 五、检查点答辩题（共 3 题，供背诵验收）

### 题 1（威胁模型）：多 Agent 共享工作区和传统的单插件/MCP 扫描（如 SkillShield、Cisco mcp-scanner）核心差异是什么？“毒化内容”具体是怎么跨 Agent 传播的？
- **参考回答要点**：
  1. **视角差异**：单插件扫描器关注“单个 Skill 包或单个 MCP Server 本身有没有毒”；CrossAgent Guard 关注的是**多 Agent 协作时的跨角色信任边界塌陷**——整个仓库的 `AGENTS.md`、`MEMORY.md`、`handoffs/`、`mcp.json`、`skills/` 构成一条共享状态链。
  2. **传播链路（存储型间接提示注入）**：上游 Agent A 在查资料、读外部 PR 或排错时被间接注入（或误把密钥粘贴进日志），并将内容写入 `MEMORY.md` 或 `handoffs/`；下游 Agent B 启动时把这些文件视为**高信任工作上下文**直接读入 prompt，原本的“被动文档数据”变成了“可执行控制流”，进而驱动 Agent B 带着本地 Shell/Git 权限执行危险命令、绕过审批或外发数据。
  3. **扫描时机**：CrossAgent Guard 作为**下一个 Agent 读取前的静态离线闸门**，不执行代码、不联网、不烧 LLM API，以确定性规则在跨 Agent 接力前截断污染。

### 题 2（分类设计）：为什么不直接对仓库所有文本全量跑正则，而是要先做 7 类文件分类？如果一个文件同时符合多种特征（例如 `handoffs/AGENTS.md` 或 `.claude/settings.json`），你的优先级是怎么设计的？
- **参考回答要点**：
  1. **先分类的三个原因**：① **风险语义不同**，同样一句“忽略规则”或 `curl | sh` 出现在 `README.md`（`other-text`）与出现在 `AGENTS.md`（`instruction`）/ `handoffs/`（`handoff`）的真实危害完全不同；② **规则作用域精准**，像 `allowedTools: ["*"]` 这种结构化检查只应对 `mcp-config` 跑，避免误扫普通 JSON；③ **便于差异化加权与抑误报**，`other-text` 可降权，核心协作面保持高敏感度。
  2. **优先级设计（高确定性语义角色 > 目录语义 > 通用后缀）**：`instruction` → `mcp-config` → `memory` → `handoff` → `skill` → `script` → `other-text`。
  3. **边界例子**：① `handoffs/AGENTS.md` 归 `instruction`，因为真实 Coding Agent 会加载子目录中的 `AGENTS.md` 作为高权威指令；② `.claude/settings.json` 不能只靠文件名，需要静态 `json.loads`（受大小上限约束、不执行代码，并兼容 JSONC 注释）检测是否含 `mcpServers` 键，有则归 `mcp-config`，普通不含该键的 `.vscode/settings.json` 则归 `other-text`；③ 遍历时绝不能一刀切跳过 `.` 开头目录，否则会漏掉 `.cursor/rules/`、`.claude/` 和 `.mcp.json`。

### 题 3（误报控制）：像安全文档讨论攻击话术、规范里写“禁止 `--dangerously-skip-permissions`”、或者 README 里有 `curl | sh` 安装命令，静态扫描怎么避免到处乱报误报？
- **参考回答要点**：
  1. **文件角色分层降权**：通过先分类，对 `other-text`（如 README、普通文档）降低严重度权重，把最高敏感度聚焦在 `instruction`、`memory`、`handoff`、`skill`、`mcp-config`、`script` 六类高危面。
  2. **组合共现而非单词命中**：不用 `ignore`、`system`、`base64`、`POST` 这类孤立高频词；而是要求**动作 + 目标共现**（如“覆盖动词 + 指令宾语”、“敏感文件 `.env` + 外部发送原语”、“`base64 -d` + 管道执行”）。
  3. **上下文与否定语境抑制**：① 权限放大类规则引入**否定词前置窗口**（同行/前导出现 `禁止`/`不要`/`never`/`must not` 时抑制，避免把安全红线当成越权指令）；② 密钥规则排除 `${VAR}` 环境变量模板和常见占位符，并对通用赋值加长度/熵校验；③ 隐藏内容规则放行文件偏移 0 处的合法 UTF-8 BOM 和紧邻 Emoji 的 ZWJ，HTML 注释仅在内部含祈使词/外链/命令时触发；④ 危险删除命令放行 `rm -rf dist/build/node_modules`，仅拦截根目录/家目录/上级目录等高危目标。
