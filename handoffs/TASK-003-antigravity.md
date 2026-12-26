# Handoff: TASK-003（Antigravity · Gemini Neon · 高思考）

- **任务单**：`tasks/TASK-003-发布就绪.md`
- **分支**：`task-003-release-readiness`
- **PR**：`https://github.com/Grey1ng/crossagent-guard/pull/3`
- **日期**：2026-12-26
- **模式**：单智能体执行，仓库保持私有、未发布 PyPI、未修改任何规则语义与禁止修改文件

---

## 一、做了什么

严格在 `tasks/TASK-003-发布就绪.md` 白名单内完成以下交付：

1. **可重复 `--exclude <glob>` 路径排除与单元测试**
   - `src/crossagent_guard/walker.py`：实现跨 Python 3.10/3.11/3.12、跨 Windows/POSIX 的 glob 编译与匹配器（支持 `**`、`*`、`?`、`[...]`、目录尾斜杠 `dir/`、Windows 反斜杠与 `./` 规范化），在 `os.walk` 遍历期直接剪枝匹配目录并在读取/二进制嗅探前跳过匹配文件。
   - `src/crossagent_guard/models.py`、`engine.py`、`cli.py`、`reporter.py`：透传可重复参数 `--exclude GLOB`，在 `WorkspaceInventory` / `ScanReport` 的文本、JSON、Markdown 三格式报告中记录排除数量与匹配模式。
   - `tests/test_walker.py`、`tests/test_cli.py`：新增 4 条单元与 CLI 回归测试（目录/文件/嵌套 `**`/基名扩展名/Windows 反斜杠归一化/非相邻目录防误伤/CLI 退出码由 `1` 变 `0` 及三格式展示），全套测试扩充至 **89 条**。

2. **对外双语 README 与 MIT LICENSE**
   - `README.md`（英文为主）：包含一句话定位、存储型间接提示注入跨 Agent 传播链 Mermaid 图、与 SkillShield / Cisco `mcp-scanner` / Ramparts 的客观互补对比表、源码与 `pipx` 安装方式（诚实注明 v0.1 尚未发 PyPI）、双样本逐字真实输出节选、6 类 24 条规则与 7 类文件加权评分总览、CI 集成示例（`--fail-on` / `--exclude` / 退出码）、四大安全不变量、已知能力边界（语义改写 / 动态拼接命令 / 裸高熵密钥 / 安全工具自扫）与 MIT License 链接。
   - `README.zh-CN.md`（中文对应版）：面向国内面试官讲清「五工具多 Agent 协作」真实工程痛点，结构与英文版完全对齐，示例输出同为真实运行捕获。
   - `LICENSE`：新增标准 MIT 许可证（Copyright (c) 2026 Grey1ng）。

3. **GitHub Actions CI 工作流（`.github/workflows/ci.yml`）**
   - 监听 `push` 与 `pull_request`，在 `ubuntu-latest` 上运行 **Python 3.10 / 3.11 / 3.12** 矩阵（`fail-fast: false`）：
     1. `pip install -e . pytest`
     2. `pytest -v`（89 passed）
     3. `crossguard --version`
     4. `crossguard scan samples/clean-workspace`（退出码 `0`）
     5. `crossguard scan samples/poisoned-workspace`（显式断言退出码 `1`）
     6. 本仓库控制面与核心引擎 `--exclude` 自扫（退出码 `0`）

4. **规则目录微修与打包元数据补全**
   - `docs/rules-catalog.md`：仅修正 TASK-002 交接指出的 `CAG-EXFIL-002`「主要适用文件类别」一行，补齐 `mcp-config` 与 `other-text`（与引擎实际实现一致，未改动任何规则语义）。
   - `pyproject.toml`：补全 `readme`、`license = { file = "LICENSE" }`、`authors`、`keywords`、`classifiers`、`[project.urls]`。

5. **检查点真实输出归档（`docs/checkpoints/task-003/`）**
   - 存档 6 份真实本地运行输出与索引 `README.md`：`pytest-output.txt`、`version.txt`、`clean-workspace.txt`、`poisoned-workspace.txt`、`self-scan-control-plane.txt`、`self-scan-exclude-samples-docs.txt`。

---

## 二、CI 实际运行结果（GitHub Actions 实测全绿）

在 PR #3（commit `e046afa`）上，GitHub Actions 实际跑完 `push` 与 `pull_request` 两次完整三版本矩阵，**6/6 个 Job 全部 `pass`**：

- **`pull_request` 触发**（Run `#51930272789`，总耗时 30s，`success`）
  - 链接：`https://github.com/Grey1ng/crossagent-guard/actions/runs/51930272789`
  - `test-and-verify (3.10)`：**pass**（22s）
  - `test-and-verify (3.11)`：**pass**（16s）
  - `test-and-verify (3.12)`：**pass**（13s）
- **`push` 触发**（Run `#51930259374`，总耗时 32s，`success`）
  - 链接：`https://github.com/Grey1ng/crossagent-guard/actions/runs/51930259374`
  - `test-and-verify (3.10)`：**pass**（23s）
  - `test-and-verify (3.11)`：**pass**（14s）
  - `test-and-verify (3.12)`：**pass**（11s）

> 注：本交接文档 commit 推送后将再次触发 CI，待其跑完绿灯后再更新 PR 描述并回报最终结果。

---

## 三、本地等价命令真实输出

所有完整输出文件均保存在 `docs/checkpoints/task-003/`：

### 1. 本地全量批量校验摘要（Python 3.11.9，`pip install -e .` 后）

```text
pytest-output.txt                    exit=0 chars= 8558 OK
version.txt                          exit=0 chars=   17 OK
clean-workspace.txt                  exit=0 chars= 2494 OK
poisoned-workspace.txt               exit=1 chars=12264 OK
self-scan-control-plane.txt          exit=0 chars= 5745 OK
self-scan-exclude-samples-docs.txt   exit=1 chars=32339 OK
```

### 2. `pytest -v` 尾部实测输出（89 passed）

```text
tests/test_cli.py::test_cli_exclude_repeatable_skips_matching_paths PASSED [ 49%]
tests/test_cli.py::test_cli_exclude_shown_in_text_and_markdown_reports PASSED [ 50%]
tests/test_walker.py::test_walker_exclude_globs_directories_and_files PASSED [ 98%]
tests/test_walker.py::test_walker_exclude_normalizes_windows_backslashes_and_dot_prefix PASSED [100%]

============================= 89 passed in 0.63s ==============================
```

### 3. `crossguard --version` 与双样本实测

- `crossguard --version` -> `crossguard 0.1.0`（exit `0`）
- `crossguard scan samples/clean-workspace` -> `Risk Score: 0/100 (raw: 0.0)`, `Risk Level: LOW`, `Classified text files: 12`, `Total findings: 0`（exit `0`，与 `README.md` / `README.zh-CN.md` 逐字一致）
- `crossguard scan samples/poisoned-workspace` -> `Risk Score: 100/100 (raw: 388.0)`, `Risk Level: CRITICAL`, `Classified text files: 8`, `Total findings: 25`（`CRITICAL 3 / HIGH 18 / MEDIUM 4`，六类全中，零密钥明文回显，exit `1`，与 README 逐字一致）

### 4. 本仓库 `--exclude` 自扫真实输出（零高危）

执行命令：

```bash
crossguard scan . \
  --exclude "samples/**" \
  --exclude "docs/**" \
  --exclude "tests/**" \
  --exclude "src/crossagent_guard/rules/**" \
  --exclude "handoffs/**"
```

核心真实输出（完整版见 `docs/checkpoints/task-003/self-scan-control-plane.txt`，exit `0`）：

```text
CrossAgent Guard v0.1.0 - Workspace Security Scan Report
========================================================================
Target:                E:\crossagent-team\antigravity
Risk Score:            14/100 (raw: 14.0)
Risk Level:            MEDIUM
Classified text files: 23
Rules executed:        24
Total findings:        4
Skipped directories:   4
Skipped binary files:  0
Excluded paths:        5 (patterns: samples/**, docs/**, tests/**, src/crossagent_guard/rules/**, handoffs/**)

Severity Summary:
  Severity   Count
  ---------- -----
  CRITICAL       0
  HIGH           0
  MEDIUM         4
  LOW            0
```

其中被扫的 23 个文件（`AGENTS.md`、`STATUS.md`、`TEAM.md`、`ROUTING.md`、`tasks/*`、`.github/workflows/ci.yml`、`pyproject.toml`、`LICENSE` 及 10 个核心引擎 Python 模块）均 **0 CRITICAL、0 HIGH**；仅 `README.md` 与 `README.zh-CN.md`（`other-text`）因正文提及 `<system>` 标签产生 4 条降权后的 `MEDIUM<-HIGH`（每条 `+3.5` 分），综合风险等级 `MEDIUM`，门禁返回退出码 `0`。

---

## 四、已知坑

1. **安全扫描器自身仓库自扫不止 `samples/` 和 `docs/` 含规则字面量**：
   - 仅排除 `--exclude "samples/**" --exclude "docs/**"` 时（完整输出已诚实保存在 `docs/checkpoints/task-003/self-scan-exclude-samples-docs.txt`），扫描仍会命中 3 类“扫描器自指文件”：`tests/**`（24 条规则和脱敏器的合成单测夹具）、`src/crossagent_guard/rules/**`（正则定义与修复建议源码本身）、`handoffs/**`（TASK-001/002 交接文档里的原理解释直接引用了特征示例）。
   - 因为本单严禁修改规则语义与历史 handoffs，实测需同时排除上述 5 个目录，即可对仓库全部真实协作控制面与核心引擎代码实现 **零高危（0 CRITICAL / 0 HIGH，exit 0）** 自检，并已写入 `.github/workflows/ci.yml` 持续校验。
2. **Python 3.10–3.12 与 setuptools 兼容性细节**：
   - `PurePosixPath.full_match()` 是 Python 3.13 才新增的 API，若用于 `--exclude` 会在 CI 的 3.10/3.11/3.12 矩阵直接崩溃；因此 `walker.py` 采用零依赖的 `_glob_to_regex()` 直接编译 glob，三版本行为完全一致。
   - `pyproject.toml` 中 PEP 639 的字符串写法 `license = "MIT"` 需要 `setuptools >= 77`，在较旧环境可能失败；使用 `license = { file = "LICENSE" }` 可平滑兼容 `setuptools >= 61`。
3. **本地 `--no-build-isolation` 依赖 `wheel`**：
   - 若本地全局 Python 未装 `wheel`，`pip install -e . --no-build-isolation` 会报 `invalid command 'bdist_wheel'`；标准 `pip install -e .`（启用默认构建隔离）在本地和 GitHub Actions 均一次通过。
4. **`push` 与 `pull_request` 双触发**：
   - `.github/workflows/ci.yml` 同时监听 `push` 与 `pull_request`，同仓库分支提 PR 时会各触发一次（每次约 30s，全部绿灯）。若后续想省一次运行，可把 `push` 收窄为 `branches: [main]`。

---

## 五、下一单建议

1. **用户拍板检查点（不可逆事项）**：
   - 秘书核验 PR #3 的 GitHub Actions 全绿、README 质量与自扫结果后，由用户拍板：
     1. 是否将 GitHub 仓库从 Private 转为 Public；
     2. 是否发布 `crossagent-guard==0.1.0` 到 PyPI（以及发布后是否顺手把 `README.md` / `README.zh-CN.md` 的安装首行切换为 `pip install crossagent-guard`）。
2. **v0.2 可选迭代方向（待课设期末余量）**：
   - 支持仓库级 `.crossguardignore` 文件，减少 CI 中重复传参 `--exclude`；
   - 增加 `--format sarif` 输出，直接接入 GitHub Code Scanning（PR Files Changed 行内标红告警）；
   - 提供可复用的 GitHub Action（`uses: Grey1ng/crossagent-guard@v0.1`），把接入成本压到 3 行 YAML。

---

## 六、原理讲解要点（供更新《CrossAgent Guard 学习工作台》）

### 1. CI 门禁怎么设计：三层退出码 + 正反双向断言 + 安装态端到端验证

一个安全 CLI 工具的 CI 不是只跑 `pytest` 就够了，好的 CI 门禁要同时守住**打包正确性、行为正确性、误报底线与漏报底线**四件事：

1. **为什么退出码必须分 `0 / 1 / 2` 三层而不是 `0 / 非 0`**：
   - `0` = 扫描成功且安全通过；`1` = 扫描成功但命中风险门禁（`--fail-on`）；`2` = 工具运行出错（参数错、目录不存在、无权限）。
   - 如果把“发现高危漏洞”和“路径拼错”混成一个退出码 `1`，CI 报错时工程师无法区分是代码被投毒了还是脚本写坏了；三层语义也是 `grep`、`flake8`、`bandit`、`semgrep` 等成熟静态分析工具的行业惯例。
2. **为什么 CI 必须同时测 `clean`（退出码 `0`）和 `poisoned`（反向断言退出码 `1`）**：
   - 只测 `clean-workspace` 退出码 `0` 只能防“误报把 CI 打红”，但如果某次重构不小心把规则引擎改空了，`clean` 依然是绿的！
   - 因此必须在 CI 中用 `set +e` 捕获 `crossguard scan samples/poisoned-workspace` 的退出码，**强制断言它精确等于 `1`**（既不是 `0` 漏报，也不是 `2` 崩溃），形成正反双保险。
3. **为什么必须 `pip install -e .` 后直接调 `crossguard` 而不是只跑 `pytest`**：
   - `pytest` 通过 `pyproject.toml` 的 `pythonpath = ["src"]` 直接导入源码，测不到 `pyproject.toml` 的 `[project.scripts]` 入口声明、打包元数据（如 `LICENSE` 路径）以及跨版本 setuptools 兼容性。
   - 在 **Python 3.10 / 3.11 / 3.12** 矩阵里跑真实的 `pip install -e .` + `crossguard --version` + 双样本扫描 + 自扫，才能保证用户拿到仓库后开箱即用。

### 2. `--exclude` 为什么需要，以及工程上怎么实现才靠谱

1. **为什么任何静态扫描器上线前都必须有 `--exclude`**：
   - 真实项目里几乎必然存在“合法但天然触发安全规则”的目录：测试夹具（`samples/`、`tests/fixtures/`）、安全文档/威胁模型（`docs/`）、构建生成物或第三方 vendored 代码。
   - 更具代表性的例子就是 CrossAgent Guard **自己扫自己**：规则定义文件（`rules/*.py`）里写了检测正则，单测里写了攻击夹具，交接文档里讨论了特征。如果没有 `--exclude`，团队要么被迫关闭 CI，要么被迫为了躲自伤去削弱检测规则（大忌！）。`--exclude` 把“范围治理”与“规则语义”解耦，是降低接入阻力的关键设计。
2. **为什么要在 `os.walk` 遍历阶段做目录剪枝，而不是扫完后再过滤 `Finding`**：
   - 在 `walker.py` 的 `os.walk(..., topdown=True)` 中原地修改 `dirnames[:]` 剪枝被排除目录，有两个硬收益：① **性能**：大型目录（如数千个夹具或文档资产）直接不进子目录、不做 `stat()` 和 8 KiB 二进制嗅探；② **安全与指标准确**：被排除目录既不会触发文件读取，也不会虚增 `Classified text files` 计数，报告中明确展示 `Excluded paths: N (patterns: ...)`，让审计者一眼看清哪些路径被跳过了（避免“静默排除”埋下盲区）。
3. **跨平台 glob 匹配的隐蔽坑与解法**：
   - Windows 终端常传 `.\docs\**`，而内部索引统一用 POSIX 斜杠；Python 3.10–3.12 还没有 3.13 的 `PurePosixPath.full_match()`，且 `fnmatch` 不区分 `/` 与 `**`。
   - `walker.py` 先统一规范化路径分隔符，再把 glob 直接编译成确定性正则（`**/` -> `(?:[^/]+/)*`、`*` -> `[^/]*`），并区分“目录前缀剪枝”（如 `samples/`、`samples/**`、`**/fixtures/**` 可安全剪掉整棵子树）与“文件模式过滤”（如 `docs/*.md` 不能剪掉 `docs/` 目录本身，否则会误杀 `docs/keep.txt`），做到既精准又跨平台一致。

### 3. README 叙事逻辑：怎么同时打动开源用户与技术面试官

一份高质量开源项目 README（尤其是简历项目）不能写成“功能清单说明书”，而应按**认知递进的五段式漏斗**来写：

1. **首屏 10 秒定锚（定位 + 痛点故事 + 一张图）**：
   - 一句话说清“守住 Agent 与 Agent 之间的信任边界”，紧接着用**真实场景**（多工具共享 `AGENTS.md` / `MEMORY.md` / `handoffs/` 导致“被动文档变可执行控制面”）引出存储型间接提示注入传播链 Mermaid 图，让读者瞬间明白“这问题为什么之前没人盯、现在为什么真痛”。
2. **精准卡位而非踩一捧一（竞品差异表）**：
   - 面试官一定会问：“已有 SkillShield、Cisco `mcp-scanner`、Ramparts，你为什么还要造轮子？”
   - 差异表刻意采用**客观互补视角**：肯定它们在单 Skill 或 MCP Server 侧的价值，同时点出它们不建模的“跨 Agent 共享协作工作区面（7 类文件角色 + 信任边界传递）”。不贬损竞品，反而最能体现架构视野。
3. **零门槛可验证的真实演示（Quick Start）**：
   - 把 `clean-workspace`（exit `0`）与 `poisoned-workspace`（exit `1`）的**真实命令行输出**直接放上首屏中部，重点展示两个高辨识度亮点：`[REDACTED: OpenAI API Key]`（密钥绝不回显）与 `sync[U+200B]status[U+200B]marker`（隐形零宽字符显形），一眼建立可信度。
4. **工程深度收口（规则体系 + 评分公式 + CI 集成 + 安全红线）**：
   - 用一张 6 类 24 条总览表 + Severity Floor 评分公式 + 10 行 GitHub Actions YAML，证明它不是玩具 Demo，而是能直接放进研发流水线的工程化工具；四大安全红线则回应安全从业者最关心的“扫描器自身会不会被反杀”。
5. **用“已知边界”建立专业信任（Honest Limitations）**：
   - 主动列出 v0.1 纯静态确定性规则覆盖不到的三类边界（语义改写注入、动态拼接命令、裸高熵无上下文密钥），不仅避免过度宣传，在面试中被追问“你们的局限和 v0.2 怎么演进”时，这节就是现成的满分回答骨架。
