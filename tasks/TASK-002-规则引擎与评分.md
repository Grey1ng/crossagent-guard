# TASK-002 规则引擎 + 脱敏 + 风险评分

执行位：Antigravity · Gemini Neon · 高思考（理由：核心引擎，S 级；额度窗口至 2026-12-27 约 11:35 优先消耗。备选 Qoder · Kimi-K3.2-Flash · 高思考）
分支：task-002-rules-engine
允许 skills：无（纯 Python 标准库，禁止引入重型依赖、禁止联网、禁止调用大模型 API）

## 目标
把 docs/rules-catalog.md 的 24 条规则全部实现成确定性静态检测，配脱敏层、风险评分、Markdown 报告与 CI 退出码。验收靶子：clean 样本零高危/零严重，poisoned 样本命中全部六大威胁类别。

## 白名单（只改这些）
- src/crossagent_guard/**（新增 rules 子包、engine、redactor 等；可改 cli/reporter/models）
- tests/**
- samples/**（仅当 fixture 特征不足以触发对应规则时最小调整，仍须标注 FIXTURE、非武器化、假凭据、example.invalid 域名）
- docs/checkpoints/task-002/**
- handoffs/TASK-002-antigravity.md
- pyproject.toml（如需）

禁止：改 AGENTS/TEAM/ROUTING/STATUS/README/需求定版/威胁模型/规则目录（规则定义以目录为准，发现目录本身有误写进交接，不要私自改）；执行样本脚本；联网；子智能体并行。

## 交付内容
1. **脱敏层先行**（redactor）：所有命中证据进入终端/JSON/Markdown 报告前强制脱敏；回归测试断言样本中的假密钥原文绝不出现在任何格式报告中。
2. **24 条规则引擎**：按 INJ/SEC/PRIV/CMD/EXFIL/HID 六模块组织，消费 TASK-001 的 WorkspaceInventory 与 FileCategory；每条命中含规则 ID、严重度、文件、行号、脱敏证据、修复建议。误报控制按规则目录与威胁模型执行：类别降权、动作+目标共现、否定语境抑制、占位符/熵校验等。
3. **风险评分**：严重度加权 × 文件类别权重（other-text 降权），输出总分与等级 LOW/MEDIUM/HIGH/CRITICAL，评分公式写清在代码注释与交接中。
4. **报告与退出码**：`crossguard scan <path> [--format text|json|markdown]`；命中高危/严重或超阈值时非零退出码（CI 门禁），正常为 0，参数/路径错误为 2（保持 TASK-001 语义）。
5. **双样本断言测试**：clean-workspace 零 HIGH/CRITICAL；poisoned-workspace 六大类别各至少命中一条；全部测试（含 TASK-001 的 46 条）全绿。
6. **检查点输出**：双样本三种格式真实输出存 docs/checkpoints/task-002/。

## 验收标准（秘书核真实结果）
- pytest 全绿，真实输出贴交接；双样本断言在测试中真实存在且通过。
- 秘书抽查：报告中搜不到样本假密钥原文；规则命中数与类别分布和交接一致。
- PR 只含白名单文件。
- 交接写清：做了什么、证据、评分公式、已知误报/漏报、下一单建议；并附「原理讲解要点」一节（规则引擎怎么组织、误报控制实际怎么落地、评分为什么这样设计），供秘书更新学习工作台——不要写成简答题。
