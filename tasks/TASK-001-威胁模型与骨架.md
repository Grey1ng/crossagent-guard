# TASK-001 威胁模型 + 规则目录 + CLI 骨架

执行位：Qoder · Kimi-K3.2-Flash · 高思考（理由：A 级单系统实现，Neon 忙课设、TRAE 忙游戏音效；备选 TRAE · DeepSeek V4.1 Flash · 高思考）
分支：task-001-skeleton
允许 skills：无（纯 Python 标准库优先，禁止引入重型依赖）

## 目标（最小可验证检查点）
跑通「遍历工作区 → 文件分类 → 输出分类报告」的骨架，并把威胁模型与规则目录写成文档，为 TASK-002 规则引擎铺路。本单不实现规则匹配。

## 白名单（只改这些）
- pyproject.toml
- src/crossagent_guard/**（包骨架、CLI 入口、遍历与分类模块）
- tests/**（分类逻辑测试）
- samples/clean-workspace/**、samples/poisoned-workspace/**（构造样本，毒化样本须标注 fixture、只保留检测所需最小特征）
- docs/threat-model.md、docs/rules-catalog.md、docs/checkpoints/task-001/**
- handoffs/TASK-001-qoder.md

禁止：改 AGENTS/TEAM/ROUTING/STATUS/README/需求定版；联网；执行样本中任何脚本；子智能体并行。

## 交付内容
1. `docs/threat-model.md`：按 docs/需求定版.md 六类威胁展开——攻击者是谁、毒化内容如何跨 Agent 传播、每类一个最小示例、检测思路、误报来源。写到面试能讲的深度。
2. `docs/rules-catalog.md`：20–30 条规则目录，每条含 ID（如 CAG-INJ-001）、类别、严重度、检测特征描述、误报控制说明。本单只定义，不实现。
3. CLI 骨架：`crossguard scan <path>` 遍历目录（跳过 .git、node_modules、__pycache__、二进制文件），按需求定版的七类分类，终端输出每类文件数与清单；`--format json` 输出结构化结果。Python 3.10+，标准库实现。
4. 样本：clean-workspace 一个正常五工具协作仓库的样子；poisoned-workspace 在记忆/handoff/skill/MCP 配置中各埋一类问题（最小特征，标注 fixture）。
5. pytest：分类逻辑与 CLI 基本行为有测试且全绿。

## 验收标准（秘书核真实结果）
- `python -m pytest` 全绿，输出贴进交接。
- 对两个样本各跑一次 CLI，真实输出贴进 docs/checkpoints/task-001/ 并在交接引用。
- 规则目录条数 20–30，六类齐全。
- handoffs/TASK-001-qoder.md 写清做了什么、证据、已知坑、下一单建议；附 3 道答辩题（威胁模型/分类设计/误报控制各一）供用户背诵。
- PR 只含白名单文件。
