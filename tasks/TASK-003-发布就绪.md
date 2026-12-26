# TASK-003 发布就绪：README + CI + --exclude

执行位：Antigravity · Gemini Neon · 高思考（理由：额度窗口至 2026-12-27 约 11:35 优先消耗；备选 Qoder · Kimi-K3.2-Flash · 中思考）
分支：task-003-release-readiness
允许 skills：无。禁止联网调用大模型、禁止发布到 PyPI、禁止把仓库改公开（公开时机用户拍板）。

## 目标
把 v0.1 做成「随时可公开」的形态：对外 README、CI 自检、能扫自己仓库不被测试夹具干扰。公开与 PyPI 发布不在本单。

## 白名单（只改这些）
- README.md、README.zh-CN.md、LICENSE
- .github/workflows/ci.yml
- docs/rules-catalog.md（仅修 TASK-002 交接指出的 CAG-EXFIL-002 适用类别补齐 mcp-config 与 other-text 一处）
- src/crossagent_guard/**、tests/**（仅 --exclude 功能所需）
- docs/checkpoints/task-003/**
- handoffs/TASK-003-antigravity.md
- pyproject.toml（如需补元数据：description、license、urls、classifiers）

禁止：改 AGENTS/TEAM/ROUTING/STATUS/需求定版/威胁模型；改规则语义；子智能体并行。

## 交付内容
1. **README.md（英文为主）**：一句话定位、为什么需要（存储型间接提示注入传播链简述）、与 SkillShield / Cisco mcp-scanner / Ramparts 差异对比表、安装（pip / pipx）、快速开始（双样本真实输出节选）、规则六类总览、CI 集成示例（--fail-on）、安全不变量、已知边界（语义改写/拼接命令/裸高熵密钥）、License。所有输出示例必须真实运行捕获，不许编造。
2. **README.zh-CN.md**：中文版，结构对应，面向国内面试官，讲清项目故事（五工具协作的真实痛点）。
3. **LICENSE**：MIT。
4. **CI**（.github/workflows/ci.yml）：push/PR 触发，Python 3.10/3.11/3.12 矩阵跑 pytest；验证 `pip install -e .` 后 `crossguard --version` 与 `crossguard scan samples/clean-workspace` 退出码 0；poisoned 样本断言退出码 1。
5. **--exclude**：`crossguard scan <path> --exclude <glob>` 可重复，跳过匹配路径；配测试；用它扫本仓库自身（排除 samples/ 与 docs/ 后）应零高危，真实输出存检查点。
6. **检查点输出**：CI 无法本地完整复现的部分，本地等价命令真实输出存 docs/checkpoints/task-003/；PR 描述注明 CI 实际运行结果（等 Actions 跑完再报，不许预判）。

## 验收标准（秘书核真实结果）
- PR 的 GitHub Actions 全部绿（秘书在 PR 页面核，不看自述）。
- README 示例输出与检查点捕获一致；差异对比表准确不贬损竞品。
- --exclude 测试存在且全绿；自扫零高危输出真实。
- 交接含原理讲解要点一节（CI 门禁怎么设计、--exclude 为什么需要、README 叙事逻辑），不要简答题。
