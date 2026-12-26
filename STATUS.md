# STATUS.md

更新：2026-12-26

## 定版（grill 九题 + 竞品转向）
- 目的：为简历和实习做，star 顺带。
- 方向：AI Agent 安全工具；切口为多 Agent 协作工作区安全扫描（原 Skills/MCP 扫描器切口因竞品成熟已放弃：SkillShield / Cisco mcp-scanner / Ramparts）。
- 形态：本地目录 + CLI，Python，命令名 `crossguard`。
- v0.1：小而完整。扫 AGENTS.md 类指令文件、共享记忆、handoffs、skills、MCP 配置；20–30 条规则；终端 + JSON/Markdown 报告；风险评分；正常/毒化样本集 + 自动化测试；README 演示；pip 安装；CI。
- 发布：私有开发，v0.1 完成再公开；README 英文为主附中文。禁止裸发。
- 执行：全走五工具派单，用户只看检查点；学习方式为秘书讲清原理和技巧 + 学习工作台（《CrossAgent Guard 学习工作台》），不做简答题背诵。
- 节奏：现在开工与课设期末并行；课设期末优先，冲突自动让路；每周最多两个检查点。2026-12-26 下午至 12-27 约 11:35 Antigravity 额度消耗权重最高（Gemini 周额度重置前），新派单默认 Neon 高思考。

## 当前
- TASK-001 已完成并合并 main（PR #1，Antigravity 执行：威胁模型、24 条规则目录、CLI 分类骨架、双样本、46 测试全绿）。
- TASK-002 已完成并合并 main（PR #2：24 条规则引擎、脱敏层、风险评分、三格式报告、CI 退出码；85 测试全绿，clean 样本 0 命中，poisoned 25 命中六类全中，报告零密钥泄漏经秘书复核）。
- TASK-003 已完成并合并 main（PR #3：双语 README、MIT LICENSE、Actions 三版本矩阵 6/6 全绿、--exclude、89 测试全绿、自扫零高危），已打 v0.1.0 标签。PyPI 包名 crossagent-guard 截至 2026-12-26 仍空闲。公开时机待用户拍板。
- 仓库：私有。VM 副本 ~/workspace/projects/crossagent-guard，用户副本 E:\crossagent-team\antigravity。

## 待拍板
- 公开时机已拍板并执行：2026-12-26 静默公开仓库、PyPI trusted publishing 发布 crossagent-guard 0.1.0 成功（秘书已验证 pip install 与 crossguard 扫描），GitHub Release v0.1.0 已建。考完试（2027-01-18 后）再正式推广，推广物料考前备。学习工作台共 7 章。
- GUI（2026-12-26 grill 定版）：本地 Web 界面 crossguard ui，核心版功能，深浅双主题默认深色，零依赖原生前端，动效三件套（流光边框/粒子思考球/液态金属标题，原生复刻不引库）；先样张确认再接引擎，做完发 0.2.0。TASK-004 样张已完成并合并 main（PR #4，用户确认对味；CI 自扫已 exclude webui/mock-data.js，三版本全绿）。TASK-005 已完成并合并 main（PR #5，150 测试全绿，本地 Web 安全四件套经秘书实测：无 token 401、坏 Host 403），v0.2.0 已发布 PyPI 并验证 pip install 与 crossguard ui 可用。
