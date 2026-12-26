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
- TASK-003（README 英文+中文、LICENSE、GitHub Actions CI、--exclude、自扫零高危）任务单已备好，派 Antigravity · Gemini Neon · 高思考，待用户粘贴派单。公开仓库与 PyPI 发布不在本单，用户拍板。
- 仓库：私有。VM 副本 ~/workspace/projects/crossagent-guard，用户副本 E:\crossagent-team\antigravity。

## 待拍板
- 无。下一个检查点：TASK-003 验收（秘书核 Actions 全绿 + README），之后用户拍板是否公开仓库与发 PyPI；学习工作台追加规则引擎章节。
