# STATUS.md

更新：2026-12-26

## 定版（grill 九题 + 竞品转向）
- 目的：为简历和实习做，star 顺带。
- 方向：AI Agent 安全工具；切口为多 Agent 协作工作区安全扫描（原 Skills/MCP 扫描器切口因竞品成熟已放弃：SkillShield / Cisco mcp-scanner / Ramparts）。
- 形态：本地目录 + CLI，Python，命令名 `crossguard`。
- v0.1：小而完整。扫 AGENTS.md 类指令文件、共享记忆、handoffs、skills、MCP 配置；20–30 条规则；终端 + JSON/Markdown 报告；风险评分；正常/毒化样本集 + 自动化测试；README 演示；pip 安装；CI。
- 发布：私有开发，v0.1 完成再公开；README 英文为主附中文。禁止裸发。
- 执行：全走五工具派单，用户只看检查点；每检查点附答辩题，用户背到能答才算过。
- 节奏：现在开工与课设期末并行；课设期末优先，冲突自动让路；每周最多两个检查点。

## 当前
- TASK-001（威胁模型 + 规则目录 + CLI 骨架 + 样本靶子）已备好，待用户粘贴派单给 Qoder。
- 仓库：私有。VM 副本 ~/workspace/projects/crossagent-guard。

## 待拍板
- 无。下一个检查点：TASK-001 验收（跑演示 + 答 3 题）。
