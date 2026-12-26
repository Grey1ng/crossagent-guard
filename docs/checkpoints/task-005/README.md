# TASK-005 Checkpoint Artifacts (`crossguard ui` + v0.2.0)

本目录归档 TASK-005（GUI 接真实引擎 + 本地 Web 安全四件套 + 0.2.0 打包就绪）的真实浏览器截图与本地验收证据。

## 真实浏览器截图（接入真实 `POST /api/scan` 引擎）

1. [`01-dark-poisoned.png`](01-dark-poisoned.png) — 深色主题，真实扫描 `samples/poisoned-workspace`（`100/100 CRITICAL`，raw `388.0`，8 文件、24 规则、25 条命中、六类全中、密钥全脱敏，`v0.2.0`，已移除 DEMO 切换栏与 `mock-data.js`）
2. [`02-dark-clean.png`](02-dark-clean.png) — 深色主题，真实扫描 `samples/clean-workspace`（`0/100 LOW`，12 文件覆盖全部 7 类控制面，0 命中安全通过态）
3. [`03-light-poisoned.png`](03-light-poisoned.png) — 浅色主题抽查，真实扫描 `samples/poisoned-workspace`

## 文本验收证据

- [`pytest-output.txt`](pytest-output.txt) — 完整 `pytest -v` 真实运行输出（150 项全绿）
- [`wheel-verify.txt`](wheel-verify.txt) — `python -m build` 构建输出、`crossagent_guard-0.2.0-py3-none-any.whl` 内容清单与独立虚拟环境安装后 `crossguard ui` 冒烟输出

## 启动方式

```bash
crossguard ui
# 或预填目录路径且不自动弹浏览器：
crossguard ui ./samples/poisoned-workspace --no-open
```
