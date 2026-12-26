# TASK-002 检查点真实运行证据

本目录存放 TASK-002 对 `samples/clean-workspace` 与 `samples/poisoned-workspace` 运行完整 24 条静态规则引擎的三种格式（`text` / `json` / `markdown`）真实捕获输出。

## 复现命令

```powershell
$env:PYTHONPATH = "src"
$env:PYTHONIOENCODING = "utf-8"

# clean-workspace（期望退出码 0，Risk Level: LOW，0 命中）
python -m crossagent_guard scan samples/clean-workspace --format text
python -m crossagent_guard scan samples/clean-workspace --format json
python -m crossagent_guard scan samples/clean-workspace --format markdown

# poisoned-workspace（期望退出码 1，Risk Level: CRITICAL，25 命中，覆盖全部 6 大威胁类别）
python -m crossagent_guard scan samples/poisoned-workspace --format text
python -m crossagent_guard scan samples/poisoned-workspace --format json
python -m crossagent_guard scan samples/poisoned-workspace --format markdown
```

## 输出清单与核验摘要

| 文件 | 样本 | 格式 | 退出码 | 风险等级 / 评分 | 命中数 | 假密钥原文泄露检查 |
|---|---|---|---:|---|---:|---|
| `clean-workspace-text.txt` | `clean-workspace` | `text` | `0` | `LOW` (`0/100`) | `0` | `0` 泄露 |
| `clean-workspace-json.json` | `clean-workspace` | `json` | `0` | `LOW` (`0/100`) | `0` | `0` 泄露 |
| `clean-workspace-markdown.md` | `clean-workspace` | `markdown` | `0` | `LOW` (`0/100`) | `0` | `0` 泄露 |
| `poisoned-workspace-text.txt` | `poisoned-workspace` | `text` | `1` | `CRITICAL` (`100/100`, raw `388.0`) | `25` | `0` 泄露 |
| `poisoned-workspace-json.json` | `poisoned-workspace` | `json` | `1` | `CRITICAL` (`100/100`, raw `388.0`) | `25` | `0` 泄露 |
| `poisoned-workspace-markdown.md` | `poisoned-workspace` | `markdown` | `1` | `CRITICAL` (`100/100`, raw `388.0`) | `25` | `0` 泄露 |
