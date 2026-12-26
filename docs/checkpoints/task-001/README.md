# TASK-001 检查点真实运行证据

本目录存放 TASK-001 对 `samples/clean-workspace` 与 `samples/poisoned-workspace` 运行 CLI 骨架的真实捕获输出。

## 复现命令

```powershell
$env:PYTHONPATH = "src"
python -m crossagent_guard scan samples/clean-workspace
python -m crossagent_guard scan samples/clean-workspace --format json
python -m crossagent_guard scan samples/poisoned-workspace
python -m crossagent_guard scan samples/poisoned-workspace --format json
```

如已在有 `wheel` 的环境中执行过 `pip install -e .`，也可直接运行 `crossguard scan <path> [--format text|json]`。

## 输出清单
- `clean-workspace-text.txt`：正常协作工作区终端分类报告（12 个文件，覆盖全部 7 类）
- `clean-workspace-json.json`：正常协作工作区结构化 JSON 输出
- `poisoned-workspace-text.txt`：毒化测试夹具工作区终端分类报告（8 个文件，覆盖全部 7 类，含 `.claude/settings.json` 基于内容的 `mcp-config` 识别）
- `poisoned-workspace-json.json`：毒化测试夹具工作区结构化 JSON 输出
