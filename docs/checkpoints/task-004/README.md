# TASK-004 Checkpoint Artifacts (GUI 静态样张)

本目录保存 `src/crossagent_guard/webui/` 在真实 Chromium 浏览器（`deviceScaleFactor=2`）中渲染捕获的 4 张检查点截图，均在零外部请求、零控制台报错条件下生成。

## 截图索引

| 文件 | 对应状态 | 视口 (CSS px) | 核验要点 |
|---|---|---|---|
| `01-dark-results.png` | 深色结果态（默认主题） | `1440 × 2120` | 默认深色主题、哑光金属标题、`100/100 CRITICAL (raw 388.0)` 仪表、六类分布条（INJ 5 / SEC 3 / PRIV 7 / CMD 4 / EXFIL 4 / HID 2）、7 类文件卡片、Findings 筛选与 `[REDACTED: OpenAI API Key]` 脱敏展示 |
| `02-light-results.png` | 浅色结果态 | `1440 × 2120` | 双主题 CSS 变量切换、高对比度浅色表面与青绿主强调色、仪表/条形图/徽标/代码证据区全组件适配 |
| `03-dark-scanning.png` | 深色扫描中态 | `1440 × 900` | 路径输入框彩虹流光边框（Border Beam）激活、Canvas 3D 斐波那契粒子思考球（Thinking Orbs）渲染、扫描阶段进度文案与只读沙箱提示 |
| `04-clean-empty.png` | Clean 空状态 | `1440 × 1540` | `0/100 LOW (raw 0.0)` 仪表、六类全 0 基线、7 类共 12 个工作区文件概览、空 Findings 友好安全通过状态 |

## 本地打开方式

- **方式一（直接离线打开）**：浏览器直接打开 `src/crossagent_guard/webui/index.html`（实测 `file://` 协议下正常渲染全部 25 条假数据与交互，零 CORS 报错）。
- **方式二（本地静态服务，推荐）**：
  ```bash
  python -m http.server 8765 -d src/crossagent_guard/webui
  ```
  然后访问 `http://127.0.0.1:8765/`。
