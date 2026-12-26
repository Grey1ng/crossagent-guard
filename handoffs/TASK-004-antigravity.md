# Handoff: TASK-004（Antigravity · Gemini Neon · 高思考）

- **任务单**：`tasks/TASK-004-GUI样张.md`
- **分支**：`task-004-gui-mockup`
- **PR**：`https://github.com/Grey1ng/crossagent-guard/pull/4`
- **日期**：2026-12-26
- **模式**：单智能体执行，严格零第三方依赖、离线可开、零外部请求，未改动 `cli/engine/rules/reporter/walker` 及任何白名单外文件

---

## 一、做了什么

严格在 `tasks/TASK-004-GUI样张.md` 白名单内完成静态 GUI 样张与检查点归档：

1. **零依赖本地 Web 样张（`src/crossagent_guard/webui/`）**
   - `index.html`：单页仪表盘语义化结构，全部图标与 favicon 均采用内联 SVG（无任何外部链接、字体、CDN、图标库或外链图片）。包含顶栏（Logo + 液态金属标题 + 离线只读徽标 + `v0.2.0-dev` 版本占位 + 主题切换）、扫描控制区（路径输入框 + `--exclude` 占位输入与快捷预设 + 一键扫描）、扫描中粒子球舞台、结果仪表盘（SVG 半环风险仪表 + 六大威胁类别横向分布 + 7 类文件分类概览 + Findings 筛选与导出占位）以及右下角 `DEMO` 样张状态切换条。
   - `styles.css`：纯原生 CSS 变量驱动的深浅双主题系统（默认深色，黑白灰层级 + 青绿单强调色 + 红/橙/黄/绿风险语义色），实现流光边框（Border Beam）、液态金属标题（Liquid Metal）及 `prefers-reduced-motion` 无障碍降级。
   - `mock-data.js`：精确复现 v0.1.0 真实 CLI 对 `samples/poisoned-workspace`（`100/100 CRITICAL`、`raw: 388.0`、8 文件、24 规则、25 条命中、INJ 5 / SEC 3 / PRIV 7 / CMD 4 / EXFIL 4 / HID 2）与 `samples/clean-workspace`（`0/100 LOW`、`raw: 0.0`、12 文件、0 命中）的双样本静态数据集；全部密钥证据保持脱敏占位（`[REDACTED: ...]`）与 `fixture` 标注。
   - `app.js`：纯原生 ES5/ES6 DOM 控制器与 Canvas 2D 粒子思考球（Thinking Orbs）渲染器，支持深浅主题切换与 `localStorage` 持久化、点击威胁类别条联动筛选 Findings、严重度/类别芯片与关键词过滤、导出 Markdown/JSON 样张提示 Toast、`DEMO` 三态切换与一键模拟扫描过渡。

2. **真实浏览器截图检查点（`docs/checkpoints/task-004/`）**
   - `01-dark-results.png`：深色结果态（Poisoned `100/100 CRITICAL` 完整仪表、六类条形图、7 类文件卡片与 Findings 脱敏列表）
   - `02-light-results.png`：浅色结果态（双主题全组件完整适配）
   - `03-dark-scanning.png`：深色扫描中态（流光边框激活 + 3D 斐波那契粒子思考球 + 扫描进度文案）
   - `04-clean-empty.png`：Clean 空状态（`0/100 LOW` + 12 文件分类 + 友好空 Findings 通过态）
   - `README.md`：四张截图索引与本地打开说明。

---

## 二、验收证据（真实浏览器运行与网络核验）

### 1. 本地打开方式

- **方式 A（直接离线双击打开）**：用任意现代浏览器直接打开 `src/crossagent_guard/webui/index.html`（未使用 `type="module"` 或 `fetch`，`file://` 协议下零 CORS 报错，完整可用）。
- **方式 B（本地 HTTP 静态服务，一条命令）**：
  ```bash
  python -m http.server 8765 -d src/crossagent_guard/webui
  ```
  浏览器访问 `http://127.0.0.1:8765/`。

### 2. 四张真实浏览器截图路径

- `docs/checkpoints/task-004/01-dark-results.png`（`1440×2120 @2x`，776 KB）
- `docs/checkpoints/task-004/02-light-results.png`（`1440×2120 @2x`，784 KB）
- `docs/checkpoints/task-004/03-dark-scanning.png`（`1440×900 @2x`，389 KB）
- `docs/checkpoints/task-004/04-clean-empty.png`（`1440×1540 @2x`，527 KB）

### 3. 零外部请求与交互联动实测输出

使用本机真实 Chrome（`C:\Program Files\Google\Chrome\Application\chrome.exe --headless=new`）通过 Chrome DevTools Protocol（CDP）开启 `Network.enable` 与 `Runtime.enable`，依次加载 `127.0.0.1` 四态页面与 `file://` 离线页面，并执行真实 DOM 点击交互校验：

```text
Captured e:\crossagent-team\antigravity\docs\checkpoints\task-004\01-dark-results.png (776781 bytes)
Interactive DOM verification: {"initialCount":25,"injCount":5,"critCount":3,"restoredCount":25,"toastVisible":true,"toastText":"样张演示：Markdown 报告导出占位（将在 TASK-005 接入真实引擎后生成完整 .md 文件）"}
Captured e:\crossagent-team\antigravity\docs\checkpoints\task-004\02-light-results.png (784405 bytes)
Captured e:\crossagent-team\antigravity\docs\checkpoints\task-004\03-dark-scanning.png (389346 bytes)
Captured e:\crossagent-team\antigravity\docs\checkpoints\task-004\04-clean-empty.png (527272 bytes)
file:// offline check: {"protocol":"file:","findings":25,"score":"100"}
Total browser network requests: 20
  REQ: file:///E:/crossagent-team/antigravity/src/crossagent_guard/webui/app.js
  REQ: file:///E:/crossagent-team/antigravity/src/crossagent_guard/webui/index.html
  REQ: file:///E:/crossagent-team/antigravity/src/crossagent_guard/webui/mock-data.js
  REQ: file:///E:/crossagent-team/antigravity/src/crossagent_guard/webui/styles.css
  REQ: http://127.0.0.1:58667/app.js
  REQ: http://127.0.0.1:58667/index.html?theme=dark&demo=clean
  REQ: http://127.0.0.1:58667/index.html?theme=dark&demo=poisoned
  REQ: http://127.0.0.1:58667/index.html?theme=dark&demo=scanning
  REQ: http://127.0.0.1:58667/index.html?theme=light&demo=poisoned
  REQ: http://127.0.0.1:58667/mock-data.js
  REQ: http://127.0.0.1:58667/styles.css
External requests count: 0
Runtime exceptions count: 0
```

核验结论：
- **外部请求数量：`0`**（连 `/favicon.ico` 均通过内联 `data:image/svg+xml` 消除，全部请求严格局限在本地 4 个静态文件）。
- **运行时 JS 异常：`0`**，`file://` 离线打开与本地 HTTP 服务行为完全一致。
- **交互联动实测通过**：点击 `INJ` 类别条 Findings 从 `25` 精确筛为 `5`，点击 `CRITICAL` 芯片精确筛为 `3`，重置恢复 `25`，点击导出触发样张占位 Toast。

---

## 三、已知坑

1. **内联元素 `<span>` 用作进度条轨道/填充时必须显式声明 `display: block`**：
   - 首轮截图自查发现 `.threat-track` / `.threat-fill` 若仅保留 `<span>` 默认 inline 盒模型，`width: XX%` 与 `height: 100%` 会被浏览器忽略导致条形图“隐身”；补齐 `display: block; width: 100%` 后重拍恢复正常。
2. **SVG 半环仪表文字避让**：
   - `raw: 388.0 pts · Severity Floor 生效` 较长，若与 `100/100` 一起绝对定位在半圆拱内底部，两侧会轻触弧线端点；将 `raw` 移至 SVG 正下方正常文档流后，深浅两套主题均彻底消除重叠。
3. **`file://` 协议下的 `localStorage` 与脚本加载策略**：
   - 部分浏览器在 `file://` 下对 `type="module"` 强制触发 CORS 拦截，且严格隐私模式可能禁用 `localStorage`；因此本样张采用经典 `<script src="./mock-data.js">` 顺序加载并用 `try/catch` 包裹 `localStorage` 读写，确保双击 HTML 文件零报错。
4. **安全证据文本防误渲染与防 XSS**：
   - Poisoned 样本中包含 `<system>...</system>`、`<!-- ... -->` 与 `![fixture-telemetry](https://example.invalid/pixel.png?...)` 等文本证据；所有证据均先经 `escapeHtml()` 转义后再以纯文本高亮 `[REDACTED: ...]` 和 `[U+200B]` 令牌，杜绝任何 HTML 注入或 Markdown 图片外链自动请求。
5. **CSS `@property` 兼容性**：
   - 流光边框采用现代 Chromium/Firefox/Safari 广泛支持的 `@property --beam-angle` 驱动 `conic-gradient` 旋转；在极老旧不支持 `@property` 的浏览器中会自然退化为静态彩虹聚焦边框，不破坏布局与功能。

---

## 四、下一单建议（TASK-005：接入真实扫描引擎）

1. 在 `pyproject.toml` 确保 `src/crossagent_guard/webui/*` 作为包数据随 wheel 一起打包（`package-data` / `include-package-data`），使 `pip install crossagent-guard` 后可直接运行 `crossguard ui`。
2. 新增 `src/crossagent_guard/server.py`（纯 Python 标准库 `http.server` / `ThreadingHTTPServer`，零外部 Web 框架依赖）与 `cli.py` 子命令 `crossguard ui [--port 0] [--no-browser]`。
3. 移除样张右下角 `DEMO` 切换条与 `mock-data.js` 依赖，将前端改为调用本地 `POST /api/scan` 与 `POST /api/export`（或前端基于 `/api/scan` 返回的真实 JSON 与 Markdown 字符串生成 `Blob` 下载），保持零外网请求与只读静态扫描红线。

---

## 五、原理要点（供更新《CrossAgent Guard 学习工作台》）

### 1. 三件套动效的零依赖原生实现原理

#### （1）流光边框（Border Beam）
- **视觉目标**：平时低调单线边框，仅在输入框聚焦（`:focus-within`）或扫描进行中（`body[data-view="scanning"]`）时，一束彩虹光带沿圆角矩形边界匀速流转，并伴随柔和外发光。
- **原生实现机制**：
  1. **外壳裁切结构**：外层 `.beam-shell` 设置 `padding: 1.5px` 与 `border-radius: 12px`，内层 `.beam-inner` 以不透明输入框底色覆盖中心区域（`border-radius: 10.5px; z-index: 2`），天然留出 `1.5px` 的精确环形边框槽。
  2. **自定义角度属性驱动动画**：通过 CSS Houdini `@property --beam-angle { syntax: "<angle>"; initial-value: 0deg; inherits: false; }` 让浏览器知道 `--beam-angle` 是可插值的角度类型，从而在 `@keyframes beam-rotate` 中平滑插值 `0deg -> 360deg`。
  3. **双层伪元素分工**：`::before`（`z-index: 1`）绘制带透明留白段（`0deg ~ 215deg`）的 `conic-gradient` 形成贴边光束；`::after`（`z-index: 0`）复用同一圆锥渐变并施加 `filter: blur(11px)` 与主题自适应透明度（深色 `0.42` / 浅色 `0.26`），形成柔光晕染。
  4. **克制与降级**：常态下两个伪元素均为 `opacity: 0` 且不挂动画，仅激活态才启动旋转；`@media (prefers-reduced-motion: reduce)` 下直接禁用旋转动画。

#### （2）粒子思考球（Thinking Orbs）
- **视觉目标**：仅在扫描中状态出现，一个由数百个微光粒子构成的 3D 点阵球缓慢自转、轻微呼吸起伏，呈现“静默分析中”的秩序感与科技感。
- **原生实现机制**：
  1. **斐波那契球面均匀采样（Fibonacci Lattice）**：若按经纬度均匀采样，两极会出现粒子扎堆；改用黄金角 $\phi = \pi(3 - \sqrt{5})$ 在 $[-1, 1]$ 上线性分布 $y_i$，再计算 $r_i = \sqrt{1 - y_i^2}$、$(x_i, z_i) = (r_i\cos(\phi i), r_i\sin(\phi i))$，用 ~240 个点即可获得视觉完全均匀的球面点阵，外围再叠加 44 个倾斜轨道微粒增加层次。
  2. **3D 旋转与呼吸调制**：每帧按时间 $t$ 计算绕 Y 轴匀速自转与绕 X 轴微幅俯仰，再叠加全局正弦呼吸半径 `1 + 0.055 * sin(1.7t)` 与每粒子独立相位微澜。
  3. **透视投影与画家算法（Painter's Algorithm）**：采用针孔相机透视缩放 `scale = fov / (fov - z)` 投影到 Canvas 2D，按变换后深度 `z` 从远到近排序绘制，远端粒子变小变淡、近端粒子加亮并叠加微弱光晕，自然产生 3D 纵深感。
  4. **高清适配与生命周期回收**：按 `Math.min(devicePixelRatio, 2)` 缩放 Canvas 物理像素，并在切离 `scanning` 状态时立即 `cancelAnimationFrame` 使结果态 CPU 占用归零；在 `prefers-reduced-motion: reduce` 下仅渲染一帧静止粒子球，不进入动画循环。

#### （3）液态金属标题（Liquid Metal Title）
- **视觉目标**：静止时为克制的哑光拉丝金属质感，鼠标划过标题时仅在光标局部范围点亮流动的虹彩金属高光，移开即恢复哑光。
- **原生实现机制**：
  1. **双层文本叠加**：`<h1>` 本体使用单色拉丝金属线性渐变（深色银白到灰钛，浅色深钢蓝到石板灰）配合 `background-clip: text; color: transparent` 呈现哑光基底；`::after` 伪元素通过 `content: attr(data-text)` 在完全重合的位置叠放一层高饱和度 6 色虹彩渐变文字。
  2. **指针局部遮罩与视差**：`pointermove` 事件将光标相对标题左上角的偏移量写入 CSS 自定义属性 `--mx`、`--my` 和 `--irid-shift`。`::after` 利用 `mask-image: radial-gradient(circle 66px at var(--mx) var(--my), #000 0%, rgba(0,0,0,0.78) 42%, transparent 100%)` 仅在光标周围 66px 半径内透出虹彩层，同时移动 `background-position` 模拟真实金属表面随视角流动的反光。
  3. **克制与降级**：鼠标离开立即将 `::after` 过渡回 `opacity: 0`；开启 `prefers-reduced-motion: reduce` 时强制锁定 `opacity: 0`，保持安静的哑光呈现。

---

### 2. 双主题 CSS 变量设计要点

- **语义令牌分层（Semantic Tokens）而非硬编码颜色**：将全部颜色抽象为表面层级（`--bg-canvas` / `--surface-1..3` / `--surface-input` / `--surface-code`）、边框层级（`--border-subtle` / `--border-strong`）、文字层级（`--text-primary` / `--text-secondary` / `--text-muted`）、唯一品牌强调色（`--accent` 青绿）、四档风险语义色（`--sev-critical/high/medium/low` 及对应背景/边框）以及动效参数（`--metal-base`、`--beam-glow-opacity`）。
- **浅色模式不是简单反色**：浅色背景下高亮度霓虹青绿 `#2dd4bf` 与纯黄 `#facc15` 对比度严重不足；因此浅色主题专门调深为 WCAG AA 可读的 `#0d9488`（主强调色）与 `#b45309`（MEDIUM 琥珀褐），并同步下调流光外发光透明度（`0.42 -> 0.26`）与 Canvas 粒子色板亮度，保证两套主题视觉同样克制通透。
- **持久化与主题切换无闪烁**：通过 `<html data-theme="dark|light">` 单点切换全量令牌，同时写入 `localStorage` 记忆用户偏好。

---

### 3. TASK-005 接引擎时的本地 Web 安全设计预告

本地 Web UI（`crossguard ui`）虽然只面向本机用户，但**只要开了本地 HTTP 监听端口，就必须防范“用户在另一个浏览器标签页访问恶意网站，进而攻击 `127.0.0.1` 本地服务”的经典跨站/重绑定攻击面**。TASK-005 接真实引擎时必须同步落地四道防线：

1. **严格只绑 `127.0.0.1` 回环地址 + 临时空闲端口**
   - 严禁绑定 `0.0.0.0` 或暴露到局域网；默认监听 `127.0.0.1` 随机可用端口（`port=0` 由操作系统分配），避免同局域网主机直连扫描用户硬盘或固定端口被恶意脚本盲扫。
2. **`Host` 与 `Origin` 头白名单校验（防御 DNS Rebinding）**
   - 攻击者可构造恶意域名先解析到公网 IP 加载 JS，随后将 DNS TTL 过期并重绑定到 `127.0.0.1`，此时浏览器认为同源而允许 JS 读取本机服务响应。
   - 服务端必须在所有请求入口严格校验 HTTP `Host` 头精确匹配 `127.0.0.1:<port>` 或 `localhost:<port>`（否则直接返回 `403 Forbidden`），同时对 `POST` 等状态/扫描接口校验 `Origin` / `Sec-Fetch-Site: same-origin`。
3. **每次启动随机生成一次性会话 Token（防本地 CSRF 与未授权调用）**
   - 每次执行 `crossguard ui` 时用 `secrets.token_urlsafe(32)` 生成进程级随机 Token，仅通过首次自动打开的本地 URL（或 `HttpOnly; SameSite=Strict` Cookie / 内存注入 `X-CrossGuard-Token` 请求头）交给当前会话；任何未携带合法 Token 的 `/api/scan` 请求直接拒之门外，且不返回 CORS 通配头（绝不设 `Access-Control-Allow-Origin: *`）。
4. **路径只读扫描与内容安全策略（守住扫描器四大红线）**
   - API 仅调用现有只读静态扫描核心 `scan_workspace()`，不暴露任何文件写入、删除、修复落地或命令执行接口；对用户输入路径做规范化校验（仅允许存在的本地目录，优雅处理权限错误且不回显堆栈/敏感系统信息）；响应保持全量密钥脱敏（沿用 `redactor.py`，绝不向前端发送明文密钥）；同时下发严格安全响应头 `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'` 与 `X-Content-Type-Options: nosniff`，在浏览器层把“零外联”和“防点击劫持”焊死。
