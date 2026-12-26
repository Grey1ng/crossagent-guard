# Handoff: TASK-005（Antigravity · Gemini Neon · 高思考）

- **任务单**：`tasks/TASK-005-GUI接引擎与发布.md`
- **分支**：`task-005-gui-engine`
- **日期**：2026-12-26
- **模式**：单智能体执行，严格零第三方运行时与前端依赖、零 CDN、零外部请求；未改动任何规则语义与评分公式，未改动 `AGENTS/TEAM/ROUTING/STATUS` 与威胁模型，未发布 PyPI 或创建 Release。

---

## 一、做了什么

严格在 `tasks/TASK-005-GUI接引擎与发布.md` 白名单内完成 `crossguard ui` 真实引擎接入、本地 Web 安全四件套、前端去 mock 化、0.2.0 打包配置与双语文档更新：

1. **零依赖本地安全 Web 服务器（`src/crossagent_guard/server.py`）**
   - 基于 Python 标准库 `http.server.ThreadingHTTPServer` 实现 `CrossGuardHTTPServer` 与 `CrossGuardRequestHandler`，零第三方依赖。
   - **安全四件套全量落地**：
     1. **只绑 `127.0.0.1`**：绑定地址硬编码为 `LOOPBACK_HOST = "127.0.0.1"`（不提供 host 参数，杜绝 `0.0.0.0` 误配），默认随机空闲端口（`port=0`），`allow_reuse_address = False` 防 Windows 端口复用抢占，`daemon_threads = True` 确保 `Ctrl+C` 干净退出。
     2. **`Host` 与 `Origin` 白名单校验**：所有请求入口先校验 `Host` 头精确匹配 `127.0.0.1` / `localhost`（含端口一致），防御 DNS Rebinding；所有 `/api/*` 与 `POST` 请求同时校验可选 `Origin` 头，拒绝跨站来源且永不返回 `Access-Control-Allow-Origin`。
     3. **每次启动随机 Token 鉴权**：使用 `secrets.token_urlsafe(32)` 生成 256-bit 会话令牌，通过 `secrets.compare_digest` 恒定时间比对；无 token 或错误 token 统一返回 `401`。页面入口 `GET /?token=...` 验证通过后下发 `HttpOnly; SameSite=Strict; Path=/` Cookie 仅供浏览器自动拉取同源静态资产（`styles.css` / `app.js`）；所有 `/api/*` 接口**强制要求显式 Header（`X-CrossGuard-Token` / `Authorization: Bearer`）或 Query（`?token=`）传参，不接受仅凭 Cookie 鉴权**，从根源切断本地 CSRF。
     4. **静态资产防路径穿越 + 严格安全响应头**：`resolve_static_asset()` 对原始路径执行最多 3 轮 `unquote` 解码并阻断 `..`、`\`、`\x00`、`:`、`//`、点文件、符号链接越界及 `is_relative_to(webui_root)` 外路径，配合静态扩展名白名单，违规返回 `403`；不提供任何任意文件读取接口；所有响应（含错误响应）统一附加 `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY` 与 `Cache-Control: no-store`。
   - **API 实现**：
     - `GET /api/config`：返回当前版本号 `0.2.0` 与 CLI 预填路径 `initial_path`。
     - `POST /api/scan`：接收 `{path, excludes[]}`（请求体上限 `64 KiB`），直接复用 `analyze_workspace()`（只读、零执行、零联网、强制密钥脱敏），返回与 CLI `--format json` 完全一致的 `ScanReport.to_dict()` 结构；路径不存在、非目录、权限异常或参数非法返回 `400` 与可读 JSON 错误，不暴露堆栈。
     - `GET /api/export?format=markdown|json`：复用 `format_markdown_report()` / `format_json_report()` 导出最近一次扫描报告（线程锁保护），无历史记录返回 `404`，非法格式返回 `400`。

2. **CLI `ui` 子命令与版本升级（`src/crossagent_guard/cli.py`、`src/crossagent_guard/__init__.py`、`pyproject.toml`）**
   - 新增 `crossguard ui [--port N] [--no-open] [path]`：端口范围校验（`0–65535`，非法返回退出码 `2`），启动打印带随机 token 的 `http://127.0.0.1:<port>/?token=<token>` 并默认调用 `webbrowser.open()`（`--no-open` 跳过），`Ctrl+C` 干净关闭返回 `0`。
   - 版本统一升级至 `0.2.0`，在 `pyproject.toml` 配置 `include-package-data = true` 与 `[tool.setuptools.package-data]` 将 `webui/*.html`、`webui/*.css`、`webui/*.js` 打入 wheel。

3. **前端接入真实引擎并移除假数据（`src/crossagent_guard/webui/`、`.github/workflows/ci.yml`）**
   - **彻底删除 `src/crossagent_guard/webui/mock-data.js`**（二选一策略选择删除：避免将含测试特征字符串的假数据打进发行 wheel，同时 `.github/workflows/ci.yml` 自扫命令已移除 `--exclude "src/crossagent_guard/webui/mock-data.js"`，全仓自扫仍为 0 高危、退出码 0）。
   - `index.html` / `styles.css` / `app.js`：移除右下角 `DEMO` 切换栏，新增就绪引导态（`idle`）与内联错误提示条（`error-banner`），版本徽标更新为 `v0.2.0`；启动读取 URL token 后写入 `sessionStorage` 并通过 `history.replaceState` 清除地址栏 token；扫描按钮真实调用 `POST /api/scan`，等待期间展示粒子思考球与流光边框；导出按钮真实调用 `GET /api/export?format=markdown|json` 并触发浏览器下载；保留全部深浅双主题与三件套动效；改用 CSSOM 设置威胁进度条宽度以严格满足 `CSP style-src 'self'`（零 `'unsafe-inline'`）。

4. **全面安全与 API 测试套件（`tests/test_server.py`、`tests/test_cli.py`）**
   - 新增 61 项自动化测试（总计 150 项全绿），逐项覆盖：回环绑定与随机端口/唯一 token、11 种非法 `Host` 单测 + 6 种实测 `403`、跨站 `Origin` 拒绝 `403`、无 token / 错误 token 全路由 `401`、Cookie 仅限静态资源而不能越权调 `/api/*`、10 种原始 HTTP 路径穿越/双重编码/反斜杠/NUL/盘符/点文件 + 符号链接越界与非法扩展名 `403`、严格安全响应头、clean 扫描 `0` 分、poisoned 扫描六类全中且零原始密钥回显、`excludes` 过滤、非法路径与畸形 JSON 返回 `400`、导出先 `404` 后合法 JSON/Markdown、非法 HTTP 方法 `405` 以及 `crossguard ui` CLI 参数解析校验。

5. **双语 README 与检查点归档（`README.md`、`README.zh-CN.md`、`docs/checkpoints/task-005/`）**
   - 更新安装说明（PyPI + 源码安装，版本 `0.2.0`），新增「Local Web UI (`crossguard ui`) / 本地 Web 界面」章节并嵌入三张真实扫描截图。

---

## 二、验收证据（全部为真实运行输出）

### 1. 测试全绿（150 passed）
完整输出已存档于 `docs/checkpoints/task-005/pytest-output.txt`：
```text
============================= test session starts =============================
platform win32 -- Python 3.11.9, pytest-8.4.2, pluggy-1.6.0
collecting ... collected 150 items
...
============================= 150 passed in 3.17s =============================
```

### 2. Wheel 打包与干净虚拟环境安装实测
使用隔离构建环境运行 `python -m build`，检查 `crossagent_guard-0.2.0-py3-none-any.whl` 内容清单并在全新虚拟环境 `pip install` 后验证 `crossguard --version` 与本地 UI 服务（完整日志见 `docs/checkpoints/task-005/wheel-verify.txt`）：
```text
=== WHEEL FILE ===
crossagent_guard-0.2.0-py3-none-any.whl
=== WHEEL CONTENTS ===
...
crossagent_guard/server.py
crossagent_guard/walker.py
crossagent_guard/webui/app.js
crossagent_guard/webui/index.html
crossagent_guard/webui/styles.css
WHEEL WEBUI VERIFICATION: OK

=== CLEAN VENV PIP INSTALL & UI SMOKE TEST ===
crossguard 0.2.0
INSTALLED WHEEL UI SMOKE TEST: OK (status=200, clean_files=12, score=0)
```

### 3. 真实 Chrome CDP 端到端扫描与截图验证
启动真实 `CrossGuardHTTPServer` 并通过本机 Chrome（`chrome.exe --headless=new`）CDP 协议真实点击扫描、切换主题、测试错误提示并全程审计网络请求与控制台/CSP 日志：
```text
Boot check: {"search": "?theme=dark", "version": "v0.2.0", "initialPath": "E:\\crossagent-team\\antigravity\\samples\\poisoned-workspace", "hasDemoDock": false, "view": "idle"}
Poisoned live scan DOM: {"score": "100", "level": "CRITICAL", "findingsCount": 25, "exportDisabled": false, "barWidths": ["71%", "43%", "100%", "57%", "57%", "29%"]}
Captured 01-dark-poisoned.png (720581 bytes)
Interactive filter check: INJ=5, restored=25
Clean live scan DOM: {"score": "0", "level": "LOW", "cleanEmptyVisible": true, "cleanFileCount": "12"}
Captured 02-dark-clean.png (499713 bytes)
Captured 03-light-poisoned.png (728342 bytes)
Error banner check: Target path does not exist: Z:/nonexistent-crossguard-dir
Total browser network requests: 8
  REQ: http://127.0.0.1:64942/?token=[REDACTED]
  REQ: http://127.0.0.1:64942/api/config
  REQ: http://127.0.0.1:64942/api/scan
  REQ: http://127.0.0.1:64942/app.js
  REQ: http://127.0.0.1:64942/styles.css
External requests count: 0
Runtime exceptions count: 0
CSP/unexpected console errors count: 0
LIVE CHROME E2E & SCREENSHOT VERIFICATION: OK
```

三张真实截图路径：
- `docs/checkpoints/task-005/01-dark-poisoned.png`（深色主题，真实扫描 `samples/poisoned-workspace`，`100/100 CRITICAL`、25 条命中、六类全中、密钥脱敏）
- `docs/checkpoints/task-005/02-dark-clean.png`（深色主题，真实扫描 `samples/clean-workspace`，`0/100 LOW`、12 文件通过态）
- `docs/checkpoints/task-005/03-light-poisoned.png`（浅色主题抽查，真实扫描 `samples/poisoned-workspace`）

### 4. CLI 与自扫验证
```text
crossguard 0.2.0
clean-workspace exit code: 0
poisoned-workspace exit code: 1
Risk Score:            14/100 (raw: 14.0)
Risk Level:            MEDIUM
Total findings:        4
self-scan exit code: 0
```
（自扫已移除 `mock-data.js` 排除项，`src/crossagent_guard/server.py` 与 `webui/*` 均为 0 命中。）

---

## 三、已知坑

1. **严格 CSP（`style-src 'self'`，不含 `'unsafe-inline'`）与 `innerHTML` 内联 `style="..."` 冲突**：
   - TASK-004 样张中 `renderThreatCategories()` 曾在拼接 HTML 字符串时直接写入 `style="width: XX%"`。在接入服务端严格 `Content-Security-Policy: style-src 'self'` 后，浏览器会拦截内联 `style` 属性并报 CSP 违规。
   - **解法**：改为在 HTML 模板写 `data-pct="XX"`，渲染后由 JS 通过 CSSOM（`bar.style.width = ...`）赋值，从而在零 `'unsafe-inline'` 放宽前提下实现 0 条 CSP 报错。
2. **Windows 下 Chrome 关闭 HTTP/1.1 Keep-Alive 连接触发 `ConnectionResetError [WinError 10054]`**：
   - 真实浏览器测试时，Chrome 退出阶段直接重置空闲长连接会导致 `socketserver` 向 stderr 打印无害但刺眼的 traceback。
   - **解法**：在 `CrossGuardHTTPServer.handle_error()` 中静默过滤 `ConnectionResetError` / `BrokenPipeError` / `ConnectionAbortedError`。
3. **测试静态路径穿越时不能使用会自动规范化 URL 的 HTTP 客户端**：
   - 许多高级 HTTP 客户端（如 `urllib.request`、浏览器 `fetch`）在发包前会自动折叠 `/../cli.py` 为 `/cli.py`，导致测不到服务端真实防御。
   - **解法**：`tests/test_server.py` 统一使用底层 `http.client.HTTPConnection.putrequest()` 发送未折叠的原始路径与自定义 `Host` 头，确保测试真实击中服务端解析逻辑。
4. **Windows 下 `allow_reuse_address = True` 的本地端口抢占风险**：
   - 标准库 `HTTPServer` 默认开启 `SO_REUSEADDR`，在 Windows 上允许另一本地进程绑定同一 `(127.0.0.1, port)` 造成流量劫持。本实现显式设置 `allow_reuse_address = False`。

---

## 四、下一单建议（0.2.0 发布流程）

1. 秘书复核本 PR、核验 GitHub Actions 三版本矩阵（Python 3.10 / 3.11 / 3.12）全绿及 `docs/checkpoints/task-005/` 真实截图与输出后合并 `main`。
2. 合并后由秘书打 `v0.2.0` 标签并创建 GitHub Release，触发既有的 PyPI Trusted Publishing 工作流发布 `crossagent-guard 0.2.0`（本单严格未执行发布与建 Release）。
3. 秘书同步更新 `STATUS.md` 与《CrossAgent Guard 学习工作台》（可直接使用下方第五节原理要点）。

---

## 五、原理要点（本地 Web 安全攻击面、Token 设计与零依赖取舍）

### 1. 为什么「只监听 127.0.0.1」远远不够？——本地 Web 服务的真实攻击面

许多本地开发者工具误以为“不监听公网、只绑 `127.0.0.1` 就绝对安全”。事实上，**用户本机的浏览器本身就是一座横跨公网与 `127.0.0.1` 的桥梁**：当用户在浏览器标签页 A 打开 `crossguard ui`，同时在标签页 B 访问了一个含恶意 JS 的公网页面时，公网页面可以通过用户的浏览器向 `http://127.0.0.1:<port>` 发起攻击，典型攻击面有三类：

1. **DNS Rebinding（DNS 重绑定攻击）**
   - **攻击原理**：浏览器同源策略（SOP）按「协议 + 域名 + 端口」隔离，而非按 IP 隔离。攻击者控制域名 `evil.example`（设置极短 TTL，如 1 秒）：第一步让 `evil.example` 解析到攻击者公网 IP，浏览器加载恶意页面；第二步待 TTL 过期后，攻击者 DNS 将 `evil.example` 改指 `127.0.0.1`。此后恶意页面中的 JS 向 `http://evil.example:<port>/api/scan` 发起请求，浏览器认为与当前页面**完全同源**，不仅放行请求，还允许 JS **读取完整响应体**！如果本地服务不校验 `Host` 头，攻击者即可远程枚举并扫描用户本机任意目录。
   - **逐项防御**：HTTP/1.1 规范下浏览器发送给 `http://evil.example:<port>` 的请求必然携带 `Host: evil.example:<port>`，且 `Host` 是 Fetch/XHR 的禁改头（Forbidden Header Name），恶意 JS 无法伪造。`CrossGuardRequestHandler._check_host()` 在所有路由之前严格校验 `Host` 必须为 `127.0.0.1` 或 `localhost`（端口存在时必须精确等于当前监听端口），任何重绑定域名（包括 `127.0.0.1.evil.com`、`localhost.attacker.test`、`0.0.0.0`）一律 `403 Forbidden`。

2. **本地 CSRF（跨站请求伪造）与跨站触发扫描**
   - **攻击原理**：即使没有 DNS Rebinding，恶意网页仍可通过表单提交或 `fetch(..., { mode: "no-cors" })` 向本地回环服务发送“简单请求”；若服务端仅靠 Cookie 鉴权或干脆无鉴权，恶意页面就能在后台悄悄触发 `POST /api/scan`（消耗磁盘 I/O 或覆盖最近扫描报告）甚至利用预探测端口。
   - **逐项防御（三层叠加）**：
     - **第一层（无固定端口）**：默认 `port=0` 由操作系统分配随机临时端口，攻击者盲猜端口成本剧增。
     - **第二层（显式会话 Token）**：每次启动由操作系统 CSPRNG（`secrets.token_urlsafe(32)`）生成 256-bit 随机令牌；所有 `/api/*` 接口必须通过自定义请求头 `X-CrossGuard-Token`（或 `Authorization: Bearer` / `?token=`）显式携带，**拒绝仅凭 Cookie 放行 API**。跨站页面既猜不到 256-bit token，也无法在不触发 CORS 预检的情况下附加自定义头（而本服务端既不返回 `Access-Control-Allow-Origin`，又以 `405` 拒绝 `OPTIONS` 预检）。
     - **第三层（`Origin` 校验）**：对携带 `Origin` 头的浏览器请求，校验其严格匹配 `http://127.0.0.1:<port>` 或 `http://localhost:<port>`，直接拒绝 `Origin: null` 与任意外部源。

3. **静态资产路径穿越（Path Traversal）与任意文件读取**
   - **攻击原理**：本地 HTTP 服务器为了给浏览器下发 `index.html`、`styles.css`、`app.js`，必须把 URL 路径映射到本地文件系统。一旦直接做字符串拼接（如 `webui_dir / url_path`），攻击者即可发送 `/../../.ssh/id_rsa`、`/%2e%2e/cli.py`、双重编码 `/%252e%252e/cli.py`、Windows 反斜杠 `/..%5c__init__.py`、NUL 截断或目录内软链跳出 `webui/`，将扫描器变成任意文件读取器。
   - **逐项防御**：`resolve_static_asset()` 采用**解析前阻断 + 规范化 Containment + 软链检查 + 扩展名白名单**四重关卡：
     1. 最多 3 轮迭代 `unquote()` 解码，每轮均拦截 `..`、`\`、`\x00`、`:` 与 `//`，消灭单/双重编码和 Windows 盘符绕过；
     2. 按 POSIX 分段拒绝 `.`、`..` 与点开头隐藏文件，并逐段检查 `is_symlink()` 阻止软链跳出；
     3. 最终调用 `Path.resolve().is_relative_to(webui_root.resolve())` 验证真实物理路径严格落在 `webui/` 目录树内；
     4. 仅放行 `STATIC_CONTENT_TYPES` 白名单内的前端静态后缀（`.html/.css/.js/.svg/.png/.ico`），并确保整个服务端**不存在任何按路径读取文件内容的 API**（扫描仅返回经 `redactor.py` 脱敏后的结构化告警）。

4. **浏览器侧渲染攻击面（XSS / 点击劫持 / 隐蔽外联）**
   - **攻击原理**：被扫仓库本身可能含恶意构造的 `<script>`、`<iframe>`、`![pixel](https://attacker.example/leak)` 等文本；若前端直接插入 DOM 或未设置安全响应头，扫描器的报告页面反而可能替攻击者执行脚本或向外发包（破坏“扫描过程零联网”红线）。
   - **逐项防御**：前端所有动态文本一律经 `escapeHtml()` 转义后再渲染；服务端所有响应强制下发：
     - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` —— 即使极端情况下出现未转义标记，浏览器也会阻断一切内联脚本与外域请求，并禁止被恶意站点通过 `<iframe>` 嵌入（防点击劫持）；
     - `X-Content-Type-Options: nosniff` —— 防止 MIME 类型嗅探误执行；
     - `Referrer-Policy: no-referrer` —— 防止任何潜在跳转通过 `Referer` 泄露本地 URL 或路径信息；
     - `Cache-Control: no-store` —— 防止敏感扫描报告或带 token 的页面被浏览器落盘缓存。

---

### 2. Token 生命周期与权限拆分设计

本地 Web UI 存在一个经典工程矛盾：**页面 HTML 通过 `<link href="./styles.css">` 与 `<script src="./app.js">` 加载静态资源时，浏览器不会自动附加自定义 HTTP Header**；但如果为了省事让静态资源免鉴权，或者让 Cookie 通杀所有 API，就会削弱安全边界。

本项目的折中方案实现了「零体验损耗 + 最小权限」：
1. **首次进入**：CLI 启动打印 `http://127.0.0.1:<port>/?token=<token>` 并打开浏览器。
2. **权限拆分**：
   - `GET /?token=<token>` 验证通过后，响应附带 `Set-Cookie: crossguard_token=<token>; HttpOnly; SameSite=Strict; Path=/`。
   - 浏览器紧接着拉取 `/styles.css` 和 `/app.js` 时自动携带该 Cookie，`GET` 静态资源校验通过（而未带 token/Cookie 的外部探测一律 `401`）。
   - `app.js` 启动后立即读取 URL 中的 `token` 存入标签页级 `sessionStorage`，随即调用 `window.history.replaceState` **从地址栏抹去 `?token=...`**（降低截屏、肩窥与误复制链接泄露风险；用户按 `F5` 刷新时，`GET /` 凭 `HttpOnly` Cookie 通过，`app.js` 仍从 `sessionStorage` 恢复内存 token）。
   - 所有数据接口（`GET /api/config`、`POST /api/scan`、`GET /api/export`）**只认显式 Header（`X-CrossGuard-Token` / `Authorization: Bearer`）或 Query（`?token=`），绝不认 Cookie**，确保即使在不支持 `SameSite=Strict` 的旧环境中也对 CSRF 完全免疫。
3. **恒定时间比对与日志脱敏**：全部 token 校验使用 `secrets.compare_digest()` 防时序侧信道；`log_message()` 静默抑制默认请求日志，避免 `?token=...` 落入终端回滚缓冲或重定向日志文件。

---

### 3. 零依赖标准库服务器（`ThreadingHTTPServer`）的工程取舍

| 维度 | 第三方框架（FastAPI + Uvicorn / Flask） | Python 标准库 `ThreadingHTTPServer`（本方案） |
|---|---|---|
| **供应链与安装体积** | 需引入 10–30+ 个传递依赖，安全工具自身增加供应链攻击面与版本冲突风险 | **0 第三方依赖**，纯 Python 3.10+ 标准库，`pip install crossagent-guard` 秒装即用 |
| **安全控制透明度** | 中间件/路由层多，默认路径规范化、CORS、文档页（`/docs`）可能引入隐蔽暴露面 | 请求从首字节进入 `do_GET`/`do_POST` 到响应发出全链路不到 350 行代码，每一条安全防线肉眼可审、逐项可测 |
| **并发与状态管理** | 异步事件循环或 WSGI 进程池，适合高并发公网服务 | 本地单用户并发极低；`ThreadingHTTPServer` + `threading.Lock` 保护 `_last_report` 足以避免扫描期间阻塞静态资源拉取，且 `daemon_threads = True` 保证 `Ctrl+C` 秒退 |
| **主动补齐的边界** | 框架内置请求体限制、方法路由与错误处理 | 本实现显式补齐：`64 KiB` JSON 请求体硬上限、严格 `HTTP/1.1` 方法白名单（`PUT/DELETE/PATCH/OPTIONS/HEAD` 全 `405`）、`allow_reuse_address = False`、全响应安全头与结构化 JSON 错误 |
| **诚实边界** | 支持 HTTPS/HTTP2、WebSocket、多用户会话 | 仅定位**本机单用户短生命周期回环工具**，不面向公网部署、不处理多用户并发隔离、不提供 TLS（回环流量不出网卡） |
