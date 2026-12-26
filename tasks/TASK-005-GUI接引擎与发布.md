# TASK-005 GUI 接引擎：crossguard ui + 0.2.0 发布就绪

执行位：Antigravity · Gemini Neon · 高思考（理由：额度优先窗口至 2026-12-27 约 11:35；备选 Qoder · Kimi-K3.2-Flash · 高思考）
分支：task-005-gui-engine
前置：TASK-004 样张已合并 main（用户确认对味）。
允许 skills：无。禁止子智能体并行，禁止引入任何第三方依赖（运行时与前端均零依赖、零 CDN、零外部请求）。

## 目标
`crossguard ui` 启动本地 Web 界面接真实扫描引擎，样张假数据全部换成真实结果，版本升 0.2.0，合并后由秘书打 tag + Release 触发 PyPI 发布（本单不发布）。

## 白名单（只改这些）
- src/crossagent_guard/**（cli 新增 ui 子命令、新建本地服务器模块、webui 前端接真实数据）
- tests/**（新增服务器/API 测试）
- pyproject.toml（版本 0.2.0、webui 静态资产打包 package_data）
- README.md、README.zh-CN.md（新增 GUI 章节与截图引用）
- .github/workflows/ci.yml（仅自扫 exclude 名单必要调整）
- docs/checkpoints/task-005/**、handoffs/TASK-005-antigravity.md

禁止：改规则语义与评分公式；改威胁模型/需求定版/AGENTS/TEAM/ROUTING/STATUS；发布 PyPI 或建 Release（秘书执行）。

## 功能规格
1. **CLI**：`crossguard ui [--port N] [--no-open] [path]`。标准库 ThreadingHTTPServer，仅绑定 127.0.0.1；默认随机可用端口；启动打印带随机 token 的 URL 并自动打开浏览器（--no-open 不打开）；Ctrl+C 干净退出。给定 path 时页面预填该路径。
2. **API**（全部要求 token 校验，header 或 query 均可）：
   - `GET /` 与静态资产（webui 目录，防路径穿越）。
   - `POST /api/scan`，body JSON {path, excludes[]}，复用现有引擎与评分，返回与 CLI JSON 报告一致结构的数据；路径不存在/不是目录返回 400 与可读错误。
   - `GET /api/export?format=markdown|json` 导出最近一次扫描报告（无扫描记录返回 404）。
3. **本地 Web 安全（本单重点，交接逐项说明实现）**：
   - 只绑 127.0.0.1，永不 0.0.0.0。
   - Host 头校验：只接受 127.0.0.1 / localhost（防 DNS rebinding）。
   - 随机 token（secrets 模块生成）校验全部 API 与页面入口，无 token 返回 401。
   - 不提供任意文件读取接口；静态资产路径规范化防穿越；扫描沿用引擎只读零执行零联网与脱敏。
   - 响应头：Content-Security-Policy（default-src 'self'）、X-Content-Type-Options: nosniff、Referrer-Policy: no-referrer。
4. **前端接真实数据**：移除 DEMO 三态切换与 mock 数据引用（mock-data.js 删除或保留但页面不加载，二选一并在交接说明；若保留，CI 自扫 exclude 保持）；扫描按钮调 /api/scan，扫描中粒子球+流光边框真实等待，错误状态友好提示；导出按钮真实下载；双主题与三件套动效保持样张水准；版本号显示 0.2.0。
5. **打包**：wheel 包含 webui 资产，`pip install` 后 `crossguard ui` 可用；本地构建验证（python -m build 后检查 wheel 内容清单，真实输出存检查点）。

## 验收标准（秘书核真实结果）
- 测试全绿且新增覆盖：无 token 401、非法 Host 拒绝、scan clean 0 分、scan poisoned 六类命中、路径穿越拒绝、导出格式正确。真实 pytest 输出存检查点。
- 真实截图：GUI 扫 poisoned 结果态、clean 结果态（深色即可，浅色一张抽查），存 docs/checkpoints/task-005/。
- CI 三版本全绿（秘书核 Actions 页面）。
- 交接含原理要点一节：本地 Web 攻击面（DNS rebinding/CSRF/路径穿越）与逐项防御、token 设计、零依赖服务器取舍，不要简答题。
