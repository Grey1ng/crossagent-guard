# TASK-004 GUI 静态样张（双主题 + 三件套动效）

执行位：Antigravity · Gemini Neon · 高思考（理由：额度优先窗口至 2026-12-27 约 11:35；备选 Qoder · Kimi-K3.2-Flash · 高思考）
分支：task-004-gui-mockup
允许 skills：无。禁止子智能体并行，禁止引入任何第三方依赖、CDN、外部字体、图标库、图片外链（零依赖是产品卖点，页面必须离线可开、零外部请求）。

## 背景与定版（用户 2026-12-26 grill 拍板）
- 形态：本地 Web 界面，最终形态 `crossguard ui` 打开浏览器；本单只做静态样张，不接引擎。
- 功能核心版：路径输入一键扫描、风险仪表、六类分布、findings 筛选、文件分类概览、导出报告（本单假数据演示）。
- 视觉：深浅双主题可切换，默认深色；黑白灰层级 + 青绿一个强调色，风险语义色红/橙/黄/绿。
- 动效三件套（原生复刻，不引 React 组件库）：流光边框、粒子思考球、液态金属标题。参考效果见用户提供的 Libraries.dev 演示（Border beam / Thinking orbs / Metal），只借鉴效果不抄代码。

## 白名单（只改这些）
- src/crossagent_guard/webui/**（静态页面资产，单页即可：index.html 内嵌 CSS/JS 或拆分同目录文件）
- docs/checkpoints/task-004/**（截图与说明）
- handoffs/TASK-004-antigravity.md

禁止：改 cli/engine/rules/reporter/walker、pyproject、README、STATUS、AGENTS/TEAM/ROUTING/需求定版；不接真实扫描接口；不加依赖。

## 页面结构（单页仪表盘）
1. 顶栏：Logo + 「CrossAgent Guard」液态金属标题（鼠标划过局部虹彩点亮，静止时哑光）；右侧主题切换按钮、版本号 v0.2.0-dev 占位。
2. 扫描区：路径输入框（流光边框：平时低调边框，聚焦或扫描中时彩虹光束沿边框流动带柔光）+ 扫描按钮 + exclude 输入（占位演示）。
3. 结果区（假数据用 poisoned 样本真实结果：100 分 CRITICAL、25 命中、INJ5 SEC3 PRIV7 CMD4 EXFIL4 HID2）：
   - 风险仪表：SVG 半环仪表 + 大号分数 + 等级徽标 + raw 分小字。
   - 六大威胁类别分布：横向条形或环形图，带类别名与计数，点击类别可联动筛选 findings（演示交互）。
   - Findings 列表：严重度/类别筛选 chips，每条含规则 ID、严重度徽标、文件路径、证据片段（脱敏样式）、修复建议占位；至少演示 8 条不同类别。
   - 文件分类概览：7 类文件计数卡片（instruction/memory/handoff/skill/mcp-config/script/other-text）。
   - 导出按钮：Markdown / JSON 两个，占位可点但提示样张。
4. 状态演示切换（样张专用，页面角落小按钮，标注 DEMO）：poisoned 结果态 / clean 结果态（0 分 LOW、空 findings 友好空状态）/ 扫描中态（粒子思考球 Canvas 点阵球缓慢旋转呼吸 + 流光边框激活 + 进度文案）。
5. 双主题：CSS 变量驱动，默认深色，切换浅色后全部组件适配（仪表、图表、徽标、动效在浅色下也要好看）；localStorage 记住选择。
6. 动效克制：流光只在聚焦/扫描中，粒子球只在扫描中，液态金属只在标题悬停；尊重 prefers-reduced-motion 关闭动效。图标全部内联 SVG。

## 验收标准（秘书核真实结果）
- 截图四张存 docs/checkpoints/task-004/：深色结果态、浅色结果态、深色扫描中态（粒子球）、clean 空状态；截图须为真实浏览器渲染，秘书逐张看。
- 页面零外部请求（交接中附验证方式与结果，如断网打开正常/开发者工具网络面板截图或等价证据）。
- 本地打开方式写明（直接打开文件或 python -m http.server 一条命令）。
- 交接含原理要点一节：三件套动效各自的原生实现原理、双主题变量设计、TASK-005 接引擎时的安全设计预告（仅绑 127.0.0.1、Host 头校验防 DNS rebinding、随机 token、路径只读扫描），不要简答题。
