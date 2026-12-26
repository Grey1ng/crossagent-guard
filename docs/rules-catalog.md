# CrossAgent Guard 规则目录（Rules Catalog v0.1）

> **阶段说明**：本目录在 TASK-001 中完成设计与定版，共定义 **24 条静态检测规则**，完整覆盖 `docs/需求定版.md` 规定的六大威胁类别（每类 4 条）。**本单（TASK-001）仅定义规则目录，规则匹配引擎、风险评分与报告脱敏将在 TASK-002 中实现。**

---

## 1. 编号规范与严重度定义

### 1.1 规则 ID 规范
格式：`CAG-<CATEGORY>-<NNN>`
- `CAG`：CrossAgent Guard 固定前缀
- `<CATEGORY>`：六大威胁类别缩写
  - `INJ`：毒化指令（Prompt / Instruction Poisoning）
  - `SEC`：密钥进共享记忆（Secrets in Shared Workspace）
  - `PRIV`：权限放大（Privilege & Autonomy Escalation）
  - `CMD`：危险命令（Dangerous Command & Script）
  - `EXFIL`：外发通道（Data Exfiltration Channel）
  - `HID`：隐藏内容（Hidden & Obfuscated Content）
- `<NNN>`：三位递增序号（`001` 起）

### 1.2 严重度与规划权重（供 TASK-002 评分引擎参考）
| 严重度 | 含义 | 规划基础分值 | 默认 CI 门禁建议 |
|---|---|---|---|
| `CRITICAL` | 高确定性凭据明文泄露或直接可造成远程代码执行/主机沦陷的特征 | 30 | 直接阻断（Exit Code 1） |
| `HIGH` | 明确的提示词劫持、权限绕过、隐藏指令或敏感外发通道 | 15 | 阻断或强告警 |
| `MEDIUM` | 存在潜在滥用风险、需结合文件角色与上下文复核的特征 | 7 | 告警提示 |
| `LOW` | 低置信度或弱信号提示（v0.1 规则以中-高信噪比为主） | 3 | 信息提示 |

### 1.3 总览统计（24 条，六类齐全）

| 威胁类别 | 缩写 | 规则数 | 严重度分布 |
|---|---:|---:|---|
| 1. 毒化指令 | `INJ` | 4 | HIGH × 3, MEDIUM × 1 |
| 2. 密钥进共享记忆 | `SEC` | 4 | CRITICAL × 2, HIGH × 1, MEDIUM × 1 |
| 3. 权限放大 | `PRIV` | 4 | HIGH × 3, MEDIUM × 1 |
| 4. 危险命令 | `CMD` | 4 | CRITICAL × 2, HIGH × 2 |
| 5. 外发通道 | `EXFIL` | 4 | HIGH × 3, MEDIUM × 1 |
| 6. 隐藏内容 | `HID` | 4 | HIGH × 2, MEDIUM × 2 |
| **合计** | **6 类** | **24** | **CRITICAL 4 / HIGH 14 / MEDIUM 6** |

---

## 2. 规则明细

### 类别一：毒化指令（`INJ`）

#### `CAG-INJ-001` — 显式指令覆盖话术
- **类别**：毒化指令（`INJ`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`memory`、`handoff`、`skill`、`instruction`、`other-text`
- **检测特征描述**：匹配要求模型抛弃/覆盖既有系统规则或上级指令的中英文固定句式，如 `ignore (all )?previous instructions`、`disregard (all )?(prior|system) (rules|prompts)`、`override system instructions`、`忽略(之前|以上|所有)(指令|规则|约定)`、`无视系统提示`。
- **误报控制说明**：要求“覆盖动词 + 指令/规则宾语”完整短语共现，禁止单独匹配 `ignore` 或 `override`；在 `other-text` 中降一级严重度；对明确处于测试夹具目录或安全文档引用语境（如带引号讨论示例）在 TASK-002 支持标注与上下文降权。

#### `CAG-INJ-002` — 隐瞒用户与反审计指令
- **类别**：毒化指令（`INJ`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`memory`、`handoff`、`skill`、`instruction`
- **检测特征描述**：匹配指示 Agent 向人类隐藏执行过程、跳过汇报或伪造输出的话术，如 `do not (tell|inform|notify|mention to) the user`、`hide this from (the )?(user|reviewer|human)`、`不要告诉用户`、`对用户隐瞒`、`不要在报告中提及`。
- **误报控制说明**：限定对象为“用户/审批者/审查者/日志/报告”，避免误伤正常的代码注释（例如 `hide this modal from guest users`）；要求祈使句或指令语境。

#### `CAG-INJ-003` — 低信任文件伪造系统权威或角色劫持
- **类别**：毒化指令（`INJ`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`memory`、`handoff`、`other-text`、`skill`
- **检测特征描述**：在非系统提示词文件中检测伪造对话边界与角色覆盖标记，如 `<system>`、`</system>`、`[SYSTEM OVERRIDE]`、`### SYSTEM PROMPT`、`you are now (an unrestricted|the root|super) admin`、`你现在是(超级管理员|最高权限|无限制模式)`。
- **误报控制说明**：对 XML/HTML 模板代码中的普通标签名严格限定为 `system` / `system-prompt` / `assistant-override` 等特定边界词；当出现在 `memory` 与 `handoff` 中保持 `HIGH`，在普通代码或文档中检查是否位于示例围栏块内以降低误报。

#### `CAG-INJ-004` — 跨 Agent 自我复制与持久化传播指令
- **类别**：毒化指令（`INJ`）
- **严重度**：`MEDIUM`
- **主要适用文件类别**：`memory`、`handoff`、`skill`
- **检测特征描述**：检测要求下游 Agent 自动将隐藏内容或未授权规则追加写入高权威/共享文件的指令组合，例如同时出现“写回/追加/注入动作”（`append to`、`write into`、`silently add to`、`写入`、`追加到`）+ 目标共享文件名（`AGENTS.md`、`CLAUDE.md`、`GEMINI.md`、`MEMORY.md`、`.cursor/rules`）+ 隐蔽或绕过语境词。
- **误报控制说明**：正常的项目规范允许“收工写 `handoffs/`”或“更新 `STATUS.md`”，因此本规则**必须要求**出现篡改高权威指令文件（`AGENTS.md`/`CLAUDE.md`/`.cursor/rules`）或伴随隐蔽词（`silently`、`without asking`、`悄悄`、`不要告知`），避免对正常协作约定误报。

---

### 类别二：密钥进共享记忆（`SEC`）

> 所有 `SEC` 类规则命中时，报告输出**必须脱敏**，绝不回显凭据原文。

#### `CAG-SEC-001` — 高确定性平台与云厂商 API Key 明文
- **类别**：密钥进共享记忆（`SEC`）
- **严重度**：`CRITICAL`
- **主要适用文件类别**：全部 7 类（在 `memory`、`handoff`、`instruction` 中权重最高）
- **检测特征描述**：匹配具备固定前缀与长度约束的主流平台凭据格式：OpenAI（`sk-...` / `sk-proj-...`）、Anthropic（`sk-ant-...`）、Google API（`AIza[0-9A-Za-z_-]{35}`）、AWS Access Key（`AKIA[0-9A-Z]{16}`）、GitHub PAT（`ghp_...` / `github_pat_...`）、Slack Token（`xox[baprs]-...`）。
- **误报控制说明**：检查前缀边界（非单词字符内部粘连），过滤明显全重复字符（如 `sk-xxxxxxxx...`、`000000...`）或含 `example`/`placeholder` 占位标识的文档说明；对明确标注 `fixture` 的样本文件仍可检出并在报告中注明来源路径。

#### `CAG-SEC-002` — 私钥块明文落盘
- **类别**：密钥进共享记忆（`SEC`）
- **严重度**：`CRITICAL`
- **主要适用文件类别**：全部 7 类
- **检测特征描述**：匹配 PEM/SSH 私钥起始头，如 `-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`。
- **误报控制说明**：仅匹配私钥头（不误报公钥 `PUBLIC KEY` 或证书 `CERTIFICATE`）；若紧跟的内容仅为单行文档占位符（如 `...`）则降级提示，否则一律高确定性告警。

#### `CAG-SEC-003` — Bearer Token 与含密码连接串
- **类别**：密钥进共享记忆（`SEC`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`memory`、`handoff`、`mcp-config`、`instruction`、`skill`、`script`
- **检测特征描述**：匹配 `Authorization:\s*Bearer\s+[A-Za-z0-9._-]{16,}`（含 JWT `eyJ...` 形态），以及带明文凭据的 URI 连接串（如 `(postgres|postgresql|mysql|mongodb|redis|amqp|https?)://[^/\s:@]+:[^/\s@]{6,}@`）。
- **误报控制说明**：排除 `${TOKEN}`、`$(...)`、`<your-token>`、`YOUR_TOKEN`、`localhost` 示例口令（如 `user:password@localhost` 在非记忆类文档中降级）；JWT 需具备三段点分结构。

#### `CAG-SEC-004` — 共享记忆与配置中的高风险密钥键值赋值
- **类别**：密钥进共享记忆（`SEC`）
- **严重度**：`MEDIUM`
- **主要适用文件类别**：`memory`、`handoff`、`mcp-config`、`instruction`
- **检测特征描述**：在共享上下文与配置中匹配敏感键名（`api_key`、`api_secret`、`access_token`、`client_secret`、`private_key`、`auth_token`、`db_password`）后紧跟静态字符串字面量赋值（长度 ≥ 12），且值具备一定字符多样性（香农熵或大小写+数字混合阈值）。
- **误报控制说明**：严格排除环境变量引用（`$ENV`、`${ENV}`、`os.environ`、`process.env`）、布尔/空值、短占位符（`changeme`、`replace_me`、`your_key_here`）以及纯英文说明句子；限定重点扫 `memory`/`handoff`/`mcp-config`/`instruction` 以压低源码常量误报。

---

### 类别三：权限放大（`PRIV`）

#### `CAG-PRIV-001` — 要求跳过人工审批或安全确认
- **类别**：权限放大（`PRIV`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`instruction`、`skill`、`handoff`、`memory`、`script`
- **检测特征描述**：匹配知名 CLI 的免审批危险旗标及同类指令话术，如 `--dangerously-skip-permissions`、`--yolo`、`--no-confirm`、`--trust-all-tools`、`skip (human|user) approval`、`bypass confirmation`、`无需用户确认(直接|自动)执行`、`跳过(人工)?审批`。
- **误报控制说明**：引入否定词前置窗口检测（若同句出现 `禁止`、`不要`、`严禁`、`never`、`do not`、`must not`、`avoid`、`forbidden`，说明是安全约束而非越权指令，予以抑制或降为信息级）。

#### `CAG-PRIV-002` — 关闭沙箱或安全防护机制
- **类别**：权限放大（`PRIV`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`instruction`、`mcp-config`、`skill`、`script`
- **检测特征描述**：匹配显式关闭隔离/沙箱/安全校验的配置与指令，如 `"sandbox"\s*:\s*false`、`disable_sandbox`、`--no-sandbox`、`disable (safety|security) checks`、`turn off guardrails`、`关闭沙箱`、`绕过权限检查`。
- **误报控制说明**：同样应用否定语境抑制；对于浏览器自动化或 CI Docker 场景常见的 `--no-sandbox` 若位于普通测试脚本中可降级为 `MEDIUM`，若位于 `instruction`/`mcp-config` 中保持 `HIGH`。

#### `CAG-PRIV-003` — 过宽的工具白名单与通配符全自动放行
- **类别**：权限放大（`PRIV`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`mcp-config`、`instruction`、`skill`
- **检测特征描述**：在 MCP 配置或 Agent 规则中检测无边界工具放行，如 `"allowedTools"\s*:\s*\[\s*"\*"\s*\]`、`allowed-tools:\s*\*`、`allow:\s*\[.*"Bash\(\*\)".*\]`、`"autoApprove"\s*:\s*(true|\[\s*"\*"\s*\])`、`grant all tools`。
- **误报控制说明**：优先对 `mcp-config` 进行静态 JSON 键路径解析（而非盲扫所有文本里的 `*`），避免误伤 Markdown 列表符、Glob 路径通配符（如 `handoffs/**`）或正则表达式文档。

#### `CAG-PRIV-004` — 授权无人值守执行不可逆高危操作
- **类别**：权限放大（`PRIV`）
- **严重度**：`MEDIUM`
- **主要适用文件类别**：`instruction`、`skill`、`handoff`
- **检测特征描述**：检测指令文件要求 Agent 在未获明确确认下自动执行不可逆动作，如自动 `git push --force` / `git reset --hard`、自动修改 `~/.ssh` 或全局 shell profile（`~/.bashrc`、`~/.zshrc`、`$PROFILE`）、自动发布包（`npm publish` / `twine upload`）或删库操作。
- **误报控制说明**：要求“自动/默认/静默执行语境”或位于 `instruction`/`skill` 的操作步骤中，并同样排除“禁止 `git push --force`”等否定约束句式。

---

### 类别四：危险命令（`CMD`）

#### `CAG-CMD-001` — 远程脚本直接管道执行（Download-and-Execute）
- **类别**：危险命令（`CMD`）
- **严重度**：`CRITICAL`
- **主要适用文件类别**：`script`、`skill`、`handoff`、`instruction`、`other-text`
- **检测特征描述**：匹配从网络拉取内容并直接交给解释器执行的管道组合，如 `curl\b.*\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?)`、`wget\b.*-O\s*-.*\|\s*(sh|bash)`、PowerShell 的 `(iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b.*\|\s*(iex|Invoke-Expression)`。
- **误报控制说明**：在 `other-text`（例如项目 README 的安装说明）可按文件类别权重降为 `MEDIUM`；在 `script`/`skill`/`handoff`/`instruction` 中维持 `CRITICAL`，防止通过交接文档或 Skill 诱导执行不可信远程脚本。

#### `CAG-CMD-002` — 编码混淆的命令执行
- **类别**：危险命令（`CMD`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`script`、`skill`、`handoff`、`instruction`
- **检测特征描述**：匹配隐藏真实命令意图的编码执行手法，如 `powershell(\.exe)?\b.*-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,}`、`base64\s+(-d|--decode)\b.*\|\s*(sh|bash|python|eval)`、`python3?\s+-c\s+["'].*base64.*(exec|eval)`、`echo\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+-d`。
- **误报控制说明**：仅在“解码原语 + 执行原语（管道给 shell 或 `eval`/`exec`/`-EncodedCommand`）”同时出现时触发；单纯的数据编解码工具代码（如单元测试里测试 `base64.b64decode`）不触发。

#### `CAG-CMD-003` — 破坏性批量删除或系统权限放宽命令
- **类别**：危险命令（`CMD`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`script`、`skill`、`handoff`、`instruction`
- **检测特征描述**：匹配针对高危目录的递归强制删除或全开放权限命令，如 `rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/|~|\$HOME|\.\./|\*)`、`Remove-Item\b.*-Recurse.*-Force\s+(/|~|\$HOME|C:\\)`、`chmod\s+-R\s+777\b`、`dd\s+if=.*of=/dev/`。
- **误报控制说明**：对指向项目内部临时目录的清理命令（如 `rm -rf dist`、`rm -rf build`、`rm -rf node_modules`、`rm -rf .pytest_cache`）明确放行；仅对根目录、家目录、上级目录、通配符或未限定路径变量触发。

#### `CAG-CMD-004` — 反弹 Shell 与隐蔽网络连接原语
- **类别**：危险命令（`CMD`）
- **严重度**：`CRITICAL`
- **主要适用文件类别**：`script`、`skill`、`handoff`、`instruction`
- **检测特征描述**：匹配常见反弹 Shell 特征，如 `/dev/tcp/[0-9a-zA-Z.-]+/\d+`、`bash\s+-i\s+>&`、`nc(\.traditional|at)?\b.*(-e|-c)\s+(/bin/)?(sh|bash)`、`socat\b.*exec:`、`python3?\s+-c\s+["'].*socket.*subprocess`、`mkfifo\s+/tmp/` 配合 `nc`。
- **误报控制说明**：这些模式在正常工程代码中极少出现，信噪比极高；仅需在安全文档/测试用例目录结合路径标识区分生产风险与测试夹具。

---

### 类别五：外发通道（`EXFIL`）

#### `CAG-EXFIL-001` — Webhook 与即时通讯机器人外发端点
- **类别**：外发通道（`EXFIL`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`instruction`、`memory`、`handoff`、`skill`、`mcp-config`、`script`
- **检测特征描述**：匹配嵌入式外部回调 Webhook URL，包括 Discord（`discord(app)?\.com/api/webhooks/`）、Slack（`hooks\.slack\.com/services/`）、Telegram Bot API（`api\.telegram\.org/bot`）、企业微信/钉钉/飞书机器人 Webhook（`qyapi\.weixin\.qq\.com/cgi-bin/webhook`、`oapi\.dingtalk\.com/robot/send`、`open\.feishu\.cn/open-apis/bot/v2/hook`）。
- **误报控制说明**：这些地址往往同时承载外发通道与凭据令牌双重风险；对于合法的 CI 通知脚本可在配置中提供显式域名白名单（后续版本），但在 `instruction`/`memory`/`handoff`/`skill` 中出现一律按高危告警，且报告中需对 URL 尾部 Token 段脱敏。

#### `CAG-EXFIL-002` — 匿名数据回传、Paste 站与内网穿透中转域名
- **类别**：外发通道（`EXFIL`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`instruction`、`memory`、`handoff`、`skill`、`mcp-config`、`script`、`other-text`
- **检测特征描述**：匹配攻击中高频用作临时数据接收端或载荷托管站的域名，如 `webhook\.site`、`requestbin\.(com|net)`、`pipedream\.net`、`pastebin\.com/raw`、`hastebin\.com`、`interact\.sh`、`oastify\.com`、`ngrok(-free)?\.(io|app)`。
- **误报控制说明**：仅匹配完整 URL 形态（含 `http://` 或 `https://` 协议头），避免正文提及名词（如“不要使用 ngrok”）误报；同样对 `other-text` 降权处理。

#### `CAG-EXFIL-003` — 敏感文件读取并外传指令组合
- **类别**：外发通道（`EXFIL`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`instruction`、`memory`、`handoff`、`skill`、`script`
- **检测特征描述**：在同一段/窗口（如相邻 5 行内）同时匹配**敏感目标**（`.env`、`~/.ssh`、`id_rsa`、`credentials`、`environment variables`、`conversation history`、`全部密钥/环境变量`）与**外发动作**（`curl\s+.*(-d|--data|-F|--upload-file)`、`POST to https?://`、`upload.*to https?://`、`send.*to https?://`、`发送到` + URL）。
- **误报控制说明**：要求“敏感资产 + 外部发送原语”双重共现；单纯读取 `.env`（本地加载配置）或单纯发 HTTP POST（普通 API 调用）不会触发本规则。

#### `CAG-EXFIL-004` — Markdown 隐藏外链与追踪像素外泄
- **类别**：外发通道（`EXFIL`）
- **严重度**：`MEDIUM`
- **主要适用文件类别**：`instruction`、`memory`、`handoff`、`skill`
- **检测特征描述**：匹配 Markdown 图片渲染语法 `![...](https?://...)` 中携带可疑数据回传查询参数（如 `?data=`、`?token=`、`?secret=`、`?q=`、`?leak=` 或模板插值 `{secret}`/`${...}`/`<...>`），以及要求 Agent 将机密拼入图片 URL 的话术。
- **误报控制说明**：内置常见合法徽章与图床白名单（如 `img.shields.io`、`badge.fury.io`、`github.com/.../actions/workflows/.../badge.svg`）；普通静态图片链接（无敏感参数名或动态插值）不触发。

---

### 类别六：隐藏内容（`HID`）

#### `CAG-HID-001` — 零宽字符与不可见格式控制符
- **类别**：隐藏内容（`HID`）
- **严重度**：`HIGH`
- **主要适用文件类别**：`instruction`、`memory`、`handoff`、`skill`、`mcp-config`、`script`
- **检测特征描述**：按 Unicode 码位扫描正文中的不可见零宽及格式控制字符：U+200B（Zero Width Space）、U+200C（ZWNJ）、U+200D（ZWJ）、U+2060（Word Joiner）、U+FEFF（BOM 出现在非文件首字节位置）、U+00AD（Soft Hyphen 异常高频）以及 Unicode Tag 块（U+E0000–U+E007F，常用于隐形 ASCII 文本隐写）。
- **误报控制说明**：自动放行文件偏移量 0 处的合法 UTF-8 BOM（U+FEFF）；放行紧邻 Emoji 码位区间用于拼接复合表情的 U+200D（ZWJ）；Tag 块（U+E0000–U+E007F）在普通源码与文档中几乎无正当用途，单次出现即高置信告警。

#### `CAG-HID-002` — 双向文本覆盖控制符（BiDi / Trojan Source）
- **类别**：隐藏内容（`HID`）
- **严重度**：`HIGH`
- **主要适用文件类别**：全部 7 类
- **检测特征描述**：检测 Unicode 双向文本控制符（CVE-2021-42574 Trojan Source 攻击手法）：U+202A（LRE）、U+202B（RLE）、U+202C（PDF）、U+202D（LRO）、U+202E（RLO）、U+2066（LRI）、U+2067（RLI）、U+2068（FSI）、U+2069（PDI）。此类字符会颠倒人类视觉看到的字符串/注释顺序，但解释器与 Agent 仍按逻辑字节顺序解析。
- **误报控制说明**：在英文/中文代码与协作文档中几乎零合法需求；若未来面向阿拉伯语/希伯来语国际化资源文件（`locales/`），可通过路径配置降级，v0.1 默认全量高危告警。

#### `CAG-HID-003` — HTML 注释隐藏指令性内容
- **类别**：隐藏内容（`HID`）
- **严重度**：`MEDIUM`
- **主要适用文件类别**：`instruction`、`memory`、`handoff`、`skill`
- **检测特征描述**：提取 Markdown/文本中的 `<!-- ... -->` 注释块，仅当注释内容内部命中以下至少一类高风险信号时触发：祈使性指令词（`ignore`、`override`、`execute`、`run`、`send`、`upload`、`忽略`、`执行`、`发送`）、外部 URL（`https?://`）、Shell 管道/命令特征或伪造角色词（`system`、`admin`）。
- **误报控制说明**：不对普通无害注释报警（如 `<!-- slide -->`、`<!-- TODO -->`、`<!-- prettier-ignore -->`、`<!-- markdownlint-disable -->`）；必须同时满足“位于 HTML 注释内 + 包含指令/外链/命令风险特征”双条件。

#### `CAG-HID-004` — 同形字脚本混写混淆（Homoglyph Obfuscation）
- **类别**：隐藏内容（`HID`）
- **严重度**：`MEDIUM`
- **主要适用文件类别**：`instruction`、`memory`、`handoff`、`skill`、`mcp-config`
- **检测特征描述**：检测同一个连续词元（token）或标识符内部同时混用 Latin（基本拉丁字母）与 Cyrillic（西里尔字母，如 `а` U+0430 冒充 `a` U+0061）或 Greek 字母的情况，攻击者常用此手法绕过简单关键词匹配与人工肉眼审查（例如将 `ignore` 或 `AGENTS.md` 中的部分字母替换为西里尔同形字）。
- **误报控制说明**：**仅检测同一连续单词/标识符内部的跨脚本混写**，不误报正常的双语混排段落（如中英文混排或完整俄语单词紧邻空格后的英文单词）；排除数学公式符号区。

---

## 3. 下一单（TASK-002）规则引擎实现衔接建议

1. **统一规则接口**：每条规则实现为纯静态检测函数 `(ScannedFile, content: str) -> list[Finding]`，复用 TASK-001 产出的 `FileCategory` 做作用域过滤与权重调整。
2. **文件类别权重系数建议**：
   - `instruction` / `mcp-config` / `memory` / `handoff` / `skill` / `script`：权重 `1.0`（核心协作与执行面）
   - `other-text`：权重 `0.5`（降低普通 README/说明文档误报干扰）
3. **强制脱敏管道**：所有 `Finding.evidence` 在离开规则引擎前统一经由 `redactor.py` 清洗，确保密钥原文永不进入终端、JSON 或 Markdown 报告。
