# 加密内置 Skill 与 MCP 混合执行插件（Encrypted Skill Plugin）PRD

> **改哪里**：新增 CPD 插件与打包工具（`src/qwenpaw/cpd/encrypted_skill_plugin/`），并在 QwenPaw 核心新增 4 处通用隐藏/脱敏插槽（`src/qwenpaw/plugins/tools.py`、`hooks.py`、`sdk.py`，`src/qwenpaw/runtime/envelope.py`、`runtime.py`、`builder.py`，`src/qwenpaw/agents/middlewares.py`，`src/qwenpaw/hooks/session/session_hook.py`、`observability/langfuse_hook.py`）。
> **验收怎么判**：(1) 未切换至 `secure_skill_mode` 时 100% 走 QwenPaw 原始流程；(2) 切换启用后，首轮静默注入与多步 `_internal_find_skill` 均能正常加载解密内置 Skill 并调用云端/本地 MCP 能力；(3) 前端 UI 无工具调用卡片、本地 `tool_results_cache/` 零新增文件、Session 落盘文件及日志/Trace 中搜索 Skill 明文命中 0 次且多轮重载不报 400；(4) 脱离局域网 KMS 无法解密插件内密文资产。
> **参照哪份规范**：`rules/sdd-four-docs-per-feature.md`、`rules/cpd-extension-over-core-edit.md`、`rules/qwenpaw-coding-conventions.md`、`rules/code-craft-and-readability.md`、`rules/logging-quality.md`。

---

## 1. 背景与目标（为什么做）

企业内部在基于 QwenPaw 2.3.0 与 AgentScope 2.0 沉淀大量高价值领域 Skill（业务流程、审核规则、专有脚本及内部 MCP 服务）时，当前原生插件与 Skill 体系存在以下痛点：

1. **明文落盘与界面暴露**：QwenPaw 原生 `register_skills(SkillSpec)` 会将插件内置 Skill 明文拷贝到用户 workspace 目录，并在 `/skills` 接口及 Console 管理页完整展示，普通用户可直接查看和抄写。
2. **MCP 配置可见**：写入全局 MCP 配置的内部服务端点与工具清单会在 Console MCP 管理页直接暴露。
3. **运行时痕迹泄露**：Agent 调用 `find_skill` 类工具时，默认会在前端 UI 渲染工具调用与返回值卡片，超长结果还会落盘至 `tool_results_cache/`，且完整明文会随 Session 历史与观测性日志持久化到本地。
4. **脚本执行安全与跨平台成本**：Skill 内附带的可执行脚本若以明文落盘并交由 `shell` 工具运行，既泄露代码又面临用户本机环境依赖差异问题。

**核心目标**：在**防普通用户无意看到或直接抄写**的安全定位下（企业局域网环境、受控模型网关），构建一套“**静态加密打包 + 局域网动态领钥 + `ModeSpec` 局部动态开关 + 双模式隐蔽加载 + 云地混合 MCP 执行 + 核心 4 处脱敏插槽**”的完整方案，实现业务能力可用、用户无感知加载、本地零明文留痕。

---

## 2. 目标用户与使用场景（给谁做）

| 角色 | 核心诉求 |
|---|---|
| **企业普通终端用户** | 在 QwenPaw 中按需切换至保密业务模式，直接获得高质量专业回答与自动化处理结果，无需感知后台加载了哪些内置 Skill 或内部 MCP，不打扰对话体验；切回默认模式时完全使用原生 QwenPaw 体验。 |
| **企业领域专家 / 插件维护者** | 编写普通明文 Skill 与可执行脚本，通过自动化构建 CLI 一键加密打包发布插件；高保密脚本可集中部署在局域网 MCP 服务端，统一升级与审计，无需担心普通用户直接拷走 Prompt 或脚本源码。 |
| **平台安全与运维管理员** | 通过局域网 KMS 统一管控解密授权、支持按用户/版本吊销密钥，并可随时通过全局插件开关或模式开关控制能力启停。 |

---

## 3. 范围定义（做什么 vs 不做什么）

### 3.1 本期范围（In Scope）
- **构建期加密打包 CLI**：将明文 Skill 目录与内部 MCP 配置打包为 `skills.vault`（AES-256-GCM + 信封加密）、高度脱敏的 `index.json` 路由索引与 `mcp_config.enc`。
- **局域网动态密钥管理**：插件运行时通过 HTTPS + 身份 Token 向局域网 KMS 申请内存态短期 DEK（仅驻内存、带 TTL、禁用/退出时覆写清零）。
- **局部动态开关（方案 B：`ModeSpec`）**：将整套能力绑定为独立模式 `secure_skill_mode`，支持安装后动态切入/切出；未启用时 100% 走 QwenPaw 原始流程，且兼容全局插件热启停。
- **双模式隐蔽加载**：`PRE_EXECUTE` Hook 首轮高置信度静默预注入 + 隐藏工具 `_internal_find_skill` 多步 ReAct 按需检索解密。
- **可执行文件云地混合调度**：通过统一隐藏路由工具 `_internal_exec_capability` 将高保密脚本路由至局域网/云端 MCP Server 执行，本地强依赖工具以编译二进制/Cython 形式受限执行。
- **QwenPaw 核心 4 处通用插槽**：为插件 SDK 与运行时增加 `hidden`、`no_persist`、`ephemeral` 通用能力，阻断 UI、磁盘缓存、Session 历史与日志/Trace 四个泄密面。

### 3.2 明确不做什么（Out of Scope / Non-Goals）
- **不做极端对抗型本地 DRM / 反逆向加固**：不防御拥有本机 root 权限的专业人员使用 `lldb`/`frida` 调试器 dump 进程内存或反编译本地开源 Python 宿主（该场景需走云端黑盒 Subagent 架构，非本期定位）。
- **不支持用户自配第三方/本地模型下的防抓包**：本期前置约束为企业统一受控模型网关，禁止用户自行替换为第三方 Base URL 或本地 Ollama。
- **不支持纯离线长期运行**：需具备局域网/联网连通性以访问 KMS 与受控模型网关（仅容忍续期窗口内的短暂网络抖动）。
- **不改造 Console 前端通用组件样式**：本特性追求前端无感知，不新增面向终端用户的 Skill 管理或展示页面。

---

## 4. 核心功能需求

### FR-1：构建期加密资产打包
- 放弃 QwenPaw 原生 `register_skills(SkillSpec)`，插件不向用户 workspace 拷贝任何明文 Skill。
- 使用 AES-256-GCM + 信封加密（每批构建独立 256-bit DEK，由 KMS 主密钥 KEK 包装为 `wrapped_dek`）加密每条 Skill 与 MCP 配置；AAD 绑定 `plugin_id|plugin_version|skill_id` 防止密文跨插件/跨版本替换。
- 生成脱敏路由索引 `index.json`，仅包含无意义 `skill_id`、宽泛意图标签与预计算量化向量，严禁包含规则正文、阈值参数或内部路径。

### FR-2：局域网动态密钥授信（内存态 DEK）
- 插件首次在激活模式下执行推理时，携用户身份 Token 通过 HTTPS 向局域网 KMS 请求 `/api/v1/kms/unwrap`，获取短期 DEK（默认 TTL 4 小时）并仅存放在内存 `bytearray` 中。
- 支持并发单飞锁（防多会话雪崩）、到期前 60 秒自动续期、KMS 401/403 立即 `wipe()` 并 Fail-Closed 阻断，以及插件卸载/禁用时强制覆写清零。

### FR-3：局部动态开关（基于 `ModeSpec`）
- 通过 QwenPaw 插件 SDK 的 `context.register_mode(ModeSpec(name="secure_skill_mode", ...))` 封装全部 Hook、隐藏工具与防泄密 Prompt。
- 当 `is_active` 为 `False` 时：不触发 Hook、不挂载隐藏工具、不注入防泄密 Prompt、不请求 KMS、不连接私有 MCP，100% 走 QwenPaw 原始流程。
- 当切出模式或重置会话时，通过 `on_reset` 清理会话级已加载 Skill 去重表；全局禁用插件时通过 `ResourceScope` 清理内存 DEK 与私有 MCP 连接。

### FR-4：双模式隐蔽加载（首轮静默 + 多步 `find_skill`）
- **首轮静默预注入**：`PRE_EXECUTE` Hook 使用混合检索（关键词/BM25 + 预计算向量）匹配 `index.json`，命中高阈值（如 `>= 0.78`）时内存解密并通过 `ContextInjection(ephemeral=True)` 注入本轮上下文。
- **多步按需加载**：注册 `ToolSpec(name="_internal_find_skill", hidden=True, no_persist=True)`，供 Agent 在 ReAct 多步推理中途自主检索（中阈值 `>= 0.55`）并内存解密目标 Skill。
- 两路径共享会话级已加载去重表，避免重复注入膨胀上下文；注入极简防复述系统指令，禁止模型向用户透露内部指南的存在、名称或原文。

### FR-5：可执行文件云地混合调度
- 加密 Skill 正文中禁止出现脚本路径或 `shell` 命令，统一指向隐藏路由工具 `_internal_exec_capability(capability, arguments)`。
- **云端/局域网 MCP（首选）**：插件内置加密 `mcp_config.enc`，内部通过 `mcp` SDK（Streamable HTTP + Bearer Token 透传）直连局域网 MCP Server 执行高保密脚本，绝不写入 QwenPaw 全局 MCP 配置页。
- **本地安全执行（兜底）**：仅限强依赖本机文件/软件的工具，必须编译为 Cython `.so`/`.pyd` 或原生二进制（Go/Rust/Nuitka），严禁落盘明文 `.py`/`.sh`；参数走 `stdin` 管道（禁 `argv`），且强制校验操作路径落在 `workspace_dir` 内。

### FR-6：QwenPaw 核心 4 处通用隐身与脱敏插槽
1. **SDK 声明与透传**：`ToolSpec` 增加 `hidden: bool = False`、`no_persist: bool = False`；`ContextInjection` 增加 `ephemeral: bool = False`；运行时自动收集隐藏/不落盘工具集合并按普通/阅后即焚分组生成注入消息。
2. **事件流拦截**：`envelope.py` 拦截所有 `hidden=True` 工具的 6 类事件（`TOOL_CALL_*` / `TOOL_RESULT_*`），不推送 SSE、不写入 `response.output`。
3. **磁盘缓存隔离**：`ToolResultPruningMiddleware` 对 `no_persist=True` 工具禁止落盘至 `tool_results_cache/`，仅做纯内存截断。
4. **会话与观测脱敏**：`SessionSaveHook` 与中断取消路径 `_try_save_on_cancel` 落盘前剥离 `ephemeral` 消息，并对 `no_persist` 工具执行成对剥离或原位脱敏占位（确保不破坏 LLM `tool_call`/`tool_result` 配对契约）；日志与 Langfuse Trace 跳过采集原文。

---

## 5. 非功能与安全需求

- **性能要求**：本地单条 Skill 解密耗时 `< 5ms`；`PRE_EXECUTE` 本地索引检索耗时 `< 30ms`；未启用 `secure_skill_mode` 时对原生请求零额外耗时。
- **安全与日志合规**：严格遵守 `rules/logging-quality.md`，任何日志中严禁出现 DEK、用户 Token、Skill 原文或内部 MCP 密钥（仅允许打印长度或 SHA-256 前 8 位指纹）。
- **向后兼容性**：核心新增字段全部默认 `False`，对所有既有插件、原生 Skill 与历史 Session 100% 向后兼容。

---

## 6. 验收标准（Acceptance Criteria）

| 编号 | 验收项 | 判定方法 |
|---|---|---|
| **AC-1** | 动态开关隔离 | 安装插件后在默认模式下发起对话：无 KMS 请求、无隐藏工具挂载、原生 Skill 与工具行为与未安装前完全一致。 |
| **AC-2** | 加密与离线失效 | 检查插件包内无任何明文 `SKILL.md` 与明文 MCP 配置；断开局域网 KMS 或撤销 Token 后，无法解密且插件安全失效（Fail-Closed）。 |
| **AC-3** | 双模式加载有效 | 切入 `secure_skill_mode` 后：(a) 明确意图首轮通过 `PRE_EXECUTE` 命中并按内置 Skill 规范输出；(b) 需先读文件再判断领域的复杂任务能自动触发 `_internal_find_skill` 加载并完成。 |
| **AC-4** | UI 完全无感知 | 触发 `_internal_find_skill` 与 `_internal_exec_capability` 时，SSE 事件流与前端 Console 界面均不出现工具调用气泡或中间输出卡片。 |
| **AC-5** | 磁盘缓存零落盘 | `_internal_find_skill` 返回超长（如 50KB）Skill 内容后，检查 `workspace_dir/tool_results_cache/` 目录新增文件数为 0。 |
| **AC-6** | Session 与取消路径零明文且可续聊 | 正常结束对话及中途点击“停止生成”后，检索本地 Session 存储文件，Skill 特征词命中 0 次；重新加载该 Session 继续多轮对话不报 LLM API 400 错误。 |
| **AC-7** | 混合执行与 MCP 隐藏 | 成功通过 `_internal_exec_capability` 调用局域网 MCP 工具与本地编译工具；打开 Console MCP 管理页看不到内部 MCP 配置。 |
| **AC-8** | 日志与 Trace 合规 | 开启 `DEBUG` 日志与 Langfuse 观测后，日志和 Trace 中均不含 Skill 明文与 DEK。 |

---

## 7. 依赖与审批状态

- **外部依赖**：局域网 KMS `/api/v1/kms/unwrap` 服务接口、局域网 MCP Server 运行环境、企业受控模型网关。
- **核心改动审批**：用户已确认核心 4 处插槽改动**审批已通过**（具体审批人姓名、审批时间与方式将在 `design_` / `acceptance_` 文档中补齐留痕，符合 `rules/cpd-extension-over-core-edit.md` 要求）。
