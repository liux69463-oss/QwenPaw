# 加密 Skill 插件融合 Scroll 历史上下文管理（Sealed-Envelope Scroll）PRD

> **改哪里**：CPD 插件侧改造 `src/qwenpaw/cpd/encrypted_skill_plugin/`（新增 `sealed_codec.py`、改造 `plugin.py`、移除 `session_store.py`）及同步打包版 `plugins/general/encrypted-skill-plugin/main.py`；核心侧新增通用零业务耦合 `SealedPayloadCodec` 最小插槽（`src/qwenpaw/runtime/sealed_payload.py`、`session_sanitize.py`、`hooks/session/session_hook.py`、`agents/offloader.py`、`agents/context/scroll/serialize.py`、`agents/context/scroll/recall_tool.py`、`plugins/` SDK 透传）。不涉及前端代码改动。
> **验收怎么判**：(1) 彻底移除 `SessionActiveSkillStore` 与 System Prompt 尾部粘性重注；(2) 单选/单成员套件（`==1` 个 Skill）挂入当轮 `UserMsg` 独立密封块且前端无痕隐藏，多成员套件（`>1` 个 Skill）及主动检索走真实 `_internal_find_skill` / `_internal_read_skill_asset` `ToolResultBlock`；(3) 未达 Scroll 压缩阈值时跨轮原位重水化保活且前缀恒定，超过 80% 阈值时遵循原生 Scroll 折叠为 `[scroll folded]` 指针或驱逐入地图；(4) `sessions/*.json`、`history.db`、`dialog/*.jsonl`、`tool_results/` 全盘 0 字节机密规则正文，同时 `history.db` 写入公开 `name + summary`（`public_hint`）使 `recall_history` 的 `recall_tool` / `expand` / `search`（FTS5 与中文 `LIKE`）均可鉴权恢复；(5) KMS 401/403 吊销或跨入未授权普通会话时立即 Fail-closed 拒绝解密。
> **参照哪份规范**：`rules/sdd-four-docs-per-feature.md`、`rules/cpd-extension-over-core-edit.md`、`rules/qwenpaw-coding-conventions.md`、`rules/code-craft-and-readability.md`、`rules/logging-quality.md`、`rules/pre-commit-independent-review.md`。

---

## 1. 背景与问题陈述（为什么做）

既有加密 Skill 插件为保证「全链路零明文落盘」，将内部工具统一标记为 `no_persist=True`、显式注入标记为 `ephemeral=True`。每轮结束持久化时，历史上下文中的工具输出被不可逆抹除为 `"[internal context omitted]"`。为避免第 2 轮立即失忆，原方案引入外置 `SessionActiveSkillStore` 在每轮向 `System Prompt` 尾部重注最近激活的 2 个 Skill，导致四个突出问题：

1. **违背 Scroll 有界工作集（Working Set）原则**：用户切换无关话题后，旧 Skill 仍长期霸占 System Prompt 预算；而单轮使用超过 2 个 Skill 或通过 `_internal_read_skill_asset` 读取附属文档时，超出或未纳入粘性表的内容在第 2 轮直接蒸发。
2. **破坏对话历史因果链**：实际工具调用轮次被掏空为占位符，规范正文脱离原始轮次迁移至全局 System Prompt。
3. **频繁击穿 LLM Prefix Cache**：粘性列表每次变动都会改写 `SystemMsg` 尾部，导致整段历史上下文的 KV Cache 从头失效。
4. **脱离 Scroll 渐进减压与 Recall 闭环**：无法利用 Scroll「无压力时原位保留、受压时折叠为指针、驱逐后通过 `history.db` Event Log 按需召回」的核心机制。

**核心目标**：抛弃原有的「多轮会话粘性」方案，按照 Scroll 核心思想（Context Window 为有界 Working Set，`history.db` Event Log 为持久化交互真相源），构建 **「内存明文工作集 + 持久化 `qpseal:v1` 密封信封 + 公开简介检索存根」** 的完整闭环。

---

## 2. 目标用户与受益角色（给谁做）

| 角色 | 核心收益 |
|---|---|
| **QwenPaw 终端用户** | 在长会话、多套件切换、复合文档阅读及 `/compact` 压缩后，AI 仍能自然记住或按需找回历史轮次加载过的专业规范，响应更快（Prefix Cache 命中率提升）且界面无内部协议干扰。 |
| **企业安全与资产维护方** | 本地全盘（Session JSON、SQLite、FTS5 索引、工具缓存、归档日志）保持 0 字节机密正文残留；KMS 吊销权限后，跨轮工作集恢复与历史召回均实时断权失效。 |
| **平台研发与维护者** | 加密 Skill 与原生 Skill 统一收敛到同一套 Scroll 上下文生命周期模型，消除双轨状态同步与硬编码 `LRU=2` 限制。 |

---

## 3. 范围定义（做什么 vs 不做什么）

### 3.1 本期范围（In Scope）

1. **通用密封载荷编解码插槽（`SealedPayloadCodec`）**：在核心运行时与 Scroll 序列化/召回边界提供零业务耦合的块级脱水、重水化与动态污点传播能力。
2. **静态加密资产密封重水化**：覆盖 `_internal_find_skill`（Skill 正文 + 内部附件清单）、`_internal_read_skill_asset`（`doc` 附属文档）以及 UI 显式勾选套件/Skill。
3. **UI 显式选择单/多 Skill 分流（`DIRECT_INJECT_SKILL_THRESHOLD = 1`）**：
   - 命中 `== 1` 个 Skill：追加为当轮 `UserMsg.content` 的独立密封 `TextBlock`（前端无痕隐藏）；
   - 命中 `> 1` 个 Skill：注入脱敏套件候选目录 `<selected-native-suites>` 密封块，引导模型按需调用 `_internal_find_skill` 进入 `ToolResultBlock`。
4. **公开检索存根（`public_hint`）与全路径 Recall**：将已公开的 `name + summary` 写入 `history.db` `content` 列，打通 `recall_history` 的 `recall_tool`、`expand`、`search`（FTS5 + 中文 `LIKE`）及 `ContinuationSummary`。
5. **下线旧粘性组件**：彻底删除 `SessionActiveSkillStore`、`session_active_skills.json` 与 `secure_skill_active_context`。

### 3.2 明确不做什么（Out of Scope）

- **不对动态执行输出做跨轮密文持久化与召回**：`_internal_exec_encrypted_script` 与 `_internal_exec_capability` 的标准输出维持单轮消费，落盘直接不可逆脱敏为 `"[internal context omitted]"`，不新建动态密文数据库。
- **不改造 Console 前端 UI**：完全复用前端现有的套件选择器与 [utils.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/app/chats/utils.py) 消息展示清洗机制。
- **不将机密规则正文送入 FTS5 索引或续写摘要模型**：全文检索仅索引本已公开给用户的 `name + summary` 与对话文本，严禁机密规则条款进入倒排词典或明文摘要。

---

## 4. 关键假设与决策取舍记录

### 4.1 关键假设（≤3 条）

1. **静态资产确定性假设**：同一插件版本内，`skills.vault` 中的 `SKILL.md` 与 `doc` 附件内容不可变，因此百字节级的加密寻址信封（`qpseal:v1`）足以在有效 DEK 下 100% 字节级还原原始明文，从而保证跨轮 Prefix Cache 稳定命中。
2. **公开字段边界假设**：打包产物 `catalog.json` / `index.json` 中的套件名与 Skill 展示名（`name`）、功能简介（`summary`）属于已对终端用户公开的非机密信息，可安全作为 `history.db` 的明文检索存根（不含 `sk_xxx` 与私有附件路径）。
3. **主进程内存可信边界沿用假设**：沿用前序版本安全模型，宿主 Python 主进程内存中的 `bytearray` DEK 视为受控可信态，重点防御一切磁盘持久化残留、日志/摘要泄漏、跨会话越权及沙箱子进程旁路读取。

### 4.2 核心设计取舍（谁定的 + 理由）

| 取舍点 | 选定方案 | 决策人与理由 |
|---|---|---|
| 动态工具输出是否支持跨轮重水化 | **否，仅静态 Skill 与 `doc` 附件启用密封重水化** | 需求方（liuxin）确认：脚本/MCP 输出属一次性执行观测，维持单轮脱敏可避免引入动态密文存储膨胀与清理复杂度。 |
| UI 显式勾选（单 Skill）的落位形态 | **方案 B：挂在当轮 `UserMsg` 独立密封 `TextBlock`（不伪造隐藏 `tool_call`）** | 需求方（liuxin）确认：客户端伪造未签名的 `assistant(tool_call)` 在 Claude/Gemini/DeepSeek 等 Thinking 模型下会触发签名/`reasoning_content` 400 校验错误，且干扰前端历史渲染与重新生成边界。 |
| UI 显式直接注入正文的阈值 | **`DIRECT_INJECT_SKILL_THRESHOLD = 1`（`==1` 直注 `UserMsg`，`>1` 走懒加载 `tool_result`）** | 需求方（liuxin）确认：单 Skill 体量小挂 `UserMsg` 最直接；多 Skill 套件交由模型调用真实 `_internal_find_skill` 可自然享受 Scroll 工具级优先折叠与单点召回。 |
| `history.db` 加密行的 `content` 列内容 | **存入公开 `name + summary`（`public_hint`，≤200 字）而非固定空标记** | 需求方（liuxin）提出并确认：两个字段本已向用户展示，零新增泄密风险，同时打通 FTS5 / 中文 `LIKE` 关键词召回并提升 `ContinuationSummary` 摘要质量。 |

---

## 5. 验收标准（Acceptance Criteria）

| 编号 | 验收维度 | 判定标准 |
|---|---|---|
| **AC-1** | **粘性机制彻底下线** | 代码库中无 `SessionActiveSkillStore` 及 `secure_skill_active_context` 残留；运行多轮后插件存储目录不生成 `session_active_skills.json`，`SystemMsg` 在多轮加载新 Skill 后保持恒定不变。 |
| **AC-2** | **分级注入与前端无痕** | UI 勾选单 Skill（`==1`）时追加独立密封 `TextBlock` 至 `UserMsg`，前端历史接口与重新生成（Regenerate）仅展示用户原始文本；勾选多 Skill 套件（`>1`）时注入 `<selected-native-suites>` 引导模型通过 `_internal_find_skill` 加载。 |
| **AC-3** | **跨轮 Working Set 原位保活** | 在未达 Scroll 压缩阈值时，第 1 轮通过 `UserMsg` 直注、`_internal_find_skill`（支持 ≥3 个 Skill）及 `_internal_read_skill_asset` 加载的内容，在第 2..N 轮重载 Session 后 100% 原位恢复字节一致的明文。 |
| **AC-4** | **全链路零机密落盘** | 检查 `sessions/*.json`、`history.db`（含 WAL 与 FTS5 表）、`dialog/*.jsonl`（开启 `offload_dialog=True` 时）及 `tool_results/`，均不包含任何加密 Skill 规则正文、私有附件正文、内部编号 `sk_xxx` 或脚本输出明文。 |
| **AC-5** | **Scroll 阶梯减压协同** | 当上下文超过压缩阈值（或执行 `/compact`）时，旧轮次的加密 `ToolResultBlock` 能被 Scroll 原生折叠为 `[scroll folded]` 指针（且后续轮次保持折叠态不再逆向重水化），更早轮次正常驱逐入 `[context compressed]` 地图，且生成的 `ContinuationSummary` 不包含机密规则原文。 |
| **AC-6** | **全路径 Recall 鉴权恢复与防漏盘** | 模型通过 `recall_history` 执行 `op="recall_tool"`、`op="expand"` 及基于公开名称/简介的 `op="search"`（英文 FTS5 与中文 `LIKE`）均能成功召回完整加密 Skill/附件正文，且召回产生的新 `ToolResultBlock` 自动带 `_qp_no_persist` 与密封标记，落盘时再次脱水不漏盘。 |
| **AC-7** | **实时断权与跨会话/沙箱隔离** | (1) KMS 返回 401/403 吊销后，下一轮重水化与 `recall_history` 均立即 Fail-closed 降级为授权提示；(2) 未开启 `secure_skill_mode` 的普通会话跨会话 `recall_history` 无法解密信封；(3) 沙箱 `recall_history_python` 直查 SQLite 仅能读到公开简介与密文信封；(4) 打包版插件通过 `compliance.check_plugin` 静态合规检查。 |
