# 加密 Skill 插件基于 Scroll 哲学的历史上下文融合技术设计（Sealed-Envelope Scroll）

> **对应 PRD**：[prd_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/prd_encrypted_skill_scroll.md)
> **配套测试与验收**：[test_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/test_encrypted_skill_scroll.md)、[acceptance_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/acceptance_encrypted_skill_scroll.md)
> **关联前置特性**：[design_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/design_encrypted_skill_plugin.md)、[design_encrypted_skill_v2.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_v2/design_encrypted_skill_v2.md)、[design_encrypted_suite_adaptation.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_suite_adaptation/design_encrypted_suite_adaptation.md)
> **技术栈基准**：QwenPaw 2.3.0、AgentScope 2.0（`ScrollContextManager` + `HistoryStore`）、`cryptography>=43.0.0`（AES-256-GCM）。
> **文档状态**：已定稿，核心最小插槽已获审批通过（见验收报告第 2 节登记）

---

## 1. 背景、痛点与核心设计原则

### 1.1 既有「多轮会话粘性」方案的局限性

既有加密 Skill 插件为满足「全链路零明文落盘」，将所有内部工具标记为 `no_persist=True`、显式注入标记为 `ephemeral=True`。每轮结束落盘时，[session_sanitize.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/session_sanitize.py) 会将工具输出不可逆地抹除为 `"[internal context omitted]"`。为避免第 2 轮立即失忆，插件被迫引入外置 `SessionActiveSkillStore` 将最近激活的 2 个 `skill_id` 在每轮拼接到 `System Prompt` 尾部（`<active-internal-skills>`），由此带来四项反 Scroll 的结构问题：

1. **违背 Working Set 局部性**：用户切换话题后，已激活 Skill 仍常驻 System Prompt 白占上下文预算；而复杂任务若单轮需 ≥3 个 Skill 或通过 `_internal_read_skill_asset` 读取了参考文档，超出上限或未纳入粘性表的资产在第 2 轮直接丢失。
2. **割裂对话时间线因果**：历史消息流中的真实调用点变成空壳占位符，规则正文却脱离上下文位置迁移至全局 System Prompt。
3. **击穿 LLM Prefix Cache**：每当激活新 Skill 或触发 LRU 淘汰，`SystemMsg` 尾部即发生变更，导致整段会话从第 0 个 token 起的 KV Cache 全部失效。
4. **脱离 Scroll 渐进减压与按需 Recall 闭环**：无法享受 Scroll「无压力时原位保留、受压时折叠为轻量指针、驱逐后经里程碑地图按需召回」的统一治理机制。

### 1.2 核心破局公理：Sealed-Envelope Scroll（密封信封式 Scroll）

全面对齐 Scroll 的两大核心公理——**「Context Window 是服务于当前推理步骤的有界 Working Set；`history.db` 中以追加为主的 Event Log 是交互历史的 Durable Source of Truth」**：

| 维度 | 原生明文 Scroll | 加密 Skill（Sealed-Envelope Scroll） |
|---|---|---|
| **运行态内存（Working Set）** | 未折叠/未驱逐消息保持**明文** | 未折叠/未驱逐的静态机密块在**内存中保持真实明文**，使 `ScrollContextManager` 的 Token 计数、压力阈值与折叠收益排序 100% 感知真实体积，且跨轮前缀字节恒定以命中 Prefix Cache |
| **持久化态（Durable Event Log）** | `sessions/*.json` 与 `history.db` 存储**明文** | 机密正文零落盘：持久化介质存储百字节级 **AEAD 密封引用信封（`SealedVaultEnvelope`）**，同时在 `history.db` 的 `content` 列仅写入已公开的 **`name + summary` 检索存根（`public_hint`）** 以打通 FTS5 / CJK `LIKE` 搜索与续写摘要；跨轮重水化与 `recall_history` 召回均须经内存有效 KMS `DEK` 实时鉴权还原 |

### 1.3 已收敛的设计决策边界

1. **彻底废弃 `SessionActiveSkillStore`**：移除 `session_store.py`、`session_active_skills.json` 与 `secure_skill_active_context` 尾部重注机制。
2. **密封重水化资产范围**：**仅对静态加密资产（Skill 正文 + `doc` 文档附件）启用密封重水化与按需召回**；动态执行工具（`_internal_exec_encrypted_script`、`_internal_exec_capability`）输出维持单轮 `no_persist=True` 不可逆脱敏，不引入任何动态密文数据库。
3. **UI 显式选择分级落位（方案 B，`DIRECT_INJECT_SKILL_THRESHOLD = 1`）**：
   - 解析去重后命中 **恰好 1 个 Skill（`len == 1`）**：作为**独立密封 `TextBlock`** 追加至当轮 `UserMsg.content` 末尾（前端无痕隐藏，跨轮原位保活，随轮次驱逐与区间/搜索召回）；
   - 解析去重后命中 **多于 1 个 Skill（`len > 1`）**：不直接注入正文，注入缩小范围的脱敏候选目录 `<selected-native-suites>`，由模型按需调用 `_internal_find_skill` 自然落入 `ToolResultBlock`（享受 Scroll 工具级优先折叠与单点召回）。
4. **公开检索摘要（`public_hint`）入库策略**：复用 `catalog.json` / `index.json` 已向用户公开展示的 Skill/套件 `name + summary`（≤200 字符，剥离内部 `sk_xxx` 与私有附件路径）写入 `history.db` 的 `content` 列，确保 `recall_history(op="search")` 全文/中文检索与 `ContinuationSummary` 完整可用且零机密泄露。

---

## 2. 总体架构与全生命周期流转

### 2.1 系统架构图

```mermaid
flowchart TB
    subgraph Plugin["CPD 加密 Skill 插件 (cpd/encrypted_skill_plugin)"]
        Vault["只读密文容器 skills.vault + index.json + catalog.json"]
        KeyMgr["EphemeralKeyManager (内存 bytearray DEK + KMS 鉴权)"]
        Codec["VaultSealedCodec (qpseal:v1 密封重水化 + public_hint 生成)"]
        PreExec["PRE_EXECUTE Hook (len==1 挂 UserMsg 密封块 / len>1 注入套件子目录)"]
        Tools["隐藏工具组 (_internal_find_skill / _internal_read_skill_asset / exec_*)"]
        Leak["POST_RESPONSE OutputLeakGuard (含 Headline 防泄露扫描)"]
    end

    subgraph Core["QwenPaw 核心层 (通用 SealedPayloadCodec 插槽，零业务耦合)"]
        RehydHook["SessionRehydrate (POST_AGENT_BUILD，早于 Scroll.compress)"]
        ScrollMgr["ScrollContextManager (真实 Token 计量 / Stage3 折叠 / Stage6 驱逐)"]
        Sanitize["Dehydrator (session_sanitize / offloader 落盘脱水)"]
        Serialize["scroll/serialize.py (content 存 public_hint 进 FTS5，metadata 存信封)"]
        Recall["scroll/recall_tool.py (recall_tool / expand / search 鉴权分块重水化)"]
    end

    subgraph Storage["本地持久化层 (机密正文零落盘)"]
        SessJSON["sessions/*.json (未折叠块存 [sealed-working-set] / 已折叠存 [scroll folded])"]
        HistDB["history.db (content 存公开简介存根，metadata 存 qpseal:v1 信封)"]
    end

    KeyMgr --> Codec
    Vault --> Codec
    PreExec --> Codec
    Tools --> Codec
    Codec <-->|"注册 codec_id='enc_skill'"| RehydHook
    Codec <--> Recall

    SessJSON --> RehydHook
    RehydHook --> ScrollMgr
    ScrollMgr --> Serialize
    Serialize --> HistDB
    ScrollMgr --> Sanitize
    Sanitize --> SessJSON
    HistDB --> Recall
```

### 2.2 多轮会话五阶段时序流转

```mermaid
sequenceDiagram
    participant U as 用户 / Console UI
    participant RT as Runtime & Hooks
    participant Plug as VaultSealedCodec (Plugin)
    participant Ag as QwenPawAgent & Scroll
    participant Disk as sessions/*.json & history.db

    Note over U,Disk: 阶段 1：首轮进入历史上下文 (Turn 1)
    U->>RT: 发送请求 (可选携带 encrypted_suites)
    RT->>Plug: PRE_EXECUTE: 若显式命中 ==1 个 Skill，追加独立密封 TextBlock 至 UserMsg
    RT->>Ag: 执行推理，按需调用 _internal_find_skill / _internal_read_skill_asset
    Ag->>Plug: 解密明文 + 生成 {envelope, public_hint} 挂载于 _qp_sealed_blocks
    Ag->>Disk: Scroll 写穿透 history.db (content 写公开简介入 FTS5，metadata 存信封)
    RT->>Disk: SessionSaveHook 脱水保存未折叠块为 "[sealed-working-set]"

    Note over U,Disk: 阶段 2 & 3：未超压跨轮保活 (Turn 2..N)
    U->>RT: 后续轮次提问
    RT->>Disk: SessionLoadHook 加载 state.context
    RT->>Plug: POST_AGENT_BUILD 重水化未折叠的 "[sealed-working-set]" (校验 KMS DEK)
    Plug-->>Ag: 原位恢复字节一致的明文 (100% 命中 Prefix Cache)
    Ag->>Ag: Scroll.compress() 统计真实 Token <= 80% 阈值，保持原位不动

    Note over U,Disk: 阶段 4 & 5：受压折叠/驱逐与按需 Recall (Turn M)
    Ag->>Ag: Token > 80%：旧 ToolResult 折叠为 "[scroll folded]" 或整轮驱逐入地图
    RT->>Disk: 已折叠块保持 "[scroll folded]" 存根，后续轮次不再自动重水化
    Ag->>Disk: 模型按需调用 recall_history(op="recall_tool" | "expand" | "search")
    Disk->>Plug: 读取命中行及整轮 metadata 信封，校验当前会话模式 + DEK 后实时解密
    Plug-->>Ag: 用完整明文替换简介存根并分块返回 (传染 _qp_sealed_blocks，落盘再次脱水)
```

---

## 3. 统一数据契约设计

### 3.1 `qpseal:v1` 密封引用信封规范

由于仅对静态 Vault 资产重水化，信封只封装加密寻址元数据，不存储业务正文。

- **字符串编码格式**：
  ```text
  qpseal:v1:<codec_id>:<base64url_nopad(nonce_12B || aes_256_gcm_ciphertext_and_tag)>
  ```
  其中插件固定注册 `<codec_id> = "enc_skill"`。
- **AEAD 加密参数**：
  - **密钥**：直接使用 `EphemeralKeyManager` 当前内存中的 256-bit `DEK`（KMS 轮换或吊销后旧信封自动失效，符合安全预期）。
  - **Nonce**：每次封装生成 `os.urandom(12)`。
  - **AAD**：`f"{plugin_id}|{plugin_version}|qpseal:v1".encode("utf-8")`，防止跨插件或跨包版本混淆。
- **信封内部明文 JSON 结构（紧凑序列化后仅 ~110B）**：
  ```json
  {
    "v": 1,
    "wrapper": "tool_output",
    "items": [
      { "kind": "skill", "skill_id": "sk_001" }
    ],
    "mcp_capabilities": [],
    "slice": null
  }
  ```
  字段说明：
  - `wrapper`：`"tool_output"`（工具输出）| `"explicit_user_skill"`（`UserMsg` 单 Skill 直注块）| `"scoped_catalog"`（`>1` Skill 时的套件候选目录块）| `"recall_segment"`（`recall_history` 分页召回片段）。
  - `items`：有序引用数组，支持单 Skill、批量 `_internal_find_skill(skill_id="sk_1,sk_2")`、`{"kind": "doc", "skill_id": "sk_001", "path": "references/a.md"}` 或 `{"kind": "suite_scope", "suite_ids": ["suite_01"], "extra_skill_ids": []}`。
  - `slice`：可选 `[start_char, end_char]`，专用于 `recall_history` 单页截断时精确还原对应字符切片。

### 3.2 AgentScope 2.0 消息块级挂载契约（`_qp_sealed_blocks` 与 `public_hint`）

在 AgentScope 2.0 中，`TextBlock` 字段固定为 `['type', 'text', 'id', 'created_at', 'finished_at']`（不含 `metadata`），而 `Msg.metadata` 与 `ToolResultBlock.metadata` 支持任意 JSON 字典并随 `AgentState` 完整序列化。因此全系统统一采用 **`TextBlock.id` 索引映射表**：

> [!IMPORTANT]
> 无论是 `UserMsg.content` 还是 `ToolResultBlock.output`，凡包含需密封重水化的内容，均封装为独立 `TextBlock(id=blk_id, text=plaintext)`，并在其宿主容器（`UserMsg.metadata` 或 `ToolResultBlock.metadata`）中记录 `envelope` 与公开检索提示 `public_hint`：
> ```json
> {
>   "_qp_no_persist": true,
>   "_qp_sealed_blocks": {
>     "<TextBlock.id>": {
>       "envelope": "qpseal:v1:enc_skill:<token>",
>       "public_hint": "Word 文档处理 — 创建、读取、编辑、排版 Word DOCX 文档"
>     }
>   }
> }
> ```

**`public_hint` 生成与安全边界约束**：
- **数据来源**：严格取自 [catalog.json](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/plugins/general/encrypted-skill-plugin/assets/catalog.json) / [index.json](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/plugins/general/encrypted-skill-plugin/assets/index.json) 中已向用户前端公开展示的字段（单段截断至 `≤ 200` 字符）。
- **禁止包含项**：严禁包含内部编号 `sk_xxx`、机密规则正文片段或私有附件相对路径 `path`（`sk_xxx` 与 `path` 仅存在于加密 `envelope` 内部）：
  - Skill 正文：`"<公开展示名> — <公开 summary>"`（批量加载多个时以 `；` 连接并总长截断至 200 字符）；
  - `doc` 附件：`"<所属主 Skill 公开展示名> — 内部参考文档"`（屏蔽具体相对路径）；
  - 多 Skill 套件目录：`"<套件公开名> — <套件公开 summary>"`。

脱水与索引常量定义（位于 [session_sanitize.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/session_sanitize.py)）：
- `SEALED_WORKING_SET_PLACEHOLDER = "[sealed-working-set]"`：表示该块在 `sessions/*.json` 落盘前处于活跃未折叠态，下一轮加载时**需要原位重水化**。
- `SEALED_UNAVAILABLE_PLACEHOLDER = "[internal context unavailable: authorization expired or mode inactive]"`：重水化鉴权失败时的降级文本（若有 `public_hint`，渲染为 `"[sealed: <public_hint> — 详细规范需授权访问]"`）。
- `SEALED_HISTORY_DEFAULT_MARKER = "[sealed internal asset]"`：插件未提供 `public_hint` 时写入 `history.db` `content` 列的默认回退标记；提供时则格式化为 `"[sealed: <public_hint>]"`。

### 3.3 四类业务路径数据映射总表

| 触发场景 | 落位容器 | 内存运行态（Working Set） | `sessions/*.json` 落盘态 | `history.db` 落盘态（支持 FTS5 / `LIKE`） |
|---|---|---|---|---|
| **UI 勾选命中 `== 1` 个 Skill** | 当轮 `UserMsg.content` 追加第 2 个独立 `TextBlock` | `<skill>...解密正文 + 推荐MCP...</skill>` | 该 `TextBlock.text` 脱水为 `"[sealed-working-set]"`，用户原话块保留 | `content` 存 `用户原话 + "\n[sealed: <Skill名 — 简介>]"`；`metadata._qp_sealed_blocks` 存信封 |
| **UI 勾选命中 `> 1` 个 Skill** | 当轮 `UserMsg.content` 追加第 2 个独立 `TextBlock` | `<selected-native-suites>...套件候选清单...</selected-native-suites>` | 同上（`wrapper="scoped_catalog"`，不落盘内部编号清单） | `content` 存 `用户原话 + "\n[sealed: <套件名 — 简介>]"`；随后模型调 `_internal_find_skill` 产生下方工具记录 |
| **`_internal_find_skill` / `_internal_read_skill_asset`** | `ToolResultBlock.output` 内的 `TextBlock` | 解密后的 Skill 正文（含附件清单）或 `doc` 文本 | 未折叠时为 `"[sealed-working-set]"`；已被 Scroll 折叠则保持 `"[scroll folded] ..."`；`tool_call.input` 置 `"{}"` | `content` 存 `"[sealed: <Skill名 — 简介/内部参考文档>]"`；`metadata._qp_sealed_blocks` 存信封 |
| **`_internal_exec_encrypted_script` / `_internal_exec_capability`** | `ToolResultBlock.output` | 当轮执行标准输出 | **不带信封**，单轮落盘直接不可逆脱敏为 `"[internal context omitted]"` | `content` 存 `"[internal context omitted]"`，不可召回 |

---

## 4. 核心模块详细设计

### 4.1 模块一：分级显式注入与前端无痕隔离（插件 `on_pre_execute`）

在 [plugin.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/cpd/encrypted_skill_plugin/plugin.py) 中，将 `DIRECT_INJECT_SKILL_THRESHOLD` 由 `2` 调整为 **`1`**：

1. **当 `len(target_ids) == 1`（单 Skill 套件或单选 Skill）**：
   - 调用 `_key_manager.get_dek()` 解密该 `skill_id` 正文及附件清单，若有 `mcp_capabilities` 拼接推荐提示。
   - 使用 `<skill>...</skill>` 标签包裹文本（与原生 [builtin_commands.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/builtin_commands.py#L700-L732) 格式对齐），生成 `wrapper="explicit_user_skill"` 的 `qpseal:v1` 信封与对应 `public_hint`。
   - **挂载方式**：在当轮最后一条 `UserMsg` 上确保 `metadata[QWENPAW_USER_CONTENT_KEY]` 已备份用户原始输入内容块，随后向 `UserMsg.content` 追加独立 `TextBlock(id=blk_id, text=wrapped_skill_text)`，并写入 `UserMsg.metadata["_qp_sealed_blocks"][blk_id] = {"envelope": envelope, "public_hint": public_hint}`。
   - **前端与重试兼容性**：
     - 历史记录加载时，[utils.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/app/chats/utils.py#L604-L620) 的 `_original_user_message()` 优先读取 `QWENPAW_USER_CONTENT_KEY`（且 `strip_injected_skill_block()` 提供双重正则兜底），前端界面 **100% 只显示用户输入文本与已选套件徽章**。
     - 用户点击「重新生成（Regenerate）」时，回滚边界精准停在该 `UserMsg`，无需任何额外前端改动。
2. **当 `len(target_ids) > 1`（多 Skill 套件）**：
   - **不解密任何 Skill 正文**，调用 `router.format_selected_suites_prompt(...)` 生成 `<selected-native-suites>` 候选范围提示，封装为 `wrapper="scoped_catalog"` 的独立密封 `TextBlock`（`public_hint` 填套件公开名称与简介）挂入当轮 `UserMsg`。
   - 模型阅读套件候选范围后，自主调用 `_internal_find_skill(skill_id=...)`，正文自然落入真实 `ToolResultBlock`（拥有模型合法生成的 `thinking signature` / `reasoning_content`，100% 兼容所有推理模型，且享受 Scroll Stage 3 工具级优先折叠）。

### 4.2 模块二：落盘脱水与加载重水化（Dehydrate & Rehydrate）

#### 1) 通用编解码注册表 `SealedPayloadRegistry`
新增轻量核心模块 `src/qwenpaw/runtime/sealed_payload.py`（纯协议分发，不含加解密依赖）：
```python
@dataclass(frozen=True)
class RehydrateContext:
    workspace_id: str
    session_id: str
    active_modes: frozenset[str]
    source: Literal["working_set", "recall"]

SealedRehydrator = Callable[[str, RehydrateContext], Awaitable[str | None]]
```
插件通过 `PluginContext.register_sealed_codec("enc_skill", handler)` 注册回调，并在插件卸载 `ResourceScope` 时自动注销。

#### 2) 落盘脱水（`sanitize_state_for_persistence` 与 `QwenPawOffloader`）
扩展 [session_sanitize.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/session_sanitize.py)：
- 对深拷贝后的消息列表逐条检查：
  1. **`UserMsg` 含 `_qp_sealed_blocks`**：遍历 `msg["content"]`，若 `block["id"] in sealed_blocks`，将其 `block["text"]` 替换为 `"[sealed-working-set]"`（不动用户自己输入的 `TextBlock`）。
  2. **`ToolResultBlock` 含 `_qp_sealed_blocks`**：
     - 若当前 `output` **已被 Scroll 折叠**（即单文本块且以 `"[scroll folded]"` 或 `"[scroll recall folded]"` 开头）：**保持折叠存根原样不动**，并移除该块上的活跃重水化标记，避免下一轮逆向膨胀；
     - 若**尚未折叠**：将 `sealed_blocks` 命中的子 `TextBlock.text` 替换为 `"[sealed-working-set]"`，配对 `tool_call.input` 置为 `"{}"`。
  3. **无信封的纯 `no_persist` 工具**（如 `_internal_exec_encrypted_script`）：维持现状，直接替换为不可逆的 `"[internal context omitted]"`。
- **修补 `offloader.py` 旁路**：在 [offloader.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/offloader.py#L57-L114) 的 `QwenPawOffloader.offload_context()` 写 `dialog/{YYYY-MM-DD}.jsonl` 前，统一对写出副本执行同一脱水函数，杜绝 `offload_dialog=True` 或 `native` 降级时的明文泄漏。

#### 3) 加载重水化（`SessionRehydrateHook`，`Phase.POST_AGENT_BUILD`）
- **严格执行时序**：注册在 `Phase.POST_AGENT_BUILD`（此时 `AgentBuilder.build()` 已完成 `agent.load_state_dict(ctx.session_state)` 且已解析出本轮 `active_modes`，同时**早于** `AgentExecutor` 启动后的 `ScrollContextManager.compress()`）。
- 扫描 `ctx.agent.state.context` 中文本为 `"[sealed-working-set]"` 且拥有对应信封的 `TextBlock`：
  - 提取信封前缀 `<codec_id>`，并发调用对应 `rehydrate_fn(envelope, RehydrateContext(..., source="working_set"))`；
  - 插件 `VaultSealedCodec` 内部校验：**① `SECURE_SKILL_MODE_NAME in rctx.active_modes`（或全局开关开启）；② `await _key_manager.get_dek()` 成功获取有效内存 DEK；③ AEAD Tag 与 AAD 校验通过**；
  - 成功则原位写回 `TextBlock.text`；任一条件不满足则写回带 `public_hint` 的授权失效提示（Fail-closed）。

### 4.3 模块三：Scroll 写穿透、FTS5 检索存根与续写摘要协同

1. **`history.db` 写穿透与 `public_hint` 索引写入**（[serialize.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/context/scroll/serialize.py#L233-L356)）：
   - 处理非 `tool_result` 消息（如含密封块的 `UserMsg`）：提取 `content` 文本时将 `id in _qp_sealed_blocks` 的密封 `TextBlock` 正文替换为 `"[sealed: <public_hint>]"`（无 `public_hint` 时回退 `"[sealed internal asset]"`），序列化后的 `blocks` 副本中同步替换为该存根，并将 `{"_qp_sealed_blocks": sealed_blocks}` 存入 `LogEntry.metadata`。
   - 处理 `tool_result` 块：若含 `_qp_sealed_blocks`，`LogEntry.content` 与 `LogEntry.blocks` 中对应块文本写入 `"[sealed: <public_hint>]"`，并在 `LogEntry.metadata` 保留 `_qp_sealed_blocks`。
   - **双重检索效果**：机密规则正文 **0 字节**进入 SQLite；而公开的能力名称与功能简介英文词元自动进入 `conversation_history_fts`（FTS5 倒排索引），中文词组自动命中 [memoryspace.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/context/scroll/memoryspace.py#L840-L842) 的 CJK `LIKE` 搜索分支。即使当轮用户提问极简（如“按规范处理附件”），后续仍可通过能力名称或领域关键词精准搜回该轮。
2. **赋能 Scroll 续写摘要（`ContinuationSummary`）且零泄密**：
   - [manager.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/context/scroll/manager.py#L976-L1048) 的 `_summary_archived_records()` 读取 `msg_to_entries(msg)` 与 `history.db` 的 `content` 列。有了 `public_hint` 存根后，摘要模型既能准确知道“在 `[seq:12-15]` 调用了『Word 文档处理』能力完成排版”，写出有意义的阶段摘要，又**完全接触不到任何机密规则原文**。
3. **`ToolResultPruningMiddleware` 协同**：
   - 因密封 `ToolResultBlock` 同时带有 `_qp_no_persist: True`，[middlewares.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/middlewares.py#L863-L868) 继续走纯内存截断 `_truncate_in_memory()`，**0 文件写入 `tool_results/*.txt`**；在默认 `scroll` 策略下阈值放宽至 `50,000` 字节，单篇 Skill 不会被过早截断，交由 Scroll 在 80% 水位时统一做指针折叠。

### 4.4 模块四：受控 `recall_history` 全路径重水化与动态污点传播

当旧轮次的工具结果被折叠为 `[scroll folded]` 指针，或整轮被驱逐进 `[context compressed]` 地图后，模型调用 `recall_history(op="recall_tool" | "expand" | "search")`（[recall_tool.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/context/scroll/recall_tool.py)）：

1. **三类召回入口全覆盖与直接替换策略**：
   - `op="recall_tool"`（按 `tool_call_id` 查表）、`op="expand"`（按 `seq` 区间查表）、以及 `op="search"`（通过 `public_hint` 或对话文本命中 FTS5 / `LIKE` 后，默认 `include_turn=True` 自动带出整轮 `turn` 行列表，见 [memoryspace.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/context/scroll/memoryspace.py#L814-L820)）统一在渲染分页前汇合经过重水化器；
   - 对含 `_qp_sealed_blocks` 的行调用当前 workspace 的 `SealedPayloadRegistry`（`source="recall"`）：
     - **鉴权通过**（当前会话 `secure_skill_mode` 激活 + KMS `DEK` 有效）：**直接用解密后的完整正文替换该块中的 `[sealed: <public_hint>]` 存根**（避免简介存根与完整正文重复消耗 Token）；
     - **鉴权未通过**（如跨到未启用加密模式的普通会话执行 `search`，或 KMS 401/403 吊销）：不解密信封，直接保留可读的 `[sealed: <public_hint> — 详细规范需授权访问]`，模型清楚知晓历史动作而不会盲目重试。
2. **分块输出与动态污点传播（防止召回结果二次漏盘）**：
   - 一旦当前分页内容中包含重水化后的密封片段，`recall_history` 按片段切分为多个 `TextBlock`：普通对话历史行在普通 `TextBlock` 中，密封还原段落在独立 `TextBlock(id=new_blk_id, text=decrypted_slice)` 中（若跨页截断则写入信封 `slice=[start, end]`）；
   - 同时向本次返回的 `ToolChunk.metadata` 写入 `{"_qp_no_persist": True, "_qp_sealed_blocks": {new_blk_id: {"envelope": slice_envelope, "public_hint": public_hint}}}`。
   - **闭环效果**：
     - 当轮模型完整读到召回的历史上下文 + 加密规范；
     - 轮次结束落盘时，普通历史对话行保留，密封片段自动脱水为 `"[sealed-working-set]"`，绝不漏进 `sessions/*.json`、`history.db` 或 `tool_results/*.txt`；
     - 下一轮一旦被消费完毕，Scroll 原生的 `_recall_page_stub`（[manager.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/context/scroll/manager.py#L219-L246)）还会自动将其清理为 `[scroll recall folded] consumed recall page cleared`。
3. **沙箱 `recall_history_python` REPL 天然免疫**：
   - 沙箱子进程直接读取 `history.db` SQLite 文件时，只能看到本已公开的 `public_hint` 与 AES-256-GCM 密文信封；`DEK` 仅存在于宿主主进程内存 `bytearray` 中，子进程无法绕过鉴权解密任何机密正文。

### 4.5 模块五：防泄露补充与废弃代码清理

1. **Scroll Headline（`⟦ ... ⟧`）防泄露加固**：
   - 更新 `ANTI_LEAK_PROMPT`：明确要求生成回复末尾 `⟦ ... ⟧` 检索标题时，仅记录用户业务对象、公开能力名与任务结论，严禁将内部指南编号（`sk_xxx`）、分级阈值或红线原文写入检索锚点；
   - `on_post_response` 中的 `OutputLeakGuard` 对完整助手消息（剥离 headline 之前）执行 n-gram 指纹扫描，命中即打 `warning` 审计日志。
2. **废弃清理清单**：
   - 删除 `src/qwenpaw/cpd/encrypted_skill_plugin/session_store.py` 及其单测；
   - 删除 `plugin.py`（及 `plugins/general/encrypted-skill-plugin/main.py`）中的 `_SessionActiveSkillStore`、`build_active_skills_prompt`、`secure_skill_active_context` Prompt 注册、`on_pre_agent_build` 粘性预热逻辑，仅保留 `secure_skill_lazy_catalog` 静态脱敏目录。

---

## 5. 异常与安全边界矩阵

| 异常 / 攻击场景 | 系统行为与降级预期 |
|---|---|
| **多轮中途 KMS 返回 401/403 吊销权限** | `EphemeralKeyManager` 立即 `wipe()` 清零内存 DEK；下一轮 `SessionRehydrateHook` 及任何 `recall_history` 均无法解密信封，自动降级为 `[sealed: <public_hint> — 详细规范需授权访问]`（Fail-closed） |
| **KMS 瞬时网络抖动（DEK 仍在有效期内）** | 复用内存尚未过期的缓存 DEK 正常完成重水化，对话无感继续；仅在 DEK 已过期且 KMS 不可达时降级提示 |
| **跨到未启用加密模式的普通会话执行 `recall_history`** | `RehydrateContext.active_modes` 不含 `secure_skill_mode`，拒绝解密信封，仅返回普通对话与公开 `public_hint` 简介 |
| **插件资产包升级导致某旧 `skill_id` 被移除或版本变更** | AAD 中 `plugin_version` 不匹配或 `vault.has_skill(sid)` 为 `False`，捕获 `VaultError` 后单块优雅降级为 `[内部指南版本已更新，请按目录重新加载]`，不中断历史会话加载 |
| **用户手动执行 `/compact`** | Scroll 正常驱逐旧轮次至 `[context compressed]` 地图，`history.db` 保留公开 `public_hint` 索引与 `qpseal:v1` 信封；后续可通过 `recall_history(op="expand" \| "search")` 或重新调 `_internal_find_skill` 恢复 |

---

## 6. 代码落点与核心插槽审批清单

> [!WARNING]
> 根据团队规则 `cpd-extension-over-core-edit.md`，本方案将所有 Vault、KMS、AEAD 信封生成/校验、`public_hint` 提取及套件分流逻辑保留在 `cpd/encrypted_skill_plugin/` 内；但为打通持久化脱水/重水化与 Scroll Recall 闭环，需在核心目录新增通用、零业务耦合的 `SealedPayloadCodec` 插槽。**进入编码阶段前，需先获得审批人（杨严兵 / 焦笑 / 杨洋 任一人）明确同意。**

### 6.1 CPD 与独立插件目录改动（免核心审批）

| 路径 | 改动说明 |
|---|---|
| `src/qwenpaw/cpd/encrypted_skill_plugin/sealed_codec.py`（新增） | 实现 `VaultSealedCodec`：`qpseal:v1` AES-256-GCM 信封编解码、公开 `public_hint` 组装（≤200 字，剥离 `sk_xxx` 与私有路径）、会话模式校验、切片裁剪 |
| `src/qwenpaw/cpd/encrypted_skill_plugin/plugin.py` | `DIRECT_INJECT_SKILL_THRESHOLD = 1`；`==1` 挂载 `UserMsg` 独立密封块，`>1` 挂载套件候选目录密封块；`_internal_find_skill` / `_internal_read_skill_asset` 返回带 `{envelope, public_hint}` 的密封块；移除 `SessionActiveSkillStore` 与尾部重注 |
| `src/qwenpaw/cpd/encrypted_skill_plugin/session_store.py` | **整文件移除**（废弃粘性存储） |
| `plugins/general/encrypted-skill-plugin/main.py` | 同步上述 `VaultSealedCodec`、`public_hint` 与 `DIRECT_INJECT_SKILL_THRESHOLD = 1` 逻辑，保持通过 `compliance.check_plugin` |

### 6.2 核心目录最小通用插槽清单（需走第 4 路/第 3 路审批）

| # | 核心文件路径 | 改动内容（对加密插件零感知） | 预估改动量 | 冲突预估与回归范围 |
|---|---|---|---|---|
| 1 | `src/qwenpaw/runtime/sealed_payload.py`（新增）<br>`src/qwenpaw/plugins/tools.py`<br>`src/qwenpaw/plugins/hooks.py`<br>`src/qwenpaw/plugins/sdk.py`<br>`src/qwenpaw/plugins/compliance.py` | 定义通用 `SealedPayloadRegistry`；`ToolResult` 支持密封块元数据透传；`HookResult` 支持向当轮 `UserMsg` 追加密封内容块；`PluginContext` 暴露 `register_sealed_codec()` | ~95 行 | 极低（纯增量可选 API，不影响既有插件） |
| 2 | `src/qwenpaw/runtime/session_sanitize.py`<br>`src/qwenpaw/hooks/session/session_hook.py`<br>`src/qwenpaw/agents/offloader.py` | `sanitize_state_for_persistence` 支持 `_qp_sealed_blocks` 未折叠块脱水为 `[sealed-working-set]`；新增 `SessionRehydrateHook`（`POST_AGENT_BUILD`）回调重水化；`QwenPawOffloader.offload_context` 写盘前统一脱水 | ~85 行 | 低（复用既有持久化钩子入口；覆盖 Session 存取与 `dialog/*.jsonl` 归档单测） |
| 3 | `src/qwenpaw/agents/context/scroll/serialize.py` | `msg_to_entries` 将 `_qp_sealed_blocks` 明文替换为 `[sealed: <public_hint>]` 参与 FTS5 / `LIKE` 与续写摘要，同时将信封映射保存在 `LogEntry.metadata` | ~50 行 | 低（集中在 `msg_to_entries` 序列化边界，回归 Scroll 持久化与摘要单测） |
| 4 | `src/qwenpaw/agents/context/scroll/recall_tool.py`<br>`src/qwenpaw/runtime/builder.py` | `recall_history`（`recall_tool` / `expand` / `search`）遇到 `_qp_sealed_blocks` 时回调 `rehydrate_fn` 直接替换简介存根，按分块返回并传播 `_qp_no_persist` + 切片信封 | ~80 行 | 低~中（需覆盖分页游标、`expand`/`search` 整轮带出及跨会话未授权降级单测） |
