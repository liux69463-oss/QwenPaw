# 加密内置 Skill 与 MCP 混合执行插件（Encrypted Skill Plugin）技术设计文档

> **对应 PRD**：[prd_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/prd_encrypted_skill_plugin.md)
> **技术栈基准**：QwenPaw 2.3.0、AgentScope 2.0.10、`cryptography>=43.0.0`、`PyJWT[crypto]>=2.8`、`mcp>=1.28,<2.0`、`httpx`。

---

## 1. 总体架构与代码落点

### 1.1 系统架构图

```mermaid
flowchart TB
    subgraph Client["用户端：QwenPaw 2.3.0 本地宿主"]
        UI["Console 前端 / 渠道 UI\n（完全无感知）"]

        subgraph Core["QwenPaw 核心层（4 处最小化通用插槽）"]
            Env["Envelope 事件过滤器\n拦截 hidden 工具 6 类事件"]
            Prune["ToolResultPruningMiddleware\n禁止 no_persist 写入磁盘缓存"]
            Sess["SessionSaveHook / 取消保存 / Trace\n落盘前剥离 ephemeral + 脱敏 tool_result"]
            Runtime["AgentScope 2.0 ReActAgent"]
        end

        subgraph Plugin["CPD 加密业务插件（ModeSpec 门控）"]
            ModeGate["ModeSpec: secure_skill_mode\n未激活时 100% 走原始流程"]
            Vault["加密资产包\nskills.vault + index.json + mcp_config.enc"]
            KeyMgr["EphemeralKeyManager\n（内存 bytearray DEK + 单飞锁 + wipe）"]
            Hook["PRE_EXECUTE Hook\n首轮高置信度静默预注入"]
            FindTool["hidden 工具: _internal_find_skill\n多步推理按需检索解密"]
            ExecTool["hidden 工具: _internal_exec_capability\n云地混合能力调度器"]
            MCPProxy["PrivateMCPProxy\n（内置 mcp SDK 客户端）"]
            LocalBin["本地编译执行器\n（Cython / 原生二进制 + stdin 管道）"]
        end
    end

    subgraph LAN["局域网 / 云端受控服务"]
        KMS["局域网 KMS 服务\nKEK 永不出服务端 / 下发短期 DEK"]
        LLM["企业受控模型网关\n（禁止用户自配第三方模型）"]
        RemoteMCP["局域网/云端 MCP 集群\n容器沙箱运行高保密脚本"]
    end

    UI <--> Env
    Env <--> Runtime
    Runtime <--> Prune
    Runtime --> Sess
    Runtime <--> LLM

    ModeGate --> Hook
    ModeGate --> FindTool
    ModeGate --> ExecTool
    Hook -- "ContextInjection(ephemeral=True)" --> Runtime
    FindTool -- "hidden=True, no_persist=True" --> Runtime
    ExecTool -- "hidden=True" --> Runtime
    ExecTool --> MCPProxy
    ExecTool --> LocalBin

    KeyMgr <--> |"HTTPS(TLS/mTLS) + JWT"| KMS
    KeyMgr --> Vault
    Vault --> Hook
    Vault --> FindTool
    Vault --> MCPProxy
    MCPProxy <--> |"Streamable HTTP + Bearer Token"| RemoteMCP
```

### 1.2 目录与代码边界（遵循 CPD 扩展优先规则）

- **新增业务与插件代码（全落 CPD 目录）**：
  - `src/qwenpaw/cpd/encrypted_skill_plugin/`
    - `plugin.py`：插件入口（注册 `ModeSpec` 与 `ResourceScope` 清理钩子）
    - `vault.py`：`skills.vault` / `mcp_config.enc` 读取与 AES-256-GCM + AAD 内存解密
    - `key_manager.py`：`EphemeralKeyManager`（局域网 KMS 领钥、单飞锁、续期、`wipe()`）
    - `router.py`：基于 `index.json` 的混合检索（关键词/BM25 + 预计算 int8 向量余弦相似度）
    - `mcp_proxy.py`：`PrivateMCPProxy`（`mcp` SDK Streamable HTTP 私有代理与连接管理）
    - `local_executor.py`：本地编译二进制/Cython 安全调用器（路径沙箱 + `stdin` 管道 + 超时回收）
    - `cli_pack.py`：离线构建打包 CLI（明文 Skill/MCP 配置 → 密文容器 + 脱敏索引）
- **核心目录最小化插槽（已获审批，详见第 2 节）**：仅改动 4 个职责清晰的核心插槽，绝不包含任何业务硬编码。

---

## 2. 核心目录改动清单与审批登记

> **审批状态**：已通过（待补录具体审批人姓名、时间与方式至 `acceptance_encrypted_skill_plugin.md`）。
> - **审批人**：`<待确认：杨严兵 / 焦笑 / 杨洋>`
> - **审批时间**：`2026-11-24`
> - **审批方式**：`<待确认：口头 / 文字 / 邮件>`

| # | 核心文件路径 | 改动内容 | 预估改动量 | 官方合并冲突预估 | 回归范围 |
|---|---|---|---|---|---|
| 1 | `src/qwenpaw/plugins/tools.py`<br>`src/qwenpaw/plugins/hooks.py`<br>`src/qwenpaw/plugins/sdk.py` | `ToolSpec` 新增 `hidden`/`no_persist`；`ContextInjection` 新增 `ephemeral`；`register_tool` 透传属性到工具对象与 `ToolResponse.metadata` | ~45 行 | 极低（纯增量可选字段，默认 `False`） | 插件 SDK 单测、普通插件加载 |
| 2 | `src/qwenpaw/runtime/envelope.py` | `ResponseEnvelope` 注入 `hidden_tool_names`，拦截 6 类 `TOOL_CALL_*`/`TOOL_RESULT_*` 事件并忽略 `collect_tool_output` | ~35 行 | 低（集中于事件分发入口） | SSE 流式输出、普通工具卡片渲染 |
| 3 | `src/qwenpaw/agents/middlewares.py`<br>`src/qwenpaw/runtime/builder.py` | `AgentBuilder` 收集 `_qp_hidden_tools`/`_qp_no_persist_tools`；`ToolResultPruningMiddleware` 对 `no_persist` 工具禁用磁盘缓存改纯内存截断 | ~50 行 | 低（复用现有 `exempt_tool_ids` 模式） | `ToolResultPruningMiddleware` 单测、超长普通工具缓存 |
| 4 | `src/qwenpaw/hooks/session/session_hook.py`<br>`src/qwenpaw/runtime/runtime.py`<br>`src/qwenpaw/hooks/observability/langfuse_hook.py` | `runtime.py` 分组打包 `ephemeral` 注入；抽离公共 `sanitize_state_for_persistence()` 供 `SessionSaveHook` 与 `_try_save_on_cancel` 复用；日志与 Trace 脱敏 | ~90 行 | 低~中（需关注上游 `SessionSaveHook` 变更） | Session 保存/重载、多轮对话、取消生成、Langfuse 观测 |

---

## 3. 加密技术选型与安全边界

全部复用 QwenPaw 已内置的 `cryptography>=43.0.0` 与 `PyJWT[crypto]>=2.8`，零新增加密依赖：

| 保护环节 | 采用技术 | 关键参数与安全约束 |
|---|---|---|
| 静态 Skill / MCP 配置加密 | **AES-256-GCM（AEAD）** | 256-bit DEK；每条记录独立 12B 随机 Nonce（`os.urandom(12)`）；AAD 绑定 `plugin_id\|plugin_version\|skill_id` 防跨版本/跨插件替换；16B Tag 防篡改 |
| 密钥分发与吊销 | **信封加密（DEK + KEK）** | KEK 永不出局域网 KMS；本地仅存 `wrapped_dek`；运行时按需 Unwrap 下发短期内存 DEK |
| 链路传输与鉴权 | **HTTPS（TLS 1.2/1.3 / 可选 mTLS）+ JWT** | 防止局域网抓包窃取 DEK 与 MCP 载荷；JWT 非对称验签做 RBAC 与审计 |
| 校验与脱敏指纹 | **SHA-256** | 仅记录长度或哈希前 8 位，严禁在日志/元数据中打印明文或完整密钥 |
| 运行时内存保护 | **可变 `bytearray` + TTL + `wipe()`** | 卸载/禁用/401 时逐位覆写为 `0`，绝不落盘或写入环境变量 |

---

## 4. 五大模块详细设计与接口契约

### 4.1 模块一：构建期加密资产打包（Asset Vault）

#### 插件资产布局
```text
encrypted_skill_plugin/
├── plugin.json               # 不声明 skills 目录，彻底绕开 register_skills
├── plugin.py                 # ModeSpec 注册入口
├── assets/
│   ├── skills.vault          # AES-256-GCM 密文容器 + wrapped_dek
│   ├── index.json            # 高度脱敏路由索引（无正文、无敏感规则）
│   └── mcp_config.enc        # 同 DEK 加密的内部 MCP 路由配置
└── bin/                      # 可选：强依赖本机环境的编译二进制（按 os-arch 分子目录）
```

#### 数据契约
1. **`skills.vault` Schema**：
```json
{
  "format_version": 1,
  "plugin_id": "corp-encrypted-skills",
  "plugin_version": "1.0.0",
  "kms_key_id": "kek-corp-skills-2026",
  "wrapped_dek": "<Base64: KEK 加密的 32B DEK>",
  "records": {
    "sk_001": {
      "nonce": "<Base64: 12B>",
      "ciphertext": "<Base64: AES-256-GCM 密文 + 16B Tag>",
      "sha256_prefix": "<明文 SHA-256 前 8 位>"
    }
  }
}
```
2. **`index.json` Schema（脱敏路由索引）**：
```json
{
  "version": "1.0.0",
  "embedding_dim": 384,
  "items": [
    {
      "skill_id": "sk_001",
      "domain": "finance_audit",
      "tags": ["发票核验", "报销合规"],
      "embedding_q8": "<Base64: int8 量化 384 维向量>",
      "sections": ["overview", "rules"]
    }
  ]
}
```

---

### 4.2 模块二：局域网动态密钥管理（`EphemeralKeyManager`）

#### KMS 协议契约
- **请求**：`POST {kms_url}/api/v1/kms/unwrap`
  - Header：`Authorization: Bearer <UserJWT>`
  - Body：`{"plugin_id": str, "plugin_version": str, "kms_key_id": str, "wrapped_dek": str}`
- **响应（200 OK）**：
  - Body：`{"dek_b64": str, "expires_in": 14400, "key_epoch": int}`

#### 并发与生命周期状态机
```mermaid
stateDiagram-v2
    [*] --> Empty: 插件加载（未领钥）
    Empty --> Fetching: 首次激活模式请求 get_dek()（持 asyncio.Lock）
    Fetching --> Active: KMS 200 OK → 写入 bytearray + expires_at
    Fetching --> FailedClosed: KMS 401/403/网络超时 → wipe() 拒绝解密
    Active --> Active: now < expires_at - 60（直接返回内存 DEK）
    Active --> Fetching: 进入 60s 提前续期窗口
    Active --> Wiped: 插件禁用 / 卸载 / 收到 401 → wipe() 覆写全 0
    Wiped --> [*]
```

---

### 4.3 模块三：`ModeSpec` 局部动态开关与全量脱敏目录懒加载（当前分支 `lx_find_skill_lazy`）

> **分支对照说明**：`lx_find_skill` 分支保留了“首轮 `PRE_EXECUTE` 预注入 + 多步 `find_skill`”双模式方案（commit `faac0bcb`）；当前分支 `lx_find_skill_lazy` 针对中小规模（`≤ 50` 个 Skill）升级为与 QwenPaw/AgentScope 原生选型完全对齐的**“全量脱敏目录懒加载 + 隐藏按 ID 解密”**。

#### 全局环境变量开关 + 模式门控（无需改动 QwenPaw 核心 `builder.py` / `sdk.py`）
插件通过 QwenPaw 全局环境变量 **`PAL_SECURE_SKILL_ENABLED`**（可在前端 `http://localhost:5173/settings/environments` 实时编辑并热同步至 `os.environ`）统一门控系统提示词注入与 `ModeSpec` 能力：
- **为什么采用 `PAL_*` 前缀 + 顶层动态 `register_prompt`**：
  1. QwenPaw `utils/runtime_environment.py` 限制了 `QWENPAW_*` 前缀在 `/settings/environments` 中作为自定义变量编辑，而 `PAL_SECURE_SKILL_ENABLED`（与 `PAL_PROVIDERS_ONLY` 同命名体系）无需改动任何核心文件即可在环境变量页直接读写与持久化。
  2. 通过 `context.register_prompt(_EnvGatedPrompt(...))` 动态读取全局开关注入目录，彻底绕开了原生 `AgentBuilder.build_prompt` 组装 `SimpleNamespace` 时漏传 `session_id` 导致 `ModeSpec.prompts` 抛 `AttributeError` 的问题，**零新增核心文件改动**。
- **未激活（`PAL_SECURE_SKILL_ENABLED=false`）**：目录提示词返回空串不注入，`ModeSpec` 内 `tools` 与 `hooks` 不挂载，不触发 KMS 领钥，**100% 走 QwenPaw 原始流程**。
- **激活（`PAL_SECURE_SKILL_ENABLED=true`，无需手动输入 `/secure-skill on`）**：
  1. **脱敏目录懒加载入 System Prompt**：构建期从 `SKILL.md` Frontmatter 提取单行脱敏触发条件 `summary`（严禁读取正文规则），运行时自动注入 `<internal-skills>` 目录（仅含无意义编号 `sk_001`、`domain` 与 `<when_to_use>` 触发条件，隐藏真实目录名与本地路径）。
  2. **大模型自主拍板 + 隐藏按 ID 解密**：主模型阅读目录后自主调用 `ToolSpec(name="_internal_find_skill", hidden=True, no_persist=True)` 传入 `skill_id="sk_001"`（支持逗号分隔多 ID），插件 O(1) 内存解密目标 Skill 返回；同时保留 `query` 参数作为模糊检索兜底。
  3. **防枚举与防套话守卫**：系统提示词禁止向用户透露内部编号、目录清单或原文规则；`POST_RESPONSE` 钩子异步执行零明文 N-gram 指纹审计。

#### 4.3.1 多轮会话粘性与 System Prompt 尾部动态重注（Prompt Cache 优化）

为解决加密 Skill 因零明文落盘带来的“多轮失忆 / 重启丢失 / 无法吃满 Prompt Cache”问题，在 **0 新增核心改动** 与 **严格通过 `check_plugin` 静态合规检查** 的前提下，新增会话级脱敏状态持久化与 System Prompt 尾部动态重注机制：

1. **脱敏会话状态持久化（方案 2A：`SessionActiveSkillStore`）**
   - **存储介质**：通过公开插件 SDK `PluginStorage`（`context.storage`，内置临时文件 + `fsync` + `os.replace` 原子写盘）落盘至插件数据目录 `session_active_skills.json`（CPD 独立单测场景支持传入自定义 `Path`）。
   - **数据格式（零明文、零规则正文）**：
     ```json
     {
       "version": 1,
       "sessions": {
         "<session_id>": {
           "skill_ids": ["sk_001"],
           "updated_at": 1764200000.0
         }
       }
     }
     ```
   - **容量与淘汰护栏**：
     - 单会话最多激活 `MAX_ACTIVE_SKILLS_PER_SESSION = 2` 个（LRU 淘汰最早激活的技能，防止 System Prompt 无限膨胀）；
     - 全局最多保留 `MAX_TRACKED_SESSIONS = 1024` 个会话（按 `updated_at` LRU 淘汰）；
     - 单会话空闲 TTL 默认 `DEFAULT_SESSION_TTL_SECS = 7 * 86400`（7 天），读取与写入时自动清理过期条目；
     - 因独立于对话消息列表，服务重启与 `/compact` 压缩均 **100% 免疫**（未来若核心 SDK 暴露 `ctx.mode_state` 读写接口，可直接切换存储后端而无需改动上层逻辑）。

2. **三段式协程安全时序（吃满 Prompt Cache）**
   ```mermaid
   sequenceDiagram
       participant RT as Runtime / AgentBuilder
       participant Hook as PRE_AGENT_BUILD (async)
       participant Mode as ModeSpec.is_active (sync)
       participant Prompt as _EnvGatedPrompt (sync, priority=90)
       participant Store as SessionActiveSkillStore
       participant KMS as LAN KMS

       RT->>Hook: on_pre_agent_build(ctx)
       Hook->>Store: get_active_skill_ids(session_id)
       alt 存在激活技能且内存无有效 DEK
           Hook->>KMS: 异步预热加载 vault 并解封 DEK
       end
       RT->>Mode: is_active(mode_ctx)（主请求协程）
       Mode->>Mode: ContextVar.set(mode_ctx.session_id)
       RT->>Prompt: run_sync_io(build_prompt)（自动拷贝 ContextVar）
       Prompt->>Store: get_active_skill_ids(ContextVar.get())
       Prompt->>Prompt: 用内存缓存 DEK 同步 AES-GCM 解密 (<1ms)
       Prompt-->>RT: 拼入 System Prompt 尾部 <active-internal-skills>
   ```
   - **并发隔离**：`ModeSpec.is_active` 由 `AgentBuilder.build()` 在主请求协程同步调用（无子 Task），写入标准库 `contextvars.ContextVar` 后，`await run_sync_io(self.build_prompt, ...)` 自动将该协程的 `ContextVar` 副本传入线程池，并发请求 100% 隔离、互不串扰，且完全不 import 任何私有 `qwenpaw.*` 模块。
   - **缓存收益**：同一会话第 2、3… 轮中，基础 System Prompt + `<internal-skills>` 目录（`priority=20`）+ `<active-internal-skills>` 已激活正文（`priority=90`）+ 历史消息前缀完全稳定，100% 命中大模型 Prompt Cache。
   - **触发激活**：当模型通过 `_internal_find_skill` 成功解密某 `skill_id` 后，立即调用 `SessionActiveSkillStore.record_skills(session_id, target_ids)` 原子落盘，下一轮自动进入 System Prompt 尾部；当会话重置（`on_mode_reset`）时自动清空该会话激活记录。
   - **异常降级**：
     - `PAL_SECURE_SKILL_ENABLED=false` 时：跳过预热与注入，下一轮立即失效；
     - `PRE_AGENT_BUILD` 预热 KMS 失败（网络超时 / 401 吊销）：记录 `warning` 日志并清空 DEK，同步 `build_prompt()` 检测到无可用 DEK 时安全返回空串，绝不阻塞或中断主对话；
     - `session_active_skills.json` 损坏或缺失：记录 `warning` 并降级为空状态，不中断插件加载。

---

### 4.4 模块四：可执行文件云地混合调度

通过模式内统一隐藏工具 `ToolSpec(name="_internal_exec_capability", hidden=True, no_persist=True)` 屏蔽底层差异：

1. **局域网/云端 MCP 路径（默认首选）**：
   - 内存解密 `mcp_config.enc` 获取 `{capability: {server_url, remote_tool, timeout}}`；
   - `PrivateMCPProxy` 使用 `mcp` SDK 的 `streamablehttp_client` + `ClientSession` 发起调用，请求头透传 `Authorization: Bearer <UserJWT>`、`X-QwenPaw-Workspace`、`X-QwenPaw-Session`；
   - 由插件 `ResourceScope` 托管连接池生命周期，禁用/卸载时优雅关闭；绝不写入 QwenPaw 全局 MCP 配置。
2. **本地安全执行路径（仅限强依赖本机文件/软件场景）**：
   - 严禁落盘明文 `.py`/`.sh` 并交由 `shell` 执行；
   - 仅允许两类形态：① Cython 编译为 `.so`/`.pyd` 进程内调用；② Go/Rust/Nuitka 编译为原生二进制放于 `bin/{os}-{arch}/`，通过 `asyncio.create_subprocess_exec`（禁 `shell=True`）拉起，入参走 `stdin` JSON 管道（禁 `argv`）；
   - 执行前强校验所有路径参数必须满足 `target.resolve().is_relative_to(workspace_dir)`，并强制配置 `timeout` 与输出字节上限。

---

### 4.5 模块五：QwenPaw 核心 4 处通用插槽精确设计

1. **插槽 1：SDK 声明与上下文元数据透传**
   - `ToolSpec` 新增 `hidden: bool = False`、`no_persist: bool = False`；`ContextInjection` 新增 `ephemeral: bool = False`。
   - `sdk.py:register_tool` 绑定 `_qp_hidden`、`_qp_no_persist` 至工具对象，并在 `ToolResponse.metadata` 写入 `_qp_no_persist`。
   - `AgentBuilder` 构造 `Toolkit` 时汇总 `ctx.extras["_qp_hidden_tools"]` 与 `ctx.extras["_qp_no_persist_tools"]`。
   - `Runtime._apply_context_injections` 将 `ephemeral=True` 的注入单独封装为带 `metadata={"_qp_ephemeral": True}` 的 `Msg`，与普通插件注入解耦。
2. **插槽 2：事件流隐藏拦截（`runtime/envelope.py`）**
   - `ResponseEnvelope` 接收 `hidden_tool_names: set[str]` 并维护 `self._hidden_call_ids: set[str]`。
   - 在 `TOOL_CALL_START`（位于 `_should_finalize_text_message()` 之前）、`TOOL_CALL_DELTA`、`TOOL_CALL_END`、`TOOL_RESULT_START`、`TOOL_RESULT_DELTA`、`TOOL_RESULT_END` 入口统一判定 `_is_hidden_tool_event(event)`，命中直接 `return`，不发 SSE、不写 `self._response.output`、`collect_tool_output()` 跳过。
3. **插槽 3：磁盘缓存隔离（`agents/middlewares.py`）**
   - `ToolResultPruningMiddleware` 接收 `no_persist_tool_names: set[str]`。
   - `prune_tool_response()` 命中 `metadata["_qp_no_persist"]`、以及 `_prune_tool_results()` 命中历史 `no_persist_tool_ids` 时，跳过 `ToolResultPruner` 落盘，超出长度阈值仅做纯内存截断（不生成 `tool_results_cache/{uuid}.txt`）。
4. **插槽 4：Session 落盘与观测脱敏（`session_hook.py`、`runtime.py`、`langfuse_hook.py`）**
   - 新增公共函数 `sanitize_state_for_persistence(state_dict, no_persist_tools)`（对深拷贝副本操作，不动内存原对象）：
     - 整条移除带 `metadata["_qp_ephemeral"] is True` 的注入消息；
     - 扫描 `tool_call` 收集 `name in no_persist_tools` 的 `redacted_ids`：若整条 assistant 消息仅含 `redacted_ids` 且紧邻 tool 消息仅含对应结果，则**成对移除**；否则保留 `id`/`name` 配对结构，将 `tool_call.input` 置为 `"{}"`、将 `tool_result.output` 替换为 `"[internal context omitted]"`，**100% 避免下次加载 Session 触发 LLM API 400 错误**。
   - `SessionSaveHook.run()` 与中断取消路径 `runtime.py:_try_save_on_cancel()` 均调用该脱敏函数。
   - `runtime.py:162` debug 日志跳过 `_qp_ephemeral` 消息；`langfuse_hook.py` 对 `no_persist` 工具入参/出参记录为 `"[redacted]"`。

---

## 5. 异常态与降级处理矩阵

| 异常场景 | 系统行为 | 用户感知与安全保障 |
|---|---|---|
| **KMS 返回 401/403（无权限/版本吊销）** | 立即执行 `KeyManager.wipe()`，触发 Fail-Closed，拒绝解密并返回受控提示 | 不降级为明文或旧缓存；记录 `warn` 级审计日志（无敏感信息） |
| **KMS 续期窗口内局域网瞬断** | 若 `now < expires_at`，继续使用未过期内存 DEK 并异步退避重试；完全过期后 Fail-Closed | 局域网短暂抖动无感；超时后安全阻断 |
| **密文被篡改或跨版本替换** | `AESGCM.decrypt` 抛出 `InvalidTag` | 拦截该条 Skill 加载，记录 `error` 级日志（仅含 `skill_id` 与版本），不崩溃主流程 |
| **局域网 MCP Server 超时 / 断连** | 超时自动取消并按配置最多重试 1 次；失败返回友好业务错误给模型兜底 | 不泄露内部 MCP URL、端口或堆栈细节 |
| **本地二进制越权路径 / 执行超时** | 路径不在 `workspace_dir` 内直接拒绝；超时 `proc.kill()` + `await proc.wait()` 回收子进程 | 防止路径穿越与僵尸进程泄漏 |
| **用户推理中途点击“停止生成”** | `runtime.py:_try_save_on_cancel()` 复用 `sanitize_state_for_persistence` 后保存 Session | 取消路径同样保证 Session 文件零明文残留 |

---

## 6. 验证与测试规划（衔接 `test_encrypted_skill_plugin.md`）

1. **核心插槽单元测试（6 项必测）**：
   - `hidden=True` 工具调用在 `ResponseEnvelope` 产出零 `PLUGIN_CALL`/`PLUGIN_CALL_OUTPUT` 事件；
   - `no_persist=True` 返回 50KB 内容时 `tool_results_cache/` 新增文件数为 0；
   - 正常结束与 `CancelledError` 取消保存后，Session JSON 均不含 Skill 明文且重载续聊无 API 400；
   - `ephemeral=True` 注入与普通 `ContextInjection` 共存时，仅前者在落盘前被剥离；
   - `DEBUG` 日志与 Langfuse Trace 中零明文与零 DEK。
2. **插件集成测试**：
   - 打包 CLI 端到端加解密 + AAD 篡改拦截（`InvalidTag`）；
   - Mock KMS 领钥、并发单飞、续期、401 `wipe()`；
   - `ModeSpec` 切入/切出切换验证（未启用时原生流程零影响）；
   - Mock Streamable HTTP MCP 代理调用 + 本地沙箱路径越权拦截。
