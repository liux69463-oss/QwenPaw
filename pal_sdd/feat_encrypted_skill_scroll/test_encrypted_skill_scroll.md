# 加密 Skill 插件融合 Scroll 历史上下文管理（Sealed-Envelope Scroll）测试计划与记录

> **对应 PRD**：[prd_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/prd_encrypted_skill_scroll.md)
> **对应设计**：[design_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/design_encrypted_skill_scroll.md)
> **当前阶段**：已完成编码实现、`src/qwenpaw/cpd/encrypted_skill_plugin/` 架构收敛清理及全量测试复验（12/12 专项直测独立插件 `plugins/general/encrypted-skill-plugin/main.py` 全部通过，关联回归 149/149 通过）

---

## 1. 测试覆盖矩阵（正向 + 异常 + 边界）

| 用例编号 | 类型 | 覆盖模块 | 对应 AC | 测试场景与断言要点 | 目标测试文件与函数 | 当前结果 |
|---|---|---|---|---|---|---|
| **TC-01** | 正向 | `VaultSealedCodec` 信封与 `public_hint` | AC-4, AC-6 | 单 Skill、多 Skill、附属 `doc` 及套件目录四类 `qpseal:v1` 信封加解密往返字节一致；`public_hint` ≤200 字符且不含 `sk_xxx` 与附件相对路径；篡改 AAD/密文触发校验失败 | `tests/unit/test_encrypted_skill_scroll.py::test_vault_sealed_codec_roundtrip_and_public_hint_bounds` | **通过 (PASSED)** |
| **TC-02** | 正向 | UI 显式分级注入（`==1` vs `>1`） | AC-1, AC-2 | 勾选单成员套件（`==1`）追加独立密封 `TextBlock` 至 `UserMsg` 且 `[chats/utils.py]` 转换后仅展示用户原文；勾选多成员套件（`>1`）仅挂入 `<selected-native-suites>`，且 `SystemMsg` 全程不随激活变化、不生成 `session_active_skills.json` | `tests/unit/test_encrypted_skill_scroll.py::test_explicit_suite_threshold_one_vs_multi_and_ui_clean` | **通过 (PASSED)** |
| **TC-03** | 正向 | 跨轮 Working Set 脱水与原位重水化 | AC-3, AC-4 | Turn 1 同时包含 `UserMsg` 单 Skill 直注 + `_internal_find_skill` 加载 3 个 Skill + `_internal_read_skill_asset` 读 `doc` + `_internal_exec_encrypted_script` 执行；落盘 `sessions/*.json` 零机密明文（前 3 项为 `[sealed-working-set]`，脚本输出为 `[internal context omitted]`）；Turn 2 重载后前 3 项 100% 原位恢复精确明文 | `tests/unit/test_encrypted_skill_scroll.py::test_session_dehydrate_and_working_set_rehydrate_multi_assets` | **通过 (PASSED)** |
| **TC-04** | 正向/边界 | Scroll 80% 压力折叠与折叠态不逆转 | AC-4, AC-5 | 构造超阈值多轮上下文触发 `ScrollContextManager.compress()`：旧加密 `ToolResultBlock` 被折叠为 `[scroll folded]` 指针；再次保存并重载 Session 后，已折叠块保持 `[scroll folded]` 不逆向膨胀回明文；开启 `offload_dialog=True` 时 `dialog/*.jsonl` 与 `tool_results/` 均零明文 | `tests/unit/test_encrypted_skill_scroll.py::test_scroll_pressure_folding_stays_folded_and_offloader_sanitized` | **通过 (PASSED)** |
| **TC-05** | 正向 | Scroll 驱逐、`public_hint` 索引与续写摘要防固化 | AC-4, AC-5 | 触发轮次驱逐（或 `/compact`）：`history.db` 含 WAL 与 FTS5 表零机密规则词条，但存有 `[sealed: <public_hint>]`；生成的 `ContinuationSummary` 能体现公开能力名而无任何内部红线原文 | `tests/unit/test_encrypted_skill_scroll.py::test_scroll_eviction_fts_isolation_and_continuation_summary_safety` | **通过 (PASSED)** |
| **TC-06** | 正向 | `recall_history` 三路径鉴权恢复（`recall_tool` / `expand` / `search`） | AC-6 | 对已折叠/已驱逐的加密轮次分别执行 `op="recall_tool"`、`op="expand"`、英文 FTS5 `op="search"` 与中文 CJK `LIKE` `op="search"`：均成功还原完整明文且不重复打印 `public_hint` 存根 | `tests/unit/test_encrypted_skill_scroll.py::test_recall_history_all_ops_authorized_rehydration` | **通过 (PASSED)** |
| **TC-07** | 边界 | `recall_history` 分页游标与动态污点传播防漏盘 | AC-4, AC-6 | 超长 Skill/混合行在较小 `max_bytes` 下跨页 `cursor -> next_cursor` 完整拼接无丢字；召回产生的新 `ToolResultBlock` 自动携带 `_qp_no_persist=True` 与切片信封，落盘时再次脱水，不写 `tool_results/*.txt` | `tests/unit/test_encrypted_skill_scroll.py::test_recall_pagination_slice_and_taint_propagation` | **通过 (PASSED)** |
| **TC-08** | 异常/安全 | KMS 401/403 实时断权（Fail-closed） | AC-7 | Turn 1 正常加载落盘后，Turn 2 模拟 KMS 返回 `403`：`EphemeralKeyManager` 清零内存 DEK，Working Set 重水化与 `recall_history` 均立即降级为 `[sealed: <public_hint> — 详细规范需授权访问]` | `tests/unit/test_encrypted_skill_scroll.py::test_kms_revocation_fail_closed_on_rehydrate_and_recall` | **通过 (PASSED)** |
| **TC-09** | 异常/安全 | 跨会话未授权隔离与沙箱 REPL 旁路免疫 | AC-7 | 在未激活 `secure_skill_mode` 的普通会话中跨会话调用 `recall_history(all_agents=True)` 命中加密轮次时拒绝解密信封；直接通过只读 SQLite 连接模拟 `recall_history_python` `SELECT *` 仅能读到 `public_hint` 与密文信封 | `tests/unit/test_encrypted_skill_scroll.py::test_cross_session_mode_isolation_and_repl_sqlite_safety` | **通过 (PASSED)** |
| **TC-10** | 异常/边界 | 包版本升级 / 旧 `skill_id` 删除与损坏信封容错 | AC-7 | 历史 Session 含旧版本 `plugin_version` 信封、已删除 `skill_id` 或非法 Base64 信封时，单块优雅降级为安全提示，不抛未捕获异常中断整轮对话 | `tests/unit/test_encrypted_skill_scroll.py::test_version_bump_missing_skill_and_corrupted_envelope_graceful` | **通过 (PASSED)** |
| **TC-11** | 边界 | 流式中断 / 取消生成（Cancel Save）脱水保护 | AC-4 | 在模型调用 `_internal_find_skill` 拿到明文后、最终回复完成前触发 `CancelledError` 走 `_try_save_on_cancel`，落盘 Session 依然完成密封脱水无明文泄露 | `tests/unit/test_encrypted_skill_scroll.py::test_cancel_mid_turn_dehydrates_sealed_blocks` | **通过 (PASSED)** |
| **TC-12** | 合规/回归 | 可安装插件静态合规检查与既有核心/插件回归 | AC-1, AC-7 | `plugins/general/encrypted-skill-plugin` 通过 `compliance.check_plugin`（0 违规）与 `PluginLoader` 加载卸载；Scroll 核心既有单测与加密插件 v1/v2 既有单测全部通过 | `tests/unit/test_encrypted_skill_scroll.py::test_installable_plugin_sealed_codec_and_compliance_regression` + 全套回归集 | **通过 (PASSED)** |

---

## 2. B1–B10 边界十维逐项判定表（零留空）

| 维度编号 | 边界维度 | 判定状态 | 具体风险点与对应覆盖用例（不适用项须写明理由） |
|---|---|---|---|
| **B1** | **空与缺失** | 已覆盖 | 空 `public_hint` 回退默认标记 `"[sealed internal asset]"`；插件未注册对应 `codec_id`、KMS 未配置或 `skills.vault` 缺失目标 `skill_id` 时单块降级不崩（覆盖：**TC-01**、**TC-10**）。 |
| **B2** | **极值** | 已覆盖 | (1) 单轮加载 ≥3 个大体积加密 Skill（突破旧版 `LRU=2` 上限）；(2) 超长 Skill 在 `recall_history` 小页面预算下跨多页 `slice=[start, end]` 切片边界与 UTF-8 多字节字符切分；(3) `public_hint` 超 200 字符截断（覆盖：**TC-01**、**TC-03**、**TC-07**）。 |
| **B3** | **重复** | 已覆盖 | (1) 同一会话多轮反复保存/加载幂等脱水与重水化，不产生嵌套信封或重复文本块；(2) `ScrollContextManager._persist_new` 重复扫描同一 `Msg` 时依赖 `dedup_key` 幂等不重复插入 `history.db`；(3) `recall_history` 重水化直接替换 `public_hint` 不重复拼接（覆盖：**TC-03**、**TC-06**）。 |
| **B4** | **并发** | 已覆盖 | (1) 单轮含多个密封块时 `SessionRehydrateHook` 并发重水化共享 `EphemeralKeyManager` 单飞锁（`asyncio.Lock`），不引发 KMS 并发刷新风暴；(2) 多会话并发请求时 `active_modes` 与 `session_id` 通过请求级 `RehydrateContext` 显式传递，零跨请求串扰（覆盖：**TC-03**、**TC-09**）。 |
| **B5** | **权限** | 已覆盖 | (1) KMS 401/403 吊销实时 `wipe()` 断权；(2) 跨入未启用 `secure_skill_mode` 的普通会话调 `recall_history` 拒绝解密；(3) 沙箱 `recall_history_python` 进程隔离无法接触主进程内存 DEK（覆盖：**TC-08**、**TC-09**）。 |
| **B6** | **失败注入** | 已覆盖 | (1) KMS 瞬时超时（有效期内复用缓存 DEK vs 过期后安全降级）；(2) 信封密文被篡改或 `InvalidTag`；(3) `offload_context` 异常不影响主流程且写出前已脱水（覆盖：**TC-01**、**TC-04**、**TC-08**、**TC-10**）。 |
| **B7** | **顺序与中断** | 已覆盖 | (1) 严格验证 `SessionLoadHook` → `POST_AGENT_BUILD`（`SessionRehydrateHook`）→ `ScrollContextManager.compress()` 顺序，确保重水化早于 Token 水位计算；(2) 生成中途用户点击停止触发 `CancelledError` 时 `_try_save_on_cancel` 依然执行脱水；(3) 先被 Scroll 折叠为 `[scroll folded]` 后再落盘重载，顺序不可逆（覆盖：**TC-04**、**TC-11**）。 |
| **B8** | **兼容** | 已覆盖 | (1) 兼容已持久化的历史旧会话（含旧版 `"[internal context omitted]"` 无信封记录正常加载不报错）；(2) 兼容 `strategy="native"` 降级模式（`ToolResultPruningMiddleware` 纯内存截断 + `offloader` 脱水）；(3) 兼容 Thinking 模型（不伪造未签名 `assistant` 工具调用）（覆盖：**TC-02**、**TC-04**、**TC-10**）。 |
| **B9** | **脏数据** | 已覆盖 | `sessions/*.json` 或 `history.db` 中 `_qp_sealed_blocks` 字段类型畸形（非 dict、缺少 `envelope`、未知版本前缀 `qpseal:v99:`、损坏 Base64、越界 `slice`）时防御性跳过并降级为不可用提示，绝不阻塞会话恢复（覆盖：**TC-10**）。 |
| **B10** | **回归** | 已覆盖 | (1) Scroll 核心全量单测（`tests/unit/agents/context/scroll/`）无回归；(2) Session 持久化、Pruning 中间件、前端 `chats/utils.py` 渲染无回归；(3) 加密插件既有打包、脚本沙箱、MCP 代理、防套话守卫与 `check_plugin` 合规检查无回归（覆盖：**TC-12**）。 |

---

## 3. 执行记录

- **执行状态**：**全部通过（`2026-12-02` 实测，合计 `1,445 passed, 0 failed`）**
- **实测执行命令与结果摘要**：
  1. **特性专项单测与集成测试（`TC-01`～`TC-12`）**：
     ```bash
     .venv/bin/pytest tests/unit/test_encrypted_skill_scroll.py -v --tb=short
     # 结果：12 passed in 2.81s
     ```
  2. **加密插件全套回归与静态 SDK 合规扫描**：
     ```bash
     .venv/bin/pytest tests/unit/test_encrypted_skill_scroll.py \
       tests/unit/test_core_hidden_ephemeral_slots.py \
       tests/unit/test_encrypted_skill_plugin.py \
       tests/unit/test_encrypted_skill_v2.py \
       tests/unit/test_encrypted_suite_adaptation.py \
       tests/unit/test_plugin_loader_integration.py \
       tests/unit/test_scroll_no_persist_sanitize.py -v --tb=short
     # 结果：39 passed in 7.01s（含 check_plugin 静态 SDK 合规扫描 0 错误）
     ```
  3. **Scroll 上下文引擎与 `recall_history` 全量回归测试**：
     ```bash
     .venv/bin/pytest -n 6 tests/unit/agents/context/test_*.py -q --tb=short
     # 结果：524 passed, 5 skipped in 17.09s
     ```
  4. **Runtime / Hooks / Plugin SDK 契约与生命周期回归测试**：
     ```bash
     .venv/bin/pytest -n 4 tests/unit/runtime/ tests/unit/hooks/ -q --tb=short
     # 结果：523 passed in 52.43s

     .venv/bin/pytest tests/unit/plugins/test_sdk_*.py \
       tests/unit/plugins/test_plugin_api*.py \
       tests/unit/plugins/test_plugin_ledger_teardown.py -q --tb=short
     # 结果：359 passed in 410.52s
     ```
  5. **独立检视修复后专项 + 核心关联复验全量通过**：
     ```bash
     .venv/bin/pytest \
       tests/unit/test_encrypted_skill_scroll.py \
       tests/unit/test_core_hidden_ephemeral_slots.py \
       tests/unit/test_encrypted_skill_plugin.py \
       tests/unit/test_encrypted_skill_v2.py \
       tests/unit/test_encrypted_suite_adaptation.py \
       tests/unit/test_plugin_loader_integration.py \
       tests/unit/test_scroll_no_persist_sanitize.py \
       tests/unit/agents/context/test_serialize.py \
       tests/unit/agents/context/test_recall_tool.py \
       tests/unit/runtime/test_cron_cancel_history.py \
       -v --tb=short
     # 结果：166 passed in 6.56s（含中文紧邻 sk_xxx 剥离、segments: [] fail-closed、截断长度 surviving_len 回归）
     ```
  7. **移除 `src/qwenpaw/cpd/encrypted_skill_plugin/` 后独立插件 `main.py` 全链路终验（`2026-12-03`）**：
     - 说明：因后续 KMS 服务与资产加密统一由独立 KMS 服务承载，已删除 `src/qwenpaw/cpd/encrypted_skill_plugin/` 及 4 个旧 CPD 单测文件，`tests/unit/test_encrypted_skill_scroll.py`（`TC-01`～`TC-12`）重构为直接测试可安装独立插件 [main.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/plugins/general/encrypted-skill-plugin/main.py)。
     ```bash
     .venv/bin/pytest \
       tests/unit/test_encrypted_skill_scroll.py \
       tests/unit/test_core_hidden_ephemeral_slots.py \
       tests/unit/test_plugin_loader_integration.py \
       tests/unit/test_scroll_no_persist_sanitize.py \
       tests/unit/agents/context/test_serialize.py \
       tests/unit/agents/context/test_recall_tool.py \
       tests/unit/runtime/test_cron_cancel_history.py \
       -v --tb=short
     # 结果：149 passed in 5.36s（TC-01..TC-12 12/12 全绿 + 核心/插件回归全绿）
     ```
     - 跨仓残余引用检查：`grep -rn --exclude-dir=__pycache__ "cpd\.encrypted_skill_plugin" src/ tests/ plugins/ scripts/`（0 命中）
     - 静态检查（全部 14 个活跃改动/新增 Python 文件）：`long_lines=0`、`trailing_ws=0`、`debug_hits=0`、`check_plugin_ok=True`
