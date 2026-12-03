# 独立检视记录：加密 Skill 插件融合 Scroll 历史上下文管理（Sealed-Envelope Scroll）

> 依据 `rules/pre-commit-independent-review.md` 执行：由全新独立上下文 Subagent 在未阅读 `pal_sdd/` 设计说明的前提下仅基于改动 diff、完整源码与团队规范完成初检，全部严重项与一般项修复后再另起独立复检 Subagent 验证闭环。

## 1. 基本信息

- **检视者**：
  - 核心层初检：[Core Diff Independent Reviewer](conversation://d38bb339-455c-4eb8-9bc0-4eb8e9e55f4c)（`2026-12-02 14:07`）
  - 插件层初检：[Plugin Diff Independent Reviewer](conversation://3476d095-248a-416c-8a86-1f6744b3f7d6)（`2026-12-02 14:12`）
  - 修复后独立复检：[Post-Fix Independent Re-Reviewer](conversation://31fdab6a-c1aa-423b-9748-501524c8eade)（`2026-12-02 14:29`）
- **检视范围**：
  - 核心层 11 个已审批文件：`review_core.patch`（2,541 行 diff）及完整文件上下文（`sealed_payload.py`、`plugins/{tools,hooks,sdk,compliance}.py`、`session_sanitize.py`、`session_hook.py`、`offloader.py`、`scroll/{serialize,recall_tool}.py`、`builder.py`）
  - 插件层改动文件：`review_plugin.patch`（3,457 行 diff）及完整文件上下文（`cpd/encrypted_skill_plugin/{sealed_codec,__init__,router,plugin}.py`、删除 `session_store.py`、`plugins/general/encrypted-skill-plugin/main.py`）
- **提供的材料**：分片 diff 补丁、完整改动源码、3 份规范（`rules/code-craft-and-readability.md`、`rules/logging-quality.md`、`rules/cpd-extension-over-core-edit.md`）；**未提供**任何 `pal_sdd/` 作者方案说明。

---

## 2. 五类必查与顺带检查结论

### 2.1 五类必查逐项结论

1. **性能**
   - 核心层：发现 `_rehydrate_recall_rows` 串行逐行逐块解密与 `sanitize_messages_for_persistence` 重复扫描问题（见下表 #2、#10）。
   - 插件层：**无发现**（索引查询与 `qpseal:v1` 封套编解码均基于 `O(1)` 映射与有界批大小）。
2. **未处理异常**
   - 核心层：发现 `register_sealed_codec` 对 `seal_slice` 未校验及 `record_runtime` 失败未回滚、`SessionRehydrateHook.run` 缺少非取消异常隔离（见下表 #3、#11）。
   - 插件层：发现 `on_pre_execute` 多套件 `scoped_catalog` 静默吞异常降级、`seal_slice` 嵌套切片越界与缺少异常捕获（见下表 #4、#5）。
3. **资源泄漏**
   - 核心层：**无发现**（`register_sealed_codec` 挂载 `release` 与 `expected=token` 校验、`MemorySpace` 在 `finally` 关闭、`SessionRehydrateHook` 按名称去重注册）。
   - 插件层：**无发现**（`_loaded_by_session` 与 `_active_sessions` 均通过 `OrderedDict` + `MAX_TRACKED_SESSIONS=1024` 上限淘汰，`cleanup()` 清零 DEK 并由 `resources.defer` 卸载触发）。
4. **阻塞与卡顿**
   - 核心层：发现 `SealedPayloadRegistry` / `PluginContext.register_sealed_codec` 缺少超时上限与 `_rehydrate_recall_rows` 同步深拷贝问题（见下表 #6、#12）。
   - 插件层：发现 `plugins/general/encrypted-skill-plugin/main.py` 中 `_ensure_index_loaded()` 在异步分支下同步读盘且原地 `clear()` 缺乏线程锁（见下表 #7）。
5. **日志**
   - 核心层：发现 `SealedPayloadRegistry` 异常日志缺少 `exc_info` 与切片/工作区上下文、`SessionRehydrateHook` 缺少重水合汇总日志（见下表 #8、#13）。
   - 插件层：发现 `sealed_codec.py:534` 直接输出可能含 `rel_path` 的原始 `VaultError` 文本，以及 `scoped_catalog` 降级无 `warning` 日志（见下表 #4、#9）。

### 2.2 顺带检查（安全性、可读性与核心边界）

- **严重安全项**：`recall_tool.py` 在 `_bound_observation` 追加截断提示语后仍用总长度裁剪 `page_spans`，以及 `sealed_codec.py` / `main.py` 中 `_INTERNAL_ID_RE` 使用 `\b` 导致紧邻中文的 `sk_001` 逃逸脱敏（见下表 #1a、#1b）。
- **一般逻辑与数据一致性**：`segments: []` 空列表触发 Python `all(..., []) == True` 导致 fail-open、`recall_tool.py` 未匹配 `id` 时保留旧存根、`serialize.py` 中 `blocks` 列未同步剥离 `segments`、`SealedPayloadRegistry.register` 未拦截不同插件同 `codec_id` 抢占、`sealed_codec.py` 版本删除 `doc` 未走 `KeyError` 占位（见下表 #14–#18）。

---

## 3. 发现与处理汇总表

| # | 严重度 | 位置 | 发现 | 处理 |
|---|---|---|---|---|
| 1a | **严重** | `src/qwenpaw/agents/context/scroll/recall_tool.py:1486-1512` | `_bound_observation` 追加 48 字符截断提示后仍按截后 `len(text)` 裁剪 `page_spans`，边界处会漏调 `seal_slice` 并破坏提示语 | **已修**（新增 `_bound_observation_with_surviving_len`，改用 `surviving_len` 过滤裁剪 `page_spans` 并补充单测） |
| 1b | **严重** | `src/qwenpaw/cpd/encrypted_skill_plugin/sealed_codec.py:36`、`plugins/general/encrypted-skill-plugin/main.py:106` | `_INTERNAL_ID_RE` 使用 `\b` 单词边界，紧邻中文（如 `"使用sk_001规范"`）无法匹配剔除 | **已修**（改为 `(?<![a-zA-Z0-9_])sk_[a-zA-Z0-9_]+(?![a-zA-Z0-9_])`，已在 `TC-01` 增加中文紧邻断言） |
| 2 | 一般 | `src/qwenpaw/agents/context/scroll/recall_tool.py:419-543` | `_rehydrate_recall_rows` 与 `_rehydrate_leaf_row` 串行逐块请求解密且深拷贝在事件循环执行 | **已修**（抽提 `_resolve_sealed_cache` 使用 `asyncio.gather` + `Semaphore(16)` 并发去重解密，深拷贝下沉 `run_sync_io`） |
| 3 | 一般 | `src/qwenpaw/plugins/sdk.py:1462-1527` | `register_sealed_codec` 未对 `codec_id.strip()` / `callable(seal_slice)` 校验，且 `record_runtime` 失败未回滚注册 | **已修**（补全入口校验、简化为 `async with self._invocation`，`record_runtime` 异常时 `release()` 回滚） |
| 4 | 一般 | `src/qwenpaw/cpd/encrypted_skill_plugin/plugin.py:723-737`、`main.py:1147-1210` | `scoped_catalog` 封套失败静默降级无告警日志，且成功 `info` 在分支外/try前无条件打印 | **已修**（`info` 移入 `try` 成功路径，`except` 捕获 `as exc` 记录 `warning`） |
| 5 | 一般 | `src/qwenpaw/cpd/encrypted_skill_plugin/sealed_codec.py:555-594`、`main.py:2132-2172` | `seal_slice` 嵌套切片未校验 `abs_start > abs_end`，直接调用缺少异常保护 | **已修**（增加 `abs_start > abs_end` 回退原信封及 `try/except` 降级日志） |
| 6 | 一般 | `src/qwenpaw/runtime/sealed_payload.py:211-256`、`src/qwenpaw/plugins/sdk.py:1473-1505` | `rehydrate` / `seal_slice` 调用未设超时，慢编解码器可能卡死流程 | **已修**（核心注册表增加 15s `asyncio.wait_for`，SDK 增加 30s `deadline` + `wait_for`） |
| 7 | 一般 | `plugins/general/encrypted-skill-plugin/main.py:461-508` 等 | `_ensure_index_loaded` 无锁原地清空且部分异步工具路径直接同步触发读盘 | **已修**（新增 `threading.RLock()` 构建局部映射原子替换，异步路径先 `await asyncio.to_thread(self._ensure_index_loaded)`） |
| 8 | 一般 | `src/qwenpaw/runtime/sealed_payload.py:214-265` | 异常日志缺 `exc_info`、`workspace` 与切片范围 `(start, end)` | **已修**（补充 `workspace` / `start` / `end` 字段与 `exc_info=True`） |
| 9 | 一般 | `src/qwenpaw/cpd/encrypted_skill_plugin/sealed_codec.py:534` | 日志直接输出可能包含 `rel_path` 的原始 `VaultError` 字符串 | **已修**（改为记录 `type(exc).__name__`，不暴露内部附件路径） |
| 10 | 建议 | `src/qwenpaw/runtime/session_sanitize.py:333-375` | 检测与清洗阶段重复调用 `_collect_redacted_call_ids` | **已修**（抽提 `_analyze_sanitization` 单趟收集并复用 `precomputed_ids`） |
| 11 | 建议 | `src/qwenpaw/hooks/session/session_hook.py:161-200` | `SessionRehydrateHook.run` 未对非取消异常做隔离保护 | **已修**（`except Exception: logger.exception(...)` 保证 fail-closed，放行 `CancelledError`） |
| 12 | 建议 | `src/qwenpaw/agents/context/scroll/recall_tool.py:521` | `_rehydrate_recall_rows` 在事件循环直接执行 `copy.deepcopy` | **已修**（同 #2，已通过 `run_sync_io(copy.deepcopy, rows)` 卸载） |
| 13 | 建议 | `src/qwenpaw/hooks/session/session_hook.py:199` | 缺少按会话聚合的重水合计数 `debug` 日志 | **已修**（当 `rehydrated_count > 0` 时记录 1 条聚合 `debug` 日志） |
| 14 | 一般 | `src/qwenpaw/runtime/session_sanitize.py:131`、`scroll/serialize.py:250` | `"segments": []` 空列表使 `all(...)` 返回 `True` 导致明文未被脱水/替换（fail-open） | **已修**（空列表直接返回 `None` / 公共存根走 fail-closed，并在 `TC-07` 补全断言） |
| 15 | 一般 | `src/qwenpaw/agents/context/scroll/recall_tool.py:453-507` | 无 `id` 回退块场景下 `_rehydrate_leaf_row` 保留旧存根且 `tool_result` 分支丢失多块 | **已修**（抽出 `_process_text_items`，未匹配时过滤旧 `[sealed:` 存根并回填全部 `resolutions`） |
| 16 | 一般 | `src/qwenpaw/agents/context/scroll/serialize.py:482-498` | `LogEntry.blocks` 内 `dumped_result["metadata"]` 未同步清理 `segments` | **已修**（将 `cleaned_sealed` 同步更新至 `persisted_block_meta` 与 `dumped_result["metadata"]`） |
| 17 | 一般 | `src/qwenpaw/runtime/sealed_payload.py:160-162` | `register()` 允许不同 `owner_id` 静默覆盖同 `(workspace_id, codec_id)` 槽位 | **已修**（不同非空 `owner_id` 冲突时抛出 `ValueError`） |
| 18 | 一般 | `src/qwenpaw/cpd/encrypted_skill_plugin/sealed_codec.py:231-235, 456-461` | 版本更新删除 `doc` 附件时抛 `VaultError` 而非 `KeyError`，导致未显示版本更新提示 | **已修**（`_render_payload` 在 `get_attachment_meta(...) is None` 时抛 `KeyError` 走 `VERSION_UPDATED_PLACEHOLDER`） |
| 19 | 建议 | `src/qwenpaw/agents/offloader.py:136` | 使用了 `"_qp_no_persist"` 与 `"_qp_sealed_blocks"` 字面量 | **已修**（改为导入 `NO_PERSIST_METADATA_KEY` 与 `SEALED_BLOCKS_METADATA_KEY`） |
| 20 | 建议 | `src/qwenpaw/cpd/encrypted_skill_plugin/router.py` & `sealed_codec.py` & `main.py` | 3~4 处重复 `mcp_capabilities` 字符串去重标准化 | **已修**（抽提 `_normalize_unique_strs` 公共辅助函数） |
| 21 | 建议 | `src/qwenpaw/runtime/sealed_payload.py:95` | `format_unavailable_stub` 文案包含 `"详细规范需授权访问"` 领域字样 | **保留**（与 `design_encrypted_skill_scroll.md`、`AC-7` 及 `TC-08` 约定文案保持严格一致，见遗留表） |
| 22 | 建议 | `plugins/general/encrypted-skill-plugin/main.py` (`on_pre_execute` / `_render_sealed_payload`)、`plugin.py`、`recall_tool.py` (`make_recall_history`) | 部分长函数超过 50 行，以及 `main.py` 独立插件受 `PUBLIC_API` 未导出 `SealedResolution` 约束版本更新提示统一返回 `None` | **登记遗留**（非阻塞，保持改动收敛，待后续独立重构或 SDK 扩展 `SealedResolution` 时处理） |

---

## 4. 复检与遗留结论

- **复检**：已由独立上下文 [Post-Fix Independent Re-Reviewer](conversation://31fdab6a-c1aa-423b-9748-501524c8eade) 对上述 #1–#20 全部已修项完成逐文件只读核验，结论为**「复检通过，无阻塞项」（未发现新引入的严重或一般问题）**；修复后全量 166 项专项及核心关联回归测试（`test_encrypted_skill_scroll.py`、`test_core_hidden_ephemeral_slots.py`、`test_encrypted_skill_plugin.py`、`test_encrypted_skill_v2.py`、`test_encrypted_suite_adaptation.py`、`test_plugin_loader_integration.py`、`test_scroll_no_persist_sanitize.py`、`test_serialize.py`、`test_recall_tool.py`、`test_cron_cancel_history.py`）100% 通过，`check_plugin("plugins/general/encrypted-skill-plugin")` 0 违规，全部改动与新增 Python 文件保持 `long_lines=0`（≤79 字符）、`trailing_ws=0`、`debug_hits=0`。
- **遗留**：
  1. **保留**：`src/qwenpaw/runtime/sealed_payload.py:95`（#21 建议项）保留 `[sealed: {hint} — 详细规范需授权访问]`，系依据已确认的 `AC-7`/`TC-08` 验收契约刻意维持（责任人：`liuxin`，无变更计划）。
  2. **延后拆分**：`on_pre_execute` / `_render_sealed_payload` / `make_recall_history` 长函数拆分与独立插件 `SealedResolution` 公共导出（#22 建议项）为可读性优化且非阻塞，为避免扩大 `compliance.py` 与核心函数签名改动面而留待后续小步重构（责任人：`liuxin`，期限：下一重构 PR）。
