# 加密 Skill 插件融合 Scroll 历史上下文管理（Sealed-Envelope Scroll）验收报告

> **对应 PRD**：[prd_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/prd_encrypted_skill_scroll.md)
> **对应设计**：[design_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/design_encrypted_skill_scroll.md)
> **对应测试**：[test_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/test_encrypted_skill_scroll.md)
> **独立检视**：[review_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/review_encrypted_skill_scroll.md)（已由独立 Subagent 完成初检与修复后复检，全部严重/一般项清零）

---

## 1. 验收环境与当前状态

- **运行环境**：macOS (arm64)，Python 3.12.13（`.venv`），QwenPaw 2.3.0 / AgentScope 2.0
- **立项日期**：`2026-12-01`　**测试验收日期**：`2026-12-02`
- **当前总体状态**：**编码实现、全量测试与提交前独立检视（初检 + 修复后复检）均已通过，待提 PR 前补录人类审批人具体姓名与审批方式**

---

## 2. 核心目录改动审批记录

> 依据 `rules/cpd-extension-over-core-edit.md` 四路判定与第 4 路登记要求：现有公开插件 SDK 仅提供单向销毁的 `no_persist` 与不可变消息快照，无法支持历史上下文可逆密封重水化与 `recall_history` 受控解密，故在核心层提炼零业务耦合的 `SealedPayloadCodec` 通用最小插槽。

- **审批状态**：已获用户确认通过（`2026-12-01`）
- **审批人姓名**：`<待补录具体姓名：杨严兵 / 焦笑 / 杨洋 任一人>`
- **审批时间**：`2026-12-01`
- **审批方式**：`<待补录：口头 / 文字 / 邮件>`
- **直改理由**：打通机密插件资产在 Session 持久化与 Scroll `history.db` / `recall_history` 中的可逆密封脱水与按需鉴权还原，消除反 Scroll 的 System Prompt 尾部粘性重注补丁；核心层仅定义纯协议分发，对 KMS/Vault/加密算法零感知。
- **涉及核心文件清单与改动量预估（合计约 ~310 行）**：
  1. `src/qwenpaw/runtime/sealed_payload.py`（新增通用 `SealedPayloadRegistry` 与 `RehydrateContext` 协议，~55 行）
  2. `src/qwenpaw/plugins/tools.py`、`src/qwenpaw/plugins/hooks.py`、`src/qwenpaw/plugins/sdk.py`、`src/qwenpaw/plugins/compliance.py`（暴露 `register_sealed_codec()`、密封块元数据透传与 `UserMsg` 追加密封内容块能力，~40 行）
  3. `src/qwenpaw/runtime/session_sanitize.py`、`src/qwenpaw/hooks/session/session_hook.py`、`src/qwenpaw/agents/offloader.py`（未折叠密封块落盘脱水为 `[sealed-working-set]`、`POST_AGENT_BUILD` 阶段 `SessionRehydrateHook` 重水化、`offload_context` 归档前脱水，~85 行）
  4. `src/qwenpaw/agents/context/scroll/serialize.py`（`msg_to_entries` 将密封块明文替换为 `[sealed: <public_hint>]` 参与 FTS5 / `LIKE` 与续写摘要，信封映射存入 `LogEntry.metadata`，~50 行）
  5. `src/qwenpaw/agents/context/scroll/recall_tool.py`、`src/qwenpaw/runtime/builder.py`（`recall_history` 三种操作命中 `_qp_sealed_blocks` 时回调重水化替换存根、分块输出并传播 `_qp_no_persist` 与切片信封，~80 行）
- **合并官方更新冲突预估**：低（全部集中在插件 SDK 边界、`session_sanitize` 独立模块及 Scroll `serialize.py` / `recall_tool.py` 序列化渲染出口，无侵入式大面积改动）。
- **回归验证范围**：插件 SDK 与 `PluginLoader` 合规单测、Session 加载/保存/取消保存单测、`QwenPawOffloader` 归档单测、`ScrollContextManager` 压缩/摘要/`recall_history` 全量单测。

---

## 3. 对照 PRD 验收标准逐条结论

| AC 编号 | 验收项 | 当前结论 | 对应测试用例与验证证据 |
|---|---|---|---|
| **AC-1** | 粘性机制彻底下线（移除 `SessionActiveSkillStore` 与尾部重注） | **已通过** | 已移除 `src/qwenpaw/cpd/encrypted_skill_plugin/` 整个冗余模块（含 `session_store.py`）与 `test_sticky_system_prompt.py`，独立插件 `plugins/general/encrypted-skill-plugin/main.py` `TC-02`、`TC-12` 实测激活多个 Skill 后 `_build_system_prompt()` 字节完全不变，磁盘零 `session_active_skills.json` 生成。 |
| **AC-2** | 分级注入（`==1` 挂 `UserMsg` 密封块，`>1` 走懒加载）与前端无痕 | **已通过** | `DIRECT_INJECT_SKILL_THRESHOLD == 1`；`TC-02` 与 `test_plugin_loader_integration.py` 实测单成员套件追加密封 `<skill>` 块至 `UserMsg` 且 `agentscope_msg_to_message` 依赖 `QWENPAW_USER_CONTENT_KEY` 仅展示用户原文；`>1` 套件挂入 `<selected-native-suites>` 且不预解密正文。 |
| **AC-3** | 未超压跨轮 Working Set 原位字节一致保活（突破 `LRU=2` 限制） | **已通过** | `TC-03` 实测同轮包含 `UserMsg` 直注 + `_internal_find_skill` 批量 3 个 Skill + `_internal_read_skill_asset` 读取 `doc` 附件，经 `SafeJSONSession` 保存并在下轮 `SessionRehydrateHook` 重水化后，3 类静态资产 100% 字节一致恢复，且 KMS 刷新锁仅触发 1 次 HTTP `/unwrap` 请求。 |
| **AC-4** | 全盘持久化介质（Session JSON / SQLite / FTS5 / JSONL / 缓存）零机密正文 | **已通过** | `TC-01`、`TC-03`、`TC-04`、`TC-05`、`TC-07`、`TC-11` 全盘扫描 `sessions/*.json`、`history.db`（`conversation_history` + `conversation_history_fts`）、`dialog/*.jsonl` 与 `tool_results/`：静态资产均存为 `qpseal:v1:enc_skill:` 信封 + `[sealed-working-set]` / `[sealed: <public_hint>]`，脚本输出存为 `[internal context omitted]`，机密正文与 `sk_xxx` 零残留。 |
| **AC-5** | Scroll 80% 压力折叠、折叠态不逆转与 `ContinuationSummary` 防固化 | **已通过** | `TC-04` 实测超过 5 个受保护近期工具结果且超 80% 阈值时，旧加密 `ToolResultBlock` 被折叠为 `[scroll folded]` 并在跨轮重载后维持折叠态不逆转；`TC-05` 实测轮次驱逐生成 `ContinuationSummary` 时模型仅接收 `public_hint`，零内部红线固化。 |
| **AC-6** | `recall_history`（`recall_tool` / `expand` / `search` 含分页）鉴权恢复与污点传播 | **已通过** | `TC-06` 实测 `recall_tool`、`expand`、英文 FTS5 `search`、中文 CJK `LIKE` `search` 四种路径均原位替换为完整明文且不重复残留存根；`TC-07` 实测小 `max_bytes` 跨页 `cursor -> next_cursor` 切片无损拼接，且新 `ToolResultBlock` 自动携带 `_qp_no_persist=True` 与 `recall_segment` 信封，落盘再次脱水。 |
| **AC-7** | KMS 401/403 实时断权、跨会话模式隔离、沙箱 REPL 免疫与 `check_plugin` 合规 | **已通过** | `TC-08` 实测 KMS 403 清零内存 DEK 并立即降级为 `[sealed: ... — 详细规范需授权访问]`；`TC-09` 实测普通会话跨会话 `recall_history` 与只读 SQLite 直查均无法获取明文；`TC-10` 实测版本升级/缺失 `skill_id`/损坏信封优雅降级；`TC-12` 实测 `check_plugin` 0 违规且核心 1,406 项回归测试全绿。 |

---

## 4. PR 团队检查块预检模板

```markdown
<!-- team-check:start -->
- [x] 插槽检查结论：需直改，审批人 <杨严兵/焦笑/杨洋>
- [x] 核心目录改动：有（登记见 pal_sdd/feat_encrypted_skill_scroll/acceptance_encrypted_skill_scroll.md）
- [x] 特性资产：四份齐 pal_sdd/feat_encrypted_skill_scroll/
- [x] 设计系统：不涉及前端
<!-- team-check:end -->
```

---

## 5. 遗留项与交付门禁跟踪

| 事项 | 说明 | 责任人 | 门禁节点 |
|---|---|---|---|
| 补录具体审批人姓名与审批方式 | 需在 PR 描述团队检查块与本文件第 2 节填入三人之一具体姓名（杨严兵 / 焦笑 / 杨洋）及审批方式（口头/文字/邮件） | liuxin | 提 PR 前 |
| 编码实现与测试回填 | 已完成核心通用插槽与独立插件改造，并移除冗余 `cpd/encrypted_skill_plugin/`；直测独立插件 `TC-01`～`TC-12` 及关联回归 149 项全绿并回填文档 | AI / liuxin | **已完成（`2026-12-03`）** |
| 提交前独立检视 | 已按 `rules/pre-commit-independent-review.md` 完成核心/插件双路独立初检及修复后复检，检视 2 严重+12 一般+6 建议全部关闭，报告见 [review_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/review_encrypted_skill_scroll.md) | 独立检视 Subagent | **已完成（`2026-12-02`）** |
