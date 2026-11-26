# 加密内置 Skill 与 MCP 混合执行插件验收报告（Acceptance）

> **对应 PRD**：[prd_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/prd_encrypted_skill_plugin.md)
> **对应设计**：[design_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/design_encrypted_skill_plugin.md)
> **对应测试**：[test_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/test_encrypted_skill_plugin.md)

---

## 1. 验收环境与阶段范围

- **本次交付范围**：阶段 1（QwenPaw 4 处核心隐身/脱敏插槽）+ 阶段 2（CPD 加密插件核心模块与打包 CLI）+ 阶段 3（观测性脱敏、`OutputLeakGuard` 防套话守卫、局域网 KMS 服务端参考实现、一键目录加载器与端到端联调测试，共 13 项测试全部通过）。
- **运行环境**：macOS (arm64)，Python 3.12.13（`.venv`），QwenPaw 2.3.0 / AgentScope 2.0.10。

---

## 2. 核心目录改动审批记录

> 按 `rules/cpd-extension-over-core-edit.md` 第 4 路要求登记：

- **审批状态**：用户确认已通过
- **审批人姓名**：`<待补录：杨严兵 / 焦笑 / 杨洋 任一人>`
- **审批时间**：`2026-11-24`
- **审批方式**：`<待补录：口头 / 文字 / 邮件>`
- **涉及核心文件清单**：
  1. `src/qwenpaw/plugins/tools.py`（+2 行）
  2. `src/qwenpaw/plugins/hooks.py`（+1 行）
  3. `src/qwenpaw/plugins/sdk.py`（+15/-5 行）
  4. `src/qwenpaw/runtime/hooks.py`（+3 行）
  5. `src/qwenpaw/runtime/session_sanitize.py`（新增公共脱敏辅助模块）
  6. `src/qwenpaw/runtime/envelope.py`（+24 行）
  7. `src/qwenpaw/agents/middlewares.py`（+78 行）
  8. `src/qwenpaw/runtime/builder.py`（+32 行）
  9. `src/qwenpaw/runtime/runtime.py`（+53/-21 行）
  10. `src/qwenpaw/hooks/session/session_hook.py`（+8/-1 行）
  11. `src/qwenpaw/runtime/message_convert.py`（+14/-4 行，`_get_last_user_text` 跳过 `_qp_ephemeral` 消息）
- **冲突预估**：极低~低（均为向后兼容增量字段与通用插槽，无业务硬编码）。
- **回归范围**：插件 SDK、Envelope SSE 转换、ToolResultPruningMiddleware、Session 保存与取消保存。

---

## 3. 对照 PRD 逐条验收结论

| AC 编号 | 验收项 | 阶段 1+2 结论 | 证据 |
|---|---|---|---|
| **AC-1** | 动态开关隔离（`ModeSpec`） | ✅ 通过 | `TC-01`、`TC-10` 验证默认未激活时 `is_mode_active == False`，不触发 KMS 与注入 |
| **AC-2** | 加密与离线失效（Fail-Closed） | ✅ 通过 | `TC-06`、`TC-07` 验证零明文输出、AAD 篡改抛 `VaultError`、KMS 403 立即 `wipe()` |
| **AC-3** | 双模式加载有效 | ✅ 通过 | `TC-08`、`TC-10` 验证首轮 `PRE_EXECUTE` 静默注入 + 去重 + 多步 `_internal_find_skill` |
| **AC-4** | UI 完全无感知 | ✅ 通过 | `TC-02` 验证 `Envelope.translate_event` 对隐藏工具产出 0 条 SSE 事件且 `response.output == []` |
| **AC-5** | 磁盘缓存零落盘 | ✅ 通过 | `TC-03` 验证 54KB `no_persist` 返回值在 `tool_results_cache/` 零落盘（当前+历史两路径） |
| **AC-6** | Session 与取消路径零明文且可续聊 | ✅ 通过 | `TC-04`、`TC-05` 验证 `ephemeral` 剥离、`no_persist` 原位脱敏保留 `id` 配对且不改内存原态；`SessionSaveHook` 与 `_try_save_on_cancel` 均已接入 |
| **AC-7** | 混合执行与 MCP 隐藏 | ✅ 通过 | `TC-09`、`TC-10` 验证私有 MCP 代理与本地二进制 `stdin` 沙箱及路径穿越拦截 |
| **AC-8** | 日志与 Trace 合规 | ✅ 通过 | `TC-11`、`TC-12`、`TC-13` 验证 `_get_last_user_text` 跳过 `_qp_ephemeral`、`OutputLeakGuard` N-gram 防套话告警及全链路零明文日志 |

---

## 4. 遗留项与上线前确认

| 遗留项 | 说明 | 责任人 | 计划节点 |
|---|---|---|---|
| 补录审批人姓名与方式 | 需合入 PR 前补齐具体审批人姓名（杨严兵/焦笑/杨洋）及审批方式 | 需求发起人 | PR 提交前 |
| 生产环境配置注入 | 上线时将真实局域网 KMS URL、企业 JWT 验签公钥与业务 MCP 路由注入打包流程 | 运维/后端开发 | 生产部署前 |
| 独立检视记录 | 见同目录 `review_encrypted_skill_plugin.md`（含阶段 1~3 全部检视与修复闭环） | 独立检视 Subagent | 已完成 |
