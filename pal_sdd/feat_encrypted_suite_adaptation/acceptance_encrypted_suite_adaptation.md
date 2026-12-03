# 加密 Skill 插件「套件（Suite）维度」全链路适配验收报告

## 1. 验收环境
- 分支：`lx_find_skill_lazy`
- Python：3.12.13（`.venv`），pytest 9.2.0
- 前端构建：`console/node_modules/.bin/esbuild`（ESM / es2020）
- 核心目录改动：直改 1 个核心文件（已获审批，详见第 4 节）。

## 2. 对照 PRD 逐条验收结论

| # | PRD 验收条目 | 结论 | 证据 |
|---|---|---|---|
| 1 | 会话框按 `suite_id` 选择并写入 `metadata.encrypted_suites`（兼容旧 `encrypted_skills`） | 通过 | `frontend/src/index.tsx`、`dist/index.js` 构建成功，`test_cpd_plugin_graded_suite_injection_and_mcp_advisory` 通过 |
| 2 | 展开后 `<= 2` Skill 直接解密注入并写入粘性存储，`> 2` Skill 注入套件全量脱敏目录走 `_internal_find_skill` 懒加载（零截断） | 通过 | `cpd/plugin.py` 与 `plugins/general/encrypted-skill-plugin/main.py` 均通过 2-skill 与 6-skill 单测 |
| 3 | 含 MCP 的套件在 Prompt 推荐对应 MCP 能力，不拦截其他 MCP | 通过 | `warehouse_query` / `doc_export` 推荐块注入验证通过，调用 `other_mcp_tool` 未被拦截 |
| 4 | 现网 75 个 Skill 整理为默认套件分组并更新 `assets/index.json`、`assets/catalog.json` | 通过 | 11 个套件、5 个分类覆盖全部 75 个 Skill，`test_shipped_assets_have_real_suites_covering_all_75_skills` 通过 |
| 5 | `cpd/` 与安装版 `main.py` 双轨对齐，SDK 静态合规通过 | 通过 | `24 passed`，`check_plugin` 无 error |
| 6 | 插件日志汇入 `qwenpaw.log` 与 Scroll `history.db` 防落盘脱敏 | 通过 | `main.py` logger 挂入 `qwenpaw.plugins.encrypted_skill_plugin`；`scroll/serialize.py` 跳过 `_qp_ephemeral` 并脱敏 `_qp_no_persist`，`test_scroll_no_persist_sanitize.py` 通过 |

## 3. 遗留项与责任人
- `tests/unit/test_plugin_loader_integration.py:37` 对 `assets/mcp_config.enc` 的旧断言（历史遗留，需后续确认是否随真实 MCP 配置打包或改为条件断言）。
- 审批人具体姓名待 PR 提审前在下方第 4 节补齐（用户已于 2026-12-01 10:46 对话确认「已获得审批」）。
- 独立检视记录见 `pal_sdd/feat_encrypted_suite_adaptation/review_encrypted_suite_adaptation.md`。

## 4. 直改核心审批登记
- **审批人**：待补齐具体姓名（杨严兵 / 焦笑 / 杨洋 之一，用户已于 2026-12-01 10:46 明确回复「已获得审批」）
- **审批时间**：2026-12-01 10:46
- **审批方式**：文字确认
- **直改文件清单**：`src/qwenpaw/agents/context/scroll/serialize.py`
- **改动理由**：Scroll write-through 持久化路径无扩展点，原 `msg_to_entries()` 未检查 `_qp_ephemeral` 与 `_qp_no_persist`，导致加密 Skill 解密正文直接写入 `history.db` 与 FTS 索引，存在安全防落盘漏洞。
- **改动量**：+65 / -6 行（仅在 `msg_to_entries` 内部增加标记判断与脱敏辅助函数）。
- **冲突预估**：低（改动局部集中，无公开签名变更）。
- **回归范围**：Scroll 序列化/历史存储单测 + `test_core_hidden_ephemeral_slots.py` + `test_scroll_no_persist_sanitize.py`。
