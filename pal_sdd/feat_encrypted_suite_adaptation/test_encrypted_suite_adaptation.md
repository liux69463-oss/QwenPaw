# 加密 Skill 插件「套件（Suite）维度」全链路适配测试矩阵与执行记录

## 1. 覆盖矩阵

| 用例编号 | 测试场景 | 覆盖文件 / 用例 | 预期结果 | 实测结果 |
|---|---|---|---|---|
| T1 | 打包输出 `index.json["suites"]` 与脱敏 `catalog.json["suites"]` | `tests/unit/test_encrypted_suite_adaptation.py::test_pack_assets_writes_index_suites_and_sanitized_catalog` | `index.json` 含 `skill_ids` 与 `mcp_capabilities`；`catalog.json` 不含 `sk_xxx` | PASS |
| T2 | `suites_config` 重复 `suite_id` 校验 | `tests/unit/test_encrypted_suite_adaptation.py::test_build_suite_mappings_rejects_duplicate_suite_id` | 抛出 `ValueError("Duplicate suite_id...")` | PASS |
| T3 | `cpd/plugin.py` 小套件（≤2 Skill）直注 + 粘性 + MCP 推荐 | `tests/unit/test_encrypted_suite_adaptation.py::test_cpd_plugin_graded_suite_injection_and_mcp_advisory` | 正文直接解密注入、写入 `session_store`、含推荐 MCP 提示 | PASS |
| T4 | `cpd/plugin.py` 大套件（6 Skill）范围懒加载 + 重名不冲突 | 同上 | 注入 `<selected-native-suites>` 全量 6 个脱敏成员（零截断）、不解密正文 | PASS |
| T5 | MCP 仅推荐不拦截策略 | 同上 | 选中含 `warehouse_query` 套件后仍可调用 `other_mcp_tool` | PASS |
| T6 | 旧字段 `metadata.encrypted_skills` 向后兼容 | 同上 | 单技能名正常解析并解密注入 | PASS |
| T7 | 安装版 `main.py` 分级注入（≤2 直注 vs 6 技能范围懒加载） | `tests/unit/test_encrypted_suite_adaptation.py::test_installable_plugin_graded_suite_injection` | 行为与 `cpd/plugin.py` 完全一致 | PASS |
| T8 | 老资产包（无 `index.json.suites`）降级回退 `catalog.json` | `tests/unit/test_encrypted_suite_adaptation.py::test_router_legacy_catalog_fallback_without_index_suites` | 正常解析 6 技能套件 | PASS |
| T9 | 现网 75 个 Skill 归类为 11 个套件且零泄露 `sk_xxx` | `tests/unit/test_encrypted_suite_adaptation.py::test_shipped_assets_have_real_suites_covering_all_75_skills` | 11 套件覆盖 75 个 Skill，零遗漏、零重复 | PASS |
| T10 | 既有加密 Skill / v2 / Sticky Prompt 回归测试 + SDK 合规检查 | `test_encrypted_skill_*.py`, `test_sticky_system_prompt.py`, `check_plugin` | 24 passed, SDK compliance OK | PASS |
| T11 | 前端插件构建 | `esbuild src/index.tsx --bundle --format=esm --target=es2020 --outfile=dist/index.js` | 生成 `dist/index.js`（51.5kb），零报错 | PASS |

## 2. 执行记录

- 执行时间：2026-12-01
- 命令：`.venv/bin/pytest tests/unit/test_encrypted_suite_adaptation.py tests/unit/test_encrypted_skill_plugin.py tests/unit/test_encrypted_skill_phase3.py tests/unit/test_encrypted_skill_v2.py tests/unit/test_sticky_system_prompt.py -v --tb=short -q`
- 结果：`24 passed in 1.12s`
- SDK 静态合规检查：`SDK compliance check PASSED: encrypted-skill-plugin`
- 注：`tests/unit/test_plugin_loader_integration.py::test_installable_plugin_passes_static_sdk_compliance_check` 存在历史遗留断言 `assert (assets / "mcp_config.enc").is_file()`（因上一提交移除 75-skill 资产包中的 `mcp_config.enc`），与本次改动无关。
