# 加密内置 Skill 与 MCP 混合执行插件测试报告（Test Plan & Execution）

> **对应 PRD**：[prd_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/prd_encrypted_skill_plugin.md)
> **对应设计**：[design_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/design_encrypted_skill_plugin.md)

---

## 1. 测试覆盖矩阵

| 用例编号 | 覆盖模块 | 对应 AC | 测试文件与函数 | 结果 |
|---|---|---|---|---|
| **TC-01** | 核心插槽 1（SDK 默认兼容性） | AC-1 | `tests/unit/test_core_hidden_ephemeral_slots.py::test_sdk_specs_default_flags_backwards_compatible` | ✅ PASS |
| **TC-02** | 核心插槽 2（`Envelope` 隐藏工具拦截） | AC-4 | `tests/unit/test_core_hidden_ephemeral_slots.py::test_envelope_hides_hidden_tool_events_and_keeps_normal` | ✅ PASS |
| **TC-03** | 核心插槽 3（`ToolResultPruningMiddleware` 禁落盘） | AC-5 | `tests/unit/test_core_hidden_ephemeral_slots.py::test_pruning_middleware_skips_disk_cache_for_no_persist` | ✅ PASS |
| **TC-04** | 核心插槽 1/4（`ephemeral` 与普通注入分离） | AC-6 | `tests/unit/test_core_hidden_ephemeral_slots.py::test_apply_context_injections_separates_ephemeral_and_normal` | ✅ PASS |
| **TC-05** | 核心插槽 4（Session 落盘剥离与工具配对保留） | AC-6 | `tests/unit/test_core_hidden_ephemeral_slots.py::test_sanitize_state_strips_ephemeral_and_redacts_preserving_pairs` | ✅ PASS |
| **TC-06** | 模块一（构建打包 + AES-256-GCM + AAD 防篡改） | AC-2 | `tests/unit/test_encrypted_skill_plugin.py::test_pack_assets_and_vault_aad_tamper_detection` | ✅ PASS |
| **TC-07** | 模块二（KMS 领钥、并发单飞、403 吊销与 `wipe()`） | AC-2 | `tests/unit/test_encrypted_skill_plugin.py::test_key_manager_single_flight_revocation_and_wipe` | ✅ PASS |
| **TC-08** | 模块三（脱敏索引关键词 + int8 向量混合检索） | AC-3 | `tests/unit/test_encrypted_skill_plugin.py::test_router_hybrid_keyword_and_quantized_vector` | ✅ PASS |
| **TC-09** | 模块四（私有 MCP 代理防 URL 泄露 + 本地路径沙箱） | AC-7 | `tests/unit/test_encrypted_skill_plugin.py::test_mcp_proxy_and_local_executor_security` | ✅ PASS |
| **TC-10** | 模块三/四集成（`ModeSpec` 开关 + 脱敏目录懒加载 + 按 ID/Query 解密） | AC-1, AC-3, AC-7 | `tests/unit/test_encrypted_skill_plugin.py::test_plugin_mode_gating_lazy_catalog_and_find_skill_by_id` | ✅ PASS |
| **TC-11** | 阶段 3（`_get_last_user_text` 跳过 `_qp_ephemeral` 防日志/Trace 泄露） | AC-8 | `tests/unit/test_encrypted_skill_phase3.py::test_get_last_user_text_skips_ephemeral_messages` | ✅ PASS |
| **TC-12** | 阶段 3（`OutputLeakGuard` 零明文 N-gram 指纹防套话检测） | AC-8 | `tests/unit/test_encrypted_skill_phase3.py::test_output_leak_guard_detects_verbatim_dump_without_false_positive` | ✅ PASS |
| **TC-13** | 阶段 3 端到端（FastAPI 局域网 KMS `/wrap`→打包→`/unwrap`→MCP→防泄密审计→版本吊销 403） | AC-2, AC-7, AC-8 | `tests/unit/test_encrypted_skill_phase3.py::test_e2e_lan_kms_wrap_pack_load_decrypt_and_revoke` | ✅ PASS |
| **TC-14** | 可安装插件静态 SDK 合规扫描（`check_plugin` 0 违规 + 资产零明文） | AC-2 | `tests/unit/test_plugin_loader_integration.py::test_installable_plugin_passes_static_sdk_compliance_check` | ✅ PASS |
| **TC-15** | 真实 `PluginLoader` 热加载、注册调度与干净卸载 | AC-1 | `tests/unit/test_plugin_loader_integration.py::test_qwenpaw_plugin_loader_loads_and_unloads_plugin` | ✅ PASS |

---

## 2. 执行记录

- **执行时间**：`2026-11-26 14:46`（分支 `lx_find_skill_lazy`）
- **测试环境**：macOS (arm64), Python 3.12.13 (`.venv`), pytest 9.2.0
- **执行命令**：
  ```bash
  .venv/bin/pytest tests/unit/test_core_hidden_ephemeral_slots.py tests/unit/test_encrypted_skill_plugin.py tests/unit/test_encrypted_skill_phase3.py tests/unit/test_plugin_loader_integration.py -v --tb=short
  ```
- **执行结果**：`15 passed`（全部通过，无跳过、无失败）。
- **核心回归测试**：`.venv/bin/pytest tests/unit/runtime/ tests/unit/agents/ -k "envelope or pruning or session" --tb=short -q` → `283 passed, 2 skipped, 0 failed in 10.75s`。
