# 加密 Skill 套件与 LAN KMS 打包服务优化（v2）测试矩阵与执行记录

> **对应 PRD**：[prd_encrypted_skill_v2.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_v2/prd_encrypted_skill_v2.md)
> **对应设计**：[design_encrypted_skill_v2.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_v2/design_encrypted_skill_v2.md)

---

## 1. 测试覆盖矩阵

| 用例编号 | 覆盖需求 / AC | 测试场景 | 所属测试文件 | 结论 |
|---|---|---|---|---|
| **TC-01** | FR-2 / AC-1 | L1 目录准入校验（合格单层通过、嵌套版本目录 `MISSING_SKILL_MD` 跳过、缺 Frontmatter `INVALID_FRONTMATTER` 跳过）与 L2 附件分类（`doc`/`script`/`asset`/`ignore`） | `tests/unit/test_encrypted_skill_v2.py::test_skill_spec_classification_and_strict_scan` | PASS |
| **TC-02** | FR-2 / AC-1 | Vault v2 多文件 AES-256-GCM 加密解密，及跨路径替换密文触发 AAD 完整性校验失败（`VaultError`） | `tests/unit/test_encrypted_skill_v2.py::test_vault_v2_encrypt_decrypt_and_aad_integrity` | PASS |
| **TC-03** | AC-7 | Vault v1 向后兼容读取解密 | `tests/unit/test_encrypted_skill_v2.py::test_vault_v1_backward_compatibility` | PASS |
| **TC-04** | FR-1b / AC-2 | 加密脚本执行：单文件 `stdin` 零落盘修改 workspace 文件；路径越界 `../outside.txt` 阻断；多文件依赖（import helper + 读取 doc 附件）受控临时态执行后 `finally` 强清 | `tests/unit/test_encrypted_skill_v2.py::test_encrypted_script_stdin_and_bundle_and_sandbox` | PASS |
| **TC-05** | FR-1 / FR-2 / AC-1~3 | `cli_pack.py` v2 全量打包（输出无明文）、`_internal_find_skill` 返回附件清单、`_internal_read_skill_asset` 读文档成功但阻断读脚本源码、`_internal_exec_encrypted_script` 执行成功 | `tests/unit/test_encrypted_skill_v2.py::test_cli_pack_v2_and_plugin_tools_end_to_end` | PASS |
| **TC-06** | FR-2 / FR-3 / AC-1~5 | **跨仓库契约测试**：`qwenpaw-lan-kms` `/api/v1/packages/pack` 打包下载 `.zip` + `/api/v1/kms/unwrap` 领钥，在 QwenPaw `SkillVault` + `decrypt_json_blob` + `EncryptedScriptExecutor` 100% 解密与执行 | `tests/unit/test_encrypted_skill_v2.py::test_cross_repo_kms_packer_contract_with_qwenpaw_vault` | PASS |
| **TC-07** | FR-3 / FR-4 / FR-5 / AC-4~6 | KMS 首页 `/` 返回 Web 控制台；未鉴权打包 401；ZIP 上传（含合规与不合规目录 + MCP 配置）打包、列表、下载 `.zip`（零明文）、吊销/恢复（403→200）、状态查询与删除 | `qwenpaw-lan-kms/tests/test_packer_and_packages.py::test_pack_zip_download_list_delete_and_unwrap` | PASS |
| **TC-08** | FR-3 / AC-4 | KMS 文件夹 multipart 上传（模拟浏览器 `webkitdirectory`）与 Zip Slip 路径穿越攻击 400 阻断 | `qwenpaw-lan-kms/tests/test_packer_and_packages.py::test_folder_upload_and_zip_slip_rejection` | PASS |
| **TC-09** | 回归 | v1 既有 9 个单元测试 + KMS 原有 2 个单测全部无回归 | `test_encrypted_skill_plugin.py`、`test_encrypted_skill_phase3.py`、`test_kms_service.py` | PASS |

---

## 2. 执行记录（2026-11-30）

### QwenPaw 仓库测试
```bash
.venv/bin/pytest tests/unit/test_encrypted_skill_plugin.py \
  tests/unit/test_encrypted_skill_phase3.py \
  tests/unit/test_encrypted_skill_v2.py -v --tb=short
```
- **结果**：`15 passed in 1.22s`（0 failed, 0 skipped）

### `qwenpaw-lan-kms` 仓库测试
```bash
PYTHONPATH=/Users/liuxin/Documents/GitHub/qwenpaw-lan-kms \
  .venv/bin/pytest /Users/liuxin/Documents/GitHub/qwenpaw-lan-kms/tests -v --tb=short
```
- **结果**：`4 passed in 0.54s`（0 failed, 0 skipped）
