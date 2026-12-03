# 加密 Skill 插件「套件（Suite）维度」全链路适配 PRD

> **改哪里**：`src/qwenpaw/cpd/encrypted_skill_plugin/`（`cli_pack.py`、`router.py`、`plugin.py`）、`plugins/general/encrypted-skill-plugin/`（`main.py`、`frontend/src/index.tsx`、`frontend/dist/index.js`、`assets/index.json`、`assets/catalog.json`）及对应单元测试，零修改 QwenPaw 核心目录。
> **验收怎么判**：① 会话框按 `suite_id` 选择原生套件并写入 `metadata.encrypted_suites`（兼容旧 `encrypted_skills`）；② 展开后 `<= 2` 个 Skill 直接解密注入并写入粘性存储，`> 2` 个 Skill 注入套件内全量脱敏目录引导 `_internal_find_skill` 懒加载（零截断、无 Token 爆炸）；③ 含 MCP 的套件在 Prompt 中提示推荐对应 MCP 能力且不拦截其他 MCP；④ 现网 75 个 Skill 按默认分组生成真实 `suites` 目录；⑤ 全量单元测试通过、前端构建成功、独立检视无严重项。
> **参照哪份规范**：`rules/cpd-extension-over-core-edit.md`、`rules/sdd-four-docs-per-feature.md`、`rules/code-craft-and-readability.md`、`rules/logging-quality.md`、`rules/pre-commit-independent-review.md`、`pal_sdd/feat_encrypted_skill_v2/prd_encrypted_skill_v2.md`。

---

## 1. 背景与目标

加密 Skill 插件前端已将展示形态升级为「原生套件（Suite）」，会话输入框也切换为套件选择器。但底层运行时仍完全围绕单个 Skill 设计，导致以下问题：
- 多 Skill 套件在 `main.py` 中被 `MAX_BATCH_SKILL_IDS = 4` 静默截断，或一次选多个套件导致上下文爆炸；
- `index.json` 缺少内部 `suite_id -> skill_ids / mcp_capabilities` 映射，按名称反查存在同名覆盖风险；
- `cpd/router.py` 与 `cpd/plugin.py` 未同步支持套件，与安装版 `main.py` 出现双轨分裂；
- 套件绑定的 `mcp_capabilities` 在运行时未形成提示闭环；
- 现网 `assets/catalog.json` 未按套件重打包，处于 75 个单 Skill 假套件降级态。

**目标**：在不修改 QwenPaw 核心文件的前提下，完成从打包契约、前端交互、消息协议到双端运行时的完整套件维度适配。

## 2. 范围与非目标

### 在范围内
1. **打包契约**：`cli_pack.py` 同步把内部 `suites` 映射写入 `index.json`，并保留公开脱敏 `catalog.json`；校验 `suite_id` 唯一性。
2. **协议升级**：新增 `metadata.encrypted_suites`（携带 `{id, name}`），同时向后兼容 `metadata.encrypted_skills`。
3. **分级显式注入**：
   - 展开去重后总 Skill 数 `<= 2`：直接解密注入 ephemeral prompt，并同步写入会话粘性存储；
   - 展开去重后总 Skill 数 `> 2`：注入 `<selected-native-suites>` 全量脱敏成员目录（无截断），引导模型通过 `_internal_find_skill` 按需懒加载。
4. **MCP 能力推荐提示**：选中含 MCP 的套件时，在注入块中提示推荐使用该套件的 MCP 能力（不拦截其他 MCP 调用）。
5. **前端会话框与构建**：按 `suite.id` 选择（上限 3 个套件），下拉展示技能数/含 MCP/分类，支持按套件名/分类/成员 Skill 名搜索，并重新编译 `dist/index.js`。
6. **现网资产分组**：按主题将现有 75 个 Skill 整理为 11 个默认套件并更新 `assets/index.json` 与 `assets/catalog.json`（不动 `skills.vault` 密文）。
7. **双轨对齐**：`cpd/router.py`、`cpd/plugin.py` 与 `plugins/general/encrypted-skill-plugin/main.py` 逻辑保持一致。

### 不做什么
- 不修改 QwenPaw 核心目录（`src/qwenpaw/` 除 `cpd/` 外的部分与 `console/src/`）。
- 不改动 AES-256-GCM 加密格式、`skills.vault` 密文结构、防泄漏指纹算法与加密脚本执行沙箱。
- 不对 MCP 调用实施强权限拦截（仅做推荐提示）。
