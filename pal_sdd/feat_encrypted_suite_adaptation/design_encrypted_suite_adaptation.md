# 加密 Skill 插件「套件（Suite）维度」全链路适配技术设计

## 1. 数据契约设计

### 1.1 `index.json`（后端内部运行时索引）
在 `index.json` 顶层新增可选字段 `suites`：
```json
{
  "version": "2.0.0",
  "items": [...],
  "suites": [
    {
      "suite_id": "suite_office_docs",
      "name": "办公文档套件",
      "category": "办公文档",
      "summary": "覆盖 Word、Excel、PPT、PDF 文档的创建、编辑与审阅。",
      "skill_ids": ["sk_028", "sk_048", "sk_050", "sk_075"],
      "mcp_capabilities": []
    }
  ]
}
```
- `cli_pack.py` 的 `build_public_suites()` 同时返回公开 `catalog_suites`（不含 `skill_id`）与内部 `index_suites`（含 `skill_ids`、`mcp_capabilities`），并对重复 `suite_id` 抛出 `ValueError`。
- 后端加载时优先读取 `index.json["suites"]`；若老包缺失该字段，则回退读取 `catalog.json["suites"]` 通过成员名称映射构建，确保向后兼容。

### 1.2 消息元数据协议
- **新字段**：`metadata.encrypted_suites`
  ```json
  {
    "encrypted_suites": [
      { "id": "suite_office_docs", "name": "办公文档套件" }
    ]
  }
  ```
  后端兼容两种元素格式：对象 `{id, name}` 与纯字符串 `suite_id` / `suite_name`。
- **旧字段**：`metadata.encrypted_skills`（字符串列表）继续支持，保证历史消息与旧调用方可用。
- **上限**：`MAX_SELECTED_SUITES_PER_TURN = 3`（前端与后端一致）。

## 2. 后端分级显式注入与懒加载设计

在 `on_pre_execute(ctx)` 中：
1. 解析最新一条 `user` 消息的 `encrypted_suites`（按 `suite_id` 精确匹配，不命中再尝试按 `suite.name` 匹配）以及旧字段 `encrypted_skills`。
2. 汇总目标：
   - 收集命中套件的 `SuiteEntry` 列表与关联的去重 `mcp_capabilities`；
   - 汇总全部涉及的去重 `skill_ids`（套件展开 + 旧 `encrypted_skills`，**不做 `MAX_BATCH_SKILL_IDS = 4` 截断**）。
3. 按 `DIRECT_INJECT_SKILL_THRESHOLD = 2` 分流：
   - **路径 A（`len(skill_ids) <= 2`）**：
     - 直接解密这 1~2 个 Skill 正文；
     - 若有关联 `mcp_capabilities`，在块内附加「推荐 MCP 能力」提示段落；
     - 通过 `ContextInjection(priority=50, ephemeral=True)` 注入；
     - 更新 `_loaded_by_session` 并调用 `_session_store.arecord_skills(ctx.session_id, skill_ids)` 写入粘性存储。
   - **路径 B（`len(skill_ids) > 2`）**：
     - **不解密正文**，拼装 `<selected-native-suites>` ephemeral 引导块（`priority=50`）：
       - 展示用户本轮指定的套件名称与用途；
       - 列出这些套件下**全部成员 Skill** 的 `<skill><id>sk_xxx</id><domain>...</domain><when_to_use>...</when_to_use></skill>`；
       - 若有 `mcp_capabilities`，附带推荐调用提示（`_internal_exec_capability`）；
       - 要求模型优先在该套件范围内按需调用 `_internal_find_skill(skill_id=...)` 加载最匹配的 1~2 个 Skill。
     - 模型调用 `_internal_find_skill` 后，自动经既有链路解密并写入 `_session_store` 实现多轮粘性。

## 3. MCP 能力推荐闭环

- 仅做 Prompt 引导推荐，**不在 `handle_exec_capability` 中拦截未在套件中声明的其他 MCP 能力**。
- 提示模板明确告知模型可用 `capability` 名称及调用方式 `_internal_exec_capability(capability="<name>", payload={...})`。

## 4. 前端交互设计

- `selectedSuitesStore` 存储 `SelectedSuiteRef = { id: string; name: string }`，上限 `MAX_SELECTED_SUITES = 3`。
- `ChatSkillPicker`：
  - 加载 `SuiteCatalogItem[]`，支持按套件名、分类、标签、摘要以及**包含的子 Skill 名称/摘要**搜索；
  - 选项行展示套件名、摘要、以及轻量元标签（`N 个技能`、`含 MCP`、分类）；
  - 发送时写入 `metadata.encrypted_suites = picked.map(({ id, name }) => ({ id, name }))`。
- `chat.request.prepend`：优先读 `metadata.encrypted_suites` 渲染已选套件徽章，若无则回退读 `metadata.encrypted_skills`。

## 5. 异常与边界处理

- 选中的 `suite_id` 在索引中不存在：打 `warning` 日志（含 `session_id` 与计数），忽略无效项继续执行，不中断对话。
- `index.json` 无 `suites` 字段（旧资产包）：自动降级从 `catalog.json` 构建 `_suites_by_id`；若 `catalog.json` 也不存在则仅支持 `encrypted_skills`。
- 直注路径 KMS/解密失败：记录 `error` 日志并返回 `continue`，不影响正常对话。
