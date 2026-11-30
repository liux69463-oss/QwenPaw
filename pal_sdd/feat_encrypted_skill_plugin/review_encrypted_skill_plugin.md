# 提交前独立检视记录

- **检视者**：独立检视 Subagent（`c0543c61-4975-4d5b-9ce5-d0f6347f236a`，未提供作者方案说明）
- **检视时间**：`2026-11-24 16:58`
- **检视范围**：`git diff src/qwenpaw/`（9 个修改核心文件）+ 1 个新增核心文件（`session_sanitize.py`）+ 7 个 CPD 新增文件（`src/qwenpaw/cpd/encrypted_skill_plugin/*.py`）
- **提供的材料**：`git diff`、17 个改动/新增文件、3 份规范（`code-craft-and-readability.md`、`logging-quality.md`、`cpd-extension-over-core-edit.md`）

---

## 五类必查与顺带检视结果

| # | 类别 | 严重度 | 位置 | 发现 | 处理 |
|---|---|---|---|---|---|
| 1 | 性能 | 一般 | `runtime/session_sanitize.py:156` | 无条件执行 `copy.deepcopy(state_dict)` | **已修**：增加只读预扫描快路径，无命中直接返回原对象 |
| 2 | 性能 | 建议 | `cpd/.../router.py:34-42` | 每次检索重复计算静态向量范数 | **已修**：初始化时预归一化为单位向量，查询时只算点积 |
| 3 | 未处理异常 | 严重 | `cpd/.../key_manager.py:94`、`mcp_proxy.py:71` | `token_provider()` 位于 `try` 外且 `mcp_proxy` 未校验空 token | **已修**：纳入 `try/except` 统一转为 `KeyManagerError` / `MCPProxyError` 并校验空 token |
| 4 | 未处理异常 | 严重 | `cpd/.../local_executor.py:93-105` | `json.dumps` 与 `create_subprocess_exec` 未捕获 `TypeError`/`OSError` | **已修**：统一捕获并包装为 `LocalExecutionError` |
| 5 | 未处理异常 | 一般 | `cpd/.../router.py` | `embed_fn` 异常与损坏 `embedding_q8` / 缺失 `skill_id` 未处理 | **已修**：`embed_fn` 异常降级纯关键词检索；损坏索引跳过并打 `warning` |
| 6 | 未处理异常 | 建议 | `cpd/.../vault.py`、`mcp_proxy.py` | 缺少 header 字段或非法 `timeout` 抛原始异常 | **已修**：统一转为 `VaultError` / `MCPProxyError` 并校验 `timeout > 0` |
| 7 | 资源泄漏 | 严重 | `cpd/.../local_executor.py:94-130` | `CancelledError` 未回收子进程；`proc.communicate()` 输出无上限 | **已修**：`finally` 保证 `proc.kill(); await proc.wait()`；改用 `_read_capped` 分块限额读取 |
| 8 | 资源泄漏 | 一般 | `cpd/.../plugin.py:86-87` | `_active_sessions` / `_loaded_by_session` 无上限 | **已修**：改用带容量上限（`MAX_TRACKED_SESSIONS=1024`）的 `OrderedDict` LRU |
| 9 | 阻塞卡顿 | 严重 | `cpd/.../mcp_proxy.py:110-121` | `initialize()` + `call_tool()` 缺少总超时控制 | **已修**：使用 `async with asyncio.timeout(timeout):` 包裹完整调用 |
| 10 | 阻塞卡顿 | 建议 | `cpd/.../local_executor.py:90-91` | 本地路径校验为同步 stat | 暂不改（局域网本机磁盘毫秒级，避免过度异步化；若未来支持 NFS 再切 `to_thread`） |
| 11 | 日志 | 一般 | `cpd/.../mcp_proxy.py`、`plugin.py`、`key_manager.py` | 缺少 `session_id`/`workspace_id` 上下文；KMS 非 200 与解析失败无日志 | **已修**：全量补齐带主体与原因的 `warning`/`error` 日志，严禁打印明文 |
| 12 | 日志 | 建议 | `cpd/.../local_executor.py` | 子进程 `stderr` 直接透传至返回给模型的异常文本 | **已修**：`stderr` 仅记服务端日志，返回模型文本仅保留退出码摘要 |
| 13 | 边界/安全 | 一般 | `cpd/.../local_executor.py:63-80` | 路径沙箱仅检查顶层字符串，未覆盖嵌套 dict/list | **已修**：递归遍历嵌套 dict/list 并扩展路径键名集合 |
| 14 | 代码品质 | 建议 | `router.py`、`local_executor.py`、`key_manager.py` | 多处魔法数字 | **已修**：全部抽为模块常量并复用 `FINGERPRINT_HEX_LEN` |
| 15 | 核心边界 | 严重 | 10 个核心目录文件 | 改动位于 `src/qwenpaw/cpd/` 之外，需核心直改审批与登记 | **用户已确认审批通过**；PR 合入前在 `acceptance_` 补齐具体审批人姓名（杨严兵/焦笑/杨洋）与方式 |

---

## 复检与遗留

- **复检**：所有严重项（#3、#4、#7、#9）及一般项（#1、#5、#8、#11、#13）均已代码修复，并重新运行全部单元测试通过。
- **遗留**：
  1. `acceptance_encrypted_skill_plugin.md` 需在提 PR 前由发起人补齐具体审批人姓名与审批方式（期限：PR 合入前）。
  2. `local_executor.py` 本地同步 stat（#10，建议级，仅影响 NFS 场景），暂不改（责任人：后端开发，视阶段 3 实际部署盘类型决定）。


---

## 阶段 3 增量独立检视记录

- **检视者**：独立检视 Subagent（`55c7f16d-9ba8-4b47-8e8e-ad81ffc0cdcb`，未提供作者方案说明）
- **检视时间**：`2026-11-24 17:17`
- **检视范围**：`runtime/message_convert.py`（diff）、`leak_guard.py`、`kms_server.py`、`loader.py`、`cli_pack.py`（`--kms-url`）、`plugin.py`（`on_post_response`）

| # | 类别 | 严重度 | 位置 | 发现 | 处理 |
|---|---|---|---|---|---|
| 1 | 性能 | 一般 | `leak_guard.py:75-111` | `inspect()` 无长度上限；`__init__` 未对单 skill 指纹去重 | **已修**：增加 `MAX_INSPECT_CHARS=50000` 并对指纹 `set(fps)` 去重 |
| 2 | 未处理异常 | 一般 | `plugin.py:193-198` | `msg.content` 为 `None` 或 `str` 时 `on_post_response` 报错或漏检 | **已修**：显式兼容 `str`、`None` 与块列表 |
| 3 | 未处理异常 | 一般 | `kms_server.py:84-90` | `authenticate()` 宽泛捕获吞掉 `HTTPException` | **已修**：显式放行 `HTTPException` 并记录 `warning` |
| 4 | 未处理异常 | 建议 | `cli_pack.py`、`loader.py` | 缺少结构化异常包装与文件路径上下文 | **已修**：包装为清晰 `SystemExit` / `VaultError` |
| 5 | 资源泄漏 | 无发现 | — | 五类必查中资源泄漏类无发现 | 无需处理 |
| 6 | 阻塞卡顿 | 一般 | `plugin.py:199`、`kms_server.py:208-233` | 同步 SHA-256 扫描与同步 `token_verifier` 阻塞事件循环 | **已修**：两处均改用 `await asyncio.to_thread(...)` |
| 7 | 日志 | 一般 | `kms_server.py`、`plugin.py`、`loader.py` | 鉴权失败/未知 key 缺日志；多 skill 命中只记首条；加载缺 `info` 摘要 | **已修**：全量补齐审计与状态日志（零明文/零 token） |
| 8 | 代码品质 | 建议 | `leak_guard.py`、`cli_pack.py` | 未使用 `logger`、魔法数字 `10.0`、token 仅支持命令行参数 | **已修**：删除冗余 logger、提取常量并支持 `QWENPAW_KMS_TOKEN` 环境变量 |
| 9 | 核心边界 | 严重（流程） | `runtime/message_convert.py` | 核心目录改动需登记审批 | 已同步记入 `acceptance_encrypted_skill_plugin.md`，PR 合入前补齐审批人姓名与方式 |


---

## 分支 `lx_find_skill_lazy`（脱敏目录懒加载）独立检视记录

- **检视者**：独立检视 Subagent（`8773b9ea-bbdb-4b7e-a444-c65cc8ba3178`，未提供作者方案说明）
- **检视时间**：`2026-11-26 14:54`
- **检视范围**：`cli_pack.py`、`router.py`、`plugin.py`、`plugins/general/encrypted-skill-plugin/main.py`、`test_encrypted_skill_plugin.py`

| # | 类别 | 严重度 | 位置 | 发现 | 处理 |
|---|---|---|---|---|---|
| 1 | 性能 | 一般 | `plugin.py`、`main.py` `on_post_response` | 未加载任何 Skill 的会话每轮仍执行 SHA-256 扫描，且 `_loaded_by_session` 只写不读 | **已修**：`on_post_response` 仅在 `self._loaded_by_session.get(ctx.session_id)` 非空时执行扫描 |
| 2 | 未处理异常 | 一般 | `main.py:handle_find_skill` / `_refresh_dek` / `_decrypt_skill` | 缺少对 `KeyError`/`ValueError`/`TypeError` 的捕获封装 | **已修**：封装为带原因标识的 `RuntimeError` 并在 `handle_find_skill` 全量捕获 |
| 3 | 未处理异常 | 一般 | `cli_pack.py` | `--mcp-config` 路径不存在时静默跳过；`--dev-local-kek-hex` 未校验十六进制与 32B 长度 | **已修**：显式校验文件存在、顶层为 `dict` 以及 64 位十六进制长度 |
| 4 | 资源泄漏 | 无发现 | — | 五类必查中资源泄漏类无发现 | 无需处理 |
| 5 | 阻塞卡顿 | 建议 | `main.py`、`router.py` | `main.py` import 阶段同步读取大密文文件；`router.py` 的 `embed_fn` 缺超时 | **已修**：`main.py` 启动仅读轻量 `index.json`，密文延后至首次调用异步加载；`embed_fn` 包裹 `asyncio.timeout(5.0)` |
| 6 | 日志 | 一般 | `plugin.py`、`main.py` | 工具最终失败打在 `warning` 而非 `error`，缺少 `workspace_id`/`target_ids`/原因码 | **已修**：升为 `logger.error` 并补齐 `workspace`、`skills` 与脱敏原因码 |
| 7 | 状态/品质 | 一般 | `plugin.py`、`main.py`、`router.py` | `default_active=True` 时关闭会话用 `pop` 导致无法关闭；XML 特殊字符未转义；默认摘要模板重复 | **已修**：显式写入 `False`、对 `<skill>` XML 字段执行 `html.escape`、抽离共用 `build_default_summary` |


---

## 全局环境变量门控（`PAL_SECURE_SKILL_ENABLED`）独立检视记录

- **检视者**：独立检视 Subagent（`e945b4d1-f2c0-486d-bac2-2b31e0edb35e`，未提供作者方案说明）
- **检视时间**：`2026-11-26 16:29`
- **检视范围**：`src/qwenpaw/cpd/encrypted_skill_plugin/`、`plugins/general/encrypted-skill-plugin/main.py`、`tests/unit/test_encrypted_skill_plugin.py`、`tests/unit/test_plugin_loader_integration.py`

| # | 类别 | 严重度 | 位置 | 发现 | 处理 |
|---|---|---|---|---|---|
| 1 | 性能 | 一般 | `main.py:_ensure_vault_loaded` | 冷启动并发调用无锁，重复执行线程池读取与 JSON 解析 | **已修**：新增独立 `_vault_lock` 实现 double-checked locking（与 `_lock` 解耦防死锁） |
| 2 | 状态/安全 | 严重 | `plugin.py`、`main.py` | 环境变量未设置而仅按会话开启时，工具挂载但缺少 `ANTI_LEAK_PROMPT` 与目录 | **已修**：`main.py` 收敛为纯全局开关一致门控；`plugin.py` 新增 `PRE_EXECUTE` ephemeral 兜底注入，确保工具与防泄露提示词 100% 同步 |
| 3 | 未处理异常 | 一般 | `main.py:_ensure_vault_loaded` | `skills.vault` 缺失/损坏时永久置 `_vault_loaded=True` 并伪装为未知编号 | **已修**：强校验 `records` 为 `dict` 后再置位，否则抛 `_PluginError("vault_unavailable")` 并打 `error` 日志 |
| 4 | 未处理异常 | 一般 | `main.py:handle_exec_capability` | 未校验 `routes`/`route` 类型、`timeout=None` 或 `<=0`、空 `token` | **已修**：抽离 `_ensure_mcp_routes` 与 `_invoke_remote_mcp` 全量校验 |
| 5 | 未处理异常 | 建议 | `plugin.py:handle_exec_capability` | `KeyManagerError`/`VaultError` 原始 `str(exc)` 暴露给模型返回值 | **已修**：返回统一脱敏文案，内部原因仅写入 `logger.error` |
| 6 | 未处理异常 | 建议 | `cli_pack.py`、`router.py` | 空 `SKILL.md` 目录静默打包、`SkillRouter` 未校验 `index_data` 为 `dict` | **已修**：显式校验并包装为 `SystemExit` / `ValueError` |
| 7 | 资源泄漏 | 严重 | `plugin.py`、`main.py` `register()` | 定义了 `on_activate` 但未调用 `context.on_activate(self.on_activate)`，卸载时未触发 `cleanup()` | **已修**：两处 `register()` 均注册 `context.on_activate(self.on_activate)`，并在集成测试断言卸载后 `has_cached_dek is False` |
| 8 | 阻塞卡顿 | 建议 | `main.py` 模块导入期 | `import` 阶段同步执行 `_load_lightweight_index()` | **已修**：移至 `on_activate` 中通过 `asyncio.to_thread` 异步加载，并改为动态 `builder` 回调 |
| 9 | 日志 | 一般 | `main.py:handle_toggle_command`、`plugin.py` | 切换开关缺少 `info` 状态审计日志 | **已修**：补齐带 `workspace`/`session`/`enabled` 的 `logger.info` |
| 10 | 日志/品质 | 一般 | `main.py` 异常分类与函数长度 | `RuntimeError` 过宽、`ExceptionGroup` 吞叶子异常、`handle_exec_capability` 超 50 行 | **已修**：引入 `_PluginError` + `_format_error_reason` 展开 `BaseExceptionGroup`，拆分为 3 个单职责函数 |
| 11 | 日志 | 建议 | `main.py:_read_json_dict` | 必需资产缺失/损坏仅打 `warning` 或静默 | **已修**：增加 `required=True` 参数升为 `logger.error` |
| 12 | 核心边界 | 无发现 | — | 本次增量零核心目录文件修改 | 无需处理 |
