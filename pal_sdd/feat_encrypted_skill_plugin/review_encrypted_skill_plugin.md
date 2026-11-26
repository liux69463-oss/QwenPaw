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
