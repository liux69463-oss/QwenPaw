# 加密 Skill 套件与 LAN KMS 打包服务优化（v2）独立检视记录

## 独立检视记录

- 检视者：独立只读 Subagent (`research` / `88de2ba1-479a-40f2-bc26-580b93100264`)　检视时间：2026-11-30 10:31
- 检视范围：QwenPaw 仓库 5 个文件 + `qwenpaw-lan-kms` 仓库 5 个文件（共 10 个文件）
- 提供的材料：10 个完整改动文件 + 3 份规范（`code-craft-and-readability.md`、`logging-quality.md`、`cpd-extension-over-core-edit.md`；未提供作者方案说明）

| # | 严重度 | 类别 | 位置 | 发现 | 处理 |
|---|---|---|---|---|---|
| 1 | 严重 | 性能 | `qwenpaw-lan-kms/app/packer.py` | `safe_extract_zip` 依赖不可信 ZIP 头 `file_size`，存在 Zip Bomb 绕过风险 | 已修（改为按实际读取字节累加 `actual_total` 与 `remaining` 限额） |
| 2 | 严重 | 未处理异常 | `plugin.py` | `float(timeout_secs)` 未捕获 `ValueError`/`TypeError` 及 `NaN`/`Inf` | 已修（前置解析校验 + `math.isfinite` + 正数校验） |
| 3 | 严重 | 未处理异常 | `encrypted_script_executor.py` | `stdin.drain()` 缺 `BrokenPipeError`/`ConnectionResetError` 捕获，`proc.kill()` 缺 `ProcessLookupError` 捕获 | 已修（封装 `_write_stdin_safely` 与 `try/except ProcessLookupError`） |
| 4 | 严重 | 未处理异常 | `qwenpaw-lan-kms/app/kms_service.py` | `_rate_buckets` 与 `_revoked` 跨线程无锁保护 | 已修（增加 `threading.Lock()` 保护全部读写） |
| 5 | 严重 | 阻塞卡顿 | `encrypted_script_executor.py` | 串行写 stdin + 读满 cap 未排空管道存在子进程死锁风险 | 已修（`asyncio.gather` 并发写 stdin 与读 stdout/stderr，并新增 `_read_capped_and_drain` 排空至 EOF） |
| 6 | 严重 | 阻塞卡顿 | `qwenpaw-lan-kms/app/storage.py` & `packages_router.py` | `save()` 持锁写大文件且主事件循环同步调 `store.*` | 已修（锁外写唯一临时文件、锁内原子替换并支持异常回滚；路由层 `store.*` 统一 `asyncio.to_thread`） |
| 7 | 一般 | 性能 | `qwenpaw-lan-kms/app/kms_service.py` & `storage.py` | `status` 调 `len(store.list_all())` 重复排序 | 已修（新增 `ArtifactStore.count()`） |
| 8 | 一般 | 性能 | `skill_spec.py` & `packer.py` | `rglob("*")` 未提前剪枝忽略目录，且先 `read_bytes` 再判大小 | 已修（改用 `os.walk` 原地剪枝 + 先 `stat().st_size` 后 `read_bytes` + 捕获 `OSError`） |
| 9 | 一般 | 未处理异常 | `qwenpaw-lan-kms/app/packer.py` | ZIP 解压流未捕获加密/损坏异常 | 已修（捕获 `BadZipFile`/`RuntimeError`/`zlib.error`/`EOFError` 转 `PackError`） |
| 10 | 一般 | 阻塞卡顿 | `encrypted_script_executor.py` | 多文件临时态写盘与全零覆写在主事件循环同步执行 | 已修（移入 `asyncio.to_thread` 并改为 64KB 分块覆写） |
| 11 | 一般 | 阻塞/异常 | `qwenpaw-lan-kms/app/static/app.js` | `apiFetch` 无超时、`file.text()` 无 `try/catch`、`revokeObjectURL` 未延迟释放 | 已修（增加 `AbortController` 超时、`try/catch` 与 `try/finally` 延迟释放） |
| 12 | 一般 | 日志 | `storage.py` / `encrypted_script_executor.py` / `packages_router.py` | 局部日志缺上下文或跳过坏条目静默 | 已修（补齐 `pkg`/`skill`/`script`/`reason` 上下文） |
| 13 | 建议 | 资源/性能 | `packages_router.py` | 大包下载可进一步改为流式 `StreamingResponse` | 登记遗留（待后续接入对象存储时统一流式化） |

- **核心目录越界检查**：无发现（QwenPaw 侧改动 100% 落在 `src/qwenpaw/cpd/encrypted_skill_plugin/` 与测试/文档目录）。
- **复检**：全部 6 项严重问题与全部一般问题已修复，复跑 QwenPaw（15/15）与 `qwenpaw-lan-kms`（4/4）单测及跨仓库契约测试全部通过。
- **遗留**：仅 1 项低优先级建议（大包下载改 `StreamingResponse`），责任人：liuxin，计划随后续对象存储（OSS/S3）接入一并落地。
