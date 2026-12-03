# 加密 Skill 多文件脚本跨平台纯内存加载执行提交前独立检视记录

- **检视者**：独立检视子代理（`1216b801-7625-4943-ab11-991602d1081a`）　**检视时间**：`2026-12-03 17:45`
- **检视范围**：`lx_find_skill_lazy` 分支工作区变更（`plugins/general/encrypted-skill-plugin/main.py`、`tests/unit/test_encrypted_script_in_memory.py`）
- **提供的材料**：`git diff`、2 个完整改动文件、3 份规范（`code-craft-and-readability.md`、`logging-quality.md`、`cpd-extension-over-core-edit.md`；未提供 `pal_sdd/` 作者设计或需求说明）

---

## 1. 检视发现与处理清单

| # | 严重度 | 类别 | 位置 | 发现 | 处理结论 |
|---|---|---|---|---|---|
| 1 | **严重** | 未处理异常 | `main.py` VFS 导入器 | 原 `_InMemoryMetaFinder` 插入 `sys.meta_path[0]` 且对任意 `pkg_rel in vfs_dirs` 返回隐式命名空间包，当 Skill 含 `json/`、`xml/`、`html/` 等同名资源目录时会遮蔽 Python 标准库导入 | **已修复**：改为 `sys.path_hooks` 注册 `PathEntryFinder`（位于 `BuiltinImporter` / `FrozenImporter` 之后，遵循 PEP 420 `PathFinder` 命名空间合并优先级），且仅对实际含 `.py` 后代的 `vfs_py_dirs` 提供 `loader=None` 命名空间片段；在 `TC-01` 增加 `json/`、`xml/`、`html/` 目录共存回归断言 |
| 2 | **一般** | 性能 | `main.py` 帧打包与子进程内存 | 逐文件重复创建 `AESGCM(dek)`，父进程峰值持有 3 份明文拷贝且擦除分配全零等长 `bytes`，子进程构建 `vfs_files` 后未释放 `__qp_blob__` 原始缓冲 | **已修复**：单次调用复用同一个 `AESGCM(dek)`，`_pack_python_vfs_frame` 一次性预分配 `frame` 缓冲并采用 `_ZERO_WIPE_CHUNK` 分块覆写；子进程通过 `ns.pop("__qp_blob__")` 切片后立即置 `None` 释放原始帧 |
| 3 | **一般** | 未处理异常 | `main.py` `_write_stdin_safely` | 仅捕获 `(BrokenPipeError, ConnectionResetError)`，遗漏 Windows `ProactorEventLoop`（`WinError 232`）与 BSD/macOS 管道提前关闭时的通用 `OSError`，且未 `wait_closed()` | **已修复**：放宽为 `except OSError:` 并在 `finally` 中执行 `stdin.close()` + `await stdin.wait_closed()` |
| 4 | **一般** | 未处理异常 | `main.py` `_VfsDirEntry` / `_NamedBytesIO` | `_VfsDirEntry` 缺少 Python 3.12+ `is_junction()` 方法；`_NamedBytesIO` 未拦截 `"rb"` 模式下的 `.write()` / `.writelines()` / `.truncate()` | **已修复**：补齐 `is_junction() -> False`，并在 `_NamedBytesIO` 上覆写 `write`/`writelines`/`truncate` 抛出 `io.UnsupportedOperation`（已纳入 `TC-02` 断言） |
| 5 | **一般** | 资源泄漏 | `main.py` `_spawn_encrypted_script` / `_terminate_process_tree` | 主脚本正常/报错退出后未清理同独立进程组内重定向了 IO 的残留孙进程；Windows `taskkill` 超时后未回收 `killer` 句柄 | **已修复**：POSIX 分支在 `finally` 兜底执行 `os.killpg(pid, SIGKILL)` 清理进程组；Windows 分支在 `killer.wait()` 超时时执行 `killer.kill()` + `await killer.wait()` |
| 6 | **一般** | 阻塞与卡顿 | `main.py` `_exec_python_in_memory` / `handle_exec_encrypted_script` | 在 `asyncio` 主事件循环线程同步执行整包 Base64 解码、AES-GCM 解密、大帧拼装/擦除及目录 `resolve()` / `shutil.which()` 查找 | **已修复**：提取 `_build_python_vfs_frame_sync` 并与目录/解释器解析、大缓冲分块擦除统一放入 `await asyncio.to_thread(...)` 执行 |
| 7 | **一般** | 日志 | `main.py` `_read_tail_and_drain` / `_sanitize_stderr` / `logger.error` | 子进程报错时最多 2KB `stderr` 拼入 `logger.error` 存在业务文档内容入日志风险；`stderr` 仅截头部易丢失末尾异常行；Windows 盘符大小写与符号链接 `tmp_dir` 替换不完整；杀进程超时静默无日志 | **已修复**：新增 `_read_tail_and_drain` 保留 `stderr` 尾部 2KB；`_PluginError` 分离 `log_code`（日志仅打 `exit_<code>(stderr_len=<n>)` 与 `OSError(errno=...)`）；`_sanitize_stderr` 升级大小写不敏感正则并覆盖 `resolved_tmp`；杀进程权限拒绝或等待超时记录 `logger.warning`（已纳入 `TC-06` `caplog` 断言） |
| 8 | **建议** | 安全/配置 | `main.py` `_SENSITIVE_ENV_PREFIXES` | 环境变量脱敏前缀遗漏 `"PAL_KMS_"` | **已修复**：补充 `"PAL_KMS_"` 并纳入 `TC-05` 断言 |
| 9 | **建议** | 代码品质 | `main.py` 重复函数与长函数 | `_match_vfs_rel_path` 与子进程运行时逻辑重复且生产无调用，`_build_sanitized_script_env` 含未用参数 `extra_pythonpath`，`__qp_run` 单函数过长 | **已修复**：移除重复函数与死参数，将 `_PY_VFS_RUNTIME_CODE` 拆分为 `_build_vfs_tables`、`_make_path_resolver`、`_install_fs_hooks`、`_install_path_hook`、`__qp_main` 五个短职责单元，`TC-03` 直接加载运行时 `_make_path_resolver` 单一真源测试 |
| 10 | **建议** | 测试质量 | `test_encrypted_script_in_memory.py` | `TC-06` `if pid_file.is_file():` 可能条件跳过，且 `os.kill(pid, 0)` 在 Windows 下语义不同；存在局部冗余 `import hashlib` | **已修复**：改为无条件 `assert pid_file.is_file()`，新增跨平台 `_is_pid_alive(pid)`（Windows `OpenProcess`/`GetExitCodeProcess` + POSIX `os.kill(pid, 0)`），并将 `import hashlib` 移至模块顶部 |

---

## 2. 核心目录边界与复检结论

- **核心目录边界检查**：无越界（`src/qwenpaw/` 与 `console/src/` 零改动）。
- **复检结论**：上述 1 项严重、6 项一般、3 项建议已全部修复并补充对应回归单测，无需遗留。
- **遗留项**：无。
