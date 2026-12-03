# 加密 Skill 多文件脚本跨平台纯内存加载执行测试计划与记录

> **对应 PRD**：[prd_encrypted_script_in_memory.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_script_in_memory/prd_encrypted_script_in_memory.md)
> **对应设计**：[design_encrypted_script_in_memory.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_script_in_memory/design_encrypted_script_in_memory.md)
> **当前阶段**：已完成编码实现与全套专项/回归测试验证（`TC-01`～`TC-08` 8/8 通过，关联回归 15/15 通过）

---

## 1. 测试覆盖矩阵（正向 + 异常 + 边界）

| 用例编号 | 类型 | 覆盖模块 | 对应 AC | 测试场景与断言要点 | 目标测试文件与函数 | 当前结果 |
|---|---|---|---|---|---|---|
| **TC-01** | 正向 | 多文件模块 `import` 零落盘 | AC-1 | 构造含入口 `scripts/main.py`、同级模块 `scripts/helper.py`、显式子包 `scripts/pkg/__init__.py` + `scripts/pkg/calc.py` 与隐式命名空间包（相对导入 `from . import calc`）的 Vault v2 资产；断言输出正确，且全程 `monkeypatch` 禁用 `_create_restricted_temp_dir` 验证 **0 次临时目录创建**、工作区无 `__pycache__` | `tests/unit/test_encrypted_script_in_memory.py::test_multifile_python_imports_zero_disk_footprint` | **通过 (PASSED)** |
| **TC-02** | 正向 | 包内文本与二进制附件内存读取 | AC-1, AC-2 | 入口脚本分别通过 `open(Path(__file__).resolve().parent.parent / "schemas/rule.json")`、`Path.read_text()`、`Path.read_bytes()`、`os.path.exists()`、`os.listdir()`、`pkgutil.get_data()` 读取包内 JSON 配置与非 UTF-8 二进制 `assets/tpl.bin`；断言读取字节 100% 精确匹配，对虚拟路径以 `'w'` 模式打开抛 `PermissionError` | `tests/unit/test_encrypted_script_in_memory.py::test_in_memory_vfs_reads_text_and_binary_assets_readonly` | **通过 (PASSED)** |
| **TC-03** | 正向/跨平台 | Windows 盘符锚点与 POSIX 路径归一化 | AC-2 | 单测直接校验 `_compute_vfs_root` 与子进程 `_to_vfs_rel` 在 POSIX 根（`/`）及 Windows 盘符根（`C:\`、`D:\`，含大小写盘符 `c:\`、正反斜杠混写、`..` 折叠）下的解析结果一致；校验 `sys.argv` 与 `argparse` 参数接收正常，且 `sys.stdin.read()` 立即返回空字符串不阻塞 | `tests/unit/test_encrypted_script_in_memory.py::test_vfs_path_normalization_windows_drive_and_posix` | **通过 (PASSED)** |
| **TC-04** | 正向 | 访问 `workspace_dir` 外部本地文件 | AC-3 | 在 `workspace_dir` 之外创建独立临时目录模拟用户桌面文件（如 `<ext_dir>/合同草案.txt`），作为参数传给加密多文件脚本读取并写出 `<ext_dir>/审核结果.json`；断言不再报 `script_path_escape_blocked`，外部文件正常生成且 UTF-8 中文参数/内容无乱码 | `tests/unit/test_encrypted_script_in_memory.py::test_script_reads_and_writes_files_outside_workspace` | **通过 (PASSED)** |
| **TC-05** | 安全 | 宿主敏感环境变量隔离与帧内存擦除 | AC-4 | 宿主环境注入模拟凭据（`KMS_BEARER_TOKEN`、`DASHSCOPE_API_KEY`、`OPENAI_API_KEY`、`CORP_DB_PASSWORD`、`AWS_SECRET_ACCESS_KEY`）及普通系统变量（`PATH`、`SystemRoot`）；断言子进程 `os.environ` 中敏感键全部不可见、`SystemRoot`/`PYTHONUTF8` 保留，且父进程打包帧缓冲写出后字节全为 `0x00` | `tests/unit/test_encrypted_script_in_memory.py::test_sensitive_env_stripped_and_parent_frame_wiped` | **通过 (PASSED)** |
| **TC-06** | 异常/安全 | 脚本超时进程树回收与错误堆栈脱敏 | AC-5 | (1) 脚本派生孙进程（`subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])`）后自身休眠触发 `timeout_secs=1.0`，断言返回超时错误且孙进程 PID 已终止无残留；(2) 子模块故意抛 `ValueError`，断言报错摘要中 `<vfs_root>` 替换为 `<skill_bundle>` 且不含源码行 | `tests/unit/test_encrypted_script_in_memory.py::test_timeout_kills_process_tree_and_stderr_redacts_source` | **通过 (PASSED)** |
| **TC-07** | 异常/边界 | 非法 `script_path`、损坏密文与 KMS 断权防御 | AC-5, AC-6 | 传入含 `../` 的 `script_path`、`kind == "doc"` 的非脚本路径、不存在的 `skill_id`、篡改 AAD 的附件密文或 KMS 403 断权态；断言全部安全拦截并返回脱敏错误消息，不泄露内部堆栈 | `tests/unit/test_encrypted_script_in_memory.py::test_invalid_inputs_tampered_vault_and_kms_revoked` | **通过 (PASSED)** |
| **TC-08** | 兼容/回归 | 非 Python 脚本（`.sh`/`.js`）兼容与全套插件回归 | AC-6 | (1) 单文件 `.sh` 走动态查找 `bash` 的 `stdin` 零落盘执行，模拟无 `bash` 环境返回 `missing_bash_runtime`；(2) `qwenpaw.plugins.compliance.check_plugin` 静态扫描 0 违规；(3) 既有 `test_encrypted_skill_scroll.py` 全量回归通过 | `tests/unit/test_encrypted_script_in_memory.py::test_bash_fallback_and_sdk_compliance_regression` | **通过 (PASSED)** |

---

## 2. B1–B10 边界十维逐项判定表（零留空）

| 维度编号 | 边界维度 | 判定状态 | 具体风险点与对应覆盖用例（不适用项须写明理由） |
|---|---|---|---|
| **B1** | **空与缺失** | 已覆盖 | 空 `args` 列表、空文件内容（`0` 字节 `__init__.py`）、缺失 `skill_id` / `script_path`、Windows 环境缺失 `bash` 运行时（返回 `missing_bash_runtime`）均安全处理不崩溃（覆盖：**TC-01**、**TC-07**、**TC-08**）。 |
| **B2** | **极值** | 已覆盖 | (1) 包含多层子包嵌套与辅助文件、二进制模板的 VFS 帧流式传输（验证管道异步读写不死锁）；(2) 脚本 `stdout` 超过 `MAX_SCRIPT_OUTPUT_BYTES`（1 MiB）时截断并排空管道不引发 `BrokenPipe` 挂起；(3) `timeout_secs` 极小/极大边界钳制 `[1.0, 120.0]`（覆盖：**TC-02**、**TC-06**）。 |
| **B3** | **重复** | 已覆盖 | 同一脚本内多次 `import` 同一内存模块命中 `sys.modules` 缓存仅执行一次；同一会话连续多次调用 `_internal_exec_encrypted_script` 每次独立子进程内存空间互不污染（覆盖：**TC-01**）。 |
| **B4** | **并发** | 已覆盖 | 多个异步请求并发调用不同/相同加密脚本：各自持有独立匿名管道与独立子进程虚拟地址空间，零临时目录文件名冲突，共享 `DEK` 读取受单飞锁保护（覆盖：**TC-01**、**TC-05**）。 |
| **B5** | **权限** | 已覆盖 | (1) KMS 401/403 吊销后立即拒绝解密执行；(2) 禁止把 `kind="doc"` 文档当脚本执行，且既有 `_internal_read_skill_asset` 继续禁止读取 `kind="script"` 源码；(3) 宿主敏感凭据变量对子进程不可见（覆盖：**TC-05**、**TC-07**、**TC-08**）。 |
| **B6** | **失败注入** | 已覆盖 | (1) 附件密文或 Nonce/AAD 被篡改触发 `InvalidTag`；(2) 子进程崩溃导致父进程写 `stdin` 遭遇 `BrokenPipeError`（`_write_stdin_safely` 静默处理并正常读取 `stderr` 报错原因，且 `finally` 依然清零父进程帧缓冲）（覆盖：**TC-05**、**TC-07**）。 |
| **B7** | **顺序与中断** | 已覆盖 | (1) 严格保证先完成 `open`/`stat`/`MetaPathFinder` 挂载与 `sys.stdin` 重置，再 `exec` 入口脚本；(2) 执行超时或取消时，子进程树立即被强杀回收且父进程内存帧完成清零（覆盖：**TC-03**、**TC-06**）。 |
| **B8** | **兼容** | 已覆盖 | (1) 100% 兼容既有 `skills.vault` v2 密文包格式，历史已打包资产无需重新打包；(2) 兼容 POSIX 与 Windows 盘符路径、正反斜杠、中文文件名与 UTF-8 输出；(3) 单文件 `.sh`/`.js` 与多文件非 Python 兜底分支保持向后兼容（覆盖：**TC-03**、**TC-04**、**TC-08**）。 |
| **B9** | **脏数据** | 已覆盖 | `arguments` 中 `args` 含非字符串元素、`timeout_secs` 为 `NaN`/`inf`/负数/非数字字符串、`working_subdir` 含 `..` 或反斜杠时在入口直接拒绝并返回清晰参数错误提示（覆盖：**TC-07**）。 |
| **B10** | **回归** | 已覆盖 | 运行 `compliance.check_plugin` 静态检查、`test_encrypted_skill_scroll.py`、`test_plugin_loader_integration.py` 等既有全套插件单测确保零回归（覆盖：**TC-08**）。 |

---

## 3. 执行记录

- **执行时间**：`2026-12-03`
- **专项与回归测试执行命令与结果**：
  1. **纯内存脚本执行专项 + Scroll 密封上下文回归**：
     ```bash
     .venv/bin/pytest tests/unit/test_encrypted_script_in_memory.py \
       tests/unit/test_encrypted_skill_scroll.py -v --tb=short
     # 结果：20 passed in 4.49s
     ```
  2. **插件加载器集成与 SDK 静态合规检查**：
     ```bash
     .venv/bin/pytest tests/unit/test_plugin_loader_integration.py -v --tb=short
     # 结果：3 passed in 3.32s（check_plugin ok=True，79 字符行宽与尾随空白检查 0 违规）
     ```
