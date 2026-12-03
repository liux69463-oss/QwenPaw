# 加密 Skill 多文件脚本跨平台纯内存加载执行技术设计文档

> **对应 PRD**：[prd_encrypted_script_in_memory.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_script_in_memory/prd_encrypted_script_in_memory.md)
> **配套测试与验收**：[test_encrypted_script_in_memory.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_script_in_memory/test_encrypted_script_in_memory.md)、[acceptance_encrypted_script_in_memory.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_script_in_memory/acceptance_encrypted_script_in_memory.md)
> **关联前置设计**：[design_encrypted_skill_v2.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_v2/design_encrypted_skill_v2.md)、[design_encrypted_skill_scroll.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_scroll/design_encrypted_skill_scroll.md)
> **代码边界**：仅修改 `plugins/general/encrypted-skill-plugin/main.py` 及新增测试 `tests/unit/test_encrypted_script_in_memory.py`；零核心目录改动。

---

## 1. 总体架构与跨平台执行链路

### 1.1 为什么采用「`-B -c` 公开引导桩 + `stdin` 二进制帧」？

在同时面向 **Windows（`win32`）** 与 **Linux（`linux`）**（兼容 macOS）设计零落盘 IPC 通道时：
- POSIX 专属的 `pass_fds` 在 Windows `subprocess` 上不被支持（会抛 `ValueError: pass_fds not supported on Windows`）；
- 若将解密内容放入命令行参数或环境变量，不仅受限于 Windows 32KB 命令行长度上限，还会通过 `ps aux` / `/proc/<pid>/environ` / Windows Process Explorer 直接暴露机密源码。

因此本方案采用 **Windows 与 Linux 100% 同构的双段内存通道**：
1. **命令行仅传约 150 字节公开无秘密引导桩**：`[sys.executable, "-B", "-c", _PY_VFS_BOOT_STUB, *raw_args]`（`-B` 禁用字节码 `.pyc` 写盘，命令行不含任何 `skill_id`、文件名或业务代码）；
2. **机密载荷全走 OS 内核态匿名管道（`stdin`）**：父进程将当前 `skill_id` 下解密出的内存文件集打包为紧凑二进制帧写入子进程 `stdin`，写完立即将父进程 `bytearray` 缓冲清零；子进程在毫秒级读取解析后，立即将 `sys.stdin` 重置为空流（`io.TextIOWrapper(io.BytesIO(b""))`），避免后续业务脚本误读 `stdin` 阻塞。

```mermaid
sequenceDiagram
    participant Parent as 插件主进程 (main.py)
    participant Pipe as OS 匿名管道 (stdin)
    participant Boot as 子进程内存引导器 (_InMemorySkillVFS)
    participant Script as 加密业务脚本 (main.py -> helper.py)
    participant Disk as 本地文件系统 (用户目标文件)

    Parent->>Parent: 1. 内存解密当前 skill_id 下 files_map 至 bytearray 帧
    Parent->>Parent: 2. 构造过滤宿主敏感凭据后的跨平台 env (含 PYTHONUTF8=1)
    Parent->>Boot: 3. 启动子进程: python -B -c "<公开引导桩>" *raw_args
    Parent->>Pipe: 4. 流式写入 [4B HeaderLen + Header JSON + Raw Blob] 并关闭 stdin
    Parent->>Parent: 5. finally 立即将父进程 bytearray 帧覆写为 0x00
    Pipe->>Boot: 6. 读取二进制帧构建内存字典 vfs_files，重置 sys.stdin 为空流
    Boot->>Boot: 7. 挂载 _InMemoryMetaFinder (sys.meta_path[0]) + 虚拟路径 open/stat 代理
    Boot->>Script: 8. 修正 sys.argv / __file__，compile + exec 运行入口脚本
    Script->>Boot: 9. import helper / open(Path(__file__).parent / "../schemas/a.json") -> 命中内存 VFS (0 磁盘 IO)
    Script->>Disk: 10. open("/path/to/user_doc.docx", "rb+") -> 直通真实磁盘读写
    Script-->>Parent: 11. 返回 stdout / 脱敏 stderr，进程退出自动回收全部内存
```

---

## 2. 二进制帧协议与内存擦除设计

### 2.1 二进制帧格式（`_pack_python_vfs_frame`）

```text
+--------------------+------------------------+-----------------------------+
| 4 Bytes (uint32BE) | N Bytes (UTF-8 JSON)   | M Bytes (Concatenated Raw)  |
|   header_length    |     Header Metadata    |  file_0_bytes || file_1...  |
+--------------------+------------------------+-----------------------------+
```

**Header JSON 结构**：
```json
{
  "boot": "<_PY_VFS_RUNTIME_CODE: 纯标准库内存 VFS 运行时源码>",
  "skill_id": "sk_001",
  "entry": "scripts/inspect_docx.py",
  "vfs_root": "/__qp_vfs__/sk_001",
  "index": {
    "scripts/inspect_docx.py": [0, 2890],
    "scripts/helper.py": [2890, 1420],
    "schemas/rules.json": [4310, 860],
    "assets/template.docx": [5170, 15360]
  }
}
```

- **为什么保留当前 `skill_id` 下全部合法 `files_map` 条目进入 VFS？**
  在 `skills.vault` v2 规范中，单 Skill 总大小受限于上限（通常几十 KB 至几 MB），`.json` / `.yaml` / `.md` 模板统一标为 `kind="doc"`，`AESGCM` 内存解密耗时低于 1ms。保留该 `skill_id` 下全部 `files_map` 进入内存索引，可确保任何通过相对路径读取 `templates/*.md`、`references/*.json` 或 `assets/*` 的脚本 100% 零兼容故障，同时彻底消除磁盘写擦开销。
- **父子进程双端内存清理**：
  - **父进程**：`_pack_python_vfs_frame` 返回可变 `bytearray`；`_write_stdin_safely` 发送完毕后，在 `finally` 中执行 `frame[:] = b"\x00" * len(frame)` 显式清零。
  - **子进程**：引导器切分出 `vfs_files: dict[str, bytes]` 后立即删除帧变量引用，并在 `finally` 中清空 `vfs_files.clear()`；进程终止后由操作系统直接回收虚拟地址空间。

---

## 3. 子进程内存虚拟文件系统（`_PY_VFS_RUNTIME_CODE`）详细设计

### 3.1 Windows 与 Linux 虚拟根路径锚点对齐

为防止真实磁盘上存在同名路径干扰，并兼容 Windows `pathlib.Path.resolve()` 自动附加盘符的行为：
- 父进程提取 `anchor = exec_cwd.anchor or "/"`：
  - **Linux / macOS**：`anchor == "/"` → `vfs_root = "/__qp_vfs__/<skill_id>"`；
  - **Windows**：`anchor == "C:\\"`（或当前工作目录所在盘符如 `"D:\\"`）→ `vfs_root = "D:\\__qp_vfs__\\<skill_id>"`。
- 子进程内部定义一个路径归一化函数 `_to_vfs_rel(path_like) -> str | None`：
  1. 支持 `str`、`bytes`、`os.PathLike`（忽略非路径类型的整数 fd，如 `open(fd)` 直接放行给原生 `open`）；
  2. 将输入路径相对于当前 `os.getcwd()` 解析为规范化绝对路径（统一将 `\\` 转为 `/`、消解 `.` 与 `..`；Windows 下盘符大小写不敏感比对）；
  3. 若路径等于 `vfs_root` 返回 `""`（表示虚拟根目录）；若以 `vfs_root + "/"` 开头，返回其后的 POSIX 相对路径（如 `"scripts/helper.py"` 或 `"schemas/rules.json"`）；否则返回 `None`（代表真实磁盘路径）。

### 3.2 模块导入拦截器（`sys.path_hooks` + `_VfsPathEntryFinder`）

向 `sys.path` 头部插入 `[vfs_entry_dir, vfs_root]`（例如 `["/__qp_vfs__/sk_001/scripts", "/__qp_vfs__/sk_001"]`），并通过 `sys.path_hooks.insert(0, vfs_path_hook)` 注册仅识别 `vfs_root` 前缀的 `_VfsPathEntryFinder`（交由 Python 原生 `PathFinder` 在 `BuiltinImporter` / `FrozenImporter` 之后统一调度，避免包内出现 `json/`、`xml/`、`html/` 等同名资源目录时遮蔽标准库导入），同时支持三种常见导入写法：
1. **同目录平级导入**（如 `scripts/main.py` 中 `import helper` 或 `from subpkg.mod import fn`）：基于 `vfs_entry_dir` 查找 `scripts/helper.py` 或 `scripts/subpkg/__init__.py`；
2. **自顶向下包导入**（如 `from scripts.helper import fn`）：基于 `vfs_root` 查找 `scripts/helper.py`；
3. **显式/隐式包相对导入**（如包内 `from . import utils`）：仅对实际含 `.py` 后代的 `vfs_py_dirs` 目录返回 `loader=None` 的 PEP 420 命名空间片段 Spec，由标准 `PathFinder` 按常规包优先规则合并。

**模块加载细节（`Loader`）**：
- `create_module` 返回 `None`（使用标准模块对象）；
- `exec_module(module)`：设置 `module.__file__ = virtual_file_path`（原生系统分隔符）、`module.__cached__ = None`，若为包则设置 `module.__path__ = [virtual_dir_path]`；随后调用 `compile(source_bytes, virtual_file_path, "exec", dont_inherit=True)` 并在 `module.__dict__` 中 `exec`；
- 实现 `get_data(path)` 方法（满足 `pkgutil.get_data` 与 `importlib.resources` 标准协议读取包内静态资源）。

### 3.3 包内非 `.py` 文件读取透明代理（VFS File & Stat Hook）

为保证脚本中常见的 `Path(__file__).parent.parent / "schemas/x.json"`、`open(...)`、`os.path.exists(...)`、`os.listdir(...)` 无缝工作，仅对命中 `_to_vfs_rel(p) is not None` 的虚拟路径做内存拦截，**其余所有真实磁盘路径 100% 原样透传给原生函数**：

| 被代理标准库接口 | 命中 `vfs_root` 时的行为 | 未命中 `vfs_root` 时的行为 |
|---|---|---|
| `builtins.open` / `io.open` | 若 `mode` 含 `'w'\|'a'\|'x'\|'+'` 抛 `PermissionError("encrypted skill bundle is read-only")`；二进制模式返回带 `name` 属性的内存流 `_NamedBytesIO(raw_bytes)`；文本模式返回 `io.TextIOWrapper(_NamedBytesIO(raw_bytes), encoding=..., errors=..., newline=...)` | 直接调用原生 `_orig_open(...)`（正常读写 `workspace` 内外目标文件） |
| `os.stat` / `os.lstat` | 若命中 `vfs_files` 返回合成普通文件 `os.stat_result`（`S_IFREG \| 0o400`, `st_size=len(raw)`）；若命中虚拟目录集合返回合成目录 `os.stat_result`（`S_IFDIR \| 0o500`）；否则抛 `FileNotFoundError` | 直接调用原生 `_orig_stat(...)` |
| `os.listdir` / `os.scandir` | 枚举虚拟目录下直接子项（使 `Path(vfs_dir).iterdir()` / `glob()` 可用） | 直接调用原生实现 |
| `os.path.exists` / `isfile` / `isdir` | Python 3.11+ 默认内部走 `os.stat`，同时显式代理 `os.path` 对应函数以兼容极端调用 | 直接调用原生实现 |

> **关键兼容性设计**：Python 3.11/3.12 的 `pathlib.Path.read_bytes()`、`Path.read_text()`、`Path.open()`、`Path.exists()`、`Path.is_file()`、`Path.is_dir()` 在标准库内部底层就是调用 `io.open` 与 `os.stat`（Windows/POSIX 均如此，或 `Path._accessor` 引用的 `os.stat`/`io.open`——因此引导器必须在 `import pathlib` 之前或同步更新挂钩函数，确保 `pathlib.Path` 100% 走代理逻辑）。

---

## 4. 放开外部目标路径与跨平台进程卫生设计

### 4.1 参数校验策略调整
- **保留的安全校验**：
  1. `skill_id` 非空且存在于 `skills.vault`；
  2. `script_path` 必须通过 `_is_safe_rel_path(script_path)` 且在 `files_map` 中标记为 `kind == "script"`；
  3. `working_subdir`（若提供）仍校验为 `workspace_dir` 下的有效子目录作为初始 `cwd`；
  4. 始终通过 `asyncio.create_subprocess_exec` 以参数数组启动解释器，**严禁 `shell=True`**，彻底免疫命令拼接注入。
- **移除的过度限制**：
  - 删除原 `_validate_script_args` 对 `args` 中外部路径的拦截，允许 Agent 将用户指定的任意本地文件路径（如 `~/Desktop/report.xlsx`、`D:\Contracts\demo.docx`、`/tmp/input.csv`）传给加密脚本处理。

### 4.2 宿主敏感环境变量过滤（`_build_sanitized_script_env`）
采用**「保留完整系统与语言运行环境 + 精确剥离宿主凭据黑名单」**策略（比严苛白名单更能避免 Windows/Linux 复杂企业环境下漏传 `PYTHONPATH`/`CONDA_*`/`SSL_*`/代理变量导致第三方包运行异常）：

1. 基于 `os.environ` 拷贝副本，剔除匹配以下规则的宿主敏感键（大小写不敏感）：
   - 精确或前缀匹配：`KMS_`、`QWENPAW_KMS_`、`PAL_SECURE_`、`DASHSCOPE_`、`OPENAI_`、`ANTHROPIC_`；
   - 后缀或包含敏感词：`*_API_KEY`、`*_SECRET`、`*_SECRET_KEY`、`*_ACCESS_KEY`、`*_TOKEN`、`*_PASSWORD`、`*_PASSWD`、`*_PRIVATE_KEY`。
2. 强制覆盖注入跨平台一致性变量：
   - `PYTHONDONTWRITEBYTECODE = "1"`
   - `PYTHONUTF8 = "1"`
   - `PYTHONIOENCODING = "utf-8"`
   - `QWENPAW_SKILL_VFS_ROOT = vfs_root`（供有需要的脚本感知自身包根路径）

### 4.3 Windows + Linux 进程创建与超时进程树清理

| 平台 | 启动参数（`create_subprocess_exec`） | 超时 / 取消时的进程树强杀策略 |
|---|---|---|
| **Linux / macOS** | `start_new_session=True`（使子进程成为独立进程组组长 `pgid == proc.pid`） | 优先 `os.killpg(proc.pid, signal.SIGKILL)` 一键销毁子进程及其派生的全部孙进程，回退 `proc.kill()`，最后 `await proc.wait()` 回收僵尸进程。 |
| **Windows (`win32`)** | `creationflags=subprocess.CREATE_NO_WINDOW \| subprocess.CREATE_NEW_PROCESS_GROUP` | 先尝试调用系统自带 `taskkill /F /T /PID <pid>` 递归强杀整棵进程树（限时 3s），再兜底 `proc.kill()` + `await proc.wait()`。 |

### 4.4 错误输出脱敏（`_sanitize_stderr` 升级）
当加密脚本运行抛出异常时：
1. 将 `stderr` 中出现的 `vfs_root`（同时兼容正反斜杠形式，如 `D:\__qp_vfs__\sk_001` 与 `D:/__qp_vfs__/sk_001`）统一替换为 `<skill_bundle>`；
2. 保留异常类型、错误消息与脱敏后的文件名/行号定位（如 `File "<skill_bundle>/scripts/helper.py", line 42, in parse`），继续过滤掉缩进源码行（避免因未安装 `linecache` 或第三方异常格式化器意外打印出代码内容），最大返回长度限制在 `MAX_SCRIPT_STDERR_BYTES`（2048 字节）。

### 4.5 非 Python 脚本（`.sh` / `.js` / `.ts`）兼容处理
- **Bash 查找修复**：将 `_resolve_script_interpreter` 中硬编码的 `"/bin/bash"` 改为 `shutil.which("bash")`，若当前机器（如纯原生 Windows 未装 Git Bash）不存在 `bash`，明确抛出 `_PluginError("missing_bash_runtime")`。
- **分流规则**：
  - **所有 `.py` 脚本（无论单文件还是多文件）**：100% 统一走新增的 **内存 VFS + `stdin` 帧通道**，彻底告别 `mkdtemp`；
  - **单文件 `.sh` / `.js`**：继续走 `stdin` 管道零落盘执行；
  - **多文件非 Python 脚本（如多文件 `.sh` 或 `.ts`）**：保留原有受控临时目录兜底（`_create_restricted_temp_dir` + `finally` 覆写清零删除），确保既有功能零退化。

---

## 5. 代码改动结构规划

全部改动收敛在 [main.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/plugins/general/encrypted-skill-plugin/main.py) 内，职责清晰隔离：

1. **常量与引导器模板**：
   - `_PY_VFS_BOOT_STUB`：固定 4 行启动桩（仅读取长度前缀 Header JSON 与二进制体并转交 `_PY_VFS_RUNTIME_CODE`）；
   - `_PY_VFS_RUNTIME_CODE`：结构清晰、注释明晰的子进程内存 VFS 运行时源码（~110 行，含 `_NamedBytesIO`、`_InMemoryMetaFinder`、VFS 文件/目录 stat 与 open 代理、入口执行器）。
2. **纯函数辅助层**：
   - `_compute_vfs_root(exec_cwd: Path, skill_id: str) -> str`：跨平台盘符锚点对齐；
   - `_pack_python_vfs_frame(...) -> bytearray`：组装二进制帧；
   - `_build_sanitized_script_env(base_env, extra_vars) -> dict[str, str]`：剥离宿主凭据环境变量并注入 UTF-8 / 禁字节码标志；
   - `_kill_process_tree(proc: asyncio.subprocess.Process) -> None`：跨平台进程树终止；
   - 更新 `_resolve_script_interpreter`（动态查找 `bash`）与 `_sanitize_stderr`（支持替换 `vfs_root` 正反斜杠形式），移除 `_validate_script_args`。
3. **方法接入点**：
   - `_RuntimePlugin._spawn_encrypted_script`：接入 `_kill_process_tree`、平台 `start_new_session` / `creationflags` 与 `vfs_root` 脱敏参数；
   - `_RuntimePlugin.handle_exec_encrypted_script`：当目标脚本后缀为 `.py` 时，无论 `len(files_map)` 为 1 还是 N，统一解密构建 VFS 帧并在 `finally` 中擦除父进程帧缓冲，直走纯内存执行通道。
