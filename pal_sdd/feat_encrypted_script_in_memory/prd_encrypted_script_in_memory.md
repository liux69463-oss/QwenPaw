# 加密 Skill 多文件脚本跨平台纯内存加载执行 PRD

> **改哪里**：可安装独立插件 `plugins/general/encrypted-skill-plugin/main.py`（重构多文件 Python 加密脚本执行链路、放开工作区外目标文件路径限制、补齐 Windows/Linux 进程环境与进程树清理）及新增专项单元测试 `tests/unit/test_encrypted_script_in_memory.py`；**零修改 QwenPaw 核心目录（`src/qwenpaw/` 与 `console/src/`）**。
> **验收怎么判**：① 含多个互相 `import` 的 `.py` 脚本及包内配置/模板（`doc`/`asset`）的加密 Skill 执行时，在 Windows 与 Linux（含 macOS）磁盘临时目录均 **0 明文临时文件产生**（全程经 `stdin` 匿名管道与子进程内存虚拟文件系统完成）；② 支持脚本读写 `workspace_dir` 内及外部用户指定路径（如桌面/下载目录文件），不再误报 `script_path_escape_blocked`；③ 子进程隔离宿主 KMS/API Key 敏感环境变量，Windows 中文输出无乱码、超时销毁整棵子进程树无残留；④ 报错堆栈剥离虚拟路径与源码行，零泄露加密脚本源码；⑤ 通过 `qwenpaw.plugins.compliance.check_plugin` 静态合规检查及全套回归单测。
> **参照哪份规范**：`rules/cpd-extension-over-core-edit.md`、`rules/sdd-four-docs-per-feature.md`、`rules/code-craft-and-readability.md`、`rules/logging-quality.md`、`rules/pre-commit-independent-review.md`、`pal_sdd/feat_encrypted_skill_v2/prd_encrypted_skill_v2.md`。

---

## 1. 背景与核心问题

在现有加密 Skill 插件（[main.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/plugins/general/encrypted-skill-plugin/main.py#L1961-L2023)）中，工具 `_internal_exec_encrypted_script` 执行本地加密脚本时存在以下核心痛点：

1. **多文件加密脚本被迫明文落盘**：
   - 当 Skill 仅含单个脚本（`len(files_map) <= 1`）时，现有代码可通过 `stdin` 管道免落盘运行；
   - 但一旦 Skill 包含多个互相调用（`import`）的 `.py` 模块，或脚本需要通过 `open()` / `Path(__file__).parent` 读取同包内的配置表（`schemas/*.json`）与模板资源（`assets/*`），Python 默认要求被引用文件必须存在于磁盘路径上。现有实现被迫调用 `tempfile.mkdtemp` 将该 Skill 下全部文件**一锅端解密写成磁盘明文文件**，执行完毕再擦除删除。
   - **安全风险**：在 Windows 与无 `/dev/shm` 的环境（或磁盘回退路径）下，脚本运行窗口期内明文文件暴露于文件系统，易被文件监控工具（如 `inotify` / `ReadDirectoryChangesW` / `fswatch`）实时抓取；若遭遇进程强杀（`SIGKILL` / 断电），`finally` 清理无法执行，将在磁盘永久残留明文脚本。
2. **工作区外合法业务文件被误拦截**：
   - 现有 `_validate_script_args` 强制要求命令行参数中所有类路径字符串必须位于 `workspace_dir` 内，导致用户让 Agent 处理桌面（`Desktop`）、下载目录（`Downloads`）或其他本地盘符下的文档时直接触发 `script_path_escape_blocked` 失败。由于加密 Skill 脚本属于团队审核打包的可信资产，不应锁死其访问用户本地目标文件的能力。
3. **跨平台（Windows + Linux）运行环境细节缺口**：
   - 子进程直接继承宿主全量 `os.environ`（含主进程 KMS 令牌与模型密钥）；
   - Windows 下未统一注入 UTF-8 IO 环境变量（易触发默认 GBK 编码中文乱码）、未加 `CREATE_NO_WINDOW`、且超时 `proc.kill()` 仅杀顶层进程而可能残留孙进程；
   - Bash 解释器硬编码为 `"/bin/bash"`，未动态探测系统 `PATH`。

---

## 2. 目标与范围（做什么 / 不做什么）

### 2.1 目标（给谁做、解决什么）
面向企业/团队分发高价值加密 Skill 套件（含复杂多模块 Python 数据分析、Office 文档处理、合规校验脚本）的场景，在不改动任何已有业务 Skill 脚本代码、不修改 QwenPaw 核心目录的前提下：
- **保证多文件调用成功且全程零落盘**：支持加密 Python 脚本跨模块 `import`（同级导入、包级导入、相对导入）及包内配置/模板读取，在 **Windows 与 Linux** 上均实现**磁盘零明文文件创建、运行结束子进程内存自动销毁**；
- **对齐真实文件访问需求**：允许可信加密脚本正常读写用户指定的任意本地目标文件（含 `workspace_dir` 内外）；
- **加固跨平台进程卫生**：净化宿主敏感凭据环境变量，统一 UTF-8 输出编码、禁止 `.pyc` 字节码写盘、确保超时进程树连根清理与错误堆栈源码脱敏。

### 2.2 在范围内（In Scope）
1. **跨平台 `stdin` 二进制帧传输协议**：使用 `python -B -c "<公开无秘密引导桩>"` 搭配 `stdin` 匿名管道向子进程传输解密后的内存文件字典，传输完毕后父进程立即覆写清零临时帧缓冲。
2. **子进程内存虚拟文件系统（In-Memory VFS）**：
   - 实现 `importlib.abc.MetaPathFinder` + `Loader`（含 `importlib.resources` 兼容读取），拦截所有包内 Python 模块与子包的内存编译加载；
   - 实现虚拟根路径（自动对齐 Linux `/` 与 Windows 盘符锚点如 `C:\`）下的 `builtins.open` / `io.open` / `os.stat` / `os.listdir` / `os.path.exists` 透明内存代理，使 `Path(__file__).parent` 与 `open()` 无感读取包内配置文件与二进制模板。
3. **移除工作区外目标文件路径硬拦截**：保留对 Vault 内 `script_path` 自身安全相对路径与 `working_subdir` 的合法性检查，放开 `args` 对 `workspace_dir` 外部本地文件路径的访问限制。
4. **Windows + Linux 进程卫生治理**：
   - 宿主敏感环境变量黑名单剔除（剥离 KMS Token / API Key / Secret 等宿主凭据，完整保留 Windows `SystemRoot` 等系统运行环境与 Python 虚拟环境路径）；
   - 强制 `PYTHONUTF8=1`、`PYTHONIOENCODING=utf-8`、`PYTHONDONTWRITEBYTECODE=1`；
   - 超时清理升级为**进程树级清理**（Linux 独立进程组 `os.killpg`，Windows `CREATE_NO_WINDOW` + `taskkill /F /T` 兜底清理整棵进程树）。
5. **非 Python 脚本兼容改进**：修复 `.sh` 硬编码路径为 `shutil.which("bash")`；单文件 `.js`/`.sh` 维持 `stdin` 零落盘，多文件非 Python 脚本保留既有受控临时目录覆写强清兜底。

### 2.3 不做什么（Out of Scope）
1. **不引入重型本地路径沙箱**（如 Linux `bwrap`、`sys.addaudithook` 文件路径锁死、Windows AppContainer）：加密脚本本身为受控可信代码且业务需访问 `workspace_dir` 外文件，不做画地为牢式路径封锁。
2. **不修改 QwenPaw 核心目录**（`src/qwenpaw/` 与 `console/src/`）及 `skills.vault` v2 密文存储格式（与现有 `qwenpaw-lan-kms` 打包产物 100% 兼容，无需重打包历史加密资产）。
3. **不防本机最高权限专业逆向调试（如内核态内存 Dump）**：需要绝对隔绝客户端内存的高敏算子仍按既有分层规范走远端 MCP Server（`_internal_exec_capability`）。

---

## 3. 验收判据（Acceptance Criteria）

| 编号 | 验收项 | 判定标准 |
|---|---|---|
| **AC-1** | 多文件 Python 脚本互调零落盘 | 包含入口脚本 `scripts/main.py`、同目录模块 `scripts/helper.py`、子包 `scripts/utils/__init__.py` 及包内配置 `schemas/config.json` / 二进制模板 `assets/tpl.bin` 的加密 Skill 可正常执行并返回正确输出；执行全程监控临时目录无 `qp_es_*` 创建，且无 `.pyc` 缓存生成。 |
| **AC-2** | Windows 与 Linux 虚拟路径解析一致 | 在 POSIX（`/` 根）与 Windows 盘符（如 `C:\` / `D:\` 锚点）路径语义下，`__file__`、`sys.argv`、`Path(__file__).resolve().parent`、`open()`、`Path.read_text()`、`Path.read_bytes()` 均准确命中内存 VFS，不误触真实磁盘。 |
| **AC-3** | 支持访问 `workspace_dir` 外部本地文件 | 向 `_internal_exec_encrypted_script` 传入位于 `workspace_dir` 外部的本地绝对路径或 `~` 路径参数（如外部临时目录模拟的用户桌面文档），脚本可正常读写该目标文件并成功返回。 |
| **AC-4** | 宿主敏感环境变量隔离与编码一致 | 子进程无法从 `os.environ` 读取宿主进程的 `KMS_*`、`*API_KEY*`、`*SECRET*`、`*TOKEN*` 等敏感变量；同时保留平台必需系统变量，中文参数与中文 `stdout` 输出无乱码。 |
| **AC-5** | 超时进程树回收与错误脱敏 | 脚本超时（含派生孙进程场景）在设定时限内被完整终止且无孤儿进程残留；脚本抛异常时，`stderr` 中的虚拟根路径被替换为 `<skill_bundle>` 且源码行被剥离。 |
| **AC-6** | 插件静态合规与既有回归 | `qwenpaw.plugins.compliance.check_plugin` 扫描 `plugins/general/encrypted-skill-plugin` 零错误；既有 Scroll 密封上下文、KMS 鉴权、单文件 `.sh`/`.js` 脚本及防泄露守卫回归测试全部通过。 |
