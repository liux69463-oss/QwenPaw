# 加密 Skill 套件与 LAN KMS 打包服务优化（v2）PRD

> **改哪里**：QwenPaw 侧仅扩展 `src/qwenpaw/cpd/encrypted_skill_plugin/`（不改核心目录，复用 v1 既有 4 处隐藏/脱敏插槽）；独立仓库 `qwenpaw-lan-kms` 新增服务端加密打包引擎、本地压缩包存储抽象与 Web 操作控制台。
> **验收怎么判**：(1) 含纯文档附件与本地脚本的 Skill 可被加密打包为 `vault v2` 并被插件按需内存解密阅读/执行，零明文落盘至 workspace/缓存/Session/UI；(2) KMS Web 界面上传 `skills` 文件夹时严格校验 `<root>/<skill>/SKILL.md` 结构，缺失一级 `SKILL.md` 的子目录自动跳过并清晰报告；(3) 打包完成后生成 `.zip` 落盘本地并支持鉴权下载，存储层预留对象存储接口；(4) 不依赖本地文件的脚本可配置为远端 MCP 路由随包加密调用；(5) KMS 前端可查看服务状态、执行打包、管理历史包与版本吊销。
> **参照哪份规范**：`rules/sdd-four-docs-per-feature.md`、`rules/cpd-extension-over-core-edit.md`、`rules/qwenpaw-coding-conventions.md`、`rules/code-craft-and-readability.md`、`rules/logging-quality.md`、`rules/product-design-output-path.md`。

---

## 1. 背景与目标（为什么做）

v1 版本（`feat_encrypted_skill_plugin`）已打通了 `SKILL.md` 单文件加密、LAN KMS 领钥与运行期隐蔽加载，但在面向真实业务 Skill 资产包（例如多目录、含 `references/` 文档与 `scripts/` 可执行脚本的复合 Skill）落地时，存在以下瓶颈：

1. **复合 Skill 资产无法完整加密**：当前 `cli_pack.py` 与 `vault.py` 仅支持加密单个 `SKILL.md`，大量配套的纯文档（`references/*.md`、`forms.md`、`schemas/*`）与本地脚本（`scripts/*.py`、`.sh`）无法随包加密。
2. **本地脚本落地门槛高**：v1 要求本地脚本必须预编译为 Cython/原生二进制，面对高频迭代的 Python/Shell 脚本（特别是需要读写用户本地文档如 docx/xlsx/pdf 的脚本），维护跨平台二进制成本过高；需要一套“静态密文存储 + 运行期内存解密受限执行”的机制，并与“无本地依赖脚本走远端 MCP”形成清晰分层。
3. **打包依赖开发者本地命令行**：当前加密打包依赖开发者在 QwenPaw 代码库手动跑 `cli_pack.py` 并配置 KMS 地址与 Token，非研发/领域专家无法自助操作，也缺乏统一的打包产物归档与下载入口。
4. **KMS 缺乏可视化管理界面**：`qwenpaw-lan-kms` 当前仅提供纯后端 API，无法直观查看 KMS 状态、校验上传目录结构、下载加密包或管理已吊销版本。

**核心目标**：在**零新增 QwenPaw 核心目录改动**的前提下，将加密套件升级为支持**多文件附件 + 加密脚本运行 + 远端 MCP 分层**的 v2 形态，并将加密打包能力下沉到 `qwenpaw-lan-kms` 服务中，提供**严格目录校验、可视化操作、本地 `.zip` 归档下载（预留对象存储扩展）**的一站式加密打包平台。

---

## 2. 目标用户与使用场景（给谁做）

| 角色 | 核心诉求 |
|---|---|
| **Skill 资产维护者 / 领域专家** | 在 KMS Web 界面直接上传整理好的 `skills` 文件夹与可选 MCP 配置，自动校验目录规范、跳过异常目录、一键加密并下载 `.zip` 资产包，无需搭建 Python 环境或敲命令行。 |
| **安全与平台运维管理员** | 在 KMS 控制台查看 KMS 密钥与限流状态、查看历史打包记录、按 `plugin_id + version` 吊销/恢复解密权限，并可平滑将产物存储从本地切换至对象存储（OSS/S3）。 |
| **QwenPaw 终端用户** | 在 `secure_skill_mode` 下无感知使用复合 Skill（自动阅读加密参考文档、自动解密执行本地文档处理脚本、自动调用远端保密 MCP），本地零明文留痕。 |

---

## 3. 范围定义（做什么 vs 不做什么）

### 3.1 本期范围（In Scope）

1. **脚本分层执行治理（需求 1a / 1b）**：
   - **远端 MCP 分层（1a）**：不需要访问用户本机文件的执行脚本，封装为远端 MCP 服务，通过 `mcp_config.enc` + `PrivateMCPProxy` 隐藏路由调用。
   - **本地加密脚本执行（1b）**：强依赖用户本机文件（如 workspace 文档读写）的脚本，静态加密进 `skills.vault`；在插件内新增隐藏执行工具（如 `_internal_exec_encrypted_script`，对标自定义加密版 `execute_shell_command`，标记 `hidden=True, no_persist=True`），执行前按需解密、在 workspace 沙箱内受限运行，执行后立即清理内存/临时态。
2. **多文件 / 纯文档附件加密支持（需求 2）**：
   - 扩展 `vault.py`（升级至 `format_version=2`，向后兼容 v1）与 `cli_pack.py`，支持打包同一 Skill 目录下的非 `SKILL.md` 纯文档与脚本附件，并支持运行期按需单文件解密读取（如 `_internal_read_skill_asset`）。
3. **KMS 服务端集成加密打包与严格目录校验（需求 3）**：
   - 在 `qwenpaw-lan-kms` 内置打包服务，提供 Web 上传接口（支持文件夹上传 / `.zip` 上传）。
   - 严格校验目录结构：仅处理 `<root>/<skill_name>/SKILL.md` 一级子目录；缺少一级 `SKILL.md` 的子目录自动跳过并在报告中明示原因，不中断其余合法 Skill 的加密。
4. **压缩包产物本地持久化与下载（需求 4）**：
   - 每次打包输出标准 `.zip` 压缩包（含 `skills.vault`、`index.json`、`catalog.json`、可选 `mcp_config.enc`、`pack_report.json`）。
   - 抽象 `ArtifactStore` 存储接口，本期落地 `LocalArtifactStore`（本地目录持久化 + 元数据索引 + 鉴权下载），预留后续接入对象存储（OSS/S3/MinIO）的无缝扩展点。
5. **KMS 前端可视化控制台（需求 5）**：
   - 在 `qwenpaw-lan-kms` 中提供轻量 Web 管理界面：鉴权接入、KMS 状态与版本吊销管理、Skill 上传预检与打包工作台、历史压缩包列表与下载/删除。

### 3.2 明确不做什么（Out of Scope / Non-Goals）

- **本期不接入具体对象存储 SDK（OSS/S3/MinIO）**：仅定义清晰的存储抽象接口并实现本地存储，对象存储实现留待后续提供配置后接入。
- **本期不修改 QwenPaw 核心目录（`src/qwenpaw/` 非 `cpd/` 部分）**：全部插件侧改动严格落在 `src/qwenpaw/cpd/encrypted_skill_plugin/`，完全复用 v1 已获批的 4 处核心插槽。
- **本期不改造 QwenPaw Console 前端**：前端展示扩展仅面向 `qwenpaw-lan-kms` 独立服务的管理后台，QwenPaw 终端用户仍保持完全无感知。
- **不做本机 root/调试器级别的 DRM 防御**：沿用 v1 安全定位，防普通用户无意查看、直接抄写或通过日志/缓存/Session 泄漏源码。
- **不做无限制任意 Shell 执行**：加密脚本执行工具仅允许执行来自 `skills.vault` 校验通过的加密脚本，禁止 Agent 通过该隐藏工具执行任意未加密外部命令。

---

## 4. 核心功能需求

### FR-1：执行脚本分层治理（远端 MCP + 本地加密脚本执行）

#### 1a. 远端 MCP 分层（无本地文件依赖）
- 凡不依赖用户本地文件系统的脚本，统一部署为局域网/云端 MCP Server。
- 打包时可同步上传或填写 `mcp_config.json`（路由映射 `{ capability -> { server_url, remote_tool, timeout } }`），使用同一把 DEK 加密为 `mcp_config.enc`。
- 运行期沿用 `_internal_exec_capability` → `PrivateMCPProxy` 调用，用户端不可见 MCP 地址与配置。

#### 1b. 本地加密脚本执行（依赖本地文件）
- **静态加密**：Skill 目录下 `scripts/` 中的可执行脚本（如 `.py`、`.sh`、`.js`）随 Skill 一并加密存入 `skills.vault`（标记类型为 `script`），绝不以明文落盘至插件目录或用户 workspace。
- **自定义隐藏执行工具**：在 `EncryptedSkillPlugin` 中注册隐藏工具（`hidden=True, no_persist=True`），接收 `skill_id`、`script_path`（Skill 内相对路径）、`args`（命令参数或 JSON 入参）与可选 `cwd`（必须落在 `workspace_dir` 内）。
- **解密与执行安全策略**：
  - **路径沙箱校验**：校验 `script_path` 存在于对应 `skill_id` 的密文清单中，且所有目标文件路径参数不得逃逸出当前 `workspace_dir`（禁止 `..` 越界）。
  - **优先零落盘执行**：单文件独立脚本（无同目录模块 import 或辅助文件依赖）优先在内存中解密后通过 `stdin` 管道交给解释器执行（如 `python - <args>` / `bash -s -- <args>`），全程不写盘。
  - **多文件依赖脚本的受控临时态**：若脚本需要引用同 Skill 下的其他脚本模块/模板/schema，则在受限临时目录（权限 `0700`，优先内存盘或系统临时目录）按需解密运行，并在 `finally` 中强制覆写并彻底删除临时目录（保证异常/超时/取消时也 100% 清理）。
  - **资源与输出保护**：沿用超时控制（默认 30s，可配置上限）、`stdout`/`stderr` 有界读取（上限 1 MiB），错误输出脱敏（不回传脚本源码片段与堆栈中的源码行）。

---

### FR-2：纯文档附件与多文件打包（`vault.py` v2 + `cli_pack.py`）与标准目录检测规范

#### 2.1 现有 Skill 资产包（`/Users/liuxin/Desktop/skills`）结构剖析
对实际待加密的 14 个一级目录分析，存在 4 类目录形态：
1. **标准单层 Skill（5 个）**：`docx`、`pdf`、`pptx`、`xlsx`、`workbuddy-docx`，直接包含 `<skill>/SKILL.md`，附属目录覆盖 `references/`、`scripts/`、`schemas/`、`assets/` 及顶层配套文档（如 `pdf/forms.md`、`pdf/reference.md`），同时夹带 `_skillhub_meta.json`、`_meta.json`、`_icon.png`、`README.md` 等平台元数据。
2. **版本包裹目录（5 个）**：`Presentations/0.1.5/`、`office-docx/0.4.0/`、`office-excel/0.1.2/`、`progress-management-workbench/0.1.0/`、`user-research-toolkit/0.1.0/` —— 一级目录缺少 `SKILL.md`，属不合规嵌套结构。
3. **分类合集目录（3 个）**：`data-analysis/*`、`diagrams/*`、`workbuddy-senior-developer/*` —— 一级目录为分类名，二级子目录才是独立 Skill（含 `SKILL.md`、`scripts/`、`references/`、`templates/`、`canvas-fonts/` 等）。
4. **插件仓库目录（1 个）**：`architecture-visualization/` —— 含 `.qoder-plugin/`、`skills/`、`canvases/`，属完整插件而非单个 Skill。

#### 2.2 标准 Skill 目录检测与分类规范（对齐 Agent Skills 开放标准与 QwenPaw 原生规范）

结合 Agent Skills Standard（`agentskills.io` / Anthropic Claude Skills）与 QwenPaw 原生 `skill_system` 约定，制定三层检测规范：

**L1：目录准入校验（不合规即跳过，不中断整包）**
- 仅扫描上传根目录 `<root>/` 的**直接一级子目录** `<skill_dir>/`；
- **硬性准入条件**（缺一即 `SKIP`，写入报告与原因码）：
  1. `<skill_dir>/SKILL.md` 必须存在、为普通文件、非空且为合法 UTF-8（否则 `MISSING_SKILL_MD` / `EMPTY_SKILL_MD`）；
  2. `SKILL.md` 必须包含合法的 `--- ... ---` YAML Frontmatter（否则 `INVALID_FRONTMATTER`）；
  3. 目录及内部所有文件相对路径不得包含 `..`、绝对路径或符号链接逃逸（否则 `UNSAFE_PATH`）；
- **软性告警条件**（写入 `warnings`，不阻断）：
  - Frontmatter 缺少 `description` / `description_zh` / `trigger` 字段（回退使用默认摘要）；
  - `SKILL.md` 正文引用了 `references/...` 或 `scripts/...` 但包内未找到对应文件。

**L2：Skill 内部文件分类规则（`ignore` / `script` / `doc` / `asset`）**
| 类别 | 匹配规则 | 处理方式 |
|---|---|---|
| **`ignore`**（丢弃） | 目录：`.git`、`__pycache__`、`node_modules`、`.venv`、`.pytest_cache`、`.mypy_cache`<br>文件：`.DS_Store`、`Thumbs.db`、`*.pyc`、`*.pyo`、`_meta.json`、`_skillhub_meta.json`、`_icon.png`、`.gitignore`、`README.md`、`LICENSE*`、`THIRD_PARTY_NOTICES.txt`、`*_test.py`、`test_*.py` | 不加密、不写入 vault 与 index |
| **`script`**（本地可执行脚本） | 位于 `scripts/` 目录下且扩展名为 `.py` / `.sh` / `.bash` / `.js` / `.mjs` / `.cjs` 的文件 | 加密入 vault（`kind="script"`），供 `_internal_exec_encrypted_script` 解密运行 |
| **`doc`**（纯文档/规范/模板文本） | 除 `SKILL.md`、忽略项与 `script` 外，位于根目录或 `references/`、`schemas/`、`templates/`、`assets/` 等目录的纯文本文件（`.md` / `.txt` / `.json` / `.yaml` / `.yml` / `.xml` / `.xsd` / `.csv` / `.html` / `.css` / `.sql` / `requirements*.txt`） | 加密入 vault（`kind="doc"`），供 `_internal_read_skill_asset` 按需读取 |
| **`asset`**（静态二进制资源） | 其余非忽略的二进制模板/字体/图片（如 `.docx` / `.pptx` / `.xlsx` / `.pdf` / `.png` / `.jpg` / `.svg` / `.ttf` / `.otf`），单文件不超过上限（默认 5MB） | 加密入 vault（`kind="asset"`），供多文件脚本按需释放到 `0700` 临时态使用；超上限则跳过并记录 warning |

**L3：体量与安全红线**
- 单文件默认上限 `5MB`、单 Skill 默认上限 `20MB`、单 Skill 文件数上限 `200`、整次上传总包默认上限 `100MB`（均可通过环境变量配置）。

#### 2.3 Vault v2 格式与脱敏索引
- **Vault 格式升级（`format_version: 2`，向后兼容读取 v1）**：
  - `skills.vault` 中每个 `skill_id` 的记录扩展为包含：
    - `skill_md`：主 `SKILL.md` 密文块（`nonce`、`ciphertext`、`sha256_prefix`）
    - `files`：附加文件映射 `{ "<rel_path>": { "kind": "doc" | "script" | "asset", "nonce": ..., "ciphertext": ..., "sha256_prefix": ..., "size": int } }`
  - 每个文件使用独立 12B 随机 Nonce，AAD 绑定 `plugin_id|plugin_version|skill_id|<rel_path>`，防止跨 Skill / 跨文件替换。
- **脱敏索引与按需读取**：
  - `index.json` 中每个 Skill 仅追加脱敏的 `attachments` 列表（仅含 `rel_path`、`kind`、`size`，绝不含正文内容）。
  - 运行期解密 `SKILL.md` 时，一并告知 Agent 该 Skill 可用的加密文档与脚本清单；Agent 按需通过隐藏工具 `_internal_read_skill_asset` 读取指定加密文档（`hidden=True, no_persist=True`），避免一次性将所有大文档灌入上下文。
- **跨仓库同构契约**：`qwenpaw-lan-kms` 内置轻量同构的 `vault v2` 打包模块（保持零 QwenPaw 代码依赖），通过跨仓库契约测试保证 KMS 打包产物与 `QwenPaw` 侧 `SkillVault` 100% 互通。

---

### FR-3：KMS 服务端加密打包与严格目录校验

- **服务端打包接口**：在 `qwenpaw-lan-kms` 新增打包 API（如 `POST /api/v1/packages/pack`），接收：
  - `plugin_id`、`plugin_version`
  - 上传的 `skills` 文件夹（multipart 多文件保留相对路径）或 `.zip` 压缩包
  - 可选 `mcp_config`（JSON 文件或文本）
- **严格目录结构校验规则**：
  - 约定上传根目录为 `<root>/`（如 `skills/`），其**直接一级子目录** `<root>/<skill_dir>/` 视为一个候选 Skill。
  - **通过条件**：`<root>/<skill_dir>/SKILL.md` 存在且为非空 UTF-8 文件。
  - **跳过条件**：若 `<root>/<skill_dir>/` 下一层没有 `SKILL.md`（例如嵌套版本目录 `Presentations/0.1.5/SKILL.md`、合集目录 `diagrams/drawio-skill/SKILL.md`、空目录等），则**跳过该目录的加密**，记录到 `skipped` 列表（包含目录名与原因，如 `missing SKILL.md at top level`），继续加密其他合规 Skill。
  - **根目录零散文件**：忽略 `.DS_Store` 等隐藏杂项；若存在其他根目录散落文件，记录提示并忽略。
  - **全跳过保护**：若有效合规 Skill 数量为 `0`，返回 `400` 明确报错，不生成空包。
- **上传安全防护**：
  - 防 Zip Slip 路径穿越（拒绝包含 `..` 或绝对路径的条目）；
  - 限制单次上传总大小与单文件大小上限（默认可配置，如总包 100MB、单文件 10MB）；
  - 上传解压后的临时明文目录在打包完成后（含异常路径）`finally` 立即彻底删除，KMS 磁盘不残留明文 Skill。
- **零外部绕行封存**：KMS 服务端直接调用内部 `LANKeyManagementService.wrap_dek()` 完成 DEK 封存，记录结构化审计日志（操作人、`plugin_id`、`plugin_version`、成功数、跳过数、包 ID）。

---

### FR-4：压缩包本地存储、下载与对象存储扩展点

- **压缩包内容规范**：每次打包生成 `<plugin_id>-<plugin_version>-<package_id>.zip`，内含：
  - `skills.vault`（v2 密文容器 + `wrapped_dek`）
  - `index.json`（脱敏路由索引 + 附件清单 + 泄漏指纹）
  - `catalog.json`（对外精简能力目录）
  - `mcp_config.enc`（若提供了 MCP 配置）
  - `pack_report.json`（脱敏打包报告：打包时间、`plugin_id`/`version`、成功加密 Skill 列表与附件统计、跳过目录清单及原因，不含任何 Skill 正文）
- **存储抽象层设计（`ArtifactStore`）**：
  - 定义统一接口：`put(package_id, zip_bytes, metadata)`、`get_stream(package_id)`、`get_metadata(package_id)`、`list_packages()`、`delete(package_id)`。
  - 本期实现 `LocalArtifactStore`，默认存于 KMS 数据目录（如 `./data/packages/`，支持环境变量 `KMS_PACKAGES_DIR` 配置），并通过 `metadata.json`（或 SQLite/索引文件）持久化包元信息，重启不丢失。
  - 后续接入 OSS/S3/MinIO 时仅需新增 `ObjectStorageArtifactStore` 并通过环境变量切换。
- **下载与管理 API**（全部受现有 `dev`/`jwt` 鉴权保护）：
  - `GET /api/v1/packages`：分页/列表查询历史加密包元信息
  - `GET /api/v1/packages/{package_id}`：查看单包详情与 `pack_report`
  - `GET /api/v1/packages/{package_id}/download`：流式下载 `.zip` 压缩包
  - `DELETE /api/v1/packages/{package_id}`：删除指定本地加密包

---

### FR-5：KMS 服务前端可视化控制台

在 `qwenpaw-lan-kms` 服务中挂载独立静态 Web 控制台（访问 `/` 即可打开，零额外 Node 运行时部署负担），包含以下模块：

1. **鉴权栏**：支持输入/保存当前会话的 Bearer Token（`dev` Token 或 `JWT`），所有管理与打包 API 请求自动携带 `Authorization: Bearer <token>`，未鉴权时清晰提示 401/403。
2. **KMS 概览与版本吊销面板**：
   - 展示服务健康状态、鉴权模式（`dev` / `jwt`）、当前活跃 `kms_key_id`、DEK TTL、限流配额、当前本地包总数；
   - 展示已吊销的 `(plugin_id, plugin_version)` 列表，支持表单新增吊销与一键恢复（需补齐对应的 KMS 吊销管理 API）。
3. **Skill 加密打包工作台**：
   - 参数填写：`plugin_id`、`plugin_version`、可选 `mcp_config.json`（支持文件上传或 JSON 文本框编辑 + 语法校验）；
   - 上传区：支持**直接选择本地 `skills` 文件夹**（浏览器 `webkitdirectory`）或上传 `.zip` 压缩包；
   - **上传前客户端预检预览**：选择文件夹后立即在前端按 `<root>/<skill>/SKILL.md` 规则预检，分组展示「将被加密的 Skill（含附件/脚本数）」与「将被跳过的异常目录（标红/黄提示缺少一级 `SKILL.md`）」；
   - 一键「开始加密打包」→ 展示服务端最终打包报告 + **一键下载 `.zip`**。
4. **历史加密包列表**：
   - 展示包 ID、`plugin_id`、`plugin_version`、有效 Skill 数 / 跳过数、是否含 MCP、文件大小、创建时间、SHA-256 前缀；
   - 操作：查看打包报告、下载 `.zip`、删除。

---

## 5. 非功能与安全需求

- **安全边界**：
  - KMS 磁盘严禁持久化明文 Skill：上传解压目录仅在单次打包请求生命周期内存在，请求结束（含异常）必须删除；
  - 下载包内仅含密文与脱敏索引/报告，严禁混入任何原始明文文件；
  - 严格遵守 `rules/logging-quality.md`，日志仅记录包 ID、用户、Skill 数量与哈希指纹，严禁打印 DEK、KEK、Token 或 Skill/脚本源码。
- **向后兼容**：
  - `SkillVault` 同时兼容 `format_version: 1`（既有已打好的包）与 `format_version: 2`（多文件/脚本新包）；
  - `cli_pack.py` 保留命令行用法，向后兼容现有自动化脚本。
- **性能要求**：
  - 50 个 Skill（总计 ≤ 20MB）的完整上传校验、加密与 `.zip` 打包耗时 `< 5s`；
  - 单个加密附件/脚本内存解密耗时 `< 5ms`。

---

## 6. 验收标准（Acceptance Criteria）

| 编号 | 验收项 | 判定方法 |
|---|---|---|
| **AC-1** | 多文件纯文档加密与按需读取 | 对含 `references/*.md` / `forms.md` 的 Skill 加密生成 `vault v2`；包内零明文；运行期 Agent 可通过隐藏工具按需读取加密参考文档，且 UI/缓存/Session/日志无明文残留。 |
| **AC-2** | 本地加密脚本执行与零残留 | 对含 `scripts/*.py`（读写 workspace 本地文件）的 Skill 加密打包；运行期通过自定义隐藏执行工具成功处理 workspace 文件；验证路径越界被拒绝、单文件不落盘、多文件临时目录执行完立即清除、UI/缓存/Session 无脚本源码。 |
| **AC-3** | 远端 MCP 路由加密调用 | 打包时附带 `mcp_config.json`，生成 `mcp_config.enc`；运行期成功通过 `_internal_exec_capability` 调用远端 MCP，且 Console MCP 页不可见配置。 |
| **AC-4** | KMS 严格目录结构校验 | 通过 KMS 界面上传包含合规目录（`<root>/docx/SKILL.md`）与不合规嵌套目录（如 `<root>/Presentations/0.1.5/SKILL.md`）的文件夹：合规 Skill 正常加密，不合规目录被自动跳过并在前端及 `pack_report.json` 中准确列出；全不合规时返回 400 拒绝。 |
| **AC-5** | 压缩包本地持久化与下载 | 加密完成后在 KMS 本地存储目录生成 `.zip`；前端可下载且解压内容完整；重启 KMS 后历史列表仍可查看与下载；代码层具备清晰的 `ArtifactStore` 抽象接口。 |
| **AC-6** | KMS 前端控制台可用 | 访问 KMS 首页可完成 Token 鉴权、查看服务状态、管理版本吊销、上传文件夹预检并加密打包、管理与下载历史压缩包；未鉴权请求全部被 401/403 拦截。 |
| **AC-7** | 向后兼容与零核心改动 | v1 格式 `skills.vault` 仍可正常加载解密；`git diff` 确认 QwenPaw 核心目录（非 `cpd/`）零新增改动。 |

---

## 7. 已确认的技术决策（2026-11-30）

1. **KMS 打包模块归属**：在 `qwenpaw-lan-kms` 内置轻量同构的 `vault v2` 打包模块，保持零 QwenPaw 依赖，并通过跨仓库契约测试保证 100% 格式互通。
2. **加密脚本执行工具形态**：在 `EncryptedSkillPlugin` 中新增独立隐藏工具 `_internal_exec_encrypted_script`（`hidden=True, no_persist=True`），与原生 `execute_shell_command` 及 `_internal_exec_capability` 职责隔离。
3. **KMS 前端技术栈**：由 FastAPI 直接托管轻量原生 HTML/CSS/ES Module 静态资源（零 Node 构建依赖，保持轻量 Docker 部署）。
4. **本地加密脚本运行环境**：直接复用 QwenPaw 当前 Python / Shell 运行环境，不额外管理独立虚拟环境。
