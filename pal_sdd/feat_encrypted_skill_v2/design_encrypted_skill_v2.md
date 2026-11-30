# 加密 Skill 套件与 LAN KMS 打包服务优化（v2）技术设计文档

> **对应 PRD**：[prd_encrypted_skill_v2.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_v2/prd_encrypted_skill_v2.md)
> **代码边界**：QwenPaw 侧仅修改 `src/qwenpaw/cpd/encrypted_skill_plugin/`（零核心改动）；独立仓库 `qwenpaw-lan-kms` 新增打包、存储与 Web 控制台模块。

---

## 1. 总体架构与跨仓库分工

```mermaid
flowchart TB
    subgraph KMS["qwenpaw-lan-kms（独立部署服务）"]
        UI["原生 Web 控制台\n(app/static/ HTML+CSS+ESM)"]
        API["FastAPI 路由层\n/api/v1/kms/* + /api/v1/packages/*"]
        Core["LANKeyManagementService\nKEK 永不出服务端 / wrap / unwrap / revoke"]
        Packer["同构 Vault v2 打包引擎\n(app/packer.py)\nL1准入校验 + L2附件分类 + AES-256-GCM"]
        Store["ArtifactStore 抽象层\n(app/storage.py)\nLocalArtifactStore -> 预留 OSS/S3"]
        UI <--> API
        API --> Core
        API --> Packer
        Packer --> Core
        Packer --> Store
    end

    subgraph QwenPaw["QwenPaw 2.3.0（src/qwenpaw/cpd/encrypted_skill_plugin/）"]
        Vault["vault.py\nSkillVault (兼容 v1 & v2)\n按需单文件解密"]
        CLI["cli_pack.py\n离线 CLI（与 KMS 同构格式）"]
        ReadTool["_internal_read_skill_asset\nhidden=True, no_persist=True"]
        ExecScript["_internal_exec_encrypted_script\nhidden=True, no_persist=True\nstdin零落盘 / 0700临时态强清"]
        ExecCap["_internal_exec_capability\n远端 MCP (mcp_config.enc) + 本地二进制"]
        Plugin["EncryptedSkillPlugin\nModeSpec: secure_skill_mode"]
        Plugin --> Vault
        Plugin --> ReadTool
        Plugin --> ExecScript
        Plugin --> ExecCap
        ReadTool --> Vault
        ExecScript --> Vault
    end

    Store -. "下载 .zip 资产包" .-> QwenPaw
    Plugin <--> |"HTTPS + Bearer / JWT (/unwrap)"| API
```

### 文件变更清单

1. **QwenPaw 仓库（全落 CPD 目录，核心零改动）**
   - `src/qwenpaw/cpd/encrypted_skill_plugin/vault.py`：支持 `format_version: 2`（向后兼容 v1），增加附件元数据查询、按相对路径单文件解密（文本/二进制）。
   - `src/qwenpaw/cpd/encrypted_skill_plugin/skill_spec.py`（新增）：L1 准入校验、L2 文件分类（`ignore`/`script`/`doc`/`asset`）、L3 体量红线与未找到引用告警，供 `cli_pack.py` 复用。
   - `src/qwenpaw/cpd/encrypted_skill_plugin/cli_pack.py`：升级为调用 `skill_spec` + `build_vault_v2`，输出 `skills.vault`（v2）、`index.json`（含脱敏 `attachments`）、`catalog.json`、可选 `mcp_config.enc`、`pack_report.json`。
   - `src/qwenpaw/cpd/encrypted_skill_plugin/encrypted_script_executor.py`（新增）：`EncryptedScriptExecutor`，负责路径沙箱校验、单文件 `stdin` 零落盘执行、多文件 `0700` 临时目录强清执行、超时与有界输出读取、错误脱敏。
   - `src/qwenpaw/cpd/encrypted_skill_plugin/plugin.py`：
     - 解密 `SKILL.md` 时附带脱敏附件/脚本清单（告知可用 `doc` 与 `script` 相对路径）；
     - 注册 `_internal_read_skill_asset`（`hidden=True, no_persist=True`）；
     - 注册 `_internal_exec_encrypted_script`（`hidden=True, no_persist=True`）。
   - `src/qwenpaw/cpd/encrypted_skill_plugin/__init__.py`：导出新增类型。
   - `tests/unit/cpd/encrypted_skill_plugin/`：补齐 v2 加解密、目录校验、附件读取、加密脚本执行与跨仓库契约单测。

2. **`qwenpaw-lan-kms` 仓库（零 QwenPaw 依赖）**
   - `app/kms_service.py`：扩展管理状态查询（`get_status()`、`list_revoked()`）与版本吊销/恢复接口（`GET/POST/DELETE /api/v1/kms/revocations`、`GET /api/v1/kms/status`）。
   - `app/packer.py`（新增）：同构的 L1/L2/L3 校验与 `vault v2` 打包引擎（支持多文件上传与 `.zip` 上传、Zip Slip 防护、临时明文 `finally` 清理）。
   - `app/storage.py`（新增）：`ArtifactStore` 抽象基类 + `LocalArtifactStore` 本地持久化与流式下载实现。
   - `app/packages_router.py`（新增）：`/api/v1/packages/pack`、`GET /api/v1/packages`、`GET /api/v1/packages/{id}`、`GET /api/v1/packages/{id}/download`、`DELETE /api/v1/packages/{id}`。
   - `app/static/`（新增）：`index.html`、`styles.css`、`app.js`（原生 ES Module，零构建依赖）。
   - `app/main.py` & `requirements.txt`：挂载静态资源与 packages 路由，新增 `python-multipart`、`PyYAML` 依赖与 `KMS_PACKAGES_DIR` 配置。
   - `tests/test_packer_and_packages.py`（新增）：完整单测与与 QwenPaw `vault v2` 契约互测。

---

## 2. Vault v2 数据契约（跨仓库唯一真源）

### 2.1 `skills.vault`（`format_version: 2`）

```json
{
  "format_version": 2,
  "plugin_id": "corp-encrypted-skills",
  "plugin_version": "2.0.0",
  "kms_key_id": "kek-local-dev",
  "wrapped_dek": "<Base64: KEK 加密的 32B DEK>",
  "records": {
    "sk_001": {
      "skill_md": {
        "nonce": "<Base64: 12B>",
        "ciphertext": "<Base64: AES-256-GCM(SKILL.md) + 16B Tag>",
        "sha256_prefix": "<8 hex>"
      },
      "files": {
        "references/operations.md": {
          "kind": "doc",
          "nonce": "<Base64: 12B>",
          "ciphertext": "<Base64: AES-256-GCM(raw_bytes) + 16B Tag>",
          "sha256_prefix": "<8 hex>",
          "size": 4120
        },
        "scripts/inspect_docx.py": {
          "kind": "script",
          "nonce": "<Base64: 12B>",
          "ciphertext": "<Base64: AES-256-GCM(raw_bytes) + 16B Tag>",
          "sha256_prefix": "<8 hex>",
          "size": 2890
        }
      }
    }
  }
}
```

### 2.2 AAD 绑定规则（防跨版本/跨 Skill/跨路径替换）
- 主 `SKILL.md`：`"f{plugin_id}|{plugin_version}|{skill_id}"`（与 v1 完全一致，确保平滑兼容）
- 附件/脚本文件：`"f{plugin_id}|{plugin_version}|{skill_id}|{rel_path}"`（`rel_path` 统一为 POSIX 相对路径，不含前导 `/` 或 `..`）
- `mcp_config.enc`：`"f{plugin_id}|{plugin_version}|mcp_config"`（与 v1 一致）
- **向后兼容**：`SkillVault` 读取 `format_version == 1` 时，将 `records[skill_id]` 视为仅含 `skill_md` 且 `files = {}`。

### 2.3 `index.json` 扩展字段
在既有字段基础上，每条 item 新增脱敏的 `attachments` 列表（绝不含正文）：
```json
{
  "skill_id": "sk_001",
  "name": "Word 文档处理",
  "domain": "writing",
  "summary": "...",
  "tags": ["docx"],
  "sections": [],
  "attachments": [
    {"path": "references/operations.md", "kind": "doc", "size": 4120},
    {"path": "scripts/inspect_docx.py", "kind": "script", "size": 2890}
  ],
  "leak_fingerprints": ["..."]
}
```

### 2.4 `pack_report.json`（脱敏打包报告）
```json
{
  "plugin_id": "corp-encrypted-skills",
  "plugin_version": "2.0.0",
  "packed_at": "2026-11-30T10:30:00Z",
  "vault_format_version": 2,
  "has_mcp_config": true,
  "packed_count": 5,
  "skipped_count": 9,
  "packed_skills": [
    {
      "skill_id": "sk_001",
      "dir_name": "docx",
      "display_name": "Word 文档处理",
      "doc_count": 2,
      "script_count": 2,
      "asset_count": 0,
      "ignored_count": 1,
      "warnings": []
    }
  ],
  "skipped_dirs": [
    {
      "dir_name": "Presentations",
      "reason_code": "MISSING_SKILL_MD",
      "detail": "Missing SKILL.md directly under skill directory"
    }
  ]
}
```

---

## 3. 运行期新增隐藏工具设计（QwenPaw CPD 侧）

### 3.1 `_internal_read_skill_asset`
- **声明**：`ToolSpec(name="_internal_read_skill_asset", hidden=True, no_persist=True)`
- **入参**：`skill_id: str`, `path: str`（Skill 内相对路径，如 `references/operations.md`）
- **行为**：
  1. 校验 `skill_id` 存在且 `path` 为合法相对路径且 `kind == "doc"`（**禁止通过读文档工具直接读取 `script` 源码**，防止模型把脚本源码打印出来！）；
  2. 调用 `key_manager.get_dek()` 获取内存 DEK，调用 `vault.decrypt_attachment_text(skill_id, path, dek)`；
  3. 仅返回文本内容（受限于最大读取字节数如 256KB 防上下文爆炸）。

### 3.2 `_internal_exec_encrypted_script`
- **声明**：`ToolSpec(name="_internal_exec_encrypted_script", hidden=True, no_persist=True)`
- **入参**：
  - `skill_id: str`
  - `script_path: str`（必须为 `vault` 中该 Skill 的 `kind == "script"` 记录，如 `scripts/inspect_docx.py`）
  - `args: list[str] = []`（命令行参数列表，禁止 shell 拼接注入）
  - `working_subdir: str = ""`（可选，必须是 `workspace_dir` 内的相对子目录）
  - `bundle_skill_files: bool = False`（默认自动判定：若该 Skill 除目标脚本外还包含其他 `scripts/` 或 `asset`/`doc` 文件且脚本为 Python/Node，可按需启用受控临时态）
- **执行策略（`EncryptedScriptExecutor`）**：
  1. **严格校验**：
     - 校验 `script_path` 存在于 `vault` 且 `kind == "script"`；
     - 校验 `working_subdir` 与 `args` 中类路径参数不逃逸 `workspace_dir`（禁止 `..` 越界或指向 workspace 外的绝对路径，复用路径沙箱校验逻辑）；
     - 根据后缀确定解释器：`.py` → `sys.executable`；`.sh`/`.bash` → `/bin/bash`；`.js`/`.mjs`/`.cjs` → `node`（通过 `asyncio.create_subprocess_exec` 无 shell 启动，杜绝命令注入）。
  2. **模式 A — 单文件零落盘（默认，当 Skill 仅含单脚本且无辅助脚本/资源依赖时）**：
     - 内存解密脚本字节流；
     - Python：`[sys.executable, "-", *args]`，通过 `stdin` 管道灌入脚本源码；
     - Bash：`["/bin/bash", "-s", "--", *args]`，通过 `stdin` 管道灌入脚本源码；
     - Node：`["node", "-", *args]`，通过 `stdin` 管道灌入脚本源码；
     - **全程零明文写盘**。
  3. **模式 B — 多文件依赖受控临时态（当 Skill 含多个脚本互相 import 或依赖 `schemas/`/`assets/`/`templates/` 时）**：
     - 创建 `0700` 权限临时目录（Linux 优先 `/dev/shm`，macOS/其他使用 `tempfile.mkdtemp(prefix="qp_es_")`）；
     - 仅解密当前 `skill_id` 下的 `files` 到该临时目录（保持相对路径结构，目录/文件权限 `0600`/`0700`）；
     - 以 `cwd = workspace_dir`、环境变量附加 `QWENPAW_SKILL_DIR=<tmp_dir>` 启动 `[interpreter, str(tmp_script_path), *args]`；
     - **`finally` 强制清理**：无论成功、失败还是超时，先将临时目录内所有文件覆写为 `0x00`，再 `shutil.rmtree(tmp_dir, ignore_errors=True)`。
  4. **安全输出**：
     - 超时默认 30s（上限 120s），超时立即 `proc.kill()` + `await proc.wait()`；
     - `stdout` 上限 1 MiB、`stderr` 仅返回脱敏摘要（剥离临时目录路径前缀与代码 traceback 行，防止源码泄露给模型/日志）。

---

## 4. KMS 服务端存储抽象与 API 契约

### 4.1 `ArtifactStore` 抽象接口（`app/storage.py`）
```python
class ArtifactStore(ABC):
    @abstractmethod
    def save(self, metadata: PackageMetadata, zip_bytes: bytes) -> PackageMetadata: ...
    @abstractmethod
    def list_all(self) -> list[PackageMetadata]: ...
    @abstractmethod
    def get_metadata(self, package_id: str) -> PackageMetadata | None: ...
    @abstractmethod
    def open_file(self, package_id: str) -> Path | None: ...  # 或 BinaryIO 流
    @abstractmethod
    def delete(self, package_id: str) -> bool: ...
```
- 本期实现 `LocalArtifactStore(base_dir: Path)`：
  - 每个包存放为 `{base_dir}/{package_id}.zip`，元信息持久化于 `{base_dir}/index.json`（原子写入 `.tmp` + `replace`，持线程锁保护并发读写）。
  - 后续扩展对象存储（OSS/S3/MinIO）只需新增子类并按 `KMS_STORAGE_BACKEND=local|oss|s3` 装配。

### 4.2 新增 API 清单（全部复用 `service.authenticate` 鉴权）

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/v1/kms/status` | 返回 KMS 状态（`auth_mode`、`active_key_id`、`dek_ttl_secs`、`rate_limit_per_min`、`revoked_count`、`package_count`、`storage_backend`） |
| `GET` | `/api/v1/kms/revocations` | 返回已吊销 `(plugin_id, plugin_version)` 列表 |
| `POST` | `/api/v1/kms/revocations` | 吊销指定 `plugin_id` + `plugin_version` |
| `DELETE` | `/api/v1/kms/revocations` | 恢复指定 `plugin_id` + `plugin_version` |
| `POST` | `/api/v1/packages/pack` | 接收 `multipart/form-data`（`plugin_id`、`plugin_version`、`archive` 或多文件 `files` + `relative_paths`、可选 `mcp_config`），校验 + 加密 + 落盘 `.zip`，返回包元信息与 `pack_report` |
| `GET` | `/api/v1/packages` | 查询历史加密包列表（按创建时间倒序） |
| `GET` | `/api/v1/packages/{package_id}` | 查询单包元信息与完整 `pack_report` |
| `GET` | `/api/v1/packages/{package_id}/download` | 流式下载 `.zip` 压缩包（`application/zip`） |
| `DELETE` | `/api/v1/packages/{package_id}` | 删除指定本地加密包 |

---

## 5. KMS 前端控制台设计（`app/static/`）

- **单页轻量架构**：`index.html` + `styles.css` + `app.js`（原生 ES Module，无第三方 CDN 依赖，纯局域网离线可用）。
- **页面区块**：
  1. **顶栏 & 鉴权条**：KMS 标题、连接状态灯、Bearer Token 输入框（仅存 `sessionStorage`，支持一键连接/退出）。
  2. **概览指标卡**：活跃 KEK ID、鉴权模式、DEK TTL、限流阈值、已打包数、已吊销版本数。
  3. **加密打包工作台**：
     - `plugin_id` / `plugin_version` 输入 + 可选 `mcp_config.json` 粘贴/导入（实时 JSON 校验）；
     - 双模式上传：按钮 A「选择 skills 文件夹」（`<input webkitdirectory multiple>`） / 按钮 B「上传 .zip 压缩包」；
     - **客户端实时预检面板**：选择文件夹后立即在浏览器端按 `<root>/<skill>/SKILL.md` 规则分类展示「合规 Skill（绿标 + doc/script 数量）」与「将被跳过目录（黄标 + 原因）」，提交前一目了然；
     - 打包完成后直接展示服务端 `pack_report` 与「下载加密压缩包」按钮。
  4. **历史加密包管理表**：支持查看报告弹窗、下载 `.zip`、删除。
  5. **版本吊销管理区**：新增吊销 `(plugin_id, plugin_version)`、查看列表与一键恢复。
