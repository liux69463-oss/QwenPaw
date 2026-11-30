Analyzed api.py:L2360-2450
Ran search skill provider and skill loading in QwenPaw
Ran check how skills are injected into AgentScope 2 agent
Searched AgentScope 2.0 register_agent_skill remote skill MCP resources prompts
Analyzed builder.py:L180-315
Ran inspect AgentScope 2 skill loader API in venv
Searched "agent skills" remote cloud without local storage MCP prompts tools architecture
Ran inspect AgentScope 2 SkillLoaderBase and LocalSkillLoader source
Analyzed runtime_cache.py:L1-120
Ran inspect AgentScope 2 Toolkit skill initialization
Ran inspect how AgentScope 2 Toolkit handles skills and skill viewing

Error: The stream was interrupted. Please continue the task you were working on. (Error ID: b3b24c07-359f-42d2-9db3-d3338864bb02-791)

Ran inspect AgentScope 2 SkillViewer implementation

### 总体结论：**高度可行（三项需求均可在 AgentScope 2.0 + QwenPaw 上 cleanly 落地）**

实证代码表明：**AgentScope 2.0 底层原生为「非本地 Skill」预留了抽象层，且其内置 `SkillViewer` 纯内存读取，不依赖本地磁盘**；QwenPaw 当前只是上层装配写死了本地目录，补齐云端读取的改造面很小。脚本执行方面，结合业界无盘架构实践，推荐 **「MCP 远端执行为主 + 临时沙箱用完即焚为辅」** 的混合策略。

---

## 一、核心代码事实依据（AgentScope 2.0 × QwenPaw）

1. **AgentScope 2.0 原生支持远端/自定义 Skill Loader（零磁盘依赖）**
   - `agentscope.skill.SkillLoaderBase` 是抽象基类，仅要求实现 `async def list_skills(self) -> list[Skill]`；`Skill` 是纯内存 dataclass（`name`, `description`, `dir`, `markdown`, `updated_at`）。
   - `agentscope.tool.Toolkit.__init__` 签名直接接受 `skills_or_loaders: Sequence[str | Skill | SkillLoaderBase]`，支持本地 `Skill` 与自定义 `SkillLoaderBase` 混合注入。
   - **最关键实证**：内置查看工具 `agentscope.tool._builtin.SkillViewer.call()` 直接返回 `ToolChunk(content=[TextBlock(text=target_skill.markdown)])`——**完全从内存读 `markdown`，不触碰本地文件系统**。

2. **QwenPaw 当前现状与缺口**
   - 现有插件 API [api.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/plugins/api.py#L2367-L2407) 的 `register_skill_provider(skills_dir: Path)` 仍采用「拷贝目录到工作区落盘」模式，不满足“不存本地”。
   - 运行时装配在 [builder.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/builder.py#L190-L232) 中把本地解析出的 `viewer_skills` 传给 `make_toolkit(skills_or_loaders=viewer_skills)`，此处直接透传给 AgentScope 2 `Toolkit`，是天然的混合挂载点。

---

## 二、逐项需求可行性与实现方案

### 需求 1：本地 Skill + 指定云端服务 Skill 混合可用

| 方案 | 实现方式 | 优点 | 缺点 / 改动面 |
|---|---|---|---|
| **方案 A（推荐）：原生 `RemoteSkillLoader` 融入 `Toolkit`** | 实现 `RemoteSkillLoader(SkillLoaderBase)`，在 [builder.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/builder.py#L190-L232) 中将 `[本地 Skill..., RemoteSkillLoader(...)]` 一并传给 `make_toolkit`（冲突时本地优先，与现有 `RuntimeSkillCache` 策略一致） | LLM 通过**同一个原生 `Skill` 工具**无感使用本地和云端 Skill；前端列表也可统一展示来源标签（本地 / 云端） | 需在宿主 `PluginAPI` 新增一个轻量扩展点（如 `register_remote_skill_loader(loader)`），约 30~50 行核心改动 |
| **方案 B（零核心改动）：纯插件实现** | 插件用 `api.register_prompt_section` 注入云端 Skill 索引（名称+描述），再通过 `api.register_tool` 注册 `view_remote_skill(name)` / `read_remote_skill_resource(name, path)` | **零核心改动**，立即可在插件内上线 | 存在两套查看工具（原生 `Skill` 查本地、`view_remote_skill` 查云端），提示词略显割裂 |

---

### 需求 2：直接从云端读取，不存储在本地

- **纯内存加载完全可行**：`RemoteSkillLoader` 通过 HTTP（`GET /skills` 拿列表、`GET /skills/{id}/content` 拿 `SKILL.md` 与 `references/`）读取到内存，**绝不写入 `~/.qwenpaw/workspaces/*/skills/`**。
- **两个工程细节必须处理**：
  1. **按需拉取（Progressive Disclosure）避免首轮慢**：AgentScope 2 默认 `list_skills()` 返回完整 `Skill.markdown`，若云端 Skill 有几十上百个，每次建会话全量拉正文会拖慢首响。建议：
     - 索引层（`name` + `description` + `version/etag`）在内存做短 TTL 缓存（如 60s，支持 `ETag`/`If-None-Match` 304）；
     - 正文层（`SKILL.md` 与附属 `references/*.md`）在真正调用 `Skill` 工具时再按需实时 HTTP 拉取（可在 `SkillViewer` 或工具层懒加载），仅驻留进程内存，重启即释放。
  2. **虚拟 `dir` 标识防止 LLM 误读本地路径**：AgentScope 2 的 `DEFAULT_SKILL_INSTRUCTION` 会向 LLM 展示 `<dir>{{ skill.dir }}</dir>`。云端 Skill 的 `dir` 应设为虚拟 URI（如 `remote://cloud-skills/<name>`），并在指令里明确告知 LLM“对 `remote://` 路径禁止用本地 `read_file`，须用 `read_remote_skill_resource` 工具读取附属文件”。

---

### 需求 3：Skill 含脚本执行（拉取本地执行 vs MCP 执行）

结合业界无本地存储 Agent 架构（Anthropic Claude Skills、MCP Streamable HTTP、Serverless Agent Runner）的主流实践，两种路线对比如下：

| 维度 | 路线 A：MCP 远端执行（Streamable HTTP） | 路线 B：拉取脚本到本地临时执行 |
|---|---|---|
| **是否真正「不存本地」** | **✅ 100% 不落盘**（脚本源码与运行环境全在云端） | ⚠️ 运行瞬间需入内存管道或 `TemporaryDirectory`（用完即删，无持久化） |
| **操作用户本地文件** | ❌ 无法直接读写用户本机工作区文件（需上传/传参） | **✅ 天然可直接读写用户本地工作区文件**（如解析本地 Excel/PPT/代码仓） |
| **运行环境与依赖** | **✅ 云端统一托管**（无本机缺 Python 包、版本冲突、OS 差异问题） | ❌ 强依赖用户本机环境（缺包、macOS/Windows 路径与权限差异） |
| **安全与知识产权保护** | **✅ 最强**：脚本源码不暴露给客户端；OAuth/API Key 留在服务端；防恶意脚本破坏宿主机 | ⚠️ 需做 **SHA-256 完整性校验 + 签名验证 + 超时/目录隔离**，且客户端可拿到脚本明文 |
| **QwenPaw 现有支持度** | **✅ 极高**：AgentScope 2 + QwenPaw 原生支持 Streamable HTTP MCP（含 OAuth） | ✅ 可行：插件注册 `run_remote_skill_script(skill, script, args)` 工具即可 |

#### 推荐方案：**按脚本是否需要访问本地文件做分流（混合架构）**
1. **默认走 MCP 远端执行（覆盖 ~80% 场景）**：凡是调外部 API、查数据库、跑重计算/专有算法、需要企业密钥或保护源码的脚本，直接由云端服务以 **MCP Server（Streamable HTTP）** 暴露工具；云端 `SKILL.md` 只写 SOP 编排并指向该 MCP 工具名，客户端**零脚本落盘、零依赖维护**。
2. **必须处理用户本地文件的脚本，走「用完即焚」受控执行**：
   - 暴露受控工具 `run_remote_skill_script(skill_id, script_path, args)`；
   - 执行时从云端拉取脚本 → **校验 SHA-256** → 写入 `tempfile.TemporaryDirectory`（或直接通过 `stdin` 传给解释器）→ 挂接 QwenPaw 审批策略与超时控制执行 → `finally` 立即 `shutil.rmtree` 清理，确保无本地持久化残留。

---

## 三、潜在风险与关键约束

1. **云端可用性与降级**：云端不可达或超时时，`RemoteSkillLoader` 必须短超时（如 3~5s）并优雅降级（仅返回本地 Skill + 打 `warning` 日志），绝不能阻塞普通对话启动。
2. **提示词注入与脚本供应链安全**：云端 Skill 的 `SKILL.md` 直接进入 LLM 上下文，必须走 HTTPS + 鉴权（只信任配置指定的云端服务），并在元数据层做大小/数量上限限制；本地临时执行脚本必须经过 QwenPaw 现有审批流（`STRICT`/`SMART` 模式）。
3. **审计与可复现性**：云端 Skill 随时可能热更新，建议在会话日志/Trace 中记录当次命中的 `(skill_id, version, sha256)`，避免线上排查时无法回溯当时执行的是哪一版指令。

---

## 四、落地路线建议

- **第一阶段（最快验证，零核心改动）**：在插件内实现云端 Skill 索引（`register_prompt_section`）+ 按需正文读取工具（`view_remote_skill`）+ 远端脚本走 MCP Streamable HTTP，1~2 天即可闭环验证。
- **第二阶段（原生体验对齐）**：在 QwenPaw 宿主新增 `api.register_remote_skill_loader(SkillLoaderBase)`，接入 [builder.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/builder.py#L190-L232) 的 `Toolkit`，使本地与云端 Skill 统一走 AgentScope 2 原生 `Skill` 工具；对必须读本地文件的脚本再按需补充 `run_remote_skill_script` 临时执行器。