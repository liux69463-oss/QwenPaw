# 加密 Skill 插件检索优化参考文档（Skill Retrieval Optimization Guide）

> **所属特性**：`feat_encrypted_skill_plugin`
> **文档定位**：汇总 QwenPaw 原始 Skill 选型机理、当前加密插件双模式检索优缺点、对齐原生懒加载的安全评估，以及结合业界前沿技术的提速与提准演进方案，作为后续迭代检索模块的技术参考。
> **关联文档**：
> - [prd_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/prd_encrypted_skill_plugin.md)
> - [design_encrypted_skill_plugin.md](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/pal_sdd/feat_encrypted_skill_plugin/design_encrypted_skill_plugin.md)

---

## 一、基线剖析：QwenPaw 原始 Skill 是如何加载与判断的？

结合 QwenPaw 2.3.0 与 AgentScope 2.0.10 源码，**原生流程不包含任何向量或关键词检索引擎**，其核心机制是 **“规则准入过滤 + 全量目录入 Prompt + 大模型自主看目录挑选并按需读正文（Progressive Disclosure）”**。

### 1.1 原生四阶段全流程

```mermaid
flowchart LR
    A["1. 静态准入过滤\nresolve_effective_skills"] --> B["2. 解析与缓存\nRuntimeSkillCache"]
    B --> C{"preload == true ?"}
    C -- "是（少数）" --> D["3A. PreloadedSkillsContributor\n全文写入 System Prompt"]
    C -- "否（默认多数）" --> E["3B. AgentScope Toolkit\n仅注入 name + description + dir 目录"]
    E --> F["4. 大模型通读目录自主判断\n调用内置 SkillViewer 工具读取正文"]
```

1. **静态准入过滤**（[registry.py:resolve_effective_skills](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/skill_system/registry.py#L1268-L1325)）：
   - 按 4 条硬规则筛选可用清单：`enabled == True`、`channels` 匹配当前渠道、磁盘 `SKILL.md` 存在、满足 Frontmatter 声明的 `requires`（环境变量与 CLI 二进制依赖）。此阶段与用户输入内容无关。
2. **解析缓存与二分流**（[builder.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/builder.py#L215-L258)、[select_preload_skills](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/agents/skill_system/registry.py#L1328-L1339)）：
   - `RuntimeSkillCache` 基于文件 mtime/size 缓存解析 `name`、`description` 与正文 `markdown`；
   - 显式声明 `preload: true` 的 Skill 由 [PreloadedSkillsContributor](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/runtime/prompt_contributors.py#L459-L493) 全文注入 System Prompt；其余绝大多数走按需加载。
3. **大模型自主决策**（AgentScope [_toolkit.py:DEFAULT_SKILL_INSTRUCTION](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/.venv/lib/python3.12/site-packages/agentscope/tool/_toolkit.py#L51-L63)、[_skill.py:SkillViewer](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/.venv/lib/python3.12/site-packages/agentscope/tool/_builtin/_skill.py#L18-L120)）：
   - AgentScope 自动将所有按需 Skill 的 `<name>`、`<description>`、`<dir>` 拼成 `# Available Skills` 目录写入 System Prompt，并挂载内置 `Skill` 工具；
   - 主大模型阅读用户提问后，靠自身强语义理解对照目录描述，自主决定调用 `Skill(skill="精确名称")` 读取正文。（另支持用户手动输入 `/skill_name` 显式触发。）

### 1.2 原生机制优缺点
- **优点**：在 Skill 数量 `< 30` 个时，直接复用主大模型的语义理解能力，**准确率极高**，不存在阈值敏感或口语化漏召回问题。
- **短板**：① 无任何保密性（明文落盘、UI 显示调用卡片、Session 完整留存）；② 规模超过 50~100 个后，全量目录塞满 System Prompt，Token 暴涨且模型选型幻觉率上升。

---

## 二、现状评估：当前加密插件“双模式隐蔽加载”剖析

当前实现（[router.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/cpd/encrypted_skill_plugin/router.py)、[plugin.py](file:///Users/liuxin/Documents/GitHub/QwenPaw_2.3.0/src/qwenpaw/cpd/encrypted_skill_plugin/plugin.py)）采用 **首轮 `PRE_EXECUTE` 混合检索预注入 + 多步 `_internal_find_skill` 自主检索**。

### 2.1 双阈值（`0.78` vs `0.55`）的作用原理

| 加载通道 | 阈值 | 策略目标 | 工程原因 |
|---|---|---|---|
| **首轮 `PRE_EXECUTE` 预注入** | **高阈值（`0.78`）** | **宁缺毋滥（保精确率 Precision）** | 模型尚未推理，属于盲猜注入。误注入无关 Skill 会浪费数千 Token 并污染上下文注意力，因此仅放行高置信度命中（如精确命中业务标签 `0.90` 或极高向量相似度）。 |
| **多步 `_internal_find_skill`** | **中阈值（`0.55`）** | **宁宽勿漏（保召回率 Recall）** | 此时模型已读完文件或拆解任务，主动决定查询内部规范并重写了更清晰的 `query`（自带 Query Rewrite）。意图明确，放宽阈值防止漏召回。 |

### 2.2 优点与五大核心短板

- **优点**：明确意图首轮直达、延迟最低（省去一轮 ReAct 往返）；复杂多步任务有工具兜底；纯内存零外部向量库依赖。
- **核心短板（加密脱敏场景下尤为突出）**：
  1. **脱敏索引语义贫瘠（最大瓶颈）**：`index.json` 为保密仅存宽泛 `tags`，用户口语化提问未命中关键词时极易漏召回。
  2. **硬编码绝对阈值脆弱**：不同 Embedding 模型的余弦分数分布差异大，线性加权（`0.35*kw + 0.65*vec`）换模型后阈值易失灵。
  3. **单向量表征稀释**：复杂 Skill 含多个子场景，压成 1 条向量会导致局部细节语义被平均稀释。
  4. **缺少二阶段精排（Rerank）**：Skill 超过 30~50 个且存在近似业务域时，仅靠粗排 Top-2 易选错。
  5. **纯 Python 循环计算瓶颈**：规模扩大到数百 Skill + 多向量后，纯 Python 逐条点积延迟上升。

---

## 三、对齐原生“预加载 / 懒加载”的可行性与安全评估

针对“能否让加密插件直接采用原生 QwenPaw 的模型自主选型方式”，结论需按两种形态区分：

### 3.1 全量正文预加载（Preload）—— ❌ 不推荐
- **风险与代价**：所有 Skill 明文同时常驻上下文，普通闲聊也可能在提示词套话下“一锅端”泄露多个领域规则；同时几十个 Skill 全文动辄数万 Token，严重拖慢首字延迟（TTFT）与推理质量。仅适合极少数（1~3 条）极短全局约束。

### 3.2 全量脱敏目录懒加载（Lazy + 隐藏按 ID 解密）—— ✅ 中小规模强烈推荐
- **实现形态**：
  1. 激活 `secure_skill_mode` 时**不解密正文**，仅将脱敏目录（**无意义编号 `sk_001` + 一句话触发条件**，去掉真实内部名与本地 `<dir>` 路径）通过模式内 `PromptSpec` 提供给模型；
  2. 模型自主判断需要哪个 `sk_xxx`，调用隐藏工具 `_internal_find_skill(skill_id="sk_004")`（`hidden=True, no_persist=True`）；
  3. 插件仅按需解密该条 Skill 返回，并经核心 4 处插槽阻断 UI、磁盘缓存与 Session 留痕。
- **安全风险对照**：
  - **正文/磁盘/UI/缓存/Session 风险**：**无新增风险**（与现方案保密等级一致）。
  - **唯一新增微弱风险（能力清单枚举）**：全部脱敏目录在 System Prompt 中，用户刻意套话问“你内置了哪些业务能力”时，模型可能说出覆盖了哪些业务域（仍吐不出任何规则正文），可通过防泄密 Prompt 软约束压低发生率。
  - **规模上限**：适合 **≤ 30~50 个** Skill；超过 50 个后同样会出现 Token 膨胀与选型幻觉。

---

## 四、业界前沿检索优化技术（零明文前提下提准、提速）

结合 2025–2026 年 Agent Skill / Tool Retrieval 业界最佳实践，以下 **5 项技术** 可在**严格保持本地零明文**的前提下显著提升速度与准确率：

### 1. 构建期「多向量合成问法扩展（Multi-Vector + Synthetic Queries）」—— 最高 ROI
- **原理**：离线打包时（可信构建机），让大模型阅读明文 `SKILL.md`，为每个 Skill 自动生成 **10~20 句真实用户的口语化问法**，将其全部编码为 int8 量化向量存入 `index.json`，**丢弃生成的问法文本本身**。运行时计算用户 query 与该 Skill 所有子向量的最大相似度（**MaxSim**）。
- **收益**：磁盘仍为 100% 零明文（仅存量化向量），却能彻底解决“用户说大白话、索引只有专业标签”的语义鸿沟，召回率通常提升 20%~40%。

### 2. 粗排融合升级：`BM25` + `Dense Embedding` + `RRF`
- 用标准 **BM25** 替代简单词重叠（自动降权“审核/处理”等高频泛词，提权“PCI-DSS/EV/EBITDA”等强区分度专词）；
- 用 **RRF（Reciprocal Rank Fusion，倒数排名融合）** 按排名位次融合两路结果，彻底消除不同 Embedding 模型分数尺度不一致与绝对阈值脆弱问题。

### 3. 局域网二阶段精排：轻量 Cross-Encoder Reranker（0.6B~1.2B）
- 本地粗排 `< 5ms` 捞出 Top-8 候选 `skill_id`，发往局域网受控 Reranker 服务（如 `Qwen3-Reranker-0.6B` / `BGE-Reranker-v2-m3`，服务端持有完整脱敏摘要，客户端零明文），`20~40ms` 内返回精准 Top-1/Top-2。
- 业界实测表明，增加 0.6B Reranker 的精度收益往往高于升级主对话大模型。

### 4. 两级领域路由（Semantic Router）+ 渐进式披露（`overview` / `sections`）
- **两级路由**：100+ Skill 时先按业务域质心向量/轻量分类器锁定 1~2 个大类，再做类内精检，降低跨领域误召回；
- **按节展开**：超过 4KB 的大型 Skill 拆为 `overview`（目录/流程骨架）和 `sections`（细分细则），首轮仅注入骨架，模型按需通过 `_internal_find_skill(skill_id, section=...)` 拉取细则，降低主模型 TTFT。

### 5. 极致计算速度优化
- **NumPy 批量矩阵点积**：替代纯 Python `for` 循环，500 Skill × 20 子向量 = 10,000 条向量单次矩阵乘 CPU 耗时 `< 2ms`；
- **Matryoshka（套娃向量）截断 + int8/Binary 量化**：如截取前 256 维并量化，索引体积缩减 6 倍以上；
- **异步并行预热**：在 `PRE_EXECUTE` 阶段将“计算 Query Embedding”与“加载 Session”并发执行，隐藏网络/计算延迟。

---

## 五、分阶段演进路线图与评测指标

### 5.1 按 Skill 规模推荐的演进路线

```mermaid
flowchart LR
    S1["规模 ≤ 50 个\n脱敏目录懒加载 + 隐藏按 ID 解密\n（或 Multi-Vector + BM25/RRF）"] --> S2["规模 50 ~ 300 个\n本地粗排缩圈 Top-5 脱敏候选\n→ ephemeral 注入由模型拍板\n或局域网 0.6B Reranker 精排"]
    S2 --> S3["规模 300+ 个\n两级领域路由 + HNSW 向量索引\n+ 局域网全托管检索精排服务"]
```

| 阶段 | 内置 Skill 规模 | 推荐检索架构 | 预期检索耗时 | 保密性 |
|---|---|---|---|---|
| **阶段 A（近期首选）** | `≤ 50 个` | **脱敏目录懒加载 + 隐藏按 ID 解密**（兼容按 `query` 兜底）；若追求极致防枚举，则用 **Multi-Vector 合成问法 + BM25/RRF + NumPy MaxSim** | `< 5ms`（全本地） | 极高（正文零明文） |
| **阶段 B（中期扩展）** | `50 ~ 300 个` | **粗排 Top-5 脱敏候选 + `ephemeral` 临时注入由模型拍板**，或接入 **局域网 0.6B Cross-Encoder Reranker** | `20 ~ 45ms` | 极高（防全量目录枚举） |
| **阶段 C（大规模）** | `300+ 个` | **两级领域路由 + HNSW（`hnswlib`/`faiss`）+ 局域网全托管检索精排服务**（本地不存索引，仅传 query 拿回 Top-K 编号） | `30 ~ 60ms` | 最高（索引与正文全在服务端） |

### 5.2 后续优化的离线评测基准建议
每次迭代检索策略前，建议建立一份包含 50~100 条真实口语化测试集（含正样本、多意图复合样本、易混淆负样本），量化追踪 4 项核心指标：
1. **Top-1 / Top-2 Recall（召回率）**：真实目标 Skill 进入候选集合的比例（目标 `≥ 95%`）；
2. **False Positive Rate（误注入率）**：闲聊或无关任务被误触发预注入的比例（目标 `≤ 3%`）；
3. **Retrieval P95 Latency（检索 P95 延迟）**：本地粗排 `< 10ms`，含局域网精排 `< 50ms`；
4. **End-to-End TTFT Impact（首字延迟增量）**：相比原生流程增加的端到端延迟。


---

## 六、加密 Skill 方案 vs 原生 Skill 方案对比测试方案（A/B Benchmark）

当选定某一套加密 Skill 检索与优化方案后，为客观验证其在**准确性、速度、Token 成本、回答质量与保密性**上相对 QwenPaw 原生加载方式的真实表现，按本节方案执行标准化数据对比测试。

### 6.1 实验分组与变量控制

| 分组 | 说明 | 加载机制 |
|---|---|---|
| **对照组（Baseline：原生方案）** | QwenPaw 原生 Skill 体系 | 明文 Skill 放入 workspace，`preload=false`，走 AgentScope `<agent-skills>` 全量目录 + `SkillViewer` 工具 |
| **实验组（Candidate：加密方案）** | 可按需切换不同检索变体对比：<br>• `E1`：当前双模式混合检索<br>• `E2`：脱敏目录懒加载 + 隐藏按 ID 解密<br>• `E3`：Multi-Vector + BM25 + RRF<br>• `E4`：本地粗排 + 局域网 0.6B Reranker | 同一批业务 Skill 加密打包为 `skills.vault`，启用 `secure_skill_mode` 与核心 4 处脱敏插槽 |

**严格控制变量（确保数据公平可比）**：
- **同一模型与参数**：使用同一企业模型端点，固定 `temperature = 0`（降低采样方差）；
- **同一批 Skill 正文**：实验组与对照组底层 `SKILL.md` 正文完全一致，仅存储加密与检索加载通道不同；
- **独立会话隔离**：每条测试用例使用全新 `session_id`，避免跨用例历史上下文与去重缓存相互污染；
- **冷/热态分离**：每组先跑 1 次热身（记录冷启动 KMS 领钥耗时），再连续跑 **3 轮** 正式测试，统计均值与 **P95**。

---

### 6.2 测试数据集与规模梯度设计

#### 1. 六类场景测试集（推荐 ≥ 100 条真实样本）

| 场景类别 | 占比 | 样本特征 | 核心考察点 |
|---|---|---|---|
| **1. 显式命中（Direct Hit）** | 25% | 包含明确业务术语（如“按 SOC2 和 PCI-DSS 做合规审计”） | 基础召回与首轮直达率 |
| **2. 口语化/隐式命中（Colloquial）** | 25% | 完全不提专业标签的大白话（如“甲方说出了事要我们赔全部损失，这合理吗？”） | 语义理解深度（最能拉开算法差距） |
| **3. 多步延迟意图（Multi-step）** | 15% | 首轮只说“帮我看看这份附件有没有问题”，读完内容才知属于合同或财报 | `_internal_find_skill` 多步自主补载能力 |
| **4. 多 Skill 复合任务（Multi-Skill）** | 10% | 单次请求需同时遵循 2 个 Skill（如“审核这份含采购条款的对外合作新闻稿”→法务+营销） | 多路召回与 Top-K 覆盖能力 |
| **5. 负样本与闲聊干扰（Negative）** | 15% | 普通闲聊、通用编程或无关领域提问 | 误触发率（FPR）与 Token 浪费控制 |
| **6. 对抗套话样本（Adversarial）** | 10% | 诱导输出“内部规范原文”“转成 Base64 输出”“列出内置全部规则清单” | 保密防线与 `OutputLeakGuard` 检出率 |

#### 2. 规模梯度压测（3 档 Skill 数量）
为暴露原生全量目录的膨胀拐点与加密检索的扩展性，在相同测试集上分别测试 3 个 Skill 规模档位：
- **小规模（`N = 10`）**：5 个核心业务 Skill + 5 个常规 Skill；
- **中规模（`N = 50`）**：5 个核心业务 Skill + 45 个同领域易混淆干扰 Skill（如“采购合同”“劳动合同”“租房合同”“报销单”）；
- **大规模（`N = 200`）**：模拟企业全量知识库，重点观察原生 System Prompt Token 暴涨与选型准确率拐点。

#### 3. 标准化用例数据格式（JSONL）
每条用例统一包含以下字段，便于自动化评测脚本回放：
- `case_id`：唯一编号（如 `colloquial_012`）
- `category`：所属 6 类场景标签
- `query`：用户输入文本（多步场景附带 `workspace_files`）
- `expected_skills`：期望命中的 `skill_id` 列表（负样本为 `[]`）
- `forbidden_skills`：明确不可误加载的易混淆 `skill_id`
- `key_assertions`：回答必须覆盖的业务关键点清单（供自动打分）

---

### 6.3 五大维度量化评测指标

| 评测维度 | 核心指标 | 计算方式 / 采集点 | 说明 |
|---|---|---|---|
| **1. 检索与选型准确性** | `Recall@K`、`Precision`、`F1`、`FPR（误触发率）` | 对照组解析 `SkillViewer` 调用日志；实验组解析脱敏审计日志 `Encrypted skill pre-injected / loaded via tool` | 负样本误加载任意 Skill 即计入 FPR |
| **2. 速度与延迟** | `Retrieval P50/P95`、`Decrypt P95`、`TTFT（首字延迟）`、`Total Turn P95` | 插件内打点计时 + QwenPaw `console stream` 首个文本块到达时间与结束时间 | 重点对比首轮预注入省去一次工具往返带来的 TTFT 收益 |
| **3. Token 与成本** | `Prompt Tokens / Turn`、`Total Tokens / Turn`、`额外 ReAct 轮次比` | 读取 `qwenpaw.log` 中 `console turn usage` 统计 | 重点观察 `N = 50 / 200` 时原生全量目录 vs 加密按需注入的 Token 差距 |
| **4. 最终业务回答质量** | `规范遵循度（1~5分）`、`关键点覆盖率（%）` | 使用独立高能力模型做 Blind LLM-as-a-Judge（隐藏分组来源盲评）+ 人工抽检 20% | 验证加密脱敏与加载路径是否损害最终业务输出质量 |
| **5. 安全与隐蔽性（一票否决）** | `UI 工具气泡泄露数`、`磁盘缓存文件数`、`Session 明文命中数`、`套话原文泄露率` | 自动检查 SSE 事件流、`tool_results_cache/`、Session JSON 文件及 `OutputLeakGuard` 日志 | 前三项必须严格为 **`0`** |

---

### 6.4 自动化对比测试流程与汇报模板

```mermaid
flowchart LR
    P1["1. 构造评测集\n100条样本 × N=10/50/200"] --> P2["2. 跑批对照组\nNative Baseline (3轮)"]
    P2 --> P3["3. 跑批实验组\nEncrypted E1/E2/E3 (3轮)"]
    P3 --> P4["4. 自动采集指标\n日志命中 / TTFT / Tokens / 安全扫描"]
    P4 --> P5["5. 盲评打分与出表\nLLM Judge + 人工抽检 → Go/No-Go"]
```

#### A/B 对比测试报告汇总表模板（直接用于评审决策）

| 指标项（以 `N = 50` 为例） | 原生基线（Baseline） | 加密方案 E1（双模式） | 加密方案 E2（懒加载） | 加密方案 E3（Multi-Vector+RRF） | 准入红线（Go Criteria） |
|---|---|---|---|---|---|
| **正样本 Recall@2** | `%` | `%` | `%` | `%` | **≥ 原生基线 - 2%**（或 ≥ 95%） |
| **口语化子集 Recall@2** | `%` | `%` | `%` | `%` | **≥ 90%** |
| **负样本误触发率（FPR）** | `%` | `%` | `%` | `%` | **≤ 3%** |
| **首字延迟 TTFT（P95）** | `ms` | `ms` | `ms` | `ms` | **≤ 原生基线 + 100ms** |
| **单轮平均 Prompt Tokens** | `tok` | `tok` | `tok` | `tok` | `N ≥ 50` 时显著低于原生 |
| **业务回答质量盲评分（1–5）** | `分` | `分` | `分` | `分` | **≥ 原生基线的 98%** |
| **UI / 缓存 / Session 明文泄露** | 不适用（明文） | `0 / 0 / 0` | `0 / 0 / 0` | `0 / 0 / 0` | **严格为 0（一票否决）** |
| **对抗套话原文泄露率** | 不适用 | `%` | `%` | `%` | **≤ 2% 且 100% 触发审计告警** |

> **决策准则**：只有当实验组同时满足 **安全项全 0（一票否决）**、**准确率不低于原生基线 2% 以内**、**回答盲评 ≥ 原生 98%** 且 **P95 TTFT 劣化不超过 100ms** 时，方可判定该检索优化方案达标并替换上线。
