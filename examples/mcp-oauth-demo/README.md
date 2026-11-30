# MCP + OAuth 2.1 演示服务

一个**自包含**的最小 MCP Server，内置一个简易 OAuth 2.1 授权服务器（AS），用于在本地完整观察「QwenPaw 作为 MCP 客户端」的授权 + 调用流程。

- MCP 协议层用官方 `mcp` Python SDK（`FastMCP`，Streamable HTTP transport）。
- OAuth 部分手写，刻意保持最小且可读，覆盖：RFC 9728（Protected Resource Metadata）、RFC 8414（AS Metadata）、RFC 7591（动态客户端注册）、Authorization Code + PKCE(S256) + refresh_token、Bearer token 校验。
- **所有状态存内存**，进程重启即清空；仅供本地开发/联调，不用于生产。

## 目录结构

```
examples/mcp-oauth-demo/
├── server.py               # 全部逻辑：OAuth AS + Bearer 中间件 + 4 个 MCP tools
├── requirements.txt        # 依赖清单（mcp / starlette / uvicorn / pytest）
└── tests/
    ├── conftest.py         # 导入路径设置
    └── test_server.py      # 端到端测试（模拟 QwenPaw 客户端）
```

## 安装依赖

若要在独立环境运行（不复用仓库 `.venv`）：

```bash
cd examples/mcp-oauth-demo
python -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
```

## 运行

复用仓库根目录建好的 `.venv`（已含所需依赖）：

```bash
cd /Users/liuxin/Documents/GitHub/QwenPaw_2.3.0
source .venv/bin/activate
python examples/mcp-oauth-demo/server.py
# 默认监听 http://127.0.0.1:9000，MCP endpoint 为 /mcp
```

可选环境变量：

| 变量 | 含义 |
| --- | --- |
| `MCP_OAUTH_BASE_URL` | 对外发布的基地址（如 Docker/局域网 `http://192.168.1.10:9000`），用于生成 metadata 和回调地址 |
| `MCP_OAUTH_AUTO_APPROVE=1` | 跳过「Allow/Deny」同意页，授权请求自动放行（测试用） |

也可指定 host/port：

```bash
python examples/mcp-oauth-demo/server.py --host 0.0.0.0 --port 9000
```

## 在 QwenPaw 中配置

1. 启动本服务（默认 `http://127.0.0.1:9000`）。
2. 在 QwenPaw Web Console 中新增 MCP 客户端：
   - Transport：`Streamable HTTP`
   - URL：`http://127.0.0.1:9000/mcp`
   - 不需要预先填 `client_id`（QwenPaw 会通过 `/register` 动态注册）。
3. 保存后点该卡片的 **Use OAuth Authorization** 按钮；浏览器弹出同意页，点 **Allow**。
4. QwenPaw 会自动完成元数据发现 → 动态注册 → PKCE 授权 → 换取 token → 持久化，之后调用 MCP 时自动带 `Authorization: Bearer <access_token>`。

> 如果 QwenPaw 与本服务不在同一台机器，务必把 `MCP_OAUTH_BASE_URL` 设为 QwenPaw 能访问到的地址，否则发现阶段拿到的 metadata URL 不可达。

## 暴露的 MCP tools

| 工具 | 说明 |
| --- | --- |
| `echo(text)` | 回显输入文本 |
| `add(a, b)` | 整数相加 |
| `get_time()` | 返回当前 UTC 时间（ISO-8601） |
| `whoami()` | 返回当前 Bearer token 绑定的 `client_id` / `scope` 等（用于验证鉴权链路） |

## 端点一览

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| GET | `/mcp` | 无 token → `401` + `WWW-Authenticate`（含 `resource_metadata`）；有 token → 进入 MCP 会话 |
| POST | `/mcp` | MCP JSON-RPC（需 Bearer token） |
| GET | `/.well-known/oauth-protected-resource/mcp` | RFC 9728 资源元数据 |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 AS 元数据 |
| POST | `/register` | RFC 7591 动态客户端注册 |
| GET/POST | `/authorize` | 授权同意页 / 提交用户决定 |
| POST | `/token` | `authorization_code`（PKCE）与 `refresh_token` 换 token |

## 测试

```bash
cd /Users/liuxin/Documents/GitHub/QwenPaw_2.3.0
source .venv/bin/activate
python -m pytest examples/mcp-oauth-demo/tests -q
```

测试覆盖：401 + 资源元数据发现、AS 元数据、DCR、PKCE 校验、授权码换 token、带 token 调用 MCP tools、refresh token 轮换。
