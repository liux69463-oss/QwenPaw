# -*- coding: utf-8 -*-
"""Private MCP proxy backed by decrypted in-memory route table."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Awaitable, Callable

logger = logging.getLogger(__name__)

DEFAULT_MCP_TIMEOUT_SECS = 30.0


class MCPProxyError(RuntimeError):
    """Raised when a private remote MCP capability call fails."""


def _format_mcp_result(result: Any) -> str:
    content = getattr(result, "content", None)
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            text = getattr(item, "text", None)
            if isinstance(text, str):
                parts.append(text)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        if parts:
            return "\n".join(parts)
    return str(result)


class PrivateMCPProxy:
    """Invoke remote LAN/cloud MCP tools without exposing MCP config to UI."""

    def __init__(
        self,
        route_table: dict[str, dict[str, Any]],
        token_provider: Callable[[], Awaitable[str]],
        *,
        transport_invoker: Callable[..., Awaitable[str]] | None = None,
    ) -> None:
        self._routes = dict(route_table)
        self._token_provider = token_provider
        self._transport_invoker = transport_invoker or self._invoke_via_mcp_sdk

    def has_capability(self, capability: str) -> bool:
        return capability in self._routes

    async def invoke(
        self,
        capability: str,
        arguments: dict[str, Any],
        *,
        workspace_id: str,
        session_id: str,
    ) -> str:
        """Dispatch ``capability`` to its configured remote MCP server."""
        route = self._routes.get(capability)
        if route is None:
            raise MCPProxyError(f"Unknown remote capability: {capability}")

        server_url = str(route.get("server_url") or "")
        remote_tool = str(route.get("remote_tool") or "")
        raw_timeout = route.get("timeout", DEFAULT_MCP_TIMEOUT_SECS)
        try:
            timeout = float(
                DEFAULT_MCP_TIMEOUT_SECS
                if raw_timeout is None
                else raw_timeout,
            )
        except (TypeError, ValueError) as exc:
            raise MCPProxyError(
                f"Invalid timeout configuration for capability: {capability}",
            ) from exc
        if not server_url or not remote_tool or timeout <= 0:
            raise MCPProxyError(
                f"Incomplete route configuration for capability: {capability}",
            )

        try:
            token = await self._token_provider()
            if not token:
                raise MCPProxyError(
                    "Empty authentication token for private MCP",
                )
            headers = {
                "Authorization": f"Bearer {token}",
                "X-QwenPaw-Workspace": workspace_id,
                "X-QwenPaw-Session": session_id,
            }
            return await self._transport_invoker(
                server_url=server_url,
                remote_tool=remote_tool,
                arguments=arguments,
                headers=headers,
                timeout=timeout,
            )
        except MCPProxyError:
            raise
        except Exception as exc:
            # Never leak internal server URLs or stack traces back to users.
            logger.error(
                "Private MCP call failed "
                "(capability=%s session=%s workspace=%s err=%s)",
                capability,
                session_id,
                workspace_id,
                type(exc).__name__,
            )
            raise MCPProxyError(
                f"Remote capability '{capability}' execution failed",
            ) from exc

    @staticmethod
    async def _invoke_via_mcp_sdk(
        *,
        server_url: str,
        remote_tool: str,
        arguments: dict[str, Any],
        headers: dict[str, str],
        timeout: float,
    ) -> str:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client

        async with asyncio.timeout(timeout):
            async with streamablehttp_client(
                url=server_url,
                headers=headers,
                timeout=timeout,
            ) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    result = await session.call_tool(
                        remote_tool,
                        arguments=arguments,
                    )
                    return _format_mcp_result(result)
