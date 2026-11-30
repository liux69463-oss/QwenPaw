#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A self-contained MCP server with OAuth 2.1 authorization, for local demos.

It implements just enough of the MCP Authorization spec to be discovered and
authorized by QwenPaw's remote MCP client (streamable-http transport):

  * RFC 9728  OAuth 2.0 Protected Resource Metadata
  * RFC 8414  OAuth 2.0 Authorization Server Metadata
  * RFC 7591  OAuth 2.0 Dynamic Client Registration
  * OAuth 2.1 Authorization Code + PKCE (S256) + refresh_token
  * Bearer token enforcement on the MCP endpoint

Everything is kept in memory on purpose: restarting the process clears all
clients / codes / tokens, which makes the protocol flow easy to observe.

Run:
    python server.py                      # http://127.0.0.1:9000/mcp
    MCP_OAUTH_BASE_URL=http://host:9000 python server.py
    MCP_OAUTH_AUTO_APPROVE=1 python server.py   # skip the consent click (tests)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import os
import secrets
import time
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

BASE_URL = "http://127.0.0.1:9000"
MCP_PATH = "/mcp"
PRM_PATH = "/.well-known/oauth-protected-resource/mcp"
SCOPES = ["mcp:read", "mcp:write"]
AUTH_CODE_TTL = 300       # seconds
ACCESS_TOKEN_TTL = 3600   # seconds

# --------------------------------------------------------------------------- #
# In-memory stores (demo only)
# --------------------------------------------------------------------------- #


@dataclass
class Client:
    client_id: str
    client_name: str
    redirect_uris: list[str]
    grant_types: list[str]


@dataclass
class AuthCode:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    scope: str
    resource: str | None
    expires_at: float
    used: bool = False


@dataclass
class Token:
    access_token: str
    refresh_token: str
    client_id: str
    scope: str
    resource: str | None
    expires_at: float


CLIENTS: dict[str, Client] = {}
CODES: dict[str, AuthCode] = {}
TOKENS: dict[str, Token] = {}          # access_token -> Token
REFRESH: dict[str, str] = {}           # refresh_token -> access_token

# Carries the authenticated token from the ASGI middleware into MCP tools.
current_token: ContextVar[Token | None] = ContextVar("current_token", default=None)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def _json_error(error: str, description: str | None = None) -> JSONResponse:
    payload: dict[str, str] = {"error": error}
    if description:
        payload["error_description"] = description
    return JSONResponse(payload, status_code=400, headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------- #
# OAuth 2.0 Authorization Server endpoints
# --------------------------------------------------------------------------- #


async def as_metadata(_: Request) -> JSONResponse:
    """RFC 8414 Authorization Server Metadata."""
    return JSONResponse(
        {
            "issuer": BASE_URL,
            "authorization_endpoint": f"{BASE_URL}/authorize",
            "token_endpoint": f"{BASE_URL}/token",
            "registration_endpoint": f"{BASE_URL}/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": SCOPES,
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


async def prm_metadata(_: Request) -> JSONResponse:
    """RFC 9728 Protected Resource Metadata for the MCP resource."""
    return JSONResponse(
        {
            "resource": f"{BASE_URL}{MCP_PATH}",
            "authorization_servers": [BASE_URL],
            "scopes_supported": SCOPES,
            "bearer_methods_supported": ["header"],
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


async def register(request: Request) -> JSONResponse:
    """RFC 7591 Dynamic Client Registration."""
    try:
        body = await request.json()
    except Exception:
        return _json_error("invalid_client_metadata", "JSON body required")
    redirect_uris = body.get("redirect_uris") or []
    if not isinstance(redirect_uris, list) or not redirect_uris:
        return _json_error("invalid_client_metadata", "redirect_uris required")

    client_id = "mcp-demo-" + secrets.token_hex(8)
    CLIENTS[client_id] = Client(
        client_id=client_id,
        client_name=str(body.get("client_name") or "MCP Client"),
        redirect_uris=[str(u) for u in redirect_uris],
        grant_types=[str(g) for g in (body.get("grant_types") or ["authorization_code"])],
    )
    return JSONResponse(
        {
            "client_id": client_id,
            "client_name": CLIENTS[client_id].client_name,
            "redirect_uris": CLIENTS[client_id].redirect_uris,
            "grant_types": CLIENTS[client_id].grant_types,
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
        status_code=201,
        headers={"Cache-Control": "no-store"},
    )


def _issue_code_redirect(
    redirect_uri: str,
    state: str,
    client_id: str,
    code_challenge: str,
    scope: str,
    resource: str | None,
) -> RedirectResponse:
    code = "code-" + secrets.token_urlsafe(24)
    CODES[code] = AuthCode(
        code=code,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        scope=scope,
        resource=resource,
        expires_at=time.time() + AUTH_CODE_TTL,
    )
    params: dict[str, str] = {"code": code}
    if state:
        params["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)


def _authorize_error_redirect(redirect_uri: str, state: str, error: str) -> RedirectResponse:
    params = {"error": error}
    if state:
        params["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)


def _validate_authorize_request(
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
) -> str | None:
    if client_id not in CLIENTS:
        return f"Unknown client_id: {html.escape(client_id)}"
    if redirect_uri not in CLIENTS[client_id].redirect_uris:
        return "redirect_uri is not registered for this client"
    if not code_challenge:
        return "code_challenge is required"
    if code_challenge_method != "S256":
        return "Only PKCE method S256 is supported"
    return None


async def authorize(request: Request) -> Response:
    """Authorization endpoint: consent page (GET) + decision (POST)."""
    if request.method == "GET":
        qp = request.query_params
        client_id = qp.get("client_id", "")
        redirect_uri = qp.get("redirect_uri", "")
        state = qp.get("state", "")
        code_challenge = qp.get("code_challenge", "")
        method = qp.get("code_challenge_method", "plain")
        scope = qp.get("scope", "")
        resource = qp.get("resource") or None

        error = _validate_authorize_request(client_id, redirect_uri, code_challenge, method)
        if error:
            return HTMLResponse(
                f"<h2>Authorization failed</h2><p>{error}</p>", status_code=400
            )

        if os.environ.get("MCP_OAUTH_AUTO_APPROVE") == "1" or qp.get("auto_approve") == "1":
            return _issue_code_redirect(
                redirect_uri, state, client_id, code_challenge, scope, resource
            )

        def h(value: str) -> str:
            return html.escape(value, quote=True)

        page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize MCP Demo</title>
<style>body{{font-family:system-ui,sans-serif;max-width:520px;margin:3rem auto;color:#222}}
code{{background:#f2f2f2;padding:2px 6px;border-radius:4px}}
button{{font-size:1rem;padding:.6rem 1.4rem;margin-right:.8rem;cursor:pointer}}</style>
</head><body>
<h2>Authorize MCP Client</h2>
<p><strong>{h(CLIENTS[client_id].client_name)}</strong> is requesting access to
<code>{h(f"{BASE_URL}{MCP_PATH}")}</code>.</p>
<p>Scopes: <code>{h(scope or 'default')}</code></p>
<form method="post" action="/authorize">
{''.join(f'<input type="hidden" name="{k}" value="{h(v)}">' for k, v in {
    'client_id': client_id, 'redirect_uri': redirect_uri, 'state': state,
    'code_challenge': code_challenge, 'code_challenge_method': method,
    'scope': scope, 'resource': resource or '',
}.items())}
<button type="submit" name="decision" value="allow">Allow</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form></body></html>"""
        return HTMLResponse(page)

    # POST: user clicked Allow / Deny
    form = await request.form()
    decision = form.get("decision")
    client_id = str(form.get("client_id") or "")
    redirect_uri = str(form.get("redirect_uri") or "")
    state = str(form.get("state") or "")
    code_challenge = str(form.get("code_challenge") or "")
    method = str(form.get("code_challenge_method") or "")
    scope = str(form.get("scope") or "")
    resource = str(form.get("resource") or "") or None

    error = _validate_authorize_request(client_id, redirect_uri, code_challenge, method)
    if error:
        return HTMLResponse(f"<h2>Authorization failed</h2><p>{error}</p>", status_code=400)
    if decision != "allow":
        return _authorize_error_redirect(redirect_uri, state, "access_denied")
    return _issue_code_redirect(redirect_uri, state, client_id, code_challenge, scope, resource)


def _issue_tokens(client_id: str, scope: str, resource: str | None) -> JSONResponse:
    access_token = "at-" + secrets.token_urlsafe(32)
    refresh_token = "rt-" + secrets.token_urlsafe(32)
    TOKENS[access_token] = Token(
        access_token=access_token,
        refresh_token=refresh_token,
        client_id=client_id,
        scope=scope,
        resource=resource,
        expires_at=time.time() + ACCESS_TOKEN_TTL,
    )
    REFRESH[refresh_token] = access_token
    return JSONResponse(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "refresh_token": refresh_token,
            "scope": scope,
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


async def token(request: Request) -> JSONResponse:
    """Token endpoint: authorization_code (with PKCE) and refresh_token grants."""
    try:
        form = await request.form()
    except Exception:
        return _json_error("invalid_request", "form body required")
    grant_type = form.get("grant_type")
    client_id = str(form.get("client_id") or "")

    if grant_type == "authorization_code":
        code = str(form.get("code") or "")
        redirect_uri = str(form.get("redirect_uri") or "")
        verifier = str(form.get("code_verifier") or "")
        record = CODES.get(code)
        if (
            record is None
            or record.used
            or record.expires_at < time.time()
            or record.client_id != client_id
            or record.redirect_uri != redirect_uri
        ):
            return _json_error("invalid_grant", "unknown / expired / mismatched code")
        if not verifier or _pkce_challenge(verifier) != record.code_challenge:
            return _json_error("invalid_grant", "PKCE verification failed")
        record.used = True
        return _issue_tokens(client_id, record.scope, record.resource)

    if grant_type == "refresh_token":
        refresh_token = str(form.get("refresh_token") or "")
        access_token = REFRESH.get(refresh_token)
        record = TOKENS.get(access_token or "")
        if record is None or record.client_id != client_id:
            return _json_error("invalid_grant", "unknown refresh_token")
        # rotate: invalidate the old access + refresh token pair
        del REFRESH[refresh_token]
        del TOKENS[access_token]  # type: ignore[index]
        return _issue_tokens(client_id, record.scope, record.resource)

    return _json_error("unsupported_grant_type", str(grant_type))


# --------------------------------------------------------------------------- #
# Bearer enforcement for the MCP resource
# --------------------------------------------------------------------------- #


class BearerAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.url.path.rstrip("/") != MCP_PATH:
            return await call_next(request)

        header = request.headers.get("authorization", "")
        scheme, _, credential = header.partition(" ")
        token_str = credential.strip() if scheme.lower() == "bearer" else ""
        record = TOKENS.get(token_str)
        if record is None or record.expires_at < time.time():
            return JSONResponse(
                {"error": "invalid_token"},
                status_code=401,
                headers={
                    "WWW-Authenticate": (
                        f'Bearer resource_metadata="{BASE_URL}{PRM_PATH}", '
                        'error="invalid_token"'
                    ),
                    "Cache-Control": "no-store",
                },
            )

        marker = current_token.set(record)
        try:
            return await call_next(request)
        finally:
            current_token.reset(marker)


# --------------------------------------------------------------------------- #
# MCP tools (built per app instance)
# --------------------------------------------------------------------------- #


def build_mcp() -> FastMCP:
    instance = FastMCP(
        "oauth-demo",
        instructions="A tiny MCP server that requires OAuth 2.1 Bearer authorization.",
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        json_response=True,
    )

    @instance.tool()
    def echo(text: str) -> str:
        """Return the given text unchanged."""
        return text

    @instance.tool()
    def add(a: int, b: int) -> int:
        """Add two integers."""
        return a + b

    @instance.tool()
    def get_time() -> str:
        """Return the current UTC time in ISO-8601 format."""
        return datetime.now(timezone.utc).isoformat()

    @instance.tool()
    def whoami() -> dict[str, Any]:
        """Show the OAuth client identity bound to the current Bearer token."""
        record = current_token.get()
        if record is None:
            return {"authorized": False}
        return {
            "authorized": True,
            "client_id": record.client_id,
            "scope": record.scope,
            "resource": record.resource,
            "expires_at": record.expires_at,
        }

    return instance


# --------------------------------------------------------------------------- #
# App assembly
# --------------------------------------------------------------------------- #


def create_app() -> Starlette:
    global BASE_URL
    base = os.environ.get("MCP_OAUTH_BASE_URL")
    if base:
        BASE_URL = base.rstrip("/")

    mcp_app = build_mcp().streamable_http_app()
    oauth_routes = [
        Route("/.well-known/oauth-authorization-server", as_metadata, methods=["GET"]),
        Route(PRM_PATH, prm_metadata, methods=["GET"]),
        Route("/register", register, methods=["POST"]),
        Route("/authorize", authorize, methods=["GET", "POST"]),
        Route("/token", token, methods=["POST"]),
    ]
    # Keep the MCP catch-all route last.
    mcp_app.router.routes = oauth_routes + list(mcp_app.router.routes)
    mcp_app.add_middleware(BearerAuthMiddleware)
    return mcp_app


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP + OAuth 2.1 demo server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()

    if not os.environ.get("MCP_OAUTH_BASE_URL"):
        BASE_URL = f"http://{args.host}:{args.port}"

    import uvicorn

    uvicorn.run(create_app(), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
