# -*- coding: utf-8 -*-
"""End-to-end tests that mimic QwenPaw's remote-MCP OAuth client."""
from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

import server


@pytest.fixture
def client():
    app = server.create_app()
    with TestClient(app, base_url="http://127.0.0.1:9000") as c:
        yield c


def pkce_pair() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def register(client: TestClient, redirect_uri: str) -> str:
    resp = client.post(
        "/register",
        json={
            "client_name": "QwenPaw MCP Client",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["client_id"]


def authorize_and_get_code(
    client: TestClient,
    client_id: str,
    redirect_uri: str,
    challenge: str,
    state: str,
) -> str:
    resp = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp:read mcp:write",
            "auto_approve": "1",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302, resp.text
    location = resp.headers["location"]
    assert location.startswith(redirect_uri)
    params = parse_qs(urlparse(location).query)
    assert params["state"] == [state]
    return params["code"][0]


def exchange_code(
    client: TestClient,
    code: str,
    verifier: str,
    client_id: str,
    redirect_uri: str,
) -> dict:
    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "client_id": client_id,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #


def test_mcp_without_token_returns_401_with_prm(client):
    resp = client.get("/mcp")
    assert resp.status_code == 401
    www_auth = resp.headers["www-authenticate"]
    assert "resource_metadata=" in www_auth
    assert server.PRM_PATH in www_auth
    assert resp.json() == {"error": "invalid_token"}


def test_protected_resource_metadata(client):
    resp = client.get(server.PRM_PATH)
    assert resp.status_code == 200
    body = resp.json()
    assert body["resource"] == f"{server.BASE_URL}{server.MCP_PATH}"
    assert body["authorization_servers"] == [server.BASE_URL]
    assert "header" in body["bearer_methods_supported"]


def test_authorization_server_metadata(client):
    resp = client.get("/.well-known/oauth-authorization-server")
    assert resp.status_code == 200
    body = resp.json()
    assert body["issuer"] == server.BASE_URL
    assert body["registration_endpoint"].endswith("/register")
    assert "S256" in body["code_challenge_methods_supported"]
    assert "refresh_token" in body["grant_types_supported"]


# --------------------------------------------------------------------------- #
# OAuth flow
# --------------------------------------------------------------------------- #


def test_dynamic_registration(client):
    client_id = register(client, "http://localhost:9999/api/mcp/oauth/callback")
    assert client_id in server.CLIENTS
    assert server.CLIENTS[client_id].client_name == "QwenPaw MCP Client"


def test_pkce_verifier_is_enforced(client):
    redirect_uri = "http://localhost:9999/api/mcp/oauth/callback"
    client_id = register(client, redirect_uri)
    _, challenge = pkce_pair()
    state = secrets.token_hex(8)
    code = authorize_and_get_code(
        client, client_id, redirect_uri, challenge, state
    )

    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": "wrong-verifier",
            "client_id": client_id,
        },
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"

    # wrong verifier must not burn the code
    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": "wrong-verifier",
            "client_id": client_id,
        },
    )
    assert resp.status_code == 400


def test_authorization_code_flow_and_mcp_tools(client):
    redirect_uri = "http://localhost:9999/api/mcp/oauth/callback"
    client_id = register(client, redirect_uri)
    verifier, challenge = pkce_pair()
    state = secrets.token_hex(8)
    code = authorize_and_get_code(
        client, client_id, redirect_uri, challenge, state
    )
    tokens = exchange_code(client, code, verifier, client_id, redirect_uri)
    access_token = tokens["access_token"]
    assert tokens["token_type"] == "Bearer"
    assert tokens["refresh_token"]

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    # tools/list
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    tools = {t["name"] for t in resp.json()["result"]["tools"]}
    assert {"echo", "add", "get_time", "whoami"} <= tools

    # tools/call: add
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "add", "arguments": {"a": 2, "b": 3}},
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert "5" in str(resp.json()["result"]["content"])

    # tools/call: whoami sees the authenticated client
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "whoami", "arguments": {}},
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    content = str(resp.json()["result"]["content"])
    assert client_id in content
    assert "mcp:read" in content


def test_refresh_token_rotation(client):
    redirect_uri = "http://localhost:9999/api/mcp/oauth/callback"
    client_id = register(client, redirect_uri)
    verifier, challenge = pkce_pair()
    code = authorize_and_get_code(
        client, client_id, redirect_uri, challenge, secrets.token_hex(8)
    )
    tokens = exchange_code(client, code, verifier, client_id, redirect_uri)

    resp = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
        },
    )
    assert resp.status_code == 200, resp.text
    new_tokens = resp.json()
    assert new_tokens["access_token"] != tokens["access_token"]
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # old refresh token can no longer be used
    resp = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
        },
    )
    assert resp.status_code == 400
