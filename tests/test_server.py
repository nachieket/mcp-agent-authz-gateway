"""MCP server HTTP surface (INTERFACE.md: "MCP server"). Deliberately minimal: no MCP handshake."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from starlette.testclient import TestClient

from tests.conftest import Env

METADATA_PATH = "/.well-known/oauth-protected-resource/mcp"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "acceptance-test", "version": "0"},
    },
}


@pytest.fixture
def client(env: Env) -> Iterator[TestClient]:
    from northbridge_gateway.server import create_app

    app = create_app(env.gw)
    with TestClient(app) as c:
        yield c


def _assert_401(resp) -> None:
    assert resp.status_code == 401, resp.text
    www = resp.headers.get("www-authenticate", "")
    assert "resource_metadata=" in www, www


def test_post_mcp_without_bearer_401(client: TestClient) -> None:
    _assert_401(client.post("/mcp", json=INIT_BODY, headers=MCP_HEADERS))


def test_get_mcp_without_bearer_401(client: TestClient) -> None:
    _assert_401(client.get("/mcp", headers={"Accept": "text/event-stream"}))


def test_post_mcp_with_invalid_bearer_401(client: TestClient) -> None:
    headers = dict(MCP_HEADERS, Authorization="Bearer not-a-real-token")
    _assert_401(client.post("/mcp", json=INIT_BODY, headers=headers))


def test_post_mcp_with_payments_audience_token_401(client: TestClient, env: Env, config) -> None:
    tok = env.token("rm1", aud=config.PAYMENTS_AUDIENCE, scp="payments.write")
    headers = dict(MCP_HEADERS, Authorization=f"Bearer {tok}")
    _assert_401(client.post("/mcp", json=INIT_BODY, headers=headers))


def test_protected_resource_metadata(client: TestClient) -> None:
    resp = client.get(METADATA_PATH)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert isinstance(data, dict)
    assert "resource" in data  # RFC 9728 required member


def test_metadata_url_referenced_in_challenge(client: TestClient) -> None:
    resp = client.post("/mcp", json=INIT_BODY, headers=MCP_HEADERS)
    www = resp.headers.get("www-authenticate", "")
    assert METADATA_PATH in www, www
