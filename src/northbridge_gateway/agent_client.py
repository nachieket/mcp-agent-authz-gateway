"""Demo agent client for live mode: Entra device-code sign-in, then MCP over HTTP.

Each test user gets their own MSAL token cache file, so the requester and the
approver can sign in from two terminals without their tokens colliding.

    uv run python -m northbridge_gateway.agent_client --user rm1 lookup C-1001
    uv run python -m northbridge_gateway.agent_client --user rm1 pay --amount 25000
    uv run python -m northbridge_gateway.agent_client --user approver approve <approval_id>

Not exercised in CI: it needs your Entra tenant and a running live gateway.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
from typing import Any

CACHE_DIR = Path(".msal_cache")


def acquire_token(user: str) -> str:  # pragma: no cover - interactive
    import msal

    tenant = os.environ["NB_TENANT_ID"]
    client_id = os.environ["NB_AGENT_CLIENT_ID"]
    scope = f"{os.environ.get('NB_GATEWAY_APP_ID_URI', 'api://northbridge-mcp-gateway')}/tools.invoke"
    CACHE_DIR.mkdir(exist_ok=True)
    cache_file = CACHE_DIR / f"{user}.token_cache.json"
    cache = msal.SerializableTokenCache()
    if cache_file.exists():
        cache.deserialize(cache_file.read_text())
    app = msal.PublicClientApplication(
        client_id, authority=f"https://login.microsoftonline.com/{tenant}", token_cache=cache
    )
    result: dict[str, Any] | None = None
    accounts = app.get_accounts()
    if accounts:
        result = app.acquire_token_silent([scope], account=accounts[0])
    if not result:
        flow = app.initiate_device_flow(scopes=[scope])
        if "user_code" not in flow:
            raise SystemExit(
                "Device code flow is blocked in this tenant; see README for the interactive fallback."
            )
        print(flow["message"])
        result = app.acquire_token_by_device_flow(flow)
    if cache.has_state_changed:
        cache_file.write_text(cache.serialize())
        cache_file.chmod(0o600)
    token = result.get("access_token") if result else None
    if not token:
        raise SystemExit("Sign-in failed")
    return str(token)


async def call(url: str, token: str, tool: str, args: dict[str, Any]) -> Any:  # pragma: no cover
    import httpx2
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
        async with streamable_http_client(url, http_client=http) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                result = await session.call_tool(tool, args)
                return result.structured_content or [c.model_dump() for c in result.content]


def main() -> None:  # pragma: no cover
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--user", required=True, help="label for the token cache, e.g. rm1, approver")
    p.add_argument("--url", default=os.environ.get("NB_RESOURCE_URL", "http://127.0.0.1:8000/mcp"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("lookup").add_argument("customer_id")
    pay = sub.add_parser("pay")
    pay.add_argument("--amount", type=float, default=25000)
    pay.add_argument("--approval-id")
    sub.add_parser("approve").add_argument("approval_id")
    sub.add_parser("docs").add_argument("query")
    a = p.parse_args()

    token = acquire_token(a.user)
    if a.cmd == "lookup":
        tool, args = "customer_lookup", {"customer_id": a.customer_id}
    elif a.cmd == "pay":
        tool, args = (
            "payment_initiate",
            {
                "from_account": "NB-OPS-001",
                "payee_name": "Harbour Trade Ltd",
                "payee_iban": "GB33BUKB20201555555555",
                "amount_gbp": a.amount,
                "reference": "invoice 4471",
            },
        )
        if a.approval_id:
            args["approval_id"] = a.approval_id
    elif a.cmd == "approve":
        tool, args = "approve_payment", {"approval_id": a.approval_id}
    else:
        tool, args = "doc_search", {"query": a.query}
    print(json.dumps(asyncio.run(call(a.url, token, tool, args)), indent=2, default=str))


if __name__ == "__main__":  # pragma: no cover
    main()
