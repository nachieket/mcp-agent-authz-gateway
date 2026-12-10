"""Token probes for scripts/live-check.sh. Prints results, never tokens.

    uv run python scripts/live_probe.py signin --user rm1
    uv run python scripts/live_probe.py claims --user rm1
    uv run python scripts/live_probe.py mcp-status --user rm1 [--tamper]
    uv run python scripts/live_probe.py wrong-audience --user rm1
    uv run python scripts/live_probe.py approval-route --user rm1
    uv run python scripts/live_probe.py audit-since <line number>

Each command prints one JSON object on its last line of output.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import httpx
import jwt

from northbridge_gateway.agent_client import CACHE_DIR, acquire_token

_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "northbridge-live-probe", "version": "1"},
    },
}


def _mcp_status(url: str, token: str) -> int:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    return httpx.post(url, headers=headers, json=_INIT, timeout=15).status_code


def _tamper(token: str) -> str:
    head, body, sig = token.split(".")
    flipped = ("A" if sig[-2] != "A" else "B") + sig[-1]
    return ".".join([head, body, sig[:-2] + flipped])


def claims(user: str) -> dict[str, Any]:
    token = acquire_token(user)
    c = jwt.decode(token, options={"verify_signature": False})
    gateway_ids = {os.environ.get("NB_GATEWAY_CLIENT_ID"), os.environ.get("NB_GATEWAY_APP_ID_URI")}
    return {
        "ver": c.get("ver"),
        "aud_is_gateway": c.get("aud") in gateway_ids,
        "tid_matches": c.get("tid") == os.environ.get("NB_TENANT_ID"),
        "azp_is_agent_client": c.get("azp") == os.environ.get("NB_AGENT_CLIENT_ID"),
        "scp": c.get("scp"),
        "roles": c.get("roles", []),
        "has_oid": bool(c.get("oid")),
        "minutes_to_expiry": round((c.get("exp", 0) - c.get("iat", 0)) / 60),
    }


def wrong_audience(user: str, url: str) -> dict[str, Any]:
    """A real Entra token for Microsoft Graph, from the same user and client, must be refused."""
    import msal

    cache = msal.SerializableTokenCache()
    cache_file = CACHE_DIR / f"{user}.token_cache.json"
    if cache_file.exists():
        cache.deserialize(cache_file.read_text())
    app = msal.PublicClientApplication(
        os.environ["NB_AGENT_CLIENT_ID"],
        authority=f"https://login.microsoftonline.com/{os.environ['NB_TENANT_ID']}",
        token_cache=cache,
    )
    accounts = app.get_accounts()
    result = app.acquire_token_silent(["User.Read"], account=accounts[0]) if accounts else None
    if not result or "access_token" not in result:
        return {"skipped": "could not get a Graph token silently (consent for User.Read?)"}
    return {"status": _mcp_status(url, result["access_token"])}


def approval_route(user: str, base_url: str) -> dict[str, Any]:
    token = acquire_token(user)
    r = httpx.get(
        f"{base_url}/approvals/live-probe-nonexistent",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    return {"status": r.status_code}


def audit_since(path: Path, line_no: int) -> dict[str, Any]:
    if not path.exists():
        return {"exists": False, "entries": []}
    lines = path.read_text().splitlines()[line_no:]
    entries = [json.loads(x) for x in lines if x.strip()]
    raw = "\n".join(lines)
    return {
        "exists": True,
        "entries": [{k: e.get(k) for k in ("tool", "decision", "rule_id", "request_id")} for e in entries],
        # Raw argument values and tokens must never reach the audit log.
        "raw_iban_found": "GB33BUKB" in raw.replace(" ", "") or "GB29NWBK" in raw.replace(" ", ""),
        "token_like_found": "eyJ" in raw,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default=os.environ.get("NB_RESOURCE_URL", "http://127.0.0.1:8000/mcp"))
    p.add_argument("--base-url", default=os.environ.get("NB_GATEWAY_BASE_URL", "http://127.0.0.1:8000"))
    p.add_argument("--audit", type=Path, default=Path("audit-live.jsonl"))
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("signin", "claims", "mcp-status", "wrong-audience", "approval-route"):
        s = sub.add_parser(name)
        s.add_argument("--user", required=True)
        if name == "mcp-status":
            s.add_argument("--tamper", action="store_true")
    sub.add_parser("audit-since").add_argument("line", type=int)
    a = p.parse_args()

    if a.cmd == "signin":
        acquire_token(a.user)
        out: dict[str, Any] = {"signed_in": a.user}
    elif a.cmd == "claims":
        out = claims(a.user)
    elif a.cmd == "mcp-status":
        token = acquire_token(a.user)
        out = {"status": _mcp_status(a.url, _tamper(token) if a.tamper else token)}
    elif a.cmd == "wrong-audience":
        out = wrong_audience(a.user, a.url)
    elif a.cmd == "approval-route":
        out = approval_route(a.user, a.base_url)
    else:
        out = audit_since(a.audit, a.line)
    print(json.dumps(out))


if __name__ == "__main__":
    main()
