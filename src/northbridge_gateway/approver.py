"""Approver console: a person reviews and approves a pending payment.

This is deliberately separate from the agent. It signs in with its own Entra client
(NB_APPROVER_CLIENT_ID), fetches the payment details from the gateway (never from the
agent), shows them, and only approves after the person types APPROVE. The approval is
bound to the SHA-256 of exactly what was shown.

    uv run python -m northbridge_gateway.approver --user approver <approval_id>

Not exercised in CI: it needs your Entra tenant and a running live gateway.
"""

from __future__ import annotations

import argparse
import json
import os
from urllib.parse import urlparse

import httpx

from .agent_client import acquire_token
from .audit import args_sha256


def main() -> None:  # pragma: no cover - interactive
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--user", required=True, help="label for the token cache, e.g. approver")
    p.add_argument("--base-url", default=os.environ.get("NB_GATEWAY_BASE_URL", "http://127.0.0.1:8000"))
    p.add_argument("approval_id")
    a = p.parse_args()

    host = urlparse(a.base_url).hostname or ""
    if urlparse(a.base_url).scheme != "https" and host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit("The approver console only talks to the gateway over HTTPS (except on localhost).")
    token = acquire_token(a.user, client_env="NB_APPROVER_CLIENT_ID")
    headers = {"Authorization": f"Bearer {token}"}
    r = httpx.get(f"{a.base_url}/approvals/{a.approval_id}", headers=headers, timeout=10)
    if r.status_code != 200:
        raise SystemExit(
            f"Cannot review this approval ({r.status_code}): not found, expired or not permitted."
        )
    info = r.json()
    # Recompute the hash from exactly what is displayed, rather than trusting the server's value.
    shown_hash = args_sha256(info["tool"], info["args"])
    if shown_hash != info["args_sha256"]:
        raise SystemExit("The details don't match their hash. Not approving.")
    print(json.dumps(info["args"], indent=2))
    print(f"Requested by {info['requester_oid']}; details hash {info['args_sha256'][:16]}...")
    if input("Type APPROVE to approve exactly these details: ").strip() != "APPROVE":
        raise SystemExit("Not approved.")
    r = httpx.post(
        f"{a.base_url}/approvals/{a.approval_id}/approve",
        headers=headers,
        json={"reviewed_args_sha256": shown_hash},
        timeout=10,
    )
    print(json.dumps(r.json(), indent=2))


if __name__ == "__main__":  # pragma: no cover
    main()
