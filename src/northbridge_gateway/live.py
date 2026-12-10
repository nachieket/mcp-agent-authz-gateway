"""Live mode: real Entra ID tokens and a real On-Behalf-Of exchange.

Not exercised in CI (it needs your tenant). Configure with environment variables,
see `.env.example`, then run `uv run python -m northbridge_gateway.live`.

What still runs locally in live mode: the policy, approvals, inspection, audit and the
mock payments API. The payments API validates the OBO token against Entra's keys, so
the exchange is real end to end.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import httpx
import yaml

from .approvals import ApprovalStore
from .audit import AuditLog
from .clock import SystemClock
from .config import APPROVAL_TTL_SECONDS, REQUIRED_SCOPE, LiveSettings
from .gateway import Gateway
from .identity import TokenValidator
from .obo import EntraOboExchanger
from .policy import Policy
from .tools import MockPaymentsAPI


class _EntraJwks:
    """Fetches Entra's published signing keys and caches them for an hour."""

    def __init__(self, uri: str, ttl_seconds: int = 3600) -> None:
        self._uri = uri
        self._ttl = ttl_seconds
        self._cached: dict | None = None
        self._fetched_at = 0.0
        self._last_forced = -float("inf")

    MIN_FORCED_REFRESH_SECONDS = 300

    def refresh(self) -> None:
        """Called by the validator when a token's key id is unknown (key rotation).

        Rate-limited: otherwise a stream of junk tokens with random key ids would force a
        network fetch each and hammer Entra (and stall the server)."""
        if time.monotonic() - self._last_forced < self.MIN_FORCED_REFRESH_SECONDS:
            return
        self._last_forced = time.monotonic()
        self._cached = None

    def __call__(self) -> dict:
        if self._cached is None or time.monotonic() - self._fetched_at > self._ttl:
            response = httpx.get(self._uri, timeout=5.0)
            response.raise_for_status()
            self._cached = response.json()
            self._fetched_at = time.monotonic()
        return self._cached


def build_live_gateway(audit_path: Path, settings: LiveSettings | None = None) -> Gateway:  # pragma: no cover
    s = settings or LiveSettings.from_env()
    clock = SystemClock()
    jwks = _EntraJwks(s.jwks_uri)
    tenants = (s.tenant_id, *s.extra_allowed_tenants)
    agent_client = os.environ["NB_AGENT_CLIENT_ID"]
    approver_client = os.environ["NB_APPROVER_CLIENT_ID"]
    validator = TokenValidator(
        jwks,
        s.issuer,
        s.audiences,
        tenants,
        clock,
        required_scope=REQUIRED_SCOPE,
        allowed_clients=[agent_client, approver_client],
    )
    payments_client_id = os.environ.get("NB_PAYMENTS_CLIENT_ID", "")
    payments_validator = TokenValidator(
        jwks, s.issuer, [a for a in (payments_client_id, s.payments_app_id_uri) if a], tenants, clock
    )
    gateway = Gateway(
        validator=validator,
        policy=Policy.load(),
        approvals=ApprovalStore(clock, APPROVAL_TTL_SECONDS),
        exchanger=EntraOboExchanger(s.tenant_id, s.gateway_client_id, s.gateway_client_secret),
        payments_api=MockPaymentsAPI(payments_validator, gateway_client_id=s.gateway_client_id),
        audit=AuditLog(audit_path, clock),
        agent_client_id=agent_client,
        approver_client_id=approver_client,
    )
    load_entitlements(gateway, Path(os.environ.get("NB_ENTITLEMENTS_FILE", "entitlements.yaml")))
    return gateway


def load_entitlements(gateway: Gateway, path: Path) -> None:
    """entitlements.yaml (git-ignored): {<user oid>: {customers: [...], accounts: [...]}}"""
    if not path.exists():
        raise SystemExit(f"Live mode needs {path}: without it nobody is entitled to any record.")
    for oid, grant in (yaml.safe_load(path.read_text()) or {}).items():
        gateway.entitlements.grant(str(oid), grant.get("customers", []), grant.get("accounts", []))


def main() -> None:  # pragma: no cover
    import uvicorn

    from .server import create_app

    s = LiveSettings.from_env()
    gateway = build_live_gateway(Path("audit-live.jsonl"), s)
    resource = os.environ.get("NB_RESOURCE_URL", "http://127.0.0.1:8000/mcp")
    uvicorn.run(create_app(gateway, issuer_url=s.issuer, resource_url=resource), host="127.0.0.1", port=8000)


if __name__ == "__main__":  # pragma: no cover
    main()
