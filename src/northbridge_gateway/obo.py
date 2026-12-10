"""Downstream token exchange. The user's gateway token is never forwarded.

`MockOboExchanger` mints a narrowly scoped token for the downstream API from the
local identity provider. `EntraOboExchanger` performs the real OAuth 2.0
On-Behalf-Of flow with MSAL; it needs live Entra settings and is not exercised in CI.
"""

from __future__ import annotations

from typing import Protocol

from .identity import Principal
from .mock_idp import MockIdP


class ExchangeError(Exception):
    pass


class TokenExchanger(Protocol):
    def exchange(
        self, user_token: str, principal: Principal, audience: str, scopes: tuple[str, ...]
    ) -> str: ...


class MockOboExchanger:
    def __init__(self, idp: MockIdP, gateway_client_id: str = "northbridge-mcp-gateway") -> None:
        self._idp = idp
        self._client_id = gateway_client_id

    def exchange(self, user_token: str, principal: Principal, audience: str, scopes: tuple[str, ...]) -> str:
        # Same user (oid), new audience, only the downstream scopes, short lifetime.
        return self._idp.issue(
            principal.oid,
            roles=[],
            aud=audience,
            azp=self._client_id,
            scp=" ".join(scopes),
            expires_in=300,
        )


class EntraOboExchanger:  # pragma: no cover - needs a live Entra tenant
    def __init__(self, tenant_id: str, client_id: str, client_secret: str) -> None:
        import msal

        self._app = msal.ConfidentialClientApplication(
            client_id,
            authority=f"https://login.microsoftonline.com/{tenant_id}",
            client_credential=client_secret,
        )

    def exchange(self, user_token: str, principal: Principal, audience: str, scopes: tuple[str, ...]) -> str:
        requested = [f"{audience}/{s}" for s in scopes]
        result = self._app.acquire_token_on_behalf_of(user_assertion=user_token, scopes=requested)
        token = result.get("access_token") if isinstance(result, dict) else None
        if not token:
            # Do not echo MSAL's error description: it can contain correlation details.
            raise ExchangeError("On-Behalf-Of exchange failed")
        return str(token)
