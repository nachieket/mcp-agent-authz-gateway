"""Constants and runtime settings.

Mock mode runs fully offline with a local identity provider. Live mode validates real
Entra ID tokens and performs a real On-Behalf-Of exchange; its settings come from
environment variables (see `.env.example`), never from code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

GATEWAY_AUDIENCE = "api://northbridge-mcp-gateway"
PAYMENTS_AUDIENCE = "api://northbridge-payments-api"
MOCK_TENANT_ID = "00000000-0000-0000-0000-00000000mock"
MOCK_ISSUER = f"https://login.mock.northbridge.test/{MOCK_TENANT_ID}/v2.0"
STEP_UP_THRESHOLD_GBP = 10000
APPROVAL_TTL_SECONDS = 300
# Payees already verified for the operating account. Anything else needs four-eyes approval.
APPROVED_PAYEE_IBANS = frozenset({"GB29NWBK60161331926819"})
CLOCK_LEEWAY_SECONDS = 30

REQUIRED_SCOPE = "tools.invoke"
AGENT_CLIENT_ID = "northbridge-agent-client"
APPROVER_CONSOLE_CLIENT_ID = "northbridge-approver-console"
GATEWAY_CLIENT_ID = "northbridge-mcp-gateway"

ROLE_ANALYST = "Analyst"
ROLE_RM = "RelationshipManager"
ROLE_APPROVER = "PaymentsApprover"


@dataclass(frozen=True)
class LiveSettings:
    """Entra ID settings for live mode, read from the environment.

    Note on audiences: Entra v2 access tokens carry the API's *application (client) ID*
    in `aud`, not its App ID URI, so both are accepted.
    """

    tenant_id: str
    gateway_client_id: str
    gateway_client_secret: str
    gateway_app_id_uri: str = GATEWAY_AUDIENCE
    payments_app_id_uri: str = PAYMENTS_AUDIENCE
    extra_allowed_tenants: tuple[str, ...] = field(default_factory=tuple)

    @property
    def issuer(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"

    @property
    def jwks_uri(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys"

    @property
    def authority(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}"

    @property
    def audiences(self) -> tuple[str, ...]:
        return (self.gateway_client_id, self.gateway_app_id_uri)

    @classmethod
    def from_env(cls) -> LiveSettings:
        missing = [
            k
            for k in ("NB_TENANT_ID", "NB_GATEWAY_CLIENT_ID", "NB_GATEWAY_CLIENT_SECRET")
            if not os.environ.get(k)
        ]
        if missing:
            raise RuntimeError(f"Live mode needs these environment variables: {', '.join(missing)}")
        return cls(
            tenant_id=os.environ["NB_TENANT_ID"],
            gateway_client_id=os.environ["NB_GATEWAY_CLIENT_ID"],
            gateway_client_secret=os.environ["NB_GATEWAY_CLIENT_SECRET"],
            gateway_app_id_uri=os.environ.get("NB_GATEWAY_APP_ID_URI", GATEWAY_AUDIENCE),
            payments_app_id_uri=os.environ.get("NB_PAYMENTS_APP_ID_URI", PAYMENTS_AUDIENCE),
        )
