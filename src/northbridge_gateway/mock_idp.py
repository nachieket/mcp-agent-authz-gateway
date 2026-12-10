"""A local identity provider that mimics the shape of Entra ID v2 access tokens.

It exists so the whole gateway can be demonstrated and tested offline. Keys are
generated in memory at start-up and never written to disk.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from .clock import Clock, SystemClock
from .config import GATEWAY_AUDIENCE, MOCK_ISSUER, MOCK_TENANT_ID, REQUIRED_SCOPE

TRUSTED_KID = "mock-trusted-key-1"
UNTRUSTED_KID = "attacker-key-1"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class MockIdP:
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()
        self._trusted = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._untrusted = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self) -> dict[str, Any]:
        jwk = json.loads(RSAAlgorithm.to_jwk(self._trusted.public_key()))
        jwk.update({"kid": TRUSTED_KID, "use": "sig", "alg": "RS256"})
        return {"keys": [jwk]}

    def issue(
        self,
        oid: str,
        roles: list[str],
        aud: str = GATEWAY_AUDIENCE,
        *,
        tid: str | None = None,
        iss: str | None = None,
        expires_in: int = 600,
        not_before_offset: int = 0,
        azp: str = "northbridge-agent-client",
        scp: str | None = None,
        untrusted_key: bool = False,
        alg_none: bool = False,
        idtyp: str | None = None,
    ) -> str:
        now = int(self._clock.now())
        claims: dict[str, Any] = {
            "iss": iss or MOCK_ISSUER,
            "aud": aud,
            "tid": tid or MOCK_TENANT_ID,
            "oid": oid,
            "sub": oid,
            "azp": azp,
            "roles": list(roles),
            "iat": now,
            "nbf": now + not_before_offset,
            "exp": now + expires_in,
            "ver": "2.0",
        }
        if scp is None and aud == GATEWAY_AUDIENCE:
            scp = REQUIRED_SCOPE  # delegated user token for the gateway, as Entra would issue
        if scp:
            claims["scp"] = scp
        if idtyp:
            claims["idtyp"] = idtyp
        if alg_none:
            header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
            payload = _b64url(json.dumps(claims).encode())
            return f"{header}.{payload}."
        key, kid = (self._untrusted, UNTRUSTED_KID) if untrusted_key else (self._trusted, TRUSTED_KID)
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})
