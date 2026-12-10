"""Inbound token validation.

Every check returns a specific rule ID so the audit log says exactly why a token was
refused. Time checks use the injected clock (not the library's own) so tests and
audits are deterministic.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import jwt
from jwt import PyJWKSet

from .clock import Clock
from .config import CLOCK_LEEWAY_SECONDS

ALLOWED_ALGORITHMS = ("RS256",)


class AuthError(Exception):
    def __init__(self, rule_id: str, reason: str) -> None:
        super().__init__(reason)
        self.rule_id = rule_id
        self.reason = reason


@dataclass(frozen=True)
class Principal:
    oid: str
    tid: str
    client_id: str
    roles: frozenset[str]
    scopes: frozenset[str] = field(default_factory=frozenset)
    expires_at: int | None = None

    def has_role(self, role: str) -> bool:
        return role in self.roles


class TokenValidator:
    def __init__(
        self,
        jwks_provider: Callable[[], dict[str, Any]],
        issuer: str,
        audiences: Iterable[str],
        allowed_tenants: Iterable[str],
        clock: Clock,
        leeway: int = CLOCK_LEEWAY_SECONDS,
        required_scope: str | None = None,
        allowed_clients: Iterable[str] | None = None,
    ) -> None:
        self._jwks_provider = jwks_provider
        self._issuer = issuer
        self._audiences = tuple(audiences)
        self._tenants = frozenset(allowed_tenants)
        self._clock = clock
        self._leeway = leeway
        self._required_scope = required_scope
        self._clients = frozenset(allowed_clients) if allowed_clients is not None else None

    def validate(self, token: str | None) -> Principal:
        if not token:
            raise AuthError("AUTHN-MISSING", "No bearer token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthError("AUTHN-MALFORMED", "Token is not a well-formed JWT") from exc
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise AuthError("AUTHN-ALG", "Token algorithm not allowed")

        key = self._signing_key(header.get("kid"))
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=list(ALLOWED_ALGORITHMS),
                options={
                    "verify_aud": False,
                    "verify_iss": False,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except jwt.InvalidSignatureError as exc:
            raise AuthError("AUTHN-SIGNATURE", "Signature verification failed") from exc
        except jwt.PyJWTError as exc:
            raise AuthError("AUTHN-MALFORMED", "Token could not be decoded") from exc

        self._check_claims(claims)
        scopes = frozenset(str(claims.get("scp", "")).split())
        if self._required_scope is not None:
            # App-only tokens carry no scp (and may carry idtyp=app): no user, no agent call.
            if claims.get("idtyp") == "app" or self._required_scope not in scopes:
                raise AuthError("AUTHN-SCOPE", "Token lacks the delegated tools.invoke scope")
        client = str(claims.get("azp") or claims.get("appid") or "")
        if self._clients is not None and client not in self._clients:
            raise AuthError("AUTHN-CLIENT", "Calling client is not allowed")
        return Principal(
            oid=str(claims["oid"]),
            tid=str(claims["tid"]),
            client_id=client or "unknown",
            roles=frozenset(claims.get("roles") or ()),
            scopes=scopes,
            expires_at=int(claims["exp"]),
        )

    def _signing_key(self, kid: str | None) -> Any:
        if not kid:
            raise AuthError("AUTHN-SIGNATURE", "Token has no key id")
        for attempt in range(2):
            try:
                if attempt == 1:
                    # Unknown kid: the IdP may have rotated keys. Refresh once, if supported.
                    refresh = getattr(self._jwks_provider, "refresh", None)
                    if refresh is None:
                        break
                    refresh()
                jwks = PyJWKSet.from_dict(self._jwks_provider())
            except Exception as exc:  # network or parse failure: fail closed with a clear rule
                raise AuthError("AUTHN-JWKS", "Signing keys unavailable") from exc
            for jwk in jwks.keys:
                if jwk.key_id == kid:
                    return jwk.key
        raise AuthError("AUTHN-SIGNATURE", "Token signed with an unknown key")

    def _check_claims(self, claims: dict[str, Any]) -> None:
        for name in ("aud", "iss", "tid", "oid", "exp"):
            if name not in claims:
                raise AuthError("AUTHN-MALFORMED", f"Token is missing the {name} claim")
        aud = claims["aud"]
        auds = aud if isinstance(aud, list) else [aud]
        if not any(a in self._audiences for a in auds):
            raise AuthError("AUTHN-AUDIENCE", "Token was not issued for this gateway")
        if claims["iss"] != self._issuer:
            raise AuthError("AUTHN-ISSUER", "Token issuer not trusted")
        if claims["tid"] not in self._tenants:
            raise AuthError("AUTHN-TENANT", "Tenant not allowed")
        now = self._clock.now()
        if now > float(claims["exp"]) + self._leeway:
            raise AuthError("AUTHN-EXPIRED", "Token expired")
        if "nbf" in claims and now + self._leeway < float(claims["nbf"]):
            raise AuthError("AUTHN-NOT-YET-VALID", "Token not yet valid")
