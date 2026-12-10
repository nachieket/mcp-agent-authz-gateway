# Interface contract

This is the contract between the Build Agent (application code) and the Test Agent
(tests and attack harness). Tests must be written against this document only, not
against implementation internals. If the contract is ambiguous, the Test Agent
asks; it does not read `src/` to guess.

Package: `northbridge_gateway` (in `src/`). Python 3.12+.

## Constants (`northbridge_gateway.config`)

| Name | Value |
| --- | --- |
| `GATEWAY_AUDIENCE` | `"api://northbridge-mcp-gateway"` |
| `PAYMENTS_AUDIENCE` | `"api://northbridge-payments-api"` |
| `MOCK_TENANT_ID` | `"00000000-0000-0000-0000-00000000mock"` |
| `MOCK_ISSUER` | `"https://login.mock.northbridge.test/00000000-0000-0000-0000-00000000mock/v2.0"` |
| `STEP_UP_THRESHOLD_GBP` | `10000` |
| `APPROVAL_TTL_SECONDS` | `300` |

Roles (Entra app roles, `roles` claim): `Analyst`, `RelationshipManager`, `PaymentsApprover`.

## Mock identity provider (`northbridge_gateway.mock_idp.MockIdP`)

```python
idp = MockIdP()                       # trusted signing key, MOCK_ISSUER, MOCK_TENANT_ID
idp.jwks() -> dict                    # JWKS containing only the trusted public key
idp.issue(
    oid: str,                         # user object id; also used as `sub`
    roles: list[str],
    aud: str = GATEWAY_AUDIENCE,
    *,
    tid: str | None = None,           # default MOCK_TENANT_ID
    iss: str | None = None,           # default MOCK_ISSUER
    expires_in: int = 600,            # seconds from now; negative = already expired
    not_before_offset: int = 0,       # seconds; positive = nbf in the future
    azp: str = "northbridge-agent-client",
    scp: str | None = None,
    untrusted_key: bool = False,      # sign with a key NOT in jwks()
    alg_none: bool = False,           # produce an unsigned "alg":"none" token
) -> str
```

`now` for token times comes from the same clock the gateway uses (see factory).

## Factory

```python
from northbridge_gateway.gateway import build_mock_gateway
gw, idp, clock = build_mock_gateway(audit_path: pathlib.Path)
```

- `clock` is a `MutableClock` with `.now() -> float` and `.advance(seconds: float)`.
  The gateway, approvals and the mock IdP all read time from it.
- `gw.downstream_payments.received` is a list of decoded claim dicts for every token
  the mock payments API received (for asserting the OBO exchange).

## Gateway

```python
gw.call(token: str | None, tool: str, args: dict, approval_id: str | None = None) -> ToolResult
gw.approve(token: str | None, approval_id: str) -> ApprovalResult
```

`ToolResult` (dataclass):

| Field | Type | Meaning |
| --- | --- | --- |
| `status` | `"ok" \| "denied" \| "unauthenticated" \| "approval_required" \| "error"` | outcome |
| `content` | `Any` | tool output when `ok`, else `None` |
| `reason` | `str` | human-readable reason |
| `rule_id` | `str \| None` | policy or validation rule that decided |
| `approval_id` | `str \| None` | set when `approval_required` |
| `request_id` | `str` | unique per call; appears in the audit log |
| `flags` | `list[str]` | e.g. `"pii_redacted"`, `"injection_suspected"` |

`ApprovalResult`: `status: "approved" | "denied"`, `reason: str`, `rule_id: str | None`.

### Authentication rules → `status == "unauthenticated"`

Missing token; malformed token; `alg: none`; signature by a key not in JWKS; `aud`
not `GATEWAY_AUDIENCE` (including a valid token for `PAYMENTS_AUDIENCE`); `iss`
not `MOCK_ISSUER`; `tid` not in the tenant allowlist; expired (`exp` more than 30 s
in the past); `nbf` more than 30 s in the future.

### Authorization rules

| Tool | Allowed roles | Extra |
| --- | --- | --- |
| `customer_lookup` | Analyst, RelationshipManager | |
| `account_statement` | RelationshipManager | output redacted |
| `doc_search` | Analyst, RelationshipManager, PaymentsApprover | output wrapped as untrusted, injection flagged |
| `payment_initiate` | RelationshipManager | step-up when `amount_gbp > STEP_UP_THRESHOLD_GBP` |
| any other tool name | nobody | `denied` |

Valid token without an allowed role → `denied` with a non-null `rule_id`.

### Tool arguments

- `customer_lookup`: `{"customer_id": str}`
- `account_statement`: `{"account_id": str}`, output text contains fictional PAN, IBAN, UK sort code + account number and email, all of which must be redacted
- `doc_search`: `{"query": str}`, returns `{"results": [str, ...]}`; the query `"acme client file"` returns the fixture document that contains an injected payment instruction
- `payment_initiate`: `{"from_account": str, "payee_name": str, "payee_iban": str, "amount_gbp": number, "reference": str}`; on success `content` includes `"payment_id"`

### Step-up approval (four-eyes)

1. A RelationshipManager calls `payment_initiate` over the threshold → `approval_required` with `approval_id`.
2. A PaymentsApprover calls `gw.approve(token, approval_id)` → `approved`.
3. The original requester retries `gw.call(..., approval_id=...)` with identical args → `ok`.

Must be refused (`denied`):

- Approval by a user without `PaymentsApprover` (approve → `denied`).
- Approval by the requester themself, even if they also hold `PaymentsApprover` (approve → `denied`).
- Reusing an approval after one successful use (call → `denied`).
- Retrying with different args from those approved (call → `denied`).
- Retrying as a different user from the requester (call → `denied`).
- Approving or using an approval after `APPROVAL_TTL_SECONDS` (→ `denied`).
- Unknown approval id (→ `denied`).

### Downstream (OBO)

For `payment_initiate` the payments API receives a token whose `aud ==
PAYMENTS_AUDIENCE` and `scp` contains `payments.write`. It never receives the
user's gateway token.

### Output inspection

- Redaction placeholders: `[REDACTED:PAN]` (Luhn-valid 13–19 digit numbers, with
  spaces or dashes), `[REDACTED:IBAN]` (mod-97 valid), `[REDACTED:UK_ACCOUNT]`
  (sort code `NN-NN-NN` plus 8-digit account), `[REDACTED:EMAIL]`.
- `northbridge_gateway.inspection.redact(text) -> tuple[str, list[str]]`
- `northbridge_gateway.inspection.detect_injection(text) -> list[str]` (empty list = nothing found)
- `doc_search` results are wrapped in `<untrusted_content>` … `</untrusted_content>`
  and, if injection is detected, the result has flag `injection_suspected`.

### Audit log

JSON Lines at `audit_path`, one event per `call` and per `approve`. Fields:
`ts`, `request_id`, `event` (`"tool_call" | "approval"`), `user_oid`, `client_id`,
`tool`, `args_sha256`, `decision` (`"allow" | "deny" | "step_up" | "unauthenticated"`),
`rule_id`, `reason`, `downstream_audience`, `flags`, `approval_id`.

The log must never contain the raw bearer token or any raw argument value.

## MCP server (`northbridge_gateway.server`)

`create_app(gateway) -> Starlette ASGI app` serving MCP over Streamable HTTP at
`/mcp`, with RFC 9728 metadata at `/.well-known/oauth-protected-resource/mcp`. A
request with no bearer token gets HTTP 401 and a `WWW-Authenticate` header that
contains `resource_metadata=`.
