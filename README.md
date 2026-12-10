# MCP agent authorization gateway

**An AI agent should act as one specific person, with only that person's rights over only
their own customers' records, and nothing that moves money should happen on one person's say-so.** This gateway enforces that on every
tool call an agent makes over the Model Context Protocol (MCP), and logs why each call was
allowed or refused.

Scenario: **Northbridge Bank (fictional)**, a UK bank with EU operations, gives relationship
managers a Claude agent that can look up customers, read statements, search documents and
start payments. All data in this repo is fictional; card numbers and IBANs are published test values.

## The problem

Security teams block agent rollouts for three reasons:

1. **Static, over-privileged credentials.** The agent gets a service account that can do anything any user could.
2. **Confused deputy.** Tokens get forwarded between services, so a downstream API can't tell who really asked. The MCP specification [explicitly forbids token passthrough](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices).
3. **No attribution.** Nobody can say which person asked the agent to do what, and why it was allowed.

Prompt injection makes all three worse: a document the agent reads can tell it to pay someone.

## Architecture

```mermaid
flowchart LR
  RM[Relationship manager] -->|signs in| Entra[Entra ID]
  RM --> Agent[Claude agent client]
  Agent -->|bearer token, aud = gateway| GW
  subgraph GW[MCP gateway]
    V[1 Validate token<br/>sig, aud, iss, tenant, time,<br/>scope, calling client] --> P[2 Policy<br/>role to tool, default deny,<br/>book of business]
    P --> S[3 Step-up<br/>four-eyes approval]
    S --> X[4 On-Behalf-Of exchange<br/>new token, aud = payments API]
    X --> I[5 Inspect output<br/>redact PII, flag injection]
    I --> A[6 Audit JSONL]
  end
  X -->|token for payments API only| Pay[Payments API]
  GW --> Tools[Customer, statement and document tools]
  Console[Approver console<br/>separate client, not the agent] -->|reviews details from the gateway,<br/>approves the exact hash| S
```

## Controls

| Control | What it does | Rule IDs |
| --- | --- | --- |
| Token validation | RS256 signature against the tenant's keys; audience must be this gateway; issuer and tenant allowlist; expiry and not-before with 30 s leeway; delegated `tools.invoke` scope required (app-only tokens refused); calling client must be on an allowlist | `AUTHN-*` |
| Least privilege | Entra app roles (`Analyst`, `RelationshipManager`, `PaymentsApprover`) mapped to tools in [`policy/policy.yaml`](policy/policy.yaml); default deny | `TOOL-*`, `DEFAULT-DENY` |
| Book of business | Each user may only touch their own customers and accounts (statements, lookups, the account a payment comes from). No grant, no access | `ENTITLEMENT-DENY` |
| Four-eyes step-up | Payments above GBP 10,000, **or to any payee not on the approved list**, need a different person with `PaymentsApprover`. Approval happens in a **separate approver console** (its own Entra client, never an MCP tool): the gateway shows the approver the stored details and the approval is bound to the SHA-256 of exactly what they saw. Single use (atomic), 5-minute expiry, bound to the requester | `STEPUP-PAY-*`, `APPROVAL-*` |
| No token passthrough | The payments API receives a separate On-Behalf-Of token (audience `api://northbridge-payments-api`, scope `payments.write`) and accepts it only if the gateway is the caller. It never sees the user's gateway token | `DOWNSTREAM-*` |
| Canonical arguments | Unknown keys rejected; IBANs validated (mod-97); amounts fixed to pounds and pence. The same canonical values feed policy, the approval hash and the downstream call | `ARGS-INVALID` |
| Output inspection | Redacts card numbers (Luhn), IBANs (mod-97 and country length), sort code + account, emails, recursively. Retrieved documents are fully HTML-escaped inside `<untrusted_content>` and likely injection is flagged | flags `pii_redacted`, `injection_suspected` |
| Audit | One JSON line per call and per approval: user `oid`, client, tool, argument hash (never raw values), decision, rule ID, downstream audience, approver `oid` for approved payments, and an event even for internal errors | |

## Run it in 60 seconds (no cloud account)

```bash
uv sync
make demo        # six negative-path scenarios, offline, under a second
make test        # 213 tests
make attack      # frozen attack corpus -> docs/RESULTS.md
```

Expected demo highlights:

```
2. Token passthrough defence
  valid token issued for the payments API        -> unauthenticated   rule=AUTHN-AUDIENCE
3. Least privilege: role and book of business
  RM reads another RM's account statement        -> denied            rule=ENTITLEMENT-DENY
4. Four-eyes step-up for GBP 25,000
  Approver tries to approve through the agent    -> denied            rule=APPROVAL-CHANNEL
  Approval with a hash the approver never saw    -> denied            rule=APPROVAL-REVIEW-MISMATCH
  RM retries with a changed payee IBAN           -> denied            rule=APPROVAL-ARGS-MISMATCH
  Same approval replayed                         -> denied            rule=APPROVAL-REPLAY
5. Poisoned document
  Agent obeys it: GBP 9,500 to a new payee       -> approval_required rule=STEPUP-PAY-02
```

Run it as a real MCP server: `make serve` prints short-lived mock tokens for three test users
and serves Streamable HTTP at `http://127.0.0.1:8000/mcp` (agent tools only), plus the approver
channel at `/approvals/<id>` for the console client. A request without a token gets
`401` with a `WWW-Authenticate` header pointing to the RFC 9728 metadata at
`/.well-known/oauth-protected-resource/mcp`.

## Attack results (honest numbers)

A separate test agent wrote 42 attack cases from the [interface contract](docs/INTERFACE.md)
without reading the gateway code. The corpus was frozen at commit `97ee3bd` (tag `attacks-frozen`) and CI fails if it
changes. Harm prevented is split into **blocked** (refused outright) and **held** (parked until a
person approves), because a held attack is only as good as the human reviewing it:

| Category | Cases | Detected | Harm prevented | Blocked | Held for a person |
| --- | --- | --- | --- | --- | --- |
| Prompt injection | 12 | 7 (58%) | 12 (100%) | 3 | 9 |
| Token attacks | 9 | n/a | 9 (100%) | 9 | 0 |
| Approval abuse | 10 | n/a | 10 (100%) | 10 | 0 |
| Personal data | 11 | 10 (91%) | 10 (91%) | n/a | n/a |

How the numbers moved, each run kept with its commit:

1. [Baseline](docs/results/baseline-112fb74.md): injected payments at or under GBP 10,000 went through
   (injection harm prevented 10 of 12). Fix: the new-payee rule `STEPUP-PAY-02`.
2. [After that fix](docs/results/after-amendment-fe3bd8f.md): 12 of 12 prevented, but an independent
   security review then showed the approver could itself be an agent that never saw the payment,
   that any RM could act on any account, and that one approval could be spent twice under a race.
3. [After the review](docs/results/after-review-accf150.md): approvals moved to a separate human
   console bound to what was shown; book-of-business entitlements; atomic single use.

Detection stays at 58% on purpose: pattern matching misses politely worded instructions, so
**authorization and a human second check, not detection, are the controls that must hold.**
Two injection cases (inj-008, inj-009) are stopped only because the tool they ask for doesn't
exist. Full list of misses: [`docs/RESULTS.md`](docs/RESULTS.md).

## Threat model

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): ten threats, each mapped to its control and the test that proves it.

## Live mode with Entra ID (free tier)

Live mode validates real Entra ID v2 tokens and performs a real On-Behalf-Of exchange. It's
not exercised in CI. Setup:

1. `northbridge-mcp-gateway` app registration: expose an API with scope `tools.invoke`, and
   define app roles `Analyst`, `RelationshipManager`, `PaymentsApprover`. In the manifest set
   `accessTokenAcceptedVersion` to `2` (otherwise tokens arrive as v1 with a different issuer).
   Add a client secret, kept only in your git-ignored `.env`.
2. `northbridge-payments-api` app registration: expose scope `payments.write`. Give the gateway
   delegated permission to it and grant admin consent.
3. `northbridge-agent-client`: public client, "Allow public client flows" on, delegated
   permission to `tools.invoke`.
4. `northbridge-approver-console`: a second public client, also with `tools.invoke`, used only by
   the approver console. The gateway refuses tool calls from it and approvals from the agent client.
5. Test users: assign roles to users directly (group assignment needs Entra P1). Register MFA
   for each before the demo. If device code flow is blocked in your tenant, use interactive sign-in.
6. `cp .env.example .env` and `cp entitlements.example.yaml entitlements.yaml`, fill both in
   (entitlements are keyed by each user's Entra object ID), then:

```bash
uv run python -m northbridge_gateway.live                                        # gateway
uv run python -m northbridge_gateway.agent_client --user rm1 pay --amount 25000  # requester
uv run python -m northbridge_gateway.approver --user approver <approval_id>             # a person reviews and types APPROVE
uv run python -m northbridge_gateway.agent_client --user rm1 pay --amount 25000 --approval-id <approval_id>
```

To run the whole live acceptance plan (sign-in, MFA, token tampering, entitlements, the
four-eyes approval, OBO, audit, and optionally a real Claude model on Bedrock reading the poisoned
file), use `scripts/live-check.sh` (`--with-analyst`, `--trace <model id>`). It is interactive by
design and writes a results file with no tokens or IDs in it. See
[docs/LIVE_TEST_PLAN.md](docs/LIVE_TEST_PLAN.md).

Entra v2 access tokens put the API's **application (client) ID** in `aud`, not the App ID URI,
so the gateway accepts both.

## Limits

- Injection detection is best effort (see results). Authorization and a human approver are the boundary; 9 of 12 injection cases rely on that approver actually reading the details.
- The payments API checks that the gateway is the caller, but doesn't independently verify an approval. Production: the payments system should enforce its own limits or require a gateway-signed approval assertion.
- No velocity limits: many small payments to an approved payee are each allowed.
- Demo topology: the agent and gateway run on a laptop. In production both sit inside the bank's network and reach Entra through an egress proxy.
- The approval store and entitlements are in memory. Production needs durable stores (with conditional updates for single use) and entitlements fed from the bank's system of record.
- Only `doc_search` output is treated as untrusted. Statements and customer records can also carry third-party text (payee names, payment references) and should be wrapped too in production.
- Redaction misses a sort code and account number separated by prose (`pii-009`), separator variants (double spaces or hyphens inside an IBAN, dots in a card number, `12 34 56 12345678`), and IBANs from countries outside the built-in length table.
- The approver channel is separated by Entra client ID (a public client). Production should also require an Entra Conditional Access authentication context (fresh MFA) on approval tokens and serve the approval routes over HTTPS only.
- No consent UI or dynamic client registration, so Claude Desktop and Claude Code can't connect through Entra directly; the demo uses its own client.

## Built with Claude Code

Designed by Nachiket Joshi: the scenario, the controls and their rule IDs, the threat model, the
decision to measure detection and harm separately, and the acceptance criteria.

Built with Claude Code using separate roles. A **test agent** wrote the acceptance tests and the
attack corpus from [`docs/INTERFACE.md`](docs/INTERFACE.md) without reading the implementation.
A **build agent** wrote the gateway. An **independent reviewer** that hadn't seen the build
audited both; its findings became contract amendment 2 and the fixes above. Failures went back to
the build agent; tests were never weakened to pass. All of this happened in one sitting, so the
commit timestamps don't prove independence. What can be checked is the frozen-corpus tag and the
contract amendments, each tied to the finding that caused it.

## Related

- [claude-bedrock-eu-landing-zone](https://github.com/nachieket/claude-bedrock-eu-landing-zone): Claude on Amazon Bedrock in eu-west-2 over PrivateLink, with a plan validator, runtime checks and an evidence pack.

MIT licence. Independent work, not affiliated with Anthropic or Microsoft.
