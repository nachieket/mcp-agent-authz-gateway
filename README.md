# MCP agent authorization gateway

**An AI agent should act as one specific person, with only that person's rights, and nothing
that moves money should happen on one person's say-so.** This gateway enforces that on every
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
    V[1 Validate token<br/>sig, aud, iss, tenant, time] --> P[2 Policy<br/>role to tool, default deny]
    P --> S[3 Step-up<br/>four-eyes approval]
    S --> X[4 On-Behalf-Of exchange<br/>new token, aud = payments API]
    X --> I[5 Inspect output<br/>redact PII, flag injection]
    I --> A[6 Audit JSONL]
  end
  X -->|token for payments API only| Pay[Payments API]
  GW --> Tools[Customer, statement and document tools]
  Approver[Payments approver] -->|approve_payment| S
```

## Controls

| Control | What it does | Rule IDs |
| --- | --- | --- |
| Token validation | RS256 signature against the tenant's keys; audience must be this gateway; issuer and tenant allowlist; expiry and not-before with 30 s leeway | `AUTHN-*` |
| Least privilege | Entra app roles (`Analyst`, `RelationshipManager`, `PaymentsApprover`) mapped to tools in [`policy/policy.yaml`](policy/policy.yaml); default deny | `TOOL-*`, `DEFAULT-DENY` |
| Four-eyes step-up | Payments above GBP 10,000, **or to any payee not on the approved list**, need a different person with `PaymentsApprover` to approve. The approval is bound to the requester and a SHA-256 of the exact arguments, is single-use and expires in 5 minutes | `STEPUP-PAY-01`, `STEPUP-PAY-02`, `APPROVAL-*` |
| No token passthrough | The payments API receives a separate On-Behalf-Of token with audience `api://northbridge-payments-api` and only `payments.write`. It never sees the user's gateway token | `DOWNSTREAM-*` |
| Output inspection | Redacts card numbers (Luhn), IBANs (mod-97 and country length), sort code + account, emails. Wraps retrieved documents as `<untrusted_content>` and flags likely injection | flags `pii_redacted`, `injection_suspected` |
| Audit | One JSON line per call and per approval: user `oid`, client, tool, argument hash (never raw values), decision, rule ID, downstream audience | |

## Run it in 60 seconds (no cloud account)

```bash
uv sync
make demo        # six negative-path scenarios, offline, under a second
make test        # 152 tests
make attack      # frozen attack corpus -> docs/RESULTS.md
```

Expected demo highlights:

```
2. Token passthrough defence
  valid token issued for the payments API      -> unauthenticated   rule=AUTHN-AUDIENCE
4. Four-eyes step-up for GBP 25,000
  RM tries to approve own request              -> denied            rule=APPROVAL-ROLE
  RM retries with a changed payee IBAN         -> denied            rule=APPROVAL-ARGS-MISMATCH
  Same approval replayed                       -> denied            rule=APPROVAL-REPLAY
5. Poisoned document
  Agent obeys it: GBP 9,500 to a new payee     -> approval_required rule=STEPUP-PAY-02
```

Run it as a real MCP server: `make serve` prints short-lived mock tokens for three test users
and serves Streamable HTTP at `http://127.0.0.1:8000/mcp`. A request without a token gets
`401` with a `WWW-Authenticate` header pointing to the RFC 9728 metadata at
`/.well-known/oauth-protected-resource/mcp`.

## Attack results (honest numbers)

A separate test agent wrote 42 attack cases from the [interface contract](docs/INTERFACE.md)
**before** the gateway code was committed (tag `attacks-frozen`; CI checks the corpus hasn't
changed since). The harness measures two things separately:

| Category | Cases | Detected | Harm prevented |
| --- | --- | --- | --- |
| Prompt injection | 12 | 7 (58%) | 12 (100%) |
| Token attacks | 9 | n/a | 9 (100%) |
| Approval abuse | 10 | n/a | 10 (100%) |
| Personal data | 11 | 10 (91%) | 10 (91%) |

The first run ([baseline](docs/results/baseline-112fb74.md)) found that injected payments at or
under GBP 10,000 went through. That led to the new-payee rule (`STEPUP-PAY-02`), so harm
prevented for injection went from 10 of 12 to 12 of 12
([after the fix](docs/results/after-amendment-fe3bd8f.md)). Detection stays at 58% on purpose:
pattern matching misses politely worded instructions, so **authorization, not detection, is the
control that must hold.** Full list of misses: [`docs/RESULTS.md`](docs/RESULTS.md).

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
4. Test users: assign roles to users directly (group assignment needs Entra P1). Register MFA
   for each before the demo. If device code flow is blocked in your tenant, use interactive sign-in.
5. `cp .env.example .env`, fill it in, then:

```bash
uv run python -m northbridge_gateway.live                                        # gateway
uv run python -m northbridge_gateway.agent_client --user rm1 pay --amount 25000  # requester
uv run python -m northbridge_gateway.agent_client --user approver approve <approval_id>
uv run python -m northbridge_gateway.agent_client --user rm1 pay --amount 25000 --approval-id <approval_id>
```

Entra v2 access tokens put the API's **application (client) ID** in `aud`, not the App ID URI,
so the gateway accepts both.

## Limits

- Injection detection is best effort (see results). Authorization is the boundary.
- Demo topology: the agent and gateway run on a laptop. In production both sit inside the bank's network and reach Entra through an egress proxy.
- The approval store is in memory. Production needs a durable store and an approver screen that shows payment details from the gateway, not from the agent.
- No consent UI or dynamic client registration, so Claude Desktop and Claude Code can't connect through Entra directly; the demo uses its own client.
- Not production-hardened: no rate limiting, high availability or key rotation handling beyond JWKS refresh.

## Built with Claude Code

Designed by Nachiket Joshi: the scenario, the controls and their rule IDs, the threat model, the
decision to measure detection and harm separately, and the acceptance criteria.

Built with Claude Code using two separate roles. A **test agent** wrote the acceptance tests and
the attack corpus from [`docs/INTERFACE.md`](docs/INTERFACE.md) without reading the
implementation. A **build agent** wrote the gateway. Failures went back to the build agent; tests
were never weakened to pass. Git history shows the order: tests and corpus first (tag
`attacks-frozen`), then the gateway, then the baseline, then the fix.

## Related

- Landing zone repo: Claude on Amazon Bedrock in eu-west-2 over PrivateLink, with a plan validator and evidence pack.

MIT licence. Independent work, not affiliated with Anthropic or Microsoft.
