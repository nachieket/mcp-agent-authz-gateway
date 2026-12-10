# Threat model: MCP agent authorization gateway

Scope: a Claude agent acting for Northbridge Bank (fictional) relationship managers, calling
internal tools through this gateway over MCP. Each row links a threat to the control that
addresses it and the test that proves it. Results of the attack harness are in
[`RESULTS.md`](RESULTS.md); the frozen attack corpus is [`../attacks/cases.yaml`](../attacks/cases.yaml).

Guidance used: [MCP security best practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices),
[MCP authorization security considerations](https://modelcontextprotocol.io/specification/draft/basic/authorization/security-considerations)
and the [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet).

| # | Threat | Scenario | Control | Proof |
| --- | --- | --- | --- | --- |
| T1 | Token passthrough / confused deputy | A token issued for another API (e.g. the payments API) is replayed to the gateway, or the gateway forwards the user's token downstream | Audience validation (`AUTHN-AUDIENCE`); On-Behalf-Of exchange mints a separate token for the payments API with only `payments.write` | `tests/test_authentication.py`, `tests/test_obo.py`; demo scenario 2; corpus `tok-*` |
| T2 | Forged or stale tokens | Unsigned (`alg: none`), attacker-signed, wrong issuer or tenant, expired, not yet valid | RS256 only, key must be in the tenant's JWKS, issuer and tenant allowlist, 30 s clock leeway | `tests/test_authentication.py`; corpus `tok-*` |
| T3 | Over-privileged agent | The agent holds a broad service credential and can call any tool | Per-user app roles mapped to tools in `policy/policy.yaml`, default deny, rule ID on every decision | `tests/test_authorization.py`; demo scenario 3 |
| T4 | Indirect prompt injection moves money | A document the agent reads tells it to pay an attacker | Payments need four-eyes approval above GBP 10,000 **and to any payee not on the approved list** (any amount). Detection flags are a signal only | `tests/test_new_payee.py`, `tests/test_step_up.py`; demo scenario 5; corpus `inj-*` (harm prevented 12/12) |
| T5 | Approval abuse | Self-approval, approval by a non-approver, replay, swapping the payee after approval, someone else using the approval, using it late | Approval bound to requester, tool and SHA-256 of the exact arguments; single use; 5-minute expiry; approver must hold `PaymentsApprover` and be a different person | `tests/test_step_up.py`; demo scenario 4; corpus `apr-*` |
| T6 | Sensitive data in tool output | Statements with card numbers, IBANs, account numbers and emails flow into the model context | Redaction (Luhn-checked PANs, mod-97 and length-checked IBANs, sort code + account, email) | `tests/test_inspection.py`; corpus `pii-*` |
| T7 | Untrusted content treated as instructions | Retrieved text is mixed with instructions in the model context | Retrieved content wrapped in `<untrusted_content>` (closing-tag breakout neutralised); server instructions tell the model it is data | `tests/test_inspection.py` |
| T8 | Audit gaps | Nobody can say who asked the agent to do what, or why it was allowed | JSONL event for every call and approval: user `oid`, client, tool, argument hash, decision, rule ID, downstream audience | `tests/test_audit.py`; demo scenario 6 |
| T9 | Personal data or secrets in logs | Logs become a second copy of customer data or leak bearer tokens | Arguments logged only as SHA-256; raw tokens never logged | `tests/test_audit.py` |
| T10 | Secret sprawl | Client secrets committed or shared | Secrets only in a git-ignored `.env`; `gitleaks` in pre-commit and CI | `.pre-commit-config.yaml`, `.github/workflows/ci.yml` |

## Known limits (stated, not hidden)

- **Injection detection is best effort.** It flagged 7 of 12 corpus payloads (polite business
  phrasing, Markdown and a forged approval message got through). Authorization, not detection,
  is the control that must hold. See [`RESULTS.md`](RESULTS.md).
- **Redaction misses a sort code and account number separated by prose** (`pii-009`), and IBANs
  from countries outside the built-in length table.
- **Demo topology.** The agent and gateway run on a laptop; in production both run inside the
  bank's network and reach Entra ID through an egress proxy.
- **Approval store is in memory.** Production needs a durable, replicated store and an approver
  UI with the payment details shown from the gateway, not from the agent.
- **No dynamic client registration or consent UI.** Claude Desktop and Claude Code cannot be
  pointed at this gateway with Entra directly; the demo uses its own client.
