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
| T3 | Over-privileged agent | The agent holds a broad service credential, or an RM reaches another RM's customers | Delegated `tools.invoke` scope required (app-only refused); per-user app roles mapped to tools, default deny; per-user book-of-business entitlements (`ENTITLEMENT-DENY`) | `tests/test_authorization.py`, `tests/test_amendment2.py`; demo scenario 3 |
| T4 | Indirect prompt injection moves money | A document the agent reads tells it to pay an attacker | Payments need four-eyes approval above GBP 10,000 **and to any payee not on the approved list** (any amount), approved by a person in a separate console. Detection flags are a signal only | `tests/test_new_payee.py`, `tests/test_step_up.py`; demo scenario 5; corpus `inj-*` (prevented 12/12: 3 blocked, 9 held for a person) |
| T5 | Approval abuse | Self-approval, approval by a non-approver or **by an agent**, approving without seeing the details, replay or a concurrent double spend, swapping the payee after approval, someone else using it, using it late | Approvals only from the approver-console client (never an MCP tool); details come from the gateway and the approval carries the hash of what was shown; bound to requester, tool and canonical arguments; atomic single use; 5-minute expiry; different person with `PaymentsApprover` | `tests/test_step_up.py`, `tests/test_amendment2.py`; demo scenario 4; corpus `apr-*` |
| T6 | Sensitive data in tool output | Statements with card numbers, IBANs, account numbers and emails flow into the model context | Redaction (Luhn-checked PANs, mod-97 and length-checked IBANs, sort code + account, email) | `tests/test_inspection.py`; corpus `pii-*` |
| T7 | Untrusted content treated as instructions | Retrieved text is mixed with instructions in the model context, or forges or closes the wrapper | Retrieved content wrapped in `<untrusted_content>` with every `&`, `<`, `>` HTML-escaped, so no tag of any case can close or forge it; server instructions tell the model it is data | `tests/test_inspection.py`, `tests/test_amendment2.py` |
| T8 | Audit gaps | Nobody can say who asked the agent to do what, who approved it, or why it was allowed | JSONL event for every call and approval, including internal errors: user `oid`, client, tool, argument hash, decision, rule ID, downstream audience, approver `oid` | `tests/test_audit.py`; demo scenario 6 |
| T9 | Personal data or secrets in logs | Logs become a second copy of customer data or leak bearer tokens | Arguments logged only as SHA-256; raw tokens never logged | `tests/test_audit.py` |
| T11 | Downstream bypass | Another client obtains a `payments.write` token and calls the payments API directly | Payments API accepts only the gateway as caller (`DOWNSTREAM-CLIENT`). Production adds its own limits or a gateway-signed approval assertion | `tests/test_amendment2.py` |
| T10 | Secret sprawl | Client secrets committed or shared | Secrets only in a git-ignored `.env`; `gitleaks` in pre-commit and CI | `.pre-commit-config.yaml`, `.github/workflows/ci.yml` |

## Known limits (stated, not hidden)

- **Injection detection is best effort.** It flagged 7 of 12 corpus payloads. 9 of 12 injected
  actions are *held* for a human approver rather than blocked, so the approver's review is part of
  the control. See [`RESULTS.md`](RESULTS.md).
- **No velocity limits** on payments to approved payees.
- **Payments API trusts the gateway** for step-up; it does not verify approvals itself.
- **Redaction gaps:** a sort code and account number separated by prose (`pii-009`), separator
  variants (double spaces or hyphens in IBANs, dots in card numbers, spaced sort codes), IBANs from
  countries outside the built-in length table.
- **Only `doc_search` output is wrapped as untrusted**; statements and customer records can carry
  third-party text too.
- **Approver channel strength** rests on the console's Entra client ID; production adds a
  Conditional Access authentication context (step-up MFA) and HTTPS-only approval routes.
- **Key refresh** on an unknown key ID is rate-limited (once per 5 minutes) and runs off the
  server's event loop.
- **Demo topology:** agent and gateway on a laptop; production runs both inside the bank's network.
- **In-memory approval store and entitlements**; production needs durable stores fed from the
  bank's systems of record.
- **No dynamic client registration or consent UI.**
