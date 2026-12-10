# CLAUDE.md: mcp-agent-authz-gateway

## Scenario
Northbridge Bank (fictional) is a UK bank with EU operations. It is deploying a Claude agent
for relationship managers. This repo is the MCP gateway that sits between the agent and the
bank's internal tools. On every tool call the agent acts as one specific user, with only that
user's rights. High-impact actions need a second person's approval, and every decision is
logged.

## Scope
In scope: Entra ID token validation; app roles mapped to tool scopes (YAML policy); the
On-Behalf-Of exchange to a downstream API (never token passthrough); four-eyes step-up for
payments over £10,000; redaction and injection flagging on tool output; JSONL audit;
MCP Streamable HTTP server; a mock mode that runs offline.
Out of scope: consent UI, dynamic client registration, high availability, production
hardening.

## Contract
`docs/INTERFACE.md` is the contract between the build and test roles. Change it only
deliberately, and say why in the commit message.

## Stack
Python 3.12+, uv, ruff, pytest, type hints everywhere. No new dependency without a reason.

## Accuracy rules
- No regulatory or vendor claim without a link in `docs/sources.md`.
- Say "relevant to", never "compliant with".
- No invented product features. If unsure, write "verify".

## Security rules
- No secrets in code. `.env` is git-ignored; `.env.example` holds placeholders only.
- Fictional data only. All card numbers and IBANs are published test values.
- Never log raw tokens or raw tool argument values. Log hashes.
- Never forward the user's token downstream.

## Definition of done
Each control has a negative test, `make check` is green, and the README section exists.
Never weaken or delete a test to make it pass; fix the code or raise the contract question.
