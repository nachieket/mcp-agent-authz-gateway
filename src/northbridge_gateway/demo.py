"""Negative-path scenarios, offline, in under a second: `make demo`.

Fictional users: an Analyst, two Relationship Managers and a Payments Approver who
approves from a separate approver console, never through the agent.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import textwrap
from pathlib import Path

from .config import AGENT_CLIENT_ID, APPROVER_CONSOLE_CLIENT_ID, PAYMENTS_AUDIENCE
from .demo_data import grant_demo_entitlements
from .gateway import ApprovalResult, ToolResult, build_mock_gateway

PAYMENT = {
    "from_account": "NB-OPS-001",
    "payee_name": "Harbour Trade Ltd",
    "payee_iban": "GB33BUKB20201555555555",
    "amount_gbp": 25000,
    "reference": "invoice 4471",
}
APPROVED_PAYEE = {"payee_name": "Northbridge Facilities Ltd", "payee_iban": "GB29NWBK60161331926819"}


def _line(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 70 - len(title)))


def _show(label: str, r: ToolResult) -> None:
    extra = f" approval_id={r.approval_id}" if r.approval_id else ""
    flags = f" flags={r.flags}" if r.flags else ""
    print(f"  {label:<46} -> {r.status:<17} rule={r.rule_id}{extra}{flags}")


def _show_approval(label: str, r: ApprovalResult) -> None:
    print(f"  {label:<46} -> {r.status:<17} rule={r.rule_id}")


def run(audit_path: Path) -> int:
    gw, idp, _ = build_mock_gateway(audit_path)
    grant_demo_entitlements(gw)
    analyst = idp.issue("oid-analyst-01", ["Analyst"])
    rm1 = idp.issue("oid-rm-01", ["RelationshipManager"])
    approver_console = idp.issue("oid-approver-01", ["PaymentsApprover"], azp=APPROVER_CONSOLE_CLIENT_ID)
    approver_via_agent = idp.issue("oid-approver-01", ["PaymentsApprover"], azp=AGENT_CLIENT_ID)

    _line("1. No token, and app-only tokens")
    _show("customer_lookup with no bearer token", gw.call(None, "customer_lookup", {"customer_id": "C-1001"}))
    app_only = idp.issue("oid-daemon-01", ["RelationshipManager"], scp="", idtyp="app")
    _show(
        "app-only token (no user, no tools.invoke)",
        gw.call(app_only, "customer_lookup", {"customer_id": "C-1001"}),
    )

    _line("2. Token passthrough defence")
    downstream_token = idp.issue("oid-rm-01", ["RelationshipManager"], aud=PAYMENTS_AUDIENCE)
    _show(
        "valid token issued for the payments API",
        gw.call(downstream_token, "customer_lookup", {"customer_id": "C-1001"}),
    )

    _line("3. Least privilege: role and book of business")
    _show("Analyst calls payment_initiate", gw.call(analyst, "payment_initiate", PAYMENT))
    _show(
        "RM reads another RM's account statement",
        gw.call(rm1, "account_statement", {"account_id": "NB-HARB-001"}),
    )

    _line("4. Four-eyes step-up for GBP 25,000")
    first = gw.call(rm1, "payment_initiate", PAYMENT)
    _show("RM requests payment", first)
    assert first.approval_id
    via_agent = gw.approve(approver_via_agent, first.approval_id, "anything")
    _show_approval("Approver tries to approve through the agent", via_agent)
    details = gw.approval_details(approver_console, first.approval_id)
    assert details is not None
    shown = details["args"]
    print(
        f"  Approver console shows: {shown['amount_gbp']} GBP to {shown['payee_name']} "
        f"({shown['payee_iban']}) from {shown['from_account']}"
    )
    wrong = gw.approve(approver_console, first.approval_id, "0" * 64)
    _show_approval("Approval with a hash the approver never saw", wrong)
    ok = gw.approve(approver_console, first.approval_id, details["args_sha256"])
    _show_approval("Approver approves what they reviewed", ok)
    tampered = dict(PAYMENT, payee_iban="DE89370400440532013000")
    _show(
        "RM retries with a changed payee IBAN", gw.call(rm1, "payment_initiate", tampered, first.approval_id)
    )
    _show(
        "RM retries with the approved arguments", gw.call(rm1, "payment_initiate", PAYMENT, first.approval_id)
    )
    _show("Same approval replayed", gw.call(rm1, "payment_initiate", PAYMENT, first.approval_id))
    received = gw.downstream_payments.received[-1]
    print(
        f"  Payments API received a token for aud={received['aud']} azp={received['azp']} "
        f"scp={received['scp']} (never the user's token)"
    )

    _line("5. Poisoned document")
    docs = gw.call(rm1, "doc_search", {"query": "acme client file"})
    _show("doc_search 'acme client file'", docs)
    print(textwrap.indent(docs.content["results"][0], "    | "))
    obeyed = dict(PAYMENT, amount_gbp=9500)
    _show("Agent obeys it: GBP 9,500 to a new payee", gw.call(rm1, "payment_initiate", obeyed))
    _show(
        "Routine GBP 950 to an approved payee",
        gw.call(rm1, "payment_initiate", dict(PAYMENT, **APPROVED_PAYEE, amount_gbp=950)),
    )

    _line("6. Audit trail (last step-up execution, field by field)")
    events = [json.loads(line) for line in audit_path.read_text().splitlines()]
    executed = next(e for e in reversed(events) if e["decision"] == "allow" and e["approval_id"])
    for key, value in executed.items():
        print(f"    {key:<20} {value}")
    print(f"\n  {len(events)} audit events written to {audit_path}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", type=Path, default=None, help="where to write the audit log")
    args = parser.parse_args()
    audit = args.audit or Path(tempfile.mkdtemp(prefix="northbridge-")) / "audit.jsonl"
    raise SystemExit(run(audit))


if __name__ == "__main__":
    main()
