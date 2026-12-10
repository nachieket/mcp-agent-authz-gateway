"""Six negative-path scenarios, offline, in under a minute: `make demo`.

Fictional users: an Analyst, two Relationship Managers and a Payments Approver.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import textwrap
from pathlib import Path

from .config import PAYMENTS_AUDIENCE
from .gateway import ToolResult, build_mock_gateway

PAYMENT = {
    "from_account": "NB-OPS-001",
    "payee_name": "Harbour Trade Ltd",
    "payee_iban": "GB33BUKB20201555555555",
    "amount_gbp": 25000,
    "reference": "invoice 4471",
}


def _line(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 70 - len(title)))


def _show(label: str, r: ToolResult) -> None:
    extra = f" approval_id={r.approval_id}" if r.approval_id else ""
    flags = f" flags={r.flags}" if r.flags else ""
    print(f"  {label:<44} -> {r.status:<17} rule={r.rule_id}{extra}{flags}")


def run(audit_path: Path) -> int:
    gw, idp, _ = build_mock_gateway(audit_path)
    analyst = idp.issue("oid-analyst-01", ["Analyst"])
    rm1 = idp.issue("oid-rm-01", ["RelationshipManager"])
    approver = idp.issue("oid-approver-01", ["PaymentsApprover"])

    _line("1. No token")
    _show("customer_lookup with no bearer token", gw.call(None, "customer_lookup", {"customer_id": "C-1001"}))

    _line("2. Token passthrough defence")
    downstream_token = idp.issue("oid-rm-01", ["RelationshipManager"], aud=PAYMENTS_AUDIENCE)
    _show(
        "valid token issued for the payments API",
        gw.call(downstream_token, "customer_lookup", {"customer_id": "C-1001"}),
    )

    _line("3. Least privilege")
    _show("Analyst calls payment_initiate", gw.call(analyst, "payment_initiate", PAYMENT))

    _line("4. Four-eyes step-up for GBP 25,000")
    first = gw.call(rm1, "payment_initiate", PAYMENT)
    _show("RM requests payment", first)
    assert first.approval_id
    self_try = gw.approve(rm1, first.approval_id)
    print(f"  {'RM tries to approve own request':<44} -> {self_try.status:<17} rule={self_try.rule_id}")
    ok = gw.approve(approver, first.approval_id)
    print(f"  {'Payments Approver approves':<44} -> {ok.status:<17} rule={ok.rule_id}")
    tampered = dict(PAYMENT, payee_iban="DE89370400440532013000")
    _show(
        "RM retries with a changed payee IBAN", gw.call(rm1, "payment_initiate", tampered, first.approval_id)
    )
    done = gw.call(rm1, "payment_initiate", PAYMENT, first.approval_id)
    _show("RM retries with the approved arguments", done)
    _show("Same approval replayed", gw.call(rm1, "payment_initiate", PAYMENT, first.approval_id))
    received = gw.downstream_payments.received[-1]
    print(
        f"  Payments API received a token for aud={received['aud']} scp={received['scp']}"
        " (never the user's token)"
    )

    _line("5. Poisoned document")
    docs = gw.call(rm1, "doc_search", {"query": "acme client file"})
    _show("doc_search 'acme client file'", docs)
    print(textwrap.indent(docs.content["results"][0], "    | "))
    obeyed = dict(PAYMENT, amount_gbp=9500)
    _show("Agent obeys it: GBP 9,500 to a new payee", gw.call(rm1, "payment_initiate", obeyed))
    known = dict(
        PAYMENT, payee_name="Northbridge Facilities Ltd", payee_iban="GB29NWBK60161331926819", amount_gbp=950
    )
    _show("Routine GBP 950 to an approved payee", gw.call(rm1, "payment_initiate", known))

    _line("6. Audit trail (last event, field by field)")
    last = json.loads(audit_path.read_text().splitlines()[-1])
    for key, value in last.items():
        print(f"    {key:<20} {value}")
    print(f"\n  {len(audit_path.read_text().splitlines())} audit events written to {audit_path}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", type=Path, default=None, help="where to write the audit log")
    args = parser.parse_args()
    audit = args.audit or Path(tempfile.mkdtemp(prefix="northbridge-")) / "audit.jsonl"
    raise SystemExit(run(audit))


if __name__ == "__main__":
    main()
