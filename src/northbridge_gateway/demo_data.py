"""Fictional book of business for the demo users."""

from __future__ import annotations

from .gateway import Gateway

DEMO_USERS = {
    "analyst": ("oid-analyst-01", ["Analyst"]),
    "rm1": ("oid-rm-01", ["RelationshipManager"]),
    "rm2": ("oid-rm-02", ["RelationshipManager"]),
    "approver": ("oid-approver-01", ["PaymentsApprover"]),
}


def grant_demo_entitlements(gateway: Gateway) -> None:
    gateway.entitlements.grant("oid-analyst-01", customers=["C-1001", "C-1002"])
    gateway.entitlements.grant("oid-rm-01", customers=["C-1001"], accounts=["NB-OPS-001", "NB-ACME-001"])
    gateway.entitlements.grant("oid-rm-02", customers=["C-1002"], accounts=["NB-HARB-001"])
