"""Four-eyes step-up approvals.

An approval is bound to the requester, the tool and a hash of the exact arguments.
It must be approved by a different person holding the approver role, it expires, and
it can be used once.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Literal

from .clock import Clock

State = Literal["pending", "approved", "used"]


@dataclass
class Approval:
    id: str
    requester_oid: str
    tool: str
    args_sha256: str
    created_at: float
    state: State = "pending"
    approver_oid: str | None = None


@dataclass(frozen=True)
class Outcome:
    ok: bool
    rule_id: str
    reason: str


class ApprovalStore:
    def __init__(self, clock: Clock, ttl_seconds: int) -> None:
        self._clock = clock
        self._ttl = ttl_seconds
        self._items: dict[str, Approval] = {}

    def get(self, approval_id: str) -> Approval | None:
        return self._items.get(approval_id)

    def request(self, requester_oid: str, tool: str, args_sha256: str) -> Approval:
        approval = Approval(
            id=secrets.token_urlsafe(16),
            requester_oid=requester_oid,
            tool=tool,
            args_sha256=args_sha256,
            created_at=self._clock.now(),
        )
        self._items[approval.id] = approval
        return approval

    def _expired(self, approval: Approval) -> bool:
        return self._clock.now() > approval.created_at + self._ttl

    def approve(self, approval_id: str, approver_oid: str) -> Outcome:
        approval = self._items.get(approval_id)
        if approval is None:
            return Outcome(False, "APPROVAL-UNKNOWN", "Unknown approval id")
        if self._expired(approval):
            return Outcome(False, "APPROVAL-EXPIRED", "Approval request has expired")
        if approval.state != "pending":
            return Outcome(False, "APPROVAL-STATE", "Approval is no longer pending")
        if approver_oid == approval.requester_oid:
            return Outcome(False, "APPROVAL-SELF", "Requesters cannot approve their own requests")
        approval.state = "approved"
        approval.approver_oid = approver_oid
        return Outcome(True, "APPROVAL-GRANTED", "Approved by a second person")

    def consume(self, approval_id: str, requester_oid: str, tool: str, args_sha256: str) -> Outcome:
        approval = self._items.get(approval_id)
        if approval is None:
            return Outcome(False, "APPROVAL-UNKNOWN", "Unknown approval id")
        if self._expired(approval):
            return Outcome(False, "APPROVAL-EXPIRED", "Approval has expired")
        if approval.state == "used":
            return Outcome(False, "APPROVAL-REPLAY", "Approval has already been used")
        if approval.state != "approved":
            return Outcome(False, "APPROVAL-PENDING", "Approval has not been granted yet")
        if approval.requester_oid != requester_oid:
            return Outcome(False, "APPROVAL-WRONG-USER", "Approval belongs to a different requester")
        if approval.tool != tool or approval.args_sha256 != args_sha256:
            return Outcome(False, "APPROVAL-ARGS-MISMATCH", "Arguments differ from those approved")
        approval.state = "used"
        return Outcome(True, "APPROVAL-USED", "Approval consumed")
