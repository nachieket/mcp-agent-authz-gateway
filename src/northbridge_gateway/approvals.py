"""Four-eyes step-up approvals.

An approval is bound to the requester, the tool and a hash of the exact canonical
arguments. The approver sees those arguments (from the gateway, never from the agent)
and must send back the hash they reviewed. Approval must come from a different person
holding the approver role; it expires; and it can be used exactly once, atomically.
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass
from typing import Any, Literal

from .clock import Clock

State = Literal["pending", "approved", "used"]


@dataclass
class Approval:
    id: str
    requester_oid: str
    tool: str
    args: dict[str, Any]
    args_sha256: str
    created_at: float
    expires_at: float
    state: State = "pending"
    approver_oid: str | None = None


@dataclass(frozen=True)
class Outcome:
    ok: bool
    rule_id: str
    reason: str
    approver_oid: str | None = None


class ApprovalStore:
    """In memory for the demo. Production: a durable store with conditional updates."""

    def __init__(self, clock: Clock, ttl_seconds: int) -> None:
        self._clock = clock
        self._ttl = ttl_seconds
        self._items: dict[str, Approval] = {}
        self._lock = threading.Lock()

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            return self._items.get(approval_id)

    def request(self, requester_oid: str, tool: str, args: dict[str, Any], args_sha256: str) -> Approval:
        now = self._clock.now()
        approval = Approval(
            id=secrets.token_urlsafe(16),
            requester_oid=requester_oid,
            tool=tool,
            args=dict(args),
            args_sha256=args_sha256,
            created_at=now,
            expires_at=now + self._ttl,
        )
        with self._lock:
            self._items[approval.id] = approval
        return approval

    def _expired(self, approval: Approval) -> bool:
        return self._clock.now() > approval.expires_at

    def approve(self, approval_id: str, approver_oid: str, reviewed_args_sha256: str) -> Outcome:
        with self._lock:
            approval = self._items.get(approval_id)
            if approval is None:
                return Outcome(False, "APPROVAL-UNKNOWN", "Unknown approval id")
            if self._expired(approval):
                return Outcome(False, "APPROVAL-EXPIRED", "Approval request has expired")
            if approval.state != "pending":
                return Outcome(False, "APPROVAL-STATE", "Approval is no longer pending")
            if approver_oid == approval.requester_oid:
                return Outcome(False, "APPROVAL-SELF", "Requesters cannot approve their own requests")
            if not secrets.compare_digest(str(reviewed_args_sha256), approval.args_sha256):
                return Outcome(False, "APPROVAL-REVIEW-MISMATCH", "Reviewed details differ from the request")
            approval.state = "approved"
            approval.approver_oid = approver_oid
            return Outcome(True, "APPROVAL-GRANTED", "Approved by a second person", approver_oid)

    def consume(self, approval_id: str, requester_oid: str, tool: str, args_sha256: str) -> Outcome:
        # Check-and-set under one lock, so two concurrent retries cannot both succeed.
        with self._lock:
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
            return Outcome(True, "APPROVAL-USED", "Approval consumed", approval.approver_oid)
