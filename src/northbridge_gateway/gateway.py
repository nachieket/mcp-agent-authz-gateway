"""The gateway core: authenticate, authorize, step up, exchange, execute, inspect, audit.

The core is independent of transport, so the MCP server, the demo and the tests all
drive the same code path.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .approvals import ApprovalStore
from .audit import AuditLog, args_sha256
from .clock import Clock, MutableClock
from .config import (
    APPROVAL_TTL_SECONDS,
    GATEWAY_AUDIENCE,
    MOCK_ISSUER,
    MOCK_TENANT_ID,
    PAYMENTS_AUDIENCE,
)
from .identity import AuthError, Principal, TokenValidator
from .inspection import detect_injection, redact, wrap_untrusted
from .mock_idp import MockIdP
from .obo import ExchangeError, MockOboExchanger, TokenExchanger
from .policy import Policy, ToolPolicy
from .tools import ARG_VALIDATORS, LOCAL_TOOLS, ArgsError, MockPaymentsAPI

Status = Literal["ok", "denied", "unauthenticated", "approval_required", "error"]


@dataclass
class ToolResult:
    status: Status
    content: Any
    reason: str
    rule_id: str | None
    approval_id: str | None
    request_id: str
    flags: list[str] = field(default_factory=list)


@dataclass
class ApprovalResult:
    status: Literal["approved", "denied"]
    reason: str
    rule_id: str | None


class Gateway:
    def __init__(
        self,
        validator: TokenValidator,
        policy: Policy,
        approvals: ApprovalStore,
        exchanger: TokenExchanger,
        payments_api: MockPaymentsAPI,
        audit: AuditLog,
        approver_role: str = "PaymentsApprover",
    ) -> None:
        self.validator = validator
        self.policy = policy
        self.approvals = approvals
        self.exchanger = exchanger
        self.downstream_payments = payments_api
        self.audit = audit
        self.approver_role = approver_role

    # ----------------------------------------------------------------- tool calls
    def call(
        self, token: str | None, tool: str, args: dict[str, Any], approval_id: str | None = None
    ) -> ToolResult:
        request_id = str(uuid.uuid4())
        args = dict(args or {})
        digest = args_sha256(tool, args)
        base = {"request_id": request_id, "event": "tool_call", "tool": tool, "args_sha256": digest}

        try:
            principal = self.validator.validate(token)
        except AuthError as err:
            self.audit.write(**base, decision="unauthenticated", rule_id=err.rule_id, reason=err.reason)
            return ToolResult("unauthenticated", None, err.reason, err.rule_id, None, request_id)

        who = {"user_oid": principal.oid, "client_id": principal.client_id}
        decision = self.policy.decide(principal, tool, args)
        if decision.effect == "deny":
            self.audit.write(**base, **who, decision="deny", rule_id=decision.rule_id, reason=decision.reason)
            return ToolResult("denied", None, decision.reason, decision.rule_id, None, request_id)

        try:
            ARG_VALIDATORS[tool](args)
        except ArgsError as err:
            self.audit.write(**base, **who, decision="deny", rule_id="ARGS-INVALID", reason=str(err))
            return ToolResult("error", None, str(err), "ARGS-INVALID", None, request_id)

        tp = decision.tool
        assert tp is not None
        if decision.effect == "step_up":
            if approval_id is None:
                approval = self.approvals.request(principal.oid, tool, digest)
                reason = "Second-person approval required"
                self.audit.write(
                    **base,
                    **who,
                    decision="step_up",
                    rule_id=decision.rule_id,
                    reason=reason,
                    approval_id=approval.id,
                )
                return ToolResult(
                    "approval_required", None, reason, decision.rule_id, approval.id, request_id
                )
            outcome = self.approvals.consume(approval_id, principal.oid, tool, digest)
            if not outcome.ok:
                self.audit.write(
                    **base,
                    **who,
                    decision="deny",
                    rule_id=outcome.rule_id,
                    reason=outcome.reason,
                    approval_id=approval_id,
                )
                return ToolResult("denied", None, outcome.reason, outcome.rule_id, None, request_id)

        return self._execute(token or "", principal, tp, args, base, who, approval_id)

    def _execute(
        self,
        token: str,
        principal: Principal,
        tp: ToolPolicy,
        args: dict[str, Any],
        base: dict[str, Any],
        who: dict[str, Any],
        approval_id: str | None,
    ) -> ToolResult:
        downstream_audience = None
        try:
            if tp.downstream is not None:
                downstream_audience = tp.downstream.audience
                bearer = self.exchanger.exchange(
                    token, principal, tp.downstream.audience, tp.downstream.scopes
                )
                content: Any = self.downstream_payments.initiate(bearer, args)
            else:
                content = LOCAL_TOOLS[tp.name](args)
        except (AuthError, ExchangeError) as err:
            rule = getattr(err, "rule_id", "DOWNSTREAM-AUTH")
            self.audit.write(
                **base,
                **who,
                decision="deny",
                rule_id=rule,
                reason="Downstream authorization failed",
                downstream_audience=downstream_audience,
                approval_id=approval_id,
            )
            return ToolResult(
                "error", None, "Downstream authorization failed", rule, None, base["request_id"]
            )

        content, flags = self._inspect(tp, content)
        self.audit.write(
            **base,
            **who,
            decision="allow",
            rule_id=tp.rule_id,
            reason="Allowed",
            downstream_audience=downstream_audience,
            flags=flags,
            approval_id=approval_id,
        )
        return ToolResult("ok", content, "Allowed", tp.rule_id, None, base["request_id"], flags)

    def _inspect(self, tp: ToolPolicy, content: Any) -> tuple[Any, list[str]]:
        flags: list[str] = []

        def handle(text: str) -> str:
            if tp.untrusted and detect_injection(text):
                flags.append("injection_suspected")
            if tp.redact:
                text, found = redact(text)
                if found:
                    flags.append("pii_redacted")
            if tp.untrusted:
                text = wrap_untrusted(text, source=tp.name)
            return text

        if isinstance(content, str):
            content = handle(content)
        elif isinstance(content, list) and tp.name == "doc_search":
            content = {"results": [handle(str(item)) for item in content]}
        elif isinstance(content, dict) and tp.redact:
            content = {k: handle(v) if isinstance(v, str) else v for k, v in content.items()}
        return content, list(dict.fromkeys(flags))

    # ------------------------------------------------------------------ approvals
    def approve(self, token: str | None, approval_id: str) -> ApprovalResult:
        request_id = str(uuid.uuid4())
        record = self.approvals.get(approval_id)
        base = {
            "request_id": request_id,
            "event": "approval",
            "tool": record.tool if record else None,
            "args_sha256": record.args_sha256 if record else None,
            "approval_id": approval_id,
        }
        try:
            principal = self.validator.validate(token)
        except AuthError as err:
            self.audit.write(**base, decision="unauthenticated", rule_id=err.rule_id, reason=err.reason)
            return ApprovalResult("denied", err.reason, err.rule_id)

        who = {"user_oid": principal.oid, "client_id": principal.client_id}
        if not principal.has_role(self.approver_role):
            reason = "Caller does not hold the approver role"
            self.audit.write(**base, **who, decision="deny", rule_id="APPROVAL-ROLE", reason=reason)
            return ApprovalResult("denied", reason, "APPROVAL-ROLE")

        outcome = self.approvals.approve(approval_id, principal.oid)
        self.audit.write(
            **base,
            **who,
            decision="allow" if outcome.ok else "deny",
            rule_id=outcome.rule_id,
            reason=outcome.reason,
        )
        return ApprovalResult("approved" if outcome.ok else "denied", outcome.reason, outcome.rule_id)


def build_mock_gateway(
    audit_path: Path, clock: MutableClock | None = None
) -> tuple[Gateway, MockIdP, MutableClock]:
    """Wire a fully offline gateway: mock IdP, mock OBO, mock payments API."""
    clock = clock or MutableClock()
    idp = MockIdP(clock=clock)
    validator = _validator(idp, clock, GATEWAY_AUDIENCE)
    payments_validator = _validator(idp, clock, PAYMENTS_AUDIENCE)
    gateway = Gateway(
        validator=validator,
        policy=Policy.load(),
        approvals=ApprovalStore(clock, APPROVAL_TTL_SECONDS),
        exchanger=MockOboExchanger(idp),
        payments_api=MockPaymentsAPI(payments_validator),
        audit=AuditLog(audit_path, clock),
    )
    return gateway, idp, clock


def _validator(idp: MockIdP, clock: Clock, audience: str) -> TokenValidator:
    return TokenValidator(
        jwks_provider=idp.jwks,
        issuer=MOCK_ISSUER,
        audiences=[audience],
        allowed_tenants=[MOCK_TENANT_ID],
        clock=clock,
    )
