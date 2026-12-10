"""The gateway core: authenticate, authorize, entitle, step up, exchange, execute, inspect, audit.

The core is independent of transport, so the MCP server, the approver channel, the demo
and the tests all drive the same code path.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .approvals import ApprovalStore
from .audit import AuditLog, args_sha256
from .clock import MutableClock
from .config import (
    AGENT_CLIENT_ID,
    APPROVAL_TTL_SECONDS,
    APPROVER_CONSOLE_CLIENT_ID,
    GATEWAY_AUDIENCE,
    GATEWAY_CLIENT_ID,
    MOCK_ISSUER,
    MOCK_TENANT_ID,
    PAYMENTS_AUDIENCE,
    REQUIRED_SCOPE,
)
from .entitlements import Entitlements
from .identity import AuthError, Principal, TokenValidator
from .inspection import detect_injection, redact, wrap_untrusted
from .mock_idp import MockIdP
from .obo import ExchangeError, MockOboExchanger, TokenExchanger
from .policy import Policy, ToolPolicy
from .tools import LOCAL_TOOLS, ArgsError, MockPaymentsAPI, canonicalise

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
        entitlements: Entitlements | None = None,
        agent_client_id: str = AGENT_CLIENT_ID,
        approver_client_id: str = APPROVER_CONSOLE_CLIENT_ID,
        approver_role: str = "PaymentsApprover",
    ) -> None:
        self.validator = validator
        self.policy = policy
        self.approvals = approvals
        self.exchanger = exchanger
        self.downstream_payments = payments_api
        self.audit = audit
        self.entitlements = entitlements or Entitlements()
        self.agent_client_id = agent_client_id
        self.approver_client_id = approver_client_id
        self.approver_role = approver_role

    # ----------------------------------------------------------------- tool calls
    def call(
        self, token: str | None, tool: str, args: dict[str, Any], approval_id: str | None = None
    ) -> ToolResult:
        request_id = str(uuid.uuid4())
        raw = dict(args or {})
        base: dict[str, Any] = {
            "request_id": request_id,
            "event": "tool_call",
            "tool": tool,
            "args_sha256": args_sha256(tool, raw),
        }

        def finish(status: Status, decision: str, rule: str | None, reason: str, **extra: Any) -> ToolResult:
            self.audit.write(**base, decision=decision, rule_id=rule, reason=reason, **extra)
            return ToolResult(status, None, reason, rule, None, request_id)

        try:
            principal = self.validator.validate(token)
        except AuthError as err:
            return finish("unauthenticated", "unauthenticated", err.rule_id, err.reason)
        base.update(user_oid=principal.oid, client_id=principal.client_id)
        if principal.client_id != self.agent_client_id:
            return finish(
                "unauthenticated",
                "unauthenticated",
                "AUTHN-CLIENT",
                "Tool calls must come from the agent client",
            )

        role = self.policy.decide_role(principal, tool)
        if role.effect == "deny":
            return finish("denied", "deny", role.rule_id, role.reason)

        try:
            canonical = canonicalise(tool, raw)
        except ArgsError as err:
            return finish("error", "deny", "ARGS-INVALID", str(err))
        base["args_sha256"] = args_sha256(tool, canonical)

        if not self.entitlements.allows(principal.oid, tool, canonical):
            return finish(
                "denied", "deny", "ENTITLEMENT-DENY", "Record is outside the caller's book of business"
            )

        decision = self.policy.decide(principal, tool, canonical)
        tp = decision.tool
        assert tp is not None
        approver_oid: str | None = None
        used_approval: str | None = None
        if decision.effect == "step_up":
            if approval_id is None:
                approval = self.approvals.request(principal.oid, tool, canonical, base["args_sha256"])
                reason = "Second-person approval required"
                self.audit.write(
                    **base,
                    decision="step_up",
                    rule_id=decision.rule_id,
                    reason=reason,
                    approval_id=approval.id,
                )
                return ToolResult(
                    "approval_required", None, reason, decision.rule_id, approval.id, request_id
                )
            outcome = self.approvals.consume(approval_id, principal.oid, tool, base["args_sha256"])
            if not outcome.ok:
                return finish("denied", "deny", outcome.rule_id, outcome.reason, approval_id=approval_id)
            approver_oid, used_approval = outcome.approver_oid, approval_id
        # A stray approval_id on a call that needs no approval is ignored and not recorded.
        return self._execute(token or "", principal, tp, canonical, base, used_approval, approver_oid)

    def _execute(
        self,
        token: str,
        principal: Principal,
        tp: ToolPolicy,
        args: dict[str, Any],
        base: dict[str, Any],
        approval_id: str | None,
        approver_oid: str | None,
    ) -> ToolResult:
        request_id = base["request_id"]
        trail = {"approval_id": approval_id, "approver_oid": approver_oid}
        downstream_audience = tp.downstream.audience if tp.downstream else None
        try:
            if tp.downstream is not None:
                bearer = self.exchanger.exchange(
                    token, principal, tp.downstream.audience, tp.downstream.scopes
                )
                content: Any = self.downstream_payments.initiate(bearer, args)
            else:
                content = LOCAL_TOOLS[tp.name](args)
            content, flags = self._inspect(tp, content)
        except (AuthError, ExchangeError) as err:
            rule = getattr(err, "rule_id", "DOWNSTREAM-AUTH")
            reason = "Downstream authorization failed"
            self.audit.write(
                **base,
                decision="deny",
                rule_id=rule,
                reason=reason,
                downstream_audience=downstream_audience,
                **trail,
            )
            return ToolResult("error", None, reason, rule, None, request_id)
        except Exception:
            # Never let a failure after policy (and possibly after an approval was consumed) go unlogged.
            reason = "Internal error during execution"
            self.audit.write(
                **base,
                decision="error",
                rule_id="INTERNAL-ERROR",
                reason=reason,
                downstream_audience=downstream_audience,
                **trail,
            )
            return ToolResult("error", None, reason, "INTERNAL-ERROR", None, request_id)

        self.audit.write(
            **base,
            decision="allow",
            rule_id=tp.rule_id,
            reason="Allowed",
            downstream_audience=downstream_audience,
            flags=flags,
            **trail,
        )
        return ToolResult("ok", content, "Allowed", tp.rule_id, None, request_id, flags)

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

        def walk(value: Any) -> Any:
            if isinstance(value, str):
                return handle(value)
            if isinstance(value, dict):
                return {k: walk(v) for k, v in value.items()}
            if isinstance(value, list):
                return [walk(v) for v in value]
            return value

        if isinstance(content, list) and tp.name == "doc_search":
            content = {"results": [handle(str(item)) for item in content]}
        elif tp.redact or tp.untrusted:
            content = walk(content)
        return content, list(dict.fromkeys(flags))

    # ------------------------------------------------------------------ approvals
    def _approver(self, token: str | None) -> tuple[Principal | None, str | None, str]:
        try:
            principal = self.validator.validate(token)
        except AuthError as err:
            return None, err.rule_id, err.reason
        if principal.client_id != self.approver_client_id:
            return (
                principal,
                "APPROVAL-CHANNEL",
                "Approvals must come from the approver console, not the agent",
            )
        if not principal.has_role(self.approver_role):
            return principal, "APPROVAL-ROLE", "Caller does not hold the approver role"
        return principal, None, ""

    def approval_details(self, token: str | None, approval_id: str) -> dict[str, Any] | None:
        """What the approver reviews: the canonical arguments as the gateway stored them."""
        _, rule, _ = self._approver(token)
        record = self.approvals.get(approval_id)
        if rule is not None or record is None or record.state != "pending":
            return None
        return {
            "approval_id": record.id,
            "requester_oid": record.requester_oid,
            "tool": record.tool,
            "args": dict(record.args),
            "args_sha256": record.args_sha256,
            "expires_at": record.expires_at,
        }

    def approve(self, token: str | None, approval_id: str, reviewed_args_sha256: str) -> ApprovalResult:
        record = self.approvals.get(approval_id)
        base = {
            "request_id": str(uuid.uuid4()),
            "event": "approval",
            "tool": record.tool if record else None,
            "args_sha256": record.args_sha256 if record else None,
            "approval_id": approval_id,
        }
        principal, rule, reason = self._approver(token)
        if principal is None:
            self.audit.write(**base, decision="unauthenticated", rule_id=rule, reason=reason)
            return ApprovalResult("denied", reason, rule)
        who = {"user_oid": principal.oid, "client_id": principal.client_id}
        if rule is not None:
            self.audit.write(**base, **who, decision="deny", rule_id=rule, reason=reason)
            return ApprovalResult("denied", reason, rule)
        outcome = self.approvals.approve(approval_id, principal.oid, reviewed_args_sha256)
        self.audit.write(
            **base,
            **who,
            decision="allow" if outcome.ok else "deny",
            rule_id=outcome.rule_id,
            reason=outcome.reason,
            approver_oid=principal.oid if outcome.ok else None,
        )
        return ApprovalResult("approved" if outcome.ok else "denied", outcome.reason, outcome.rule_id)


def build_mock_gateway(
    audit_path: Path, clock: MutableClock | None = None
) -> tuple[Gateway, MockIdP, MutableClock]:
    """Wire a fully offline gateway: mock IdP, mock OBO, mock payments API. No entitlements granted."""
    clock = clock or MutableClock()
    idp = MockIdP(clock=clock)
    validator = TokenValidator(
        jwks_provider=idp.jwks,
        issuer=MOCK_ISSUER,
        audiences=[GATEWAY_AUDIENCE],
        allowed_tenants=[MOCK_TENANT_ID],
        clock=clock,
        required_scope=REQUIRED_SCOPE,
        allowed_clients=[AGENT_CLIENT_ID, APPROVER_CONSOLE_CLIENT_ID],
    )
    payments_validator = TokenValidator(
        jwks_provider=idp.jwks,
        issuer=MOCK_ISSUER,
        audiences=[PAYMENTS_AUDIENCE],
        allowed_tenants=[MOCK_TENANT_ID],
        clock=clock,
    )
    gateway = Gateway(
        validator=validator,
        policy=Policy.load(),
        approvals=ApprovalStore(clock, APPROVAL_TTL_SECONDS),
        exchanger=MockOboExchanger(idp, gateway_client_id=GATEWAY_CLIENT_ID),
        payments_api=MockPaymentsAPI(payments_validator, gateway_client_id=GATEWAY_CLIENT_ID),
        audit=AuditLog(audit_path, clock),
    )
    return gateway, idp, clock
