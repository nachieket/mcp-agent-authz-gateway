"""Role-based tool policy, loaded from YAML. Default deny."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

import yaml

from .config import APPROVED_PAYEE_IBANS
from .identity import Principal

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "policy" / "policy.yaml"

Effect = Literal["allow", "deny", "step_up"]


@dataclass(frozen=True)
class StepUp:
    rule_id: str
    threshold_gbp: float
    approver_role: str
    new_payee_rule_id: str | None = None


@dataclass(frozen=True)
class Downstream:
    audience: str
    scopes: tuple[str, ...]


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    rule_id: str
    roles: frozenset[str]
    redact: bool = True
    untrusted: bool = False
    step_up: StepUp | None = None
    downstream: Downstream | None = None


@dataclass(frozen=True)
class Decision:
    effect: Effect
    rule_id: str
    reason: str
    tool: ToolPolicy | None = None


def normalise_iban(value: object) -> str:
    return "".join(str(value).split()).upper()


@dataclass
class Policy:
    tools: dict[str, ToolPolicy]
    default_rule_id: str = "DEFAULT-DENY"
    default_reason: str = "Tool is not on the allowlist"
    approved_payees: frozenset[str] = field(default_factory=lambda: APPROVED_PAYEE_IBANS)

    @classmethod
    def load(cls, path: Path = DEFAULT_POLICY_PATH) -> Policy:
        raw: dict[str, Any] = yaml.safe_load(path.read_text())
        tools: dict[str, ToolPolicy] = {}
        for name, spec in raw.get("tools", {}).items():
            out = spec.get("output", {})
            su = spec.get("step_up")
            ds = spec.get("downstream")
            tools[name] = ToolPolicy(
                name=name,
                rule_id=spec["rule_id"],
                roles=frozenset(spec.get("roles", [])),
                redact=bool(out.get("redact", True)),
                untrusted=bool(out.get("untrusted", False)),
                step_up=StepUp(
                    su["rule_id"],
                    float(su["when_amount_gbp_over"]),
                    su["approver_role"],
                    su.get("new_payee_rule_id"),
                )
                if su
                else None,
                downstream=Downstream(ds["audience"], tuple(ds.get("scopes", []))) if ds else None,
            )
        default = raw.get("default", {})
        return cls(
            tools=tools,
            default_rule_id=default.get("rule_id", "DEFAULT-DENY"),
            default_reason=default.get("reason", "Tool is not on the allowlist"),
        )

    def decide_role(self, principal: Principal, tool: str) -> Decision:
        tp = self.tools.get(tool)
        if tp is None:
            return Decision("deny", self.default_rule_id, self.default_reason)
        if not (principal.roles & tp.roles):
            return Decision("deny", tp.rule_id, "Caller has no role permitted to use this tool", tp)
        return Decision("allow", tp.rule_id, "Allowed by role", tp)

    def decide(self, principal: Principal, tool: str, args: dict[str, Any]) -> Decision:
        """Role check, then step-up rules. `args` must already be canonical."""
        role = self.decide_role(principal, tool)
        tp = role.tool
        if role.effect == "deny" or tp is None:
            return role
        if tp.step_up is not None:
            # A new payee is the stronger signal (contract amendment 1), so it is checked first.
            payee = args.get("payee_iban")
            if tp.step_up.new_payee_rule_id and normalise_iban(payee) not in self.approved_payees:
                return Decision(
                    "step_up", tp.step_up.new_payee_rule_id, "Payee is not on the approved list", tp
                )
            amount = Decimal(str(args.get("amount_gbp", "0")))
            if amount > Decimal(str(tp.step_up.threshold_gbp)):
                return Decision("step_up", tp.step_up.rule_id, "Amount above step-up threshold", tp)
        return Decision("allow", tp.rule_id, "Allowed by role", tp)
