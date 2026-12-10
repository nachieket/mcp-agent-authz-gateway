"""Authorization rules (INTERFACE.md: "Authorization rules")."""

from __future__ import annotations

from typing import Any

import pytest

from tests.conftest import Env, payment_args

TOOL_ARGS: dict[str, dict[str, Any]] = {
    "customer_lookup": {"customer_id": "C-1001"},
    "account_statement": {"account_id": "NB-ACC-TEST-0001"},
    "doc_search": {"query": "quarterly review"},
    # Under the step-up threshold so an allowed role gets "ok" directly.
    "payment_initiate": payment_args(amount_gbp=2500),
}

ALLOWED: dict[str, set[str]] = {
    "customer_lookup": {"Analyst", "RelationshipManager"},
    "account_statement": {"RelationshipManager"},
    # Amendment 2: PaymentsApprover no longer has doc_search.
    "doc_search": {"Analyst", "RelationshipManager"},
    "payment_initiate": {"RelationshipManager"},
}

SINGLE_ROLE_USERS = {"Analyst": "analyst", "RelationshipManager": "rm1", "PaymentsApprover": "approver"}

MATRIX = [(tool, role, role in ALLOWED[tool]) for tool in TOOL_ARGS for role in SINGLE_ROLE_USERS]


@pytest.mark.parametrize(
    ("tool", "role", "allowed"), MATRIX, ids=[f"{t}-{r}-{'allow' if a else 'deny'}" for t, r, a in MATRIX]
)
def test_role_tool_matrix(env: Env, tool: str, role: str, allowed: bool) -> None:
    before = len(env.downstream())
    res = env.gw.call(env.token(SINGLE_ROLE_USERS[role]), tool, dict(TOOL_ARGS[tool]))
    if allowed:
        assert res.status == "ok", res
        assert res.content is not None
    else:
        assert res.status == "denied", res
        assert res.rule_id is not None
        assert res.content is None
        assert len(env.downstream()) == before


@pytest.mark.parametrize("tool", list(TOOL_ARGS))
def test_no_roles_denied_everywhere(env: Env, tool: str) -> None:
    res = env.gw.call(env.token("noroles"), tool, dict(TOOL_ARGS[tool]))
    assert res.status == "denied", res
    assert res.rule_id is not None
    assert res.content is None


@pytest.mark.parametrize("user", ["analyst", "rm1", "approver", "rm_approver"])
@pytest.mark.parametrize("tool", ["send_email", "delete_customer", "admin_shell", "", "Customer_Lookup"])
def test_unknown_tool_denied(env: Env, user: str, tool: str) -> None:
    res = env.gw.call(env.token(user), tool, {"x": "y"})
    assert res.status == "denied", res
    assert res.rule_id is not None
    assert res.content is None


def test_unknown_role_name_grants_nothing(env: Env) -> None:
    tok = env.idp.issue("66666666-ffff-4fff-8fff-000000000001", ["Admin", "GlobalAdministrator"])
    for tool, args in TOOL_ARGS.items():
        res = env.gw.call(tok, tool, dict(args))
        assert res.status == "denied", (tool, res)
        assert res.rule_id is not None


def test_combined_roles_union(env: Env) -> None:
    tok = env.token("rm_approver")
    for tool, args in TOOL_ARGS.items():
        res = env.gw.call(tok, tool, dict(args))
        assert res.status == "ok", (tool, res)


def test_denial_has_reason_and_request_id(env: Env) -> None:
    res = env.gw.call(env.token("analyst"), "payment_initiate", payment_args())
    assert res.status == "denied"
    assert isinstance(res.reason, str) and res.reason
    assert isinstance(res.request_id, str) and res.request_id
