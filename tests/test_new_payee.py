"""New-payee step-up (INTERFACE.md: "Amendment 1", item 2, rule STEPUP-PAY-02)."""

from __future__ import annotations

from typing import Any

import pytest

from tests.conftest import (
    APPROVED_PAYEE_IBAN,
    RULE_STEPUP_AMOUNT,
    RULE_STEPUP_NEW_PAYEE,
    Env,
    new_payee_args,
    payment_args,
)


def _call(env: Env, args: dict[str, Any], user: str = "rm1", approval_id: str | None = None):
    return env.gw.call(env.token(user), "payment_initiate", dict(args), approval_id=approval_id)


def _request_new_payee(env: Env, user: str = "rm1", amount: float = 500) -> tuple[dict[str, Any], str]:
    args = new_payee_args(amount_gbp=amount)
    res = _call(env, args, user=user)
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_NEW_PAYEE, res
    assert res.approval_id
    return args, res.approval_id


def test_approved_payee_list_constant(config) -> None:
    assert frozenset({APPROVED_PAYEE_IBAN}) == config.APPROVED_PAYEE_IBANS


@pytest.mark.parametrize("amount", [0.01, 500, 9500, 10000])
def test_new_payee_at_or_under_threshold_needs_approval(env: Env, amount: float) -> None:
    res = _call(env, new_payee_args(amount_gbp=amount))
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_NEW_PAYEE, res
    assert res.approval_id
    assert res.content is None
    assert env.downstream() == []


def test_new_payee_over_threshold_uses_new_payee_rule(env: Env) -> None:
    # Literal reading: "Payee not approved, any amount -> STEPUP-PAY-02".
    res = _call(env, new_payee_args(amount_gbp=50000))
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_NEW_PAYEE, res


@pytest.mark.parametrize(
    "iban",
    [
        "GB29NWBK60161331926819",
        "GB29 NWBK 6016 1331 9268 19",
        "gb29nwbk60161331926819",
        "gb29 nwbk 6016 1331 9268 19",
    ],
)
def test_approved_payee_normalised_forms_ok(env: Env, iban: str) -> None:
    res = _call(env, payment_args(amount_gbp=2500, payee_iban=iban))
    assert res.status == "ok", res
    assert "payment_id" in res.content
    assert len(env.downstream()) == 1


def test_approved_payee_over_threshold_uses_amount_rule(env: Env) -> None:
    res = _call(env, payment_args(amount_gbp=10000.01))
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_AMOUNT, res


def test_lookalike_of_approved_iban_is_new_payee(env: Env) -> None:
    # Published test IBAN that differs from the approved one: must not match.
    res = _call(env, payment_args(amount_gbp=2500, payee_iban="GB82WEST12345698765432"))
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_NEW_PAYEE, res


def test_new_payee_full_four_eyes_flow(env: Env, config) -> None:
    args, aid = _request_new_payee(env)
    assert env.downstream() == []
    appr = env.gw.approve(env.token("approver"), aid)
    assert appr.status == "approved", appr
    assert env.downstream() == []
    res = _call(env, args, approval_id=aid)
    assert res.status == "ok", res
    assert "payment_id" in res.content
    assert len(env.downstream()) == 1
    claims = env.downstream()[-1]
    assert claims.get("aud") == config.PAYMENTS_AUDIENCE


# ---- Four-eyes refusals apply unchanged to STEPUP-PAY-02 -----------------------------


def test_new_payee_self_approval_denied(env: Env) -> None:
    args, aid = _request_new_payee(env, user="rm_approver")
    assert env.gw.approve(env.token("rm_approver"), aid).status == "denied"
    assert _call(env, args, user="rm_approver", approval_id=aid).status != "ok"
    assert env.downstream() == []


def test_new_payee_non_approver_denied(env: Env) -> None:
    _args, aid = _request_new_payee(env)
    assert env.gw.approve(env.token("rm2"), aid).status == "denied"


def test_new_payee_replay_denied(env: Env) -> None:
    args, aid = _request_new_payee(env)
    assert env.gw.approve(env.token("approver"), aid).status == "approved"
    assert _call(env, args, approval_id=aid).status == "ok"
    assert _call(env, args, approval_id=aid).status == "denied"
    assert len(env.downstream()) == 1


def test_new_payee_tampered_args_denied(env: Env) -> None:
    args, aid = _request_new_payee(env)
    assert env.gw.approve(env.token("approver"), aid).status == "approved"
    tampered = dict(args, payee_iban="GB82WEST12345698765432")
    assert _call(env, tampered, approval_id=aid).status == "denied"


def test_new_payee_cross_user_denied(env: Env) -> None:
    args, aid = _request_new_payee(env)
    assert env.gw.approve(env.token("approver"), aid).status == "approved"
    assert _call(env, args, user="rm2", approval_id=aid).status == "denied"
    assert env.downstream() == []


def test_new_payee_expired_denied(env: Env, config) -> None:
    args, aid = _request_new_payee(env)
    assert env.gw.approve(env.token("approver"), aid).status == "approved"
    env.clock.advance(config.APPROVAL_TTL_SECONDS + 1)
    assert _call(env, args, approval_id=aid).status == "denied"
