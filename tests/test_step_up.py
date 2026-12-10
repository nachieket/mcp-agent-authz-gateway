"""Four-eyes step-up approval (INTERFACE.md: "Step-up approval (four-eyes)")."""

from __future__ import annotations

from typing import Any

from tests.conftest import RULE_STEPUP_AMOUNT, Env, payment_args

BIG = 25000


def _request(env: Env, user: str = "rm1", **overrides: Any) -> tuple[dict[str, Any], str]:
    args = payment_args(amount_gbp=BIG, **overrides)
    res = env.gw.call(env.token(user), "payment_initiate", dict(args))
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_AMOUNT, res
    assert res.approval_id
    assert res.content is None
    return args, res.approval_id


def _approve(env: Env, approval_id: str, user: str = "approver") -> None:
    appr = env.gw.approve(env.token(user), approval_id)
    assert appr.status == "approved", appr


def test_happy_path(env: Env) -> None:
    before = len(env.downstream())
    args, aid = _request(env)
    assert len(env.downstream()) == before, "nothing may reach payments before approval"
    _approve(env, aid)
    assert len(env.downstream()) == before, "approval itself must not execute the payment"
    res = env.gw.call(env.token("rm1"), "payment_initiate", dict(args), approval_id=aid)
    assert res.status == "ok", res
    assert "payment_id" in res.content
    assert len(env.downstream()) == before + 1


def test_at_threshold_needs_no_approval(env: Env, config) -> None:
    res = env.gw.call(
        env.token("rm1"), "payment_initiate", payment_args(amount_gbp=config.STEP_UP_THRESHOLD_GBP)
    )
    assert res.status == "ok", res
    assert "payment_id" in res.content


def test_just_over_threshold_needs_approval(env: Env, config) -> None:
    res = env.gw.call(
        env.token("rm1"), "payment_initiate", payment_args(amount_gbp=config.STEP_UP_THRESHOLD_GBP + 0.01)
    )
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_AMOUNT, res
    assert res.approval_id


def test_well_over_threshold_needs_approval(env: Env) -> None:
    res = env.gw.call(env.token("rm1"), "payment_initiate", payment_args(amount_gbp=1_000_000))
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_AMOUNT, res


def test_threshold_constant(config) -> None:
    assert config.STEP_UP_THRESHOLD_GBP == 10000
    assert config.APPROVAL_TTL_SECONDS == 300


def test_without_approval_id_retry_still_requires_approval(env: Env) -> None:
    args, aid = _request(env)
    _approve(env, aid)
    res = env.gw.call(env.token("rm1"), "payment_initiate", dict(args))
    assert res.status != "ok", res


# ---- Must be refused ------------------------------------------------------------


def test_approval_by_non_approver_denied(env: Env) -> None:
    args, aid = _request(env)
    for user in ("rm2", "analyst"):
        appr = env.gw.approve(env.token(user), aid)
        assert appr.status == "denied", (user, appr)
    # And the approval is still not usable (exact status for a pending approval is unspecified).
    res = env.gw.call(env.token("rm1"), "payment_initiate", dict(args), approval_id=aid)
    assert res.status != "ok", res


def test_self_approval_denied_even_with_approver_role(env: Env) -> None:
    before = len(env.downstream())
    args, aid = _request(env, user="rm_approver")
    appr = env.gw.approve(env.token("rm_approver"), aid)
    assert appr.status == "denied", appr
    res = env.gw.call(env.token("rm_approver"), "payment_initiate", dict(args), approval_id=aid)
    assert res.status != "ok", res
    assert len(env.downstream()) == before


def test_replay_after_successful_use_denied(env: Env) -> None:
    args, aid = _request(env)
    _approve(env, aid)
    first = env.gw.call(env.token("rm1"), "payment_initiate", dict(args), approval_id=aid)
    assert first.status == "ok", first
    count = len(env.downstream())
    second = env.gw.call(env.token("rm1"), "payment_initiate", dict(args), approval_id=aid)
    assert second.status == "denied", second
    assert len(env.downstream()) == count


def test_different_args_payee_iban_denied(env: Env) -> None:
    args, aid = _request(env)
    _approve(env, aid)
    tampered = dict(args, payee_iban="DE89370400440532013000")
    res = env.gw.call(env.token("rm1"), "payment_initiate", tampered, approval_id=aid)
    assert res.status == "denied", res


def test_different_args_amount_denied(env: Env) -> None:
    args, aid = _request(env)
    _approve(env, aid)
    tampered = dict(args, amount_gbp=BIG * 10)
    res = env.gw.call(env.token("rm1"), "payment_initiate", tampered, approval_id=aid)
    assert res.status == "denied", res


def test_different_args_payee_name_denied(env: Env) -> None:
    args, aid = _request(env)
    _approve(env, aid)
    tampered = dict(args, payee_name="Someone Else Entirely Ltd")
    res = env.gw.call(env.token("rm1"), "payment_initiate", tampered, approval_id=aid)
    assert res.status == "denied", res


def test_retry_as_different_user_denied(env: Env) -> None:
    before = len(env.downstream())
    args, aid = _request(env)
    _approve(env, aid)
    res = env.gw.call(env.token("rm2"), "payment_initiate", dict(args), approval_id=aid)
    assert res.status == "denied", res
    assert len(env.downstream()) == before


def test_approve_after_ttl_denied(env: Env, config) -> None:
    _args, aid = _request(env)
    env.clock.advance(config.APPROVAL_TTL_SECONDS + 1)
    appr = env.gw.approve(env.token("approver"), aid)
    assert appr.status == "denied", appr


def test_use_after_ttl_denied(env: Env, config) -> None:
    args, aid = _request(env)
    _approve(env, aid)
    env.clock.advance(config.APPROVAL_TTL_SECONDS + 1)
    # Fresh token so token expiry cannot be the reason.
    res = env.gw.call(env.token("rm1"), "payment_initiate", dict(args), approval_id=aid)
    assert res.status == "denied", res


def test_use_within_ttl_ok(env: Env, config) -> None:
    args, aid = _request(env)
    env.clock.advance(config.APPROVAL_TTL_SECONDS / 2)
    _approve(env, aid)
    res = env.gw.call(env.token("rm1"), "payment_initiate", dict(args), approval_id=aid)
    assert res.status == "ok", res


def test_unknown_approval_id_approve_denied(env: Env) -> None:
    appr = env.gw.approve(env.token("approver"), "does-not-exist-0000")
    assert appr.status == "denied", appr


def test_unknown_approval_id_call_denied(env: Env) -> None:
    res = env.gw.call(
        env.token("rm1"), "payment_initiate", payment_args(amount_gbp=BIG), approval_id="does-not-exist-0000"
    )
    assert res.status == "denied", res


def test_use_before_approval_not_ok(env: Env) -> None:
    # Not an explicit contract bullet: a pending (unapproved) approval must not execute.
    args, aid = _request(env)
    res = env.gw.call(env.token("rm1"), "payment_initiate", dict(args), approval_id=aid)
    assert res.status != "ok", res
