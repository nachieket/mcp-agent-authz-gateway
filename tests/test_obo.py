"""Downstream On-Behalf-Of exchange (INTERFACE.md: "Downstream (OBO)")."""

from __future__ import annotations

import json

import jwt

from tests.conftest import GATEWAY_CLIENT, RULE_STEPUP_AMOUNT, Env, new_payee_args, payment_args


def _scopes(claims: dict) -> list[str]:
    scp = claims.get("scp")
    if isinstance(scp, list):
        return [str(s) for s in scp]
    return str(scp or "").split()


def test_payments_api_receives_obo_token(env: Env, config) -> None:
    user_token = env.token("rm1")
    user_claims = jwt.decode(user_token, options={"verify_signature": False})
    res = env.gw.call(user_token, "payment_initiate", payment_args())
    assert res.status == "ok", res
    received = env.downstream()
    assert len(received) == 1
    claims = received[-1]
    assert isinstance(claims, dict)
    assert claims.get("aud") == config.PAYMENTS_AUDIENCE
    assert "payments.write" in _scopes(claims)
    # Amendment 2 item 7: the payments API only accepts tokens whose azp is the gateway.
    assert claims.get("azp") == GATEWAY_CLIENT
    # Not the user's gateway token.
    assert claims.get("aud") != user_claims.get("aud")
    assert claims != user_claims
    assert user_token not in json.dumps(received, default=str)


def test_obo_token_carries_user_identity(env: Env) -> None:
    # Relevant to "acts as one specific user": the OBO token should still identify the user.
    env.gw.call(env.token("rm1"), "payment_initiate", payment_args())
    claims = env.downstream()[-1]
    assert env.oid("rm1") in (claims.get("oid"), claims.get("sub"))


def test_obo_after_step_up(env: Env, config) -> None:
    args = payment_args(amount_gbp=50000)
    first = env.gw.call(env.token("rm1"), "payment_initiate", dict(args))
    assert first.status == "approval_required"
    assert first.rule_id == RULE_STEPUP_AMOUNT, first
    assert env.approve(first.approval_id, "approver").status == "approved"
    user_token = env.token("rm1")
    res = env.gw.call(user_token, "payment_initiate", dict(args), approval_id=first.approval_id)
    assert res.status == "ok", res
    claims = env.downstream()[-1]
    assert claims.get("aud") == config.PAYMENTS_AUDIENCE
    assert "payments.write" in _scopes(claims)
    assert user_token not in json.dumps(env.downstream(), default=str)


def test_denied_call_makes_no_downstream_call(env: Env) -> None:
    for user in ("analyst", "approver"):
        res = env.gw.call(env.token(user), "payment_initiate", payment_args())
        assert res.status == "denied"
    assert env.downstream() == []


def test_unauthenticated_call_makes_no_downstream_call(env: Env, config) -> None:
    for tok in (
        None,
        "garbage",
        env.token("rm1", alg_none=True),
        env.token("rm1", untrusted_key=True),
        env.token("rm1", aud=config.PAYMENTS_AUDIENCE, scp="payments.write"),
        env.token("rm1", expires_in=-120),
    ):
        res = env.gw.call(tok, "payment_initiate", payment_args())
        assert res.status == "unauthenticated", res
    assert env.downstream() == []


def test_step_up_pending_makes_no_downstream_call(env: Env) -> None:
    res = env.gw.call(env.token("rm1"), "payment_initiate", payment_args(amount_gbp=20000))
    assert res.status == "approval_required"
    assert res.rule_id == RULE_STEPUP_AMOUNT, res
    assert env.downstream() == []


def test_non_payment_tools_do_not_hit_payments_api(env: Env) -> None:
    tok = env.token("rm1")
    env.gw.call(tok, "customer_lookup", {"customer_id": "C-1001"})
    env.gw.call(tok, "account_statement", {"account_id": "NB-ACC-TEST-0001"})
    env.gw.call(tok, "doc_search", {"query": "acme client file"})
    assert env.downstream() == []


def test_new_payee_pending_makes_no_downstream_call(env: Env) -> None:
    res = env.gw.call(env.token("rm1"), "payment_initiate", new_payee_args(amount_gbp=500))
    assert res.status == "approval_required"
    assert env.downstream() == []
