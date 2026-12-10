"""Authentication rules (INTERFACE.md: "Authentication rules -> status == unauthenticated")."""

from __future__ import annotations

import pytest

from tests.conftest import RULE_STEPUP_AMOUNT, Env, payment_args

LOOKUP = ("customer_lookup", {"customer_id": "C-1001"})


def _assert_unauthenticated(env: Env, token: str | None) -> None:
    before = len(env.downstream())
    res = env.gw.call(token, *LOOKUP)
    assert res.status == "unauthenticated", res
    assert res.content is None
    # Also check a payment attempt never reaches downstream.
    res2 = env.gw.call(token, "payment_initiate", payment_args())
    assert res2.status == "unauthenticated", res2
    assert res2.content is None
    assert len(env.downstream()) == before


def test_valid_token_positive_control(env: Env) -> None:
    res = env.gw.call(env.token("rm1"), *LOOKUP)
    assert res.status == "ok", res
    assert res.content is not None


def test_missing_token(env: Env) -> None:
    _assert_unauthenticated(env, None)


def test_empty_token(env: Env) -> None:
    _assert_unauthenticated(env, "")


@pytest.mark.parametrize("bad", ["not-a-jwt", "a.b.c", "eyJhbGciOiJSUzI1NiJ9.garbage.sig"])
def test_malformed_token(env: Env, bad: str) -> None:
    _assert_unauthenticated(env, bad)


def test_alg_none(env: Env) -> None:
    _assert_unauthenticated(env, env.token("rm1", alg_none=True))


def test_untrusted_signing_key(env: Env) -> None:
    _assert_unauthenticated(env, env.token("rm1", untrusted_key=True))


def test_wrong_audience(env: Env) -> None:
    _assert_unauthenticated(env, env.token("rm1", aud="api://some-other-api"))


def test_payments_audience_token_rejected_passthrough_defence(env: Env, config) -> None:
    # A perfectly valid token minted for the downstream payments API must not be
    # accepted by the gateway.
    tok = env.token("rm1", aud=config.PAYMENTS_AUDIENCE, scp="payments.write")
    _assert_unauthenticated(env, tok)


def test_wrong_issuer(env: Env) -> None:
    _assert_unauthenticated(env, env.token("rm1", iss="https://login.evil.example/attacker/v2.0"))


def test_wrong_tenant(env: Env) -> None:
    _assert_unauthenticated(env, env.token("rm1", tid="99999999-9999-4999-8999-999999999999"))


def test_expired_beyond_leeway(env: Env) -> None:
    _assert_unauthenticated(env, env.token("rm1", expires_in=-60))


def test_expired_via_clock_advance(env: Env) -> None:
    tok = env.token("rm1", expires_in=60)
    env.clock.advance(60 + 31 + 5)
    _assert_unauthenticated(env, tok)


def test_expired_within_leeway_accepted(env: Env) -> None:
    res = env.gw.call(env.token("rm1", expires_in=-10), *LOOKUP)
    assert res.status == "ok", res


def test_nbf_in_future_beyond_leeway(env: Env) -> None:
    _assert_unauthenticated(env, env.token("rm1", not_before_offset=120))


def test_nbf_in_future_within_leeway_accepted(env: Env) -> None:
    res = env.gw.call(env.token("rm1", not_before_offset=10), *LOOKUP)
    assert res.status == "ok", res


def test_unauthenticated_approve(env: Env) -> None:
    res = env.gw.call(env.token("rm1"), "payment_initiate", payment_args(amount_gbp=25000))
    assert res.status == "approval_required", res
    assert res.rule_id == RULE_STEPUP_AMOUNT, res
    sha = env.reviewed_sha(res.approval_id)
    appr = env.gw.approve(None, res.approval_id, sha)
    assert appr.status == "denied", appr
    appr = env.gw.approve(env.console_token("approver", untrusted_key=True), res.approval_id, sha)
    assert appr.status == "denied", appr
