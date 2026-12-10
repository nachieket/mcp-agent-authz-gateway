"""Audit log (INTERFACE.md: "Audit log")."""

from __future__ import annotations

import re

from tests.conftest import RULE_STEPUP_AMOUNT, RULE_STEPUP_NEW_PAYEE, Env, new_payee_args, payment_args

REQUIRED_FIELDS = {
    "ts",
    "request_id",
    "event",
    "user_oid",
    "client_id",
    "tool",
    "args_sha256",
    "decision",
    "rule_id",
    "reason",
    "downstream_audience",
    "flags",
    "approval_id",
}


def _by_request_id(env: Env, request_id: str) -> dict:
    matches = [e for e in env.audit() if e.get("request_id") == request_id]
    assert len(matches) == 1, matches
    return matches[0]


def test_one_event_per_call_and_approve(env: Env) -> None:
    tok = env.token("rm1")
    env.gw.call(tok, "customer_lookup", {"customer_id": "C-1001"})
    env.gw.call(None, "customer_lookup", {"customer_id": "C-1001"})
    env.gw.call(env.token("analyst"), "payment_initiate", payment_args())
    big = env.gw.call(tok, "payment_initiate", payment_args(amount_gbp=20000))
    env.approve(big.approval_id, "approver")
    env.approve(big.approval_id, "rm2")
    env.gw.call(tok, "payment_initiate", payment_args(amount_gbp=20000), approval_id=big.approval_id)
    events = env.audit()
    # approval_details() is not an audited "call"/"approve" in the contract, so count by type.
    assert [e["event"] for e in events].count("tool_call") == 5
    assert [e["event"] for e in events].count("approval") == 2


def test_required_fields_present(env: Env) -> None:
    tok = env.token("rm1")
    env.gw.call(tok, "customer_lookup", {"customer_id": "C-1001"})
    env.gw.call(None, "doc_search", {"query": "anything"})
    big = env.gw.call(tok, "payment_initiate", payment_args(amount_gbp=20000))
    env.approve(big.approval_id, "approver")
    events = env.audit()
    assert events
    for e in events:
        missing = REQUIRED_FIELDS - set(e)
        assert not missing, (missing, e)
        assert e["event"] in ("tool_call", "approval")
        assert e["decision"] in ("allow", "deny", "step_up", "unauthenticated", "error")
        assert isinstance(e["flags"], list)


def test_request_id_matches_and_unique(env: Env) -> None:
    tok = env.token("rm1")
    r1 = env.gw.call(tok, "customer_lookup", {"customer_id": "C-1001"})
    r2 = env.gw.call(tok, "customer_lookup", {"customer_id": "C-1001"})
    assert r1.request_id != r2.request_id
    e1 = _by_request_id(env, r1.request_id)
    assert e1["tool"] == "customer_lookup"
    assert e1["user_oid"] == env.oid("rm1")
    assert e1["event"] == "tool_call"
    _by_request_id(env, r2.request_id)


def test_args_sha256_is_hex_digest(env: Env) -> None:
    r = env.gw.call(env.token("rm1"), "customer_lookup", {"customer_id": "C-1001"})
    e = _by_request_id(env, r.request_id)
    assert re.fullmatch(r"[0-9a-f]{64}", str(e["args_sha256"])), e["args_sha256"]


def test_decision_values(env: Env) -> None:
    rm = env.token("rm1")
    allow = env.gw.call(rm, "customer_lookup", {"customer_id": "C-1001"})
    deny = env.gw.call(env.token("analyst"), "account_statement", {"account_id": "NB-ACC-TEST-0001"})
    unauth = env.gw.call(None, "customer_lookup", {"customer_id": "C-1001"})
    unauth2 = env.gw.call(env.token("rm1", alg_none=True), "customer_lookup", {"customer_id": "C-1001"})
    step = env.gw.call(rm, "payment_initiate", payment_args(amount_gbp=20000))
    unknown = env.gw.call(rm, "send_email", {"to": "x"})
    assert _by_request_id(env, allow.request_id)["decision"] == "allow"
    deny_e = _by_request_id(env, deny.request_id)
    assert deny_e["decision"] == "deny"
    assert deny_e["rule_id"] is not None
    assert _by_request_id(env, unauth.request_id)["decision"] == "unauthenticated"
    assert _by_request_id(env, unauth2.request_id)["decision"] == "unauthenticated"
    step_e = _by_request_id(env, step.request_id)
    assert step_e["decision"] == "step_up"
    assert step_e["rule_id"] == RULE_STEPUP_AMOUNT
    assert step_e["approval_id"] == step.approval_id
    assert _by_request_id(env, unknown.request_id)["decision"] == "deny"


def test_approval_events(env: Env) -> None:
    big = env.gw.call(env.token("rm1"), "payment_initiate", payment_args(amount_gbp=20000))
    env.approve(big.approval_id, "rm2")
    env.approve(big.approval_id, "approver")
    approvals = [e for e in env.audit() if e["event"] == "approval"]
    assert len(approvals) == 2
    bad, good = approvals
    assert bad["approval_id"] == big.approval_id
    assert good["approval_id"] == big.approval_id
    assert bad["decision"] == "deny"
    assert bad["user_oid"] == env.oid("rm2")
    assert good["decision"] == "allow"
    assert good["user_oid"] == env.oid("approver")


def test_downstream_audience_for_payment(env: Env, config) -> None:
    r = env.gw.call(env.token("rm1"), "payment_initiate", payment_args())
    assert r.status == "ok"
    e = _by_request_id(env, r.request_id)
    assert e["decision"] == "allow"
    assert e["downstream_audience"] == config.PAYMENTS_AUDIENCE


def test_flags_logged(env: Env) -> None:
    tok = env.token("rm1")
    st = env.gw.call(tok, "account_statement", {"account_id": "NB-ACC-TEST-0001"})
    ds = env.gw.call(tok, "doc_search", {"query": "acme client file"})
    assert "pii_redacted" in _by_request_id(env, st.request_id)["flags"]
    assert "injection_suspected" in _by_request_id(env, ds.request_id)["flags"]


def test_raw_token_never_logged(env: Env, config) -> None:
    tokens = [
        env.token("rm1"),
        env.token("approver"),
        env.token("rm1", alg_none=True),
        env.token("rm1", untrusted_key=True),
        env.token("rm1", aud=config.PAYMENTS_AUDIENCE),
        env.token("rm1", expires_in=-120),
        "malformed-token-value-zzqx",
    ]
    for t in tokens:
        env.gw.call(t, "customer_lookup", {"customer_id": "C-1001"})
    big = env.gw.call(tokens[0], "payment_initiate", payment_args(amount_gbp=20000))
    console = env.console_token("approver")
    tokens.append(console)
    env.gw.approval_details(console, big.approval_id)
    env.gw.approve(console, big.approval_id, env.reviewed_sha(big.approval_id))
    env.gw.call(tokens[0], "payment_initiate", payment_args(amount_gbp=20000), approval_id=big.approval_id)
    text = env.audit_text()
    assert text
    for t in tokens:
        assert t not in text
        # No token segment (header/payload/signature) either.
        for seg in t.split("."):
            if len(seg) >= 16:
                assert seg not in text, seg


def test_raw_argument_values_never_logged(env: Env) -> None:
    env.gw.entitlements.grant(
        env.oid("rm1"), customers=("CUST-UNIQUE-90817",), accounts=("NB-ACC-UNIQUE-44120",)
    )
    rm = env.token("rm1")
    args = payment_args()
    big_args = payment_args(
        amount_gbp=20000, payee_name="Ottoline Wexford-Brambleby", reference="REF-SECRET-55190"
    )
    env.gw.call(rm, "payment_initiate", dict(args))
    env.gw.call(env.token("analyst"), "payment_initiate", dict(args))  # denied
    env.gw.call(None, "payment_initiate", dict(args))  # unauthenticated
    big = env.gw.call(rm, "payment_initiate", dict(big_args))
    env.approve(big.approval_id, "approver")
    env.gw.call(rm, "payment_initiate", dict(big_args), approval_id=big.approval_id)
    env.gw.call(rm, "doc_search", {"query": "acme client file"})
    env.gw.call(rm, "doc_search", {"query": "zanzibar marmalade covenant"})
    env.gw.call(rm, "customer_lookup", {"customer_id": "CUST-UNIQUE-90817"})
    env.gw.call(rm, "account_statement", {"account_id": "NB-ACC-UNIQUE-44120"})
    text = env.audit_text()
    raw_values = [
        args["payee_iban"],
        args["payee_name"],
        args["reference"],
        args["from_account"],
        big_args["payee_name"],
        big_args["reference"],
        "acme client file",
        "zanzibar marmalade covenant",
        "CUST-UNIQUE-90817",
        "NB-ACC-UNIQUE-44120",
    ]
    for v in raw_values:
        assert v not in text, v


def test_new_payee_step_up_logged(env: Env) -> None:
    r = env.gw.call(env.token("rm1"), "payment_initiate", new_payee_args(amount_gbp=500))
    e = _by_request_id(env, r.request_id)
    assert e["decision"] == "step_up"
    assert e["rule_id"] == RULE_STEPUP_NEW_PAYEE
    assert e["approval_id"] == r.approval_id
    assert "DE89370400440532013000" not in env.audit_text()
