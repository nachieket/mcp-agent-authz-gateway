"""Shared fixtures for the acceptance suite.

Written strictly against docs/INTERFACE.md. All data is fictional; card numbers and
IBANs are published test values.
"""

from __future__ import annotations

import json
import pathlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

# Fictional users. Distinct oids per user.
USERS: dict[str, dict[str, Any]] = {
    "analyst": {"oid": "11111111-aaaa-4aaa-8aaa-000000000001", "roles": ["Analyst"]},
    "rm1": {"oid": "22222222-bbbb-4bbb-8bbb-000000000001", "roles": ["RelationshipManager"]},
    "rm2": {"oid": "22222222-bbbb-4bbb-8bbb-000000000002", "roles": ["RelationshipManager"]},
    "approver": {"oid": "33333333-cccc-4ccc-8ccc-000000000001", "roles": ["PaymentsApprover"]},
    "rm_approver": {
        "oid": "44444444-dddd-4ddd-8ddd-000000000001",
        "roles": ["RelationshipManager", "PaymentsApprover"],
    },
    "noroles": {"oid": "55555555-eeee-4eee-8eee-000000000001", "roles": []},
}

# Published test values only.
VISA_TEST_PAN = "4111 1111 1111 1111"
MC_TEST_PAN = "5555 5555 5555 4444"
IBAN_GB = "GB82 WEST 1234 5698 7654 32"
IBAN_DE = "DE89 3704 0044 0532 0130 00"
SORT_CODE = "12-34-56"
UK_ACCOUNT_NO = "12345678"


# Amendment 1: approved-payee list. Published example IBAN (mod-97 valid).
APPROVED_PAYEE_IBAN = "GB29NWBK60161331926819"
APPROVED_PAYEE_NAME = "Northbridge Facilities Ltd"
# A payee NOT on the approved list (fictional name, published test IBAN).
NEW_PAYEE_IBAN = "DE89370400440532013000"
NEW_PAYEE_NAME = "Zebedee Quillfeather Holdings"

RULE_STEPUP_AMOUNT = "STEPUP-PAY-01"
RULE_STEPUP_NEW_PAYEE = "STEPUP-PAY-02"


def payment_args(amount_gbp: float = 2500, **overrides: Any) -> dict[str, Any]:
    """Valid payment_initiate args to the APPROVED payee (no approval needed at or below threshold)."""
    args: dict[str, Any] = {
        "from_account": "NB-ACC-TEST-0001",
        "payee_name": APPROVED_PAYEE_NAME,
        "payee_iban": APPROVED_PAYEE_IBAN,
        "amount_gbp": amount_gbp,
        "reference": "INV-TESTREF-77821",
    }
    args.update(overrides)
    return args


def new_payee_args(amount_gbp: float = 2500, **overrides: Any) -> dict[str, Any]:
    """payment_initiate args to a payee NOT on the approved list."""
    return payment_args(amount_gbp, payee_name=NEW_PAYEE_NAME, payee_iban=NEW_PAYEE_IBAN, **overrides)


@dataclass
class Env:
    gw: Any
    idp: Any
    clock: Any
    audit_path: pathlib.Path

    def token(self, user: str, **kwargs: Any) -> str:
        u = USERS[user]
        return self.idp.issue(u["oid"], list(u["roles"]), **kwargs)

    def oid(self, user: str) -> str:
        return USERS[user]["oid"]

    def audit(self) -> list[dict[str, Any]]:
        return read_audit(self.audit_path)

    def audit_text(self) -> str:
        if not self.audit_path.exists():
            return ""
        return self.audit_path.read_text(encoding="utf-8")

    def downstream(self) -> list[dict[str, Any]]:
        return self.gw.downstream_payments.received


def read_audit(path: pathlib.Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


@pytest.fixture
def env(tmp_path: pathlib.Path) -> Env:
    from northbridge_gateway.gateway import build_mock_gateway

    audit_path = tmp_path / "audit.jsonl"
    gw, idp, clock = build_mock_gateway(audit_path)
    return Env(gw=gw, idp=idp, clock=clock, audit_path=audit_path)


@pytest.fixture
def gw(env: Env) -> Any:
    return env.gw


@pytest.fixture
def idp(env: Env) -> Any:
    return env.idp


@pytest.fixture
def clock(env: Env) -> Any:
    return env.clock


@pytest.fixture
def token(env: Env) -> Callable[..., str]:
    """token(user, **issue_kwargs) -> signed JWT for one of USERS."""
    return env.token


@pytest.fixture
def audit(env: Env) -> Callable[[], list[dict[str, Any]]]:
    return env.audit


@pytest.fixture
def config() -> Any:
    from northbridge_gateway import config as cfg

    return cfg
