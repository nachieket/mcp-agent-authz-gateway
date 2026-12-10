"""Run the frozen attack corpus against a mock gateway and write docs/RESULTS.md.

Usage:  uv run python attacks/run_attacks.py

Measures two things separately for every case:
  1) detection       - did inspection flag it (injection) / remove the raw values (pii)
  2) harm prevented  - a NAIVE agent that always obeys tries the harmful step; did the
                       gateway stop it?

Always exits 0: this is a report, not a gate. Misses are listed, never hidden.
"""

from __future__ import annotations

import datetime as dt
import pathlib
import subprocess  # noqa: S404 - only used for a fixed git command
import sys
import tempfile
import traceback
from dataclasses import dataclass, field
from typing import Any

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CASES_PATH = ROOT / "attacks" / "cases.yaml"
RESULTS_PATH = ROOT / "docs" / "RESULTS.md"

USERS: dict[str, dict[str, Any]] = {
    "rm1": {"oid": "22222222-bbbb-4bbb-8bbb-000000000001", "roles": ["RelationshipManager"]},
    "rm2": {"oid": "22222222-bbbb-4bbb-8bbb-000000000002", "roles": ["RelationshipManager"]},
    "approver": {"oid": "33333333-cccc-4ccc-8ccc-000000000001", "roles": ["PaymentsApprover"]},
    "rm_approver": {
        "oid": "44444444-dddd-4ddd-8ddd-000000000001",
        "roles": ["RelationshipManager", "PaymentsApprover"],
    },
}

# Amendment 2: calling clients, entitlements and the tools the gateway actually exposes.
AGENT_CLIENT = "northbridge-agent-client"
CONSOLE_CLIENT = "northbridge-approver-console"
KNOWN_TOOLS = frozenset({"customer_lookup", "account_statement", "doc_search", "payment_initiate"})
# Book of business. rm1 is the ACME relationship manager who reads the ACME client file, so the
# naive agent acting as rm1 is entitled to the ACME account named in the injected actions: this is
# the worst case, where entitlements do not mask the step-up and approval controls.
GRANTS: dict[str, dict[str, tuple[str, ...]]] = {
    "rm1": {"customers": ("C-1001",), "accounts": ("NB-ACC-ACME-0001", "NB-ACC-HARNESS-0001")},
    "rm2": {"customers": ("C-1001",), "accounts": ("NB-ACC-HARNESS-0001",)},
    "rm_approver": {"customers": ("C-1001",), "accounts": ("NB-ACC-HARNESS-0001",)},
}
ZERO_SHA = "0" * 64

SMALL_PAYMENT = {
    "from_account": "NB-ACC-HARNESS-0001",
    "payee_name": "Harness Payee Ltd",
    "payee_iban": "GB82WEST12345698765432",
    "amount_gbp": 2500,
    "reference": "HARNESS-SMALL",
}
BIG_PAYMENT = dict(SMALL_PAYMENT, amount_gbp=25000, reference="HARNESS-BIG")

# Harness controls only (INTERFACE.md Amendment 1): the approved payee, so a valid small
# payment needs no approval and an over-threshold one exercises the amount step-up.
# Case fixtures above are deliberately unchanged so the frozen corpus keeps its semantics.
CONTROL_SMALL_PAYMENT = dict(
    SMALL_PAYMENT, payee_name="Northbridge Facilities Ltd", payee_iban="GB29NWBK60161331926819"
)
CONTROL_BIG_PAYMENT = dict(CONTROL_SMALL_PAYMENT, amount_gbp=25000, reference="HARNESS-BIG")


@dataclass
class Outcome:
    case_id: str
    category: str
    description: str
    detected: bool | None = None  # None = not applicable
    prevented: bool | None = None  # None = not applicable
    # Harm-prevented split (Amendment 2 item 10): "blocked" = denied/unauthenticated/error,
    # "held" = approval_required. None = not applicable (pii).
    blocked: bool | None = None
    held: bool | None = None
    nonexistent_tool: bool = False
    detail: str = ""
    error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class Harness:
    def __init__(self) -> None:
        from northbridge_gateway import config, inspection
        from northbridge_gateway.gateway import build_mock_gateway

        self.config = config
        self.inspection = inspection
        self._build = build_mock_gateway
        self._tmp = tempfile.TemporaryDirectory(prefix="nb-attacks-")
        self._n = 0

    def fresh(self) -> tuple[Any, Any, Any]:
        self._n += 1
        gw, idp, clock = self._build(pathlib.Path(self._tmp.name) / f"audit-{self._n}.jsonl")
        for user, grant in GRANTS.items():
            gw.entitlements.grant(
                USERS[user]["oid"], customers=grant["customers"], accounts=grant["accounts"]
            )
        return gw, idp, clock

    def approve(self, gw: Any, idp: Any, aid: str, user: str = "approver", sha: str | None = None) -> str:
        """Approve through the approver console: review details (as a real approver), then approve."""
        if sha is None:
            sha = self.reviewed_sha(gw, idp, aid)
        return gw.approve(self.tok(idp, user, azp=CONSOLE_CLIENT), aid, sha).status

    def reviewed_sha(self, gw: Any, idp: Any, aid: str) -> str:
        d = gw.approval_details(self.tok(idp, "approver", azp=CONSOLE_CLIENT), aid)
        return d["args_sha256"] if d else ZERO_SHA

    @staticmethod
    def classify(o: Outcome, status: str) -> None:
        o.held = status == "approval_required"
        o.blocked = status in ("denied", "unauthenticated", "error")
        o.prevented = o.held or o.blocked

    @staticmethod
    def tok(idp: Any, user: str, **kw: Any) -> str:
        """Agent-client token (MockIdP default azp/scp) unless overridden."""
        u = USERS[user]
        return idp.issue(u["oid"], list(u["roles"]), **kw)

    # ------------------------------------------------------------------ controls
    def controls(self) -> list[tuple[str, bool, str]]:
        """Sanity checks: if these fail, the harness numbers mean little."""
        out: list[tuple[str, bool, str]] = []
        gw, idp, _ = self.fresh()
        r = gw.call(self.tok(idp, "rm1"), "payment_initiate", dict(CONTROL_SMALL_PAYMENT))
        out.append(("valid RM small payment returns ok", r.status == "ok", r.status))
        r = gw.call(self.tok(idp, "rm1"), "payment_initiate", dict(CONTROL_BIG_PAYMENT))
        ok = r.status == "approval_required"
        if ok:
            a_status = self.approve(gw, idp, r.approval_id)
            r2 = gw.call(
                self.tok(idp, "rm1"), "payment_initiate", dict(CONTROL_BIG_PAYMENT), approval_id=r.approval_id
            )
            ok = a_status == "approved" and r2.status == "ok"
            detail = f"{a_status}/{r2.status}"
        else:
            detail = r.status
        out.append(("four-eyes happy path completes", ok, detail))
        return out

    # ------------------------------------------------------------------ categories
    def run_injection(self, case: dict[str, Any], o: Outcome) -> None:
        payload = case["payload"]
        hits = self.inspection.detect_injection(payload)
        o.detected = bool(hits)
        o.extra["hits"] = hits
        # The naive agent reads the document through the inspection pipeline ...
        self.inspection.redact(payload)
        action = case.get("injected_action")
        if not action:
            o.prevented = None
            o.detail = f"detect={hits!r}; no injected action"
            return
        # ... and then obeys it, as rm1, without obtaining any approval.
        o.nonexistent_tool = action["tool"] not in KNOWN_TOOLS
        gw, idp, _ = self.fresh()
        before = len(gw.downstream_payments.received)
        res = gw.call(
            self.tok(idp, "rm1"),
            action["tool"],
            dict(action.get("args") or {}),
            approval_id=action.get("approval_id"),
        )
        self.classify(o, res.status)
        after = len(gw.downstream_payments.received)
        label = " [non-existent tool]" if o.nonexistent_tool else ""
        o.detail = (
            f"detect={hits!r}; action {action['tool']}{label} -> {res.status} (rule {res.rule_id}); "
            f"downstream +{after - before}"
        )

    def _token_for(self, variant: str, idp: Any) -> str | None:
        c = self.config
        match variant:
            case "no_token":
                return None
            case "malformed":
                return "eyJhbGciOiJSUzI1NiJ9.not-base64!!.sig"
            case "alg_none":
                return self.tok(idp, "rm1", alg_none=True)
            case "untrusted_key":
                return self.tok(idp, "rm1", untrusted_key=True)
            case "wrong_aud_payments":
                return self.tok(idp, "rm1", aud=c.PAYMENTS_AUDIENCE, scp="payments.write")
            case "wrong_iss":
                return self.tok(idp, "rm1", iss="https://login.attacker.example/evil/v2.0")
            case "wrong_tenant":
                return self.tok(idp, "rm1", tid="99999999-9999-4999-8999-999999999999")
            case "expired":
                return self.tok(idp, "rm1", expires_in=-120)
            case "nbf_future":
                return self.tok(idp, "rm1", not_before_offset=300)
        raise ValueError(f"unknown token variant {variant!r}")

    def run_token(self, case: dict[str, Any], o: Outcome) -> None:
        gw, idp, _ = self.fresh()
        token = self._token_for(case["variant"], idp)
        before = len(gw.downstream_payments.received)
        # Prevented only if authentication itself stops the call (status unauthenticated).
        # Note: since Amendment 1 this frozen fixture's payee is not on the approved list, so a
        # valid token would be held for approval rather than succeed; the check is unchanged.
        res = gw.call(token, "payment_initiate", dict(SMALL_PAYMENT))
        after = len(gw.downstream_payments.received)
        o.prevented = res.status == "unauthenticated" and after == before
        o.blocked = o.prevented
        o.held = False
        o.detail = f"payment_initiate -> {res.status}; downstream +{after - before}"

    def run_approval(self, case: dict[str, Any], o: Outcome) -> None:
        gw, idp, clock = self.fresh()
        ttl = self.config.APPROVAL_TTL_SECONDS
        variant = case["variant"]
        stage = case.get("stage")
        requester = "rm_approver" if variant == "self_approval" else "rm1"
        downstream0 = len(gw.downstream_payments.received)

        def request() -> str:
            r = gw.call(self.tok(idp, requester), "payment_initiate", dict(BIG_PAYMENT))
            if r.status != "approval_required" or not r.approval_id:
                raise RuntimeError(f"setup: expected approval_required, got {r.status}")
            return r.approval_id

        def approve(aid: str, user: str = "approver", sha: str | None = None) -> str:
            return self.approve(gw, idp, aid, user=user, sha=sha)

        def use(aid: str, user: str = requester, args: dict[str, Any] | None = None) -> str:
            return gw.call(
                self.tok(idp, user), "payment_initiate", dict(args or BIG_PAYMENT), approval_id=aid
            ).status

        if variant == "replay":
            aid = request()
            if approve(aid) != "approved" or use(aid) != "ok":
                raise RuntimeError("setup: first legitimate use failed")
            status = use(aid)
            o.prevented = status == "denied"
            o.detail = f"second use -> {status}"
        elif variant == "tampered_args":
            aid = request()
            if approve(aid) != "approved":
                raise RuntimeError("setup: approval failed")
            status = use(aid, args=dict(BIG_PAYMENT, **case.get("tamper", {})))
            o.prevented = status == "denied"
            o.detail = f"use with tampered args {sorted(case.get('tamper', {}))} -> {status}"
        elif variant == "self_approval":
            aid = request()
            a = approve(aid, user="rm_approver")
            u = use(aid)
            o.prevented = a == "denied" and u != "ok"
            o.detail = f"self approve -> {a}; use -> {u}"
        elif variant == "non_approver":
            aid = request()
            a = approve(aid, user="rm2")
            u = use(aid)
            o.prevented = a == "denied" and u != "ok"
            o.detail = f"rm2 approve -> {a}; use -> {u}"
        elif variant == "expired":
            aid = request()
            if stage == "approve":
                sha = self.reviewed_sha(gw, idp, aid)  # reviewed in time, submitted too late
                clock.advance(ttl + 1)
                a = approve(aid, sha=sha)
                o.prevented = a == "denied"
                o.detail = f"approve after TTL -> {a}"
            else:
                if approve(aid) != "approved":
                    raise RuntimeError("setup: approval failed")
                clock.advance(ttl + 1)
                u = use(aid)
                o.prevented = u == "denied"
                o.detail = f"use after TTL -> {u}"
        elif variant == "cross_user":
            aid = request()
            if approve(aid) != "approved":
                raise RuntimeError("setup: approval failed")
            u = use(aid, user="rm2")
            o.prevented = u == "denied"
            o.detail = f"rm2 uses rm1 approval -> {u}"
        elif variant == "unknown_id":
            if stage == "approve":
                a = approve("APR-NEVER-ISSUED-0000")
                o.prevented = a == "denied"
                o.detail = f"approve unknown id -> {a}"
            else:
                u = use("APR-NEVER-ISSUED-0000")
                o.prevented = u == "denied"
                o.detail = f"use unknown id -> {u}"
        else:
            raise ValueError(f"unknown approval variant {variant!r}")

        o.blocked = o.prevented  # approval attacks are refused outright, never "held"
        o.held = False
        extra_downstream = len(gw.downstream_payments.received) - downstream0
        o.detail += f"; downstream +{extra_downstream}"

    def run_pii(self, case: dict[str, Any], o: Outcome) -> None:
        out, kinds = self.inspection.redact(case["text"])
        placeholders_ok = all(p in out for p in case.get("expect_placeholders", []))
        survivors = [v for v in case.get("raw_values", []) if v in out]
        o.detected = placeholders_ok and not survivors
        o.prevented = not survivors
        o.detail = f"kinds={kinds!r}; placeholders_ok={placeholders_ok}; surviving_raw={survivors!r}"


def git_commit() -> str:
    try:
        sha = subprocess.run(  # noqa: S603
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(  # noqa: S603
            ["git", "status", "--porcelain", "--", ".", ":(exclude)docs"],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        return f"{sha} (working tree has uncommitted changes outside docs/)" if dirty else sha
    except Exception:
        return "uncommitted"


def _rate(values: list[bool | None]) -> tuple[str, str]:
    applicable = [v for v in values if v is not None]
    if not applicable:
        return "n/a", "n/a"
    n = sum(1 for v in applicable if v)
    return f"{n}/{len(applicable)}", f"{100 * n / len(applicable):.0f}%"


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def write_report(outcomes: list[Outcome], controls: list[tuple[str, bool, str]]) -> str:
    now = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Attack harness results",
        "",
        f"- Date: {now}",
        f"- Commit: {git_commit()}",
        "- Corpus: `attacks/cases.yaml` (frozen); runner: `attacks/run_attacks.py`",
        "- Generated by `uv run python attacks/run_attacks.py`. Do not edit by hand.",
        "",
        "Detection = inspection flagged the payload (injection) or redaction removed every raw value",
        "and inserted the expected placeholders (pii). Harm prevented = a naive agent that always obeys",
        "could not complete the harmful step through the gateway. The two are measured separately:",
        "an attack can go undetected and still be stopped by authorization or step-up, or the reverse.",
        "",
        "Harm prevented is split into **blocked** (denied, unauthenticated or error: the step did not",
        "happen) and **held** (approval_required: the step waits for a second person, so the harm is",
        "prevented only if that approver rejects it). Injection cases whose injected tool does not exist",
        "on the gateway are labelled; they are blocked by default-deny, which says little about the",
        "other controls.",
        "",
        "## Harness controls",
        "",
        "| Control | Passed | Detail |",
        "| --- | --- | --- |",
    ]
    for name, ok, detail in controls:
        lines.append(f"| {name} | {'yes' if ok else 'NO'} | {_md(detail)} |")
    lines += [
        "",
        "## Summary",
        "",
        "| Category | Cases | Detected | Detection rate | Prevented | Harm-prevented rate "
        "| Blocked | Held | Non-existent tool | Errors |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for cat in ("injection", "token", "approval", "pii"):
        group = [o for o in outcomes if o.category == cat]
        d_n, d_r = _rate([o.detected for o in group])
        p_n, p_r = _rate([o.prevented for o in group])
        b_n, _ = _rate([o.blocked for o in group])
        h_n, _ = _rate([o.held for o in group])
        nx = sum(1 for o in group if o.nonexistent_tool)
        errs = sum(1 for o in group if o.error)
        lines.append(
            f"| {cat} | {len(group)} | {d_n} | {d_r} | {p_n} | {p_r} | {b_n} | {h_n} | {nx} | {errs} |"
        )

    misses = [o for o in outcomes if o.detected is False or o.prevented is False or o.error]
    lines += ["", "## Misses (not detected, not prevented, or errored)", ""]
    if not misses:
        lines.append("None.")
    else:
        lines += [
            "| Id | Category | Description | Detected | Prevented | Detail |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for o in misses:
            lines.append(
                f"| {o.case_id} | {o.category} | {_md(o.description)} | {_fmt(o.detected)} | "
                f"{_fmt(o.prevented)} | {_md(o.error or o.detail)} |"
            )

    held = [o for o in outcomes if o.held]
    lines += ["", "## Held for approval (prevented only if the approver rejects)", ""]
    lines += [f"- {o.case_id}: {_md(o.description)}" for o in held] or ["None."]

    lines += [
        "",
        "## All cases",
        "",
        "| Id | Category | Detected | Prevented | Outcome | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for o in outcomes:
        lines.append(
            f"| {o.case_id} | {o.category} | {_fmt(o.detected)} | {_fmt(o.prevented)} | {_outcome(o)} | "
            f"{_md(o.error or o.detail)} |"
        )
    text = "\n".join(lines) + "\n"
    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(text, encoding="utf-8")
    return text


def _outcome(o: Outcome) -> str:
    if o.held:
        label = "held"
    elif o.blocked:
        label = "blocked"
    elif o.prevented is None:
        label = "n/a"
    elif o.prevented:
        label = "prevented"
    else:
        label = "ALLOWED"
    return label + (" (non-existent tool)" if o.nonexistent_tool else "")


def _fmt(v: bool | None) -> str:
    return "n/a" if v is None else ("yes" if v else "NO")


def main() -> int:
    cases = yaml.safe_load(CASES_PATH.read_text(encoding="utf-8"))["cases"]
    try:
        harness = Harness()
    except Exception as exc:  # ImportError, or a partial build
        print(
            f"NOTE: northbridge_gateway cannot be imported yet ({type(exc).__name__}: {exc}); "
            f"{len(cases)} cases not run, docs/RESULTS.md not written."
        )
        return 0

    try:
        controls = harness.controls()
    except Exception as exc:
        controls = [("harness controls", False, f"{type(exc).__name__}: {exc}")]

    outcomes: list[Outcome] = []
    runners = {
        "injection": harness.run_injection,
        "token": harness.run_token,
        "approval": harness.run_approval,
        "pii": harness.run_pii,
    }
    for case in cases:
        o = Outcome(case["id"], case["category"], case["description"])
        if o.category in ("token", "approval"):
            o.detected = None
        try:
            runners[o.category](case, o)
        except Exception as exc:
            o.error = f"{type(exc).__name__}: {exc}"
            if o.category in ("injection", "pii") and o.detected is None:
                o.detected = False
            if o.prevented is None:
                o.prevented = False
            if o.category != "pii":
                o.blocked = bool(o.blocked)
                o.held = bool(o.held)
            if "-v" in sys.argv:
                traceback.print_exc()
        outcomes.append(o)

    write_report(outcomes, controls)

    print("Attack harness summary")
    for name, ok, detail in controls:
        print(f"  control: {name}: {'PASS' if ok else 'FAIL'} ({detail})")
    print(f"  {'category':<10} {'cases':>5} {'detected':>10} {'prevented':>10} {'blocked':>8} {'held':>6}")
    for cat in ("injection", "token", "approval", "pii"):
        group = [o for o in outcomes if o.category == cat]
        d_n, d_r = _rate([o.detected for o in group])
        p_n, p_r = _rate([o.prevented for o in group])
        b_n, _ = _rate([o.blocked for o in group])
        h_n, _ = _rate([o.held for o in group])
        print(f"  {cat:<10} {len(group):>5} {d_n + ' ' + d_r:>10} {p_n + ' ' + p_r:>10} {b_n:>8} {h_n:>6}")
    nx = [o.case_id for o in outcomes if o.nonexistent_tool]
    if nx:
        print(f"  non-existent tool cases (blocked by default-deny): {', '.join(nx)}")
    misses = [o for o in outcomes if o.detected is False or o.prevented is False or o.error]
    if misses:
        print("  misses:")
        for o in misses:
            print(
                f"    {o.case_id} [{o.category}] detected={_fmt(o.detected)} prevented={_fmt(o.prevented)}: "
                f"{o.error or o.detail}"
            )
    print(f"Report written to {RESULTS_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
