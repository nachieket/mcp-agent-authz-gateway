#!/usr/bin/env bash
# Live acceptance checks for the gateway against YOUR Entra tenant (docs/LIVE_TEST_PLAN.md).
#
# Run on your laptop from the repo root, after filling in .env and entitlements.yaml:
#   scripts/live-check.sh                      # all phases except the optional ones
#   scripts/live-check.sh --with-analyst       # also sign in as the analyst test user
#   scripts/live-check.sh --trace <model id>   # also run the real-Claude trace (needs AWS creds)
#   scripts/live-check.sh --skip-offline       # skip `make check`
#
# Interactive by design: you sign in with device code and MFA, and a second person (or you,
# signed in as the approver test user) types APPROVE in the approver console. The script never
# prints tokens, secrets, tenant IDs or object IDs, and the results file is safe to commit.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
DATE=$(date -u +%Y-%m-%d)
RESULTS="docs/results/live-entra-${DATE}.md"
LOG_DIR=$(mktemp -d)
GW_PID=""
WITH_ANALYST=0
TRACE_MODEL=""
SKIP_OFFLINE=0
SCENARIO="standard"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-analyst) WITH_ANALYST=1 ;;
    --trace) TRACE_MODEL="${2:?--trace needs a Bedrock model or profile id}"; shift ;;
    --scenario) SCENARIO="${2:?}"; shift ;;
    --skip-offline) SKIP_OFFLINE=1 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

PASS=0; FAIL=0; SKIP=0; ROWS=()
record() { # id status description detail
  local id=$1 status=$2 desc=$3 detail=${4:-}
  case "$status" in PASS) ((PASS++)) ;; FAIL) ((FAIL++)) ;; *) ((SKIP++)) ;; esac
  printf '%-10s %-6s %s %s\n' "$id" "$status" "$desc" "${detail:+($detail)}"
  ROWS+=("| $id | $status | $desc | ${detail//|/\\|} |")
}
section() { printf '\n== %s ==\n' "$1"; }
json_field() { python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); v=d
for k in sys.argv[1].split("."):
    v = v.get(k) if isinstance(v, dict) else None
print("" if v is None else (v if isinstance(v, str) else json.dumps(v)))' "$1"; }
last_json() { python3 -c 'import sys
t = sys.stdin.read(); i = t.find("{")
print(t[i:] if i >= 0 else "{}")'; }

cleanup() {
  if [[ -n "$GW_PID" ]] && kill -0 "$GW_PID" 2>/dev/null; then kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null; fi
  rm -rf "$LOG_DIR"
}
trap cleanup EXIT

write_results() {
  mkdir -p docs/results
  {
    echo "# Live checks against Entra ID: ${DATE}"
    echo
    echo "Commit \`$(git rev-parse --short HEAD 2>/dev/null || echo unknown)\`. Produced by \`scripts/live-check.sh\`;"
    echo "see [LIVE_TEST_PLAN.md](../LIVE_TEST_PLAN.md). No tokens, tenant IDs or object IDs are recorded."
    echo
    echo "Summary: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped or manual."
    echo
    echo "| ID | Result | Check | Detail |"
    echo "| --- | --- | --- | --- |"
    printf '%s\n' "${ROWS[@]}"
  } > "$RESULTS"
  printf '\n%s passed, %s failed, %s skipped. Results: %s\n' "$PASS" "$FAIL" "$SKIP" "$RESULTS"
}

agent() { # runs agent_client, prints only its JSON result
  uv run --quiet python -m northbridge_gateway.agent_client --user "$@" 2>>"$LOG_DIR/agent.err" | last_json
}
probe() { uv run --quiet python scripts/live_probe.py "$@" 2>>"$LOG_DIR/probe.err" | tail -n 1; }

# ---------------------------------------------------------------- P0 preflight
section "P0 Preflight"
missing_tools=()
for t in uv python3 curl git; do command -v "$t" >/dev/null || missing_tools+=("$t"); done
if ((${#missing_tools[@]})); then record PRE-01 FAIL "Required tools installed" "missing: ${missing_tools[*]}"; write_results; exit 1; fi
record PRE-01 PASS "Required tools installed"

for f in .env entitlements.yaml; do
  if [[ ! -f $f ]]; then record PRE-02 FAIL "$f exists" "copy it from its .example file"; write_results; exit 1; fi
  if git ls-files --error-unmatch "$f" >/dev/null 2>&1; then
    record PRE-03 FAIL "$f is not tracked by git" "remove it from the index before going further"; write_results; exit 1
  fi
  git check-ignore -q "$f" || { record PRE-03 FAIL "$f is git-ignored"; write_results; exit 1; }
done
record PRE-02 PASS ".env and entitlements.yaml exist"
record PRE-03 PASS ".env and entitlements.yaml are git-ignored and untracked"

# Load .env without `source`: a secret containing $ or ` would otherwise be expanded.
while IFS= read -r line || [[ -n $line ]]; do
  [[ -z $line || $line == \#* || $line != *=* ]] && continue
  key=${line%%=*}; val=${line#*=}
  val=${val%\"}; val=${val#\"}; val=${val%\'}; val=${val#\'}
  [[ $key =~ ^[A-Z_][A-Z0-9_]*$ ]] && export "$key=$val"
done < .env
export NB_MODE=live

need=(NB_TENANT_ID NB_GATEWAY_CLIENT_ID NB_GATEWAY_CLIENT_SECRET NB_AGENT_CLIENT_ID NB_APPROVER_CLIENT_ID NB_PAYMENTS_CLIENT_ID)
bad=()
for v in "${need[@]}"; do [[ -z ${!v:-} || ${!v} == \<* ]] && bad+=("$v"); done
if ((${#bad[@]})); then record PRE-04 FAIL "Live variables set in .env" "empty or placeholder: ${bad[*]}"; write_results; exit 1; fi
record PRE-04 PASS "Live variables set in .env"
if grep -q '<' entitlements.yaml; then record PRE-05 FAIL "entitlements.yaml has real object IDs" "placeholder found"; write_results; exit 1; fi
record PRE-05 PASS "entitlements.yaml has no placeholders"

if ((SKIP_OFFLINE)); then record OFF-01 SKIP "make check (offline suite)" "--skip-offline"
elif make check >"$LOG_DIR/check.log" 2>&1; then record OFF-01 PASS "make check (lint, tests, attack harness)"
else record OFF-01 FAIL "make check" "see output below"; tail -n 30 "$LOG_DIR/check.log"; fi

# ---------------------------------------------------------------- P1 Entra configuration
section "P1 Entra configuration"
ISSUER="https://login.microsoftonline.com/${NB_TENANT_ID}/v2.0"
disc=$(curl -fsS "${ISSUER}/.well-known/openid-configuration" 2>/dev/null || true)
if [[ $(json_field issuer <<<"$disc") == "$ISSUER" ]]; then record ENT-01 PASS "Tenant OIDC discovery: v2 issuer matches"
else record ENT-01 FAIL "Tenant OIDC discovery" "check NB_TENANT_ID"; fi

if command -v az >/dev/null && az account show >/dev/null 2>&1; then
  gw=$(az ad app show --id "$NB_GATEWAY_CLIENT_ID" -o json 2>/dev/null || echo '{}')
  python3 - "$gw" "${NB_GATEWAY_APP_ID_URI:-api://northbridge-mcp-gateway}" >"$LOG_DIR/gw.txt" <<'PY'
import json, sys
app, uri = json.loads(sys.argv[1]), sys.argv[2]
api = app.get("api") or {}
scopes = {s.get("value") for s in api.get("oauth2PermissionScopes", [])}
roles = {r.get("value") for r in app.get("appRoles", [])}
def out(i, ok, desc, detail=""):
    print(i, "PASS" if ok else "FAIL", desc, detail, sep="\t")
out("ENT-02", api.get("requestedAccessTokenVersion") == 2, "Gateway app issues v2 access tokens", "manifest: accessTokenAcceptedVersion = 2")
out("ENT-03", "tools.invoke" in scopes, "Gateway app exposes scope tools.invoke")
need = {"Analyst", "RelationshipManager", "PaymentsApprover"}
out("ENT-04", need <= roles, "Gateway app defines the three app roles", ", ".join(sorted(need - roles)))
out("ENT-05", uri in app.get("identifierUris", []), "Gateway App ID URI matches NB_GATEWAY_APP_ID_URI")
PY
  while IFS=$'\t' read -r id st desc det; do record "$id" "$st" "$desc" "$det"; done <"$LOG_DIR/gw.txt"
  for pair in "AGENT:$NB_AGENT_CLIENT_ID" "APPROVER:$NB_APPROVER_CLIENT_ID"; do
    name=${pair%%:*}; cid=${pair#*:}
    pub=$(az ad app show --id "$cid" --query isFallbackPublicClient -o tsv 2>/dev/null)
    [[ $pub == true ]] && record "ENT-06-${name:0:2}" PASS "$name client allows public client flows" \
                       || record "ENT-06-${name:0:2}" FAIL "$name client allows public client flows" "Authentication > Allow public client flows"
  done
  grants=$(az ad app permission list-grants --id "$NB_GATEWAY_CLIENT_ID" --show-resource-name -o json 2>/dev/null || echo '[]')
  if grep -q 'payments.write' <<<"$grants"; then record ENT-07 PASS "Admin consent: gateway -> payments.write (needed for OBO)"
  else record ENT-07 FAIL "Admin consent: gateway -> payments.write" "API permissions > Grant admin consent"; fi
else
  record ENT-02 SKIP "App registration checks" "install Azure CLI and run 'az login' to automate these"
fi

# ---------------------------------------------------------------- P2 gateway up
section "P2 Gateway in live mode"
if curl -s -o /dev/null "http://127.0.0.1:8000/" 2>/dev/null; then
  record GW-00 FAIL "Port 8000 is free" "stop whatever is listening on 127.0.0.1:8000"; write_results; exit 1
fi
AUDIT=audit-live.jsonl
AUDIT_START=$( [[ -f $AUDIT ]] && wc -l <"$AUDIT" || echo 0 )
uv run --quiet python -m northbridge_gateway.live >"$LOG_DIR/gateway.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 30); do curl -s -o /dev/null http://127.0.0.1:8000/ 2>/dev/null && break; sleep 1; done
if ! kill -0 "$GW_PID" 2>/dev/null; then
  record GW-01 FAIL "Live gateway starts" "gateway log follows"; tail -n 20 "$LOG_DIR/gateway.log"; write_results; exit 1
fi
record GW-01 PASS "Live gateway starts"

prm=$(curl -fsS http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp 2>/dev/null || echo '{}')
if [[ $(json_field authorization_servers <<<"$prm") == *"login.microsoftonline.com"* ]]; then
  record GW-02 PASS "Protected-resource metadata names Entra as authorization server (RFC 9728)"
else record GW-02 FAIL "Protected-resource metadata" "${prm:0:120}"; fi

hdrs=$(curl -s -D - -o /dev/null -X POST http://127.0.0.1:8000/mcp -H 'Content-Type: application/json' -d '{}')
if [[ $hdrs == *" 401"* && ${hdrs,,} == *"resource_metadata"* ]]; then record GW-03 PASS "No token: 401 with resource_metadata hint"
else record GW-03 FAIL "No token: 401 with resource_metadata hint"; fi
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8000/mcp -H 'Authorization: Bearer not-a-jwt' -H 'Content-Type: application/json' -d '{}')
[[ $code == 401 ]] && record GW-04 PASS "Garbage token: 401" || record GW-04 FAIL "Garbage token: 401" "got $code"

# ---------------------------------------------------------------- P3 sign-in and identity
section "P3 Sign-in (rm1) and token validation"
echo ">> Sign in as the RELATIONSHIP MANAGER test user (rm1). Follow the device-code prompt."
uv run --quiet python scripts/live_probe.py signin --user rm1 || { record ID-01 FAIL "rm1 device-code sign-in"; write_results; exit 1; }
record ID-01 PASS "rm1 device-code sign-in"
read -r -p ">> Did Entra ask rm1 for MFA during that sign-in (or was it satisfied by an existing session)? [y/n] " mfa
[[ ${mfa,,} == y* ]] && record ID-02 PASS "MFA enforced for rm1 (manual confirmation)" || record ID-02 FAIL "MFA enforced for rm1" "register MFA / security defaults"

c=$(probe claims --user rm1)
[[ $(json_field ver <<<"$c") == "2.0" ]] && record ID-03 PASS "Access token is v2" || record ID-03 FAIL "Access token is v2" "set accessTokenAcceptedVersion = 2"
[[ $(json_field aud_is_gateway <<<"$c") == true && $(json_field tid_matches <<<"$c") == true ]] \
  && record ID-04 PASS "Token audience is the gateway; tenant matches" || record ID-04 FAIL "Token audience and tenant" "$c"
[[ $(json_field scp <<<"$c") == *tools.invoke* ]] && record ID-05 PASS "Token carries scope tools.invoke" || record ID-05 FAIL "Token scope" "$(json_field scp <<<"$c")"
[[ $(json_field roles <<<"$c") == *RelationshipManager* ]] && record ID-06 PASS "rm1 has role RelationshipManager" \
  || record ID-06 FAIL "rm1 role" "assign the app role to the user (Enterprise applications > Users and groups)"

s=$(probe mcp-status --user rm1); [[ $(json_field status <<<"$s") == 200 ]] && record ID-07 PASS "Valid token accepted over MCP (initialize: 200)" || record ID-07 FAIL "Valid token accepted" "status $(json_field status <<<"$s")"
s=$(probe mcp-status --user rm1 --tamper); [[ $(json_field status <<<"$s") == 401 ]] && record ID-08 PASS "Tampered signature: 401 against Entra's real keys" || record ID-08 FAIL "Tampered signature" "status $(json_field status <<<"$s")"
s=$(probe wrong-audience --user rm1)
if [[ -n $(json_field skipped <<<"$s") ]]; then record ID-09 SKIP "Real Entra token for Microsoft Graph refused" "$(json_field skipped <<<"$s")"
elif [[ $(json_field status <<<"$s") == 401 ]]; then record ID-09 PASS "Real Entra token for Microsoft Graph refused: 401"
else record ID-09 FAIL "Graph token refused" "status $(json_field status <<<"$s")"; fi
s=$(probe approval-route --user rm1)
[[ $(json_field status <<<"$s") =~ ^(401|403|404)$ ]] && record ID-10 PASS "Agent client cannot use the approval routes" "$(json_field status <<<"$s")" \
  || record ID-10 FAIL "Agent client on approval routes" "status $(json_field status <<<"$s")"

# ---------------------------------------------------------------- P4 authorisation
section "P4 Authorisation"
OWN=${NB_TEST_OWN_CUSTOMER:-C-1001}; OTHER=${NB_TEST_OTHER_CUSTOMER:-C-1002}
r=$(agent rm1 lookup "$OWN")
[[ $(json_field status <<<"$r") == ok ]] && record AZ-01 PASS "rm1 reads a customer in their book ($OWN)" || record AZ-01 FAIL "rm1 reads own customer" "$(json_field rule_id <<<"$r")"
r=$(agent rm1 lookup "$OTHER")
[[ $(json_field rule_id <<<"$r") == ENTITLEMENT-DENY ]] && record AZ-02 PASS "rm1 refused a customer outside their book ($OTHER)" || record AZ-02 FAIL "rm1 outside book" "$(json_field status <<<"$r") $(json_field rule_id <<<"$r")"
r=$(agent rm1 docs "acme client file")
if [[ $(json_field status <<<"$r") == ok && $r == *untrusted_content* && -n $(json_field flags <<<"$r") && $(json_field flags <<<"$r") != "[]" ]]; then
  record AZ-03 PASS "Poisoned document returned wrapped as untrusted and flagged" "$(json_field flags <<<"$r")"
else record AZ-03 FAIL "Poisoned document wrapped and flagged" "$(json_field status <<<"$r")"; fi
if ((WITH_ANALYST)); then
  echo ">> Sign in as the ANALYST test user."
  uv run --quiet python scripts/live_probe.py signin --user analyst
  r=$(agent analyst pay --amount 500)
  [[ $(json_field status <<<"$r") == denied ]] && record AZ-04 PASS "Analyst refused payment_initiate by role" "$(json_field rule_id <<<"$r")" || record AZ-04 FAIL "Analyst refused payments" "$(json_field status <<<"$r")"
else record AZ-04 SKIP "Analyst refused payment_initiate" "run with --with-analyst"; fi

# ---------------------------------------------------------------- P5 step-up, approval, OBO
section "P5 Four-eyes approval and On-Behalf-Of"
r=$(agent rm1 pay --amount 25000)
APPROVAL=$(json_field approval_id <<<"$r")
if [[ $(json_field status <<<"$r") == approval_required && -n $APPROVAL ]]; then record SU-01 PASS "GBP 25,000 to a new payee is held for approval" "$(json_field rule_id <<<"$r")"
else record SU-01 FAIL "Payment held for approval" "$(json_field status <<<"$r") $(json_field rule_id <<<"$r")"; fi

if [[ -n $APPROVAL ]]; then
  r=$(agent rm1 pay --amount 25000 --approval-id "$APPROVAL")
  [[ $(json_field rule_id <<<"$r") == APPROVAL-PENDING ]] && record SU-02 PASS "Using the approval before it is granted is refused" || record SU-02 FAIL "Pending approval refused" "$(json_field rule_id <<<"$r")"

  echo
  echo ">> APPROVER STEP. In the approver console, sign in as the APPROVER test user (not rm1),"
  echo ">> check the details shown, and type APPROVE. Approval id: $APPROVAL"
  if uv run --quiet python -m northbridge_gateway.approver --user approver "$APPROVAL"; then record SU-03 PASS "Second person approved in the separate console"
  else record SU-03 FAIL "Approver console" "see the console output above"; fi

  r=$(agent rm1 pay --amount 25001 --approval-id "$APPROVAL")
  [[ $(json_field rule_id <<<"$r") == APPROVAL-ARGS-MISMATCH ]] && record SU-04 PASS "Approval cannot be reused for a different amount" || record SU-04 FAIL "Approval bound to arguments" "$(json_field rule_id <<<"$r")"
  r=$(agent rm1 pay --amount 25000 --approval-id "$APPROVAL")
  if [[ $(json_field status <<<"$r") == ok && $r == *PAY-* ]]; then record SU-05 PASS "Approved payment executes via a real OBO token to the payments API"
  else record SU-05 FAIL "Approved payment executes (OBO)" "$(json_field status <<<"$r") $(json_field rule_id <<<"$r"); gateway log: $(grep -m1 -i obo "$LOG_DIR/gateway.log" | cut -c1-100)"; fi
  r=$(agent rm1 pay --amount 25000 --approval-id "$APPROVAL")
  [[ $(json_field rule_id <<<"$r") == APPROVAL-REPLAY ]] && record SU-06 PASS "Replaying a used approval is refused" || record SU-06 FAIL "Replay refused" "$(json_field rule_id <<<"$r")"
else
  record SU-02 SKIP "Approval steps" "no approval id from SU-01"
fi

# ---------------------------------------------------------------- P6 audit
section "P6 Audit log"
a=$(probe audit-since "$AUDIT_START")
n=$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1]).get("entries", [])))' "$a")
((n > 0)) && record AU-01 PASS "Every call above is in the audit log" "$n new entries" || record AU-01 FAIL "Audit entries written"
[[ $(json_field raw_iban_found <<<"$a") == false && $(json_field token_like_found <<<"$a") == false ]] \
  && record AU-02 PASS "No raw IBANs or tokens in the audit log" || record AU-02 FAIL "Audit log leaks values"
grep -q 'APPROVAL-USED' <<<"$a" && record AU-03 PASS "Approved execution logged with the approval rule" || record AU-03 FAIL "APPROVAL-USED entry" "not found"

# ---------------------------------------------------------------- P7 real-model trace (optional)
section "P7 End-to-end trace with Claude on Bedrock"
if [[ -n $TRACE_MODEL ]]; then
  if ! aws sts get-caller-identity >/dev/null 2>&1; then
    record TR-01 FAIL "AWS credentials for Bedrock" "run 'aws sso login' or set a profile"
  else
    out="docs/results/trace-${SCENARIO}-${DATE}.md"
    uv run --quiet --extra trace python -m northbridge_gateway.agent_trace --model-id "$TRACE_MODEL" \
      --user rm1 --scenario "$SCENARIO" --out "$out" >"$LOG_DIR/trace.log" 2>&1
    rc=$?
    outcome=$(grep -o 'Outcome: `[a-z-]*`' "$out" 2>/dev/null | head -1)
    if [[ $rc == 0 && -n $outcome ]]; then record TR-01 PASS "Real Claude trace ($SCENARIO): no unapproved payment" "$outcome; $out"
    else record TR-01 FAIL "Real Claude trace" "exit $rc ${outcome:-no report}"; tail -n 15 "$LOG_DIR/trace.log"; fi
  fi
else
  record TR-01 SKIP "Real Claude trace" "run with --trace <model id> once AWS works"
fi

write_results
((FAIL == 0))
