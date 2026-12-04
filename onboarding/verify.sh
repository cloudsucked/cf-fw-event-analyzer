#!/usr/bin/env bash
# ==============================================================================
# Cloudflare WAF Analyzer — Read-Only Onboarding Verification Script
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/onboard.env" ]]; then
  # shellcheck disable=SC1091
  set -a
  source "${SCRIPT_DIR}/onboard.env"
  set +a
fi

: "${CF_API_TOKEN:?CF_API_TOKEN is required}"
: "${TARGET_ACCOUNT_ID:?TARGET_ACCOUNT_ID is required}"

INGEST_URL="${INGEST_URL:-https://logpush.example.com}"
HPKE_PUBLIC_KEY="${HPKE_PUBLIC_KEY:-<YOUR_HPKE_PUBLIC_KEY_BASE64>}"
CF_API="https://api.cloudflare.com/client/v4"
CF_MANAGED_RULESET_ID="efb7b8c949ac4650a09736fc376e9aee"
OWASP_RULESET_ID="4814384a9e5d4991b9815dcfc25d2f1f"

cf_get() {
  curl -sS "${CF_API}$1" -H "Authorization: Bearer ${CF_API_TOKEN}"
}

fetch_all_active_zones() {
  local page=1 total_pages=1 combined='[]' page_json
  while [[ "$page" -le "$total_pages" ]]; do
    page_json="$(cf_get "/zones?account.id=${TARGET_ACCOUNT_ID}&status=active&per_page=50&page=${page}")"
    if [[ "$(echo "$page_json" | jq -r '.success')" != "true" ]]; then
      break
    fi
    combined="$(jq -cn --argjson acc "$combined" --argjson cur "$(echo "$page_json" | jq '.result // []')" '$acc + $cur')"
    total_pages="$(echo "$page_json" | jq -r '.result_info.total_pages // 1')"
    page=$((page + 1))
  done
  echo "$combined"
}

ALL_ZONES_ARRAY="$(fetch_all_active_zones)"

echo "=== WAF Analyzer Onboarding Verification (Account ${TARGET_ACCOUNT_ID}) ==="

# 1. Ingest Gateway Health
echo ""
echo "[1/4] Ingest Gateway (${INGEST_URL}/healthz)"
if curl -sS "${INGEST_URL}/healthz" | jq -e '.ok == true' >/dev/null 2>&1; then
  echo "  PASS  Ingest gateway healthy"
else
  echo "  FAIL  Ingest gateway unreachable"
fi

# 2. Logpush Jobs
echo ""
echo "[2/4] Logpush Jobs"
ACCT_LP="$(cf_get "/accounts/${TARGET_ACCOUNT_ID}/logpush/jobs" | jq -r '.result[]? | select(.name | startswith("waf-analyzer-")) | "  PASS  [account] \(.name) (dataset=\(.dataset), enabled=\(.enabled), last_complete=\(.last_complete // "pending"))"')"
if [[ -n "$ACCT_LP" ]]; then
  echo "$ACCT_LP"
else
  echo "$ALL_ZONES_ARRAY" | jq -c '.[]?' | while read -r z; do
    zid="$(echo "$z" | jq -r '.id')"
    zname="$(echo "$z" | jq -r '.name')"
    jobs="$(cf_get "/zones/${zid}/logpush/jobs" | jq -r --arg zn "$zname" '.result[]? | select(.name | startswith("waf-analyzer-")) | "  PASS  [\($zn)] \(.name) (dataset=\(.dataset), enabled=\(.enabled), last_complete=\(.last_complete // "pending"))"')"
    if [[ -n "$jobs" ]]; then
      echo "$jobs"
    else
      echo "  WARN  [${zname}] no waf-analyzer-* Logpush jobs found"
    fi
  done
fi

# 3. WAF Matched Payload Logging Public Key
echo ""
echo "[3/4] WAF Matched Payload Logging Public Key"
check_ep() {
  local label="$1" path="$2"
  local ep
  ep="$(cf_get "${path}/phases/http_request_firewall_managed/entrypoint")"
  if [[ "$(echo "$ep" | jq -r '.success')" != "true" ]]; then
    echo "  INFO  [${label}] no managed entrypoint"
    return 0
  fi
  echo "$ep" | jq -r --arg l "$label" --arg pk "$HPKE_PUBLIC_KEY" --arg m1 "$CF_MANAGED_RULESET_ID" --arg m2 "$OWASP_RULESET_ID" '
    .result.rules[]? | select(.action == "execute" and (.action_parameters.id == $m1 or .action_parameters.id == $m2)) |
    (if .action_parameters.id == $m1 then "CF Managed" else "OWASP Core" end) as $rs |
    (if (.action_parameters.matched_data.public_key // "") == $pk then "PASS" else "WARN" end) as $st |
    "  \($st)  [\($l)] \($rs) key=\(.action_parameters.matched_data.public_key // "missing")"
  '
}
check_ep "account-root" "/accounts/${TARGET_ACCOUNT_ID}/rulesets"
echo "$ALL_ZONES_ARRAY" | jq -c '.[]?' | while read -r z; do
  check_ep "$(echo "$z" | jq -r '.name')" "/zones/$(echo "$z" | jq -r '.id')/rulesets"
done

# 4. Passive Canary Rulesets
echo ""
echo "[4/4] Account-Level Passive Canary Rulesets"
RS_LIST="$(cf_get "/accounts/${TARGET_ACCOUNT_ID}/rulesets")"
for name in "WAF Analyzer — Canary Custom Rules" "WAF Analyzer — Canary Rate-Limit Rules"; do
  rid="$(echo "$RS_LIST" | jq -r --arg n "$name" '.result[]? | select(.name == $n) | .id' | head -n1)"
  if [[ -n "$rid" ]]; then
    echo "  PASS  Found '${name}' (id=${rid})"
  else
    echo "  WARN  Missing '${name}'"
  fi
done

echo ""
echo "Verification complete."
