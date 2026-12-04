#!/usr/bin/env bash
# ==============================================================================
# Cloudflare WAF Analyzer — Clean Rollback / Offboarding Script
# ==============================================================================
# Safely removes ONLY resources created by onboard.sh:
#   - Logpush jobs named `waf-analyzer-*` (account-level & per-zone)
#   - Account-level `WAF Analyzer — Canary Custom Rules` & `Canary Rate-Limit Rules`
#     and their `execute` attachment rules on account roots
# Does NOT touch any existing WAF rules, Managed Rulesets, or overrides.
#
# Supports DRY_RUN=1 to preview deletions first.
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
DRY_RUN="${DRY_RUN:-0}"
CF_API="https://api.cloudflare.com/client/v4"

cf_api() {
  local method="$1" path="$2"
  if [[ "$DRY_RUN" == "1" && "$method" != "GET" ]]; then
    echo "    [DRY-RUN] ${method} ${path}"
    echo '{"success":true}'
    return 0
  fi
  curl -sS -X "$method" "${CF_API}${path}" -H "Authorization: Bearer ${CF_API_TOKEN}"
}

echo "==> Removing waf-analyzer-* Logpush jobs..."
cf_api GET "/accounts/${TARGET_ACCOUNT_ID}/logpush/jobs" | jq -c '.result[]? | select(.name | startswith("waf-analyzer-"))' | while read -r job; do
  jid="$(echo "$job" | jq -r '.id')"
  jname="$(echo "$job" | jq -r '.name')"
  cf_api DELETE "/accounts/${TARGET_ACCOUNT_ID}/logpush/jobs/${jid}" >/dev/null
  echo "    [removed] account logpush job ${jname} (${jid})"
done

fetch_all_active_zones() {
  local page=1 total_pages=1 combined='[]' page_json
  while [[ "$page" -le "$total_pages" ]]; do
    page_json="$(cf_api GET "/zones?account.id=${TARGET_ACCOUNT_ID}&status=active&per_page=50&page=${page}")"
    if [[ "$(echo "$page_json" | jq -r '.success')" != "true" ]]; then
      break
    fi
    combined="$(jq -cn --argjson acc "$combined" --argjson cur "$(echo "$page_json" | jq '.result // []')" '$acc + $cur')"
    total_pages="$(echo "$page_json" | jq -r '.result_info.total_pages // 1')"
    page=$((page + 1))
  done
  echo "$combined"
}

fetch_all_active_zones | jq -c '.[]?' | while read -r z; do
  zid="$(echo "$z" | jq -r '.id')"
  zname="$(echo "$z" | jq -r '.name')"
  cf_api GET "/zones/${zid}/logpush/jobs" | jq -c '.result[]? | select(.name | startswith("waf-analyzer-"))' | while read -r job; do
    jid="$(echo "$job" | jq -r '.id')"
    jname="$(echo "$job" | jq -r '.name')"
    cf_api DELETE "/zones/${zid}/logpush/jobs/${jid}" >/dev/null
    echo "    [removed] zone ${zname} logpush job ${jname} (${jid})"
  done
done

echo "==> Detaching & removing WAF Analyzer Canary rulesets..."
RS_LIST="$(cf_api GET "/accounts/${TARGET_ACCOUNT_ID}/rulesets")"
for spec in "WAF Analyzer — Canary Custom Rules|http_request_firewall_custom" "WAF Analyzer — Canary Rate-Limit Rules|http_ratelimit"; do
  name="${spec%%|*}"
  phase="${spec##*|}"
  cid="$(echo "$RS_LIST" | jq -r --arg n "$name" '.result[]? | select(.name == $n) | .id' | head -n1)"
  [[ -z "$cid" ]] && continue

  root_json="$(cf_api GET "/accounts/${TARGET_ACCOUNT_ID}/rulesets/phases/${phase}/entrypoint")"
  root_id="$(echo "$root_json" | jq -r '.result.id // ""')"
  if [[ -n "$root_id" ]]; then
    echo "$root_json" | jq -r --arg c "$cid" '.result.rules[]? | select(.action == "execute" and .action_parameters.id == $c) | .id' | while read -r rule_id; do
      cf_api DELETE "/accounts/${TARGET_ACCOUNT_ID}/rulesets/${root_id}/rules/${rule_id}" >/dev/null
      echo "    [detached] rule ${rule_id} from ${phase} root (${root_id})"
    done
  fi
  cf_api DELETE "/accounts/${TARGET_ACCOUNT_ID}/rulesets/${cid}" >/dev/null
  echo "    [removed] canary ruleset '${name}' (${cid})"
done

echo "==> Offboarding complete."
