#!/usr/bin/env bash
# ==============================================================================
# Cloudflare WAF Analyzer — Account Onboarding Script
# ==============================================================================
# Idempotently configures:
#   1. Logpush jobs (firewall_events + security_first http_requests)
#      - Tries Account-Level first; automatically falls back to per-zone jobs
#      - Falls back to basic fields if Bot Management / Attack Score not entitled
#   2. WAF Matched Payload Logging public key (X25519)
#      - Registers public key per zone & attaches matched_data.public_key to
#        Cloudflare Managed Ruleset and OWASP Core Ruleset (preserves overrides)
#   3. Account-Level Passive Canary Rulesets (100% log-only, zero blocking)
#      - 16 Custom Canary rules (rulesets/canary-custom-rules.json; optional entitlement rules auto-fallback)
#      - 6 Rate-Limit Canary rules (rulesets/canary-rate-limit-rules.json)
#
# Usage:
#   cp onboard.env.example onboard.env && $EDITOR onboard.env
#   DRY_RUN=1 ./onboard.sh   # preview without mutating Cloudflare
#   ./onboard.sh             # apply configuration
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "${SCRIPT_DIR}/onboard.env" ]]; then
  # shellcheck disable=SC1091
  set -a
  source "${SCRIPT_DIR}/onboard.env"
  set +a
fi

: "${CF_API_TOKEN:?CF_API_TOKEN is required (set in env or onboard.env)}"
: "${TARGET_ACCOUNT_ID:?TARGET_ACCOUNT_ID is required (set in env or onboard.env)}"
: "${INGEST_SECRET:?INGEST_SECRET is required (set in env or onboard.env)}"

INGEST_URL="${INGEST_URL:-https://logpush.example.com}"
HPKE_PUBLIC_KEY="${HPKE_PUBLIC_KEY:-<YOUR_HPKE_PUBLIC_KEY_BASE64>}"
ZONES="${ZONES:-}"
EXCLUDE_ZONES="${EXCLUDE_ZONES:-}"
SKIP_PAYLOAD_KEY="${SKIP_PAYLOAD_KEY:-0}"
SKIP_CANARIES="${SKIP_CANARIES:-0}"
SKIP_RATE_LIMIT_CANARIES="${SKIP_RATE_LIMIT_CANARIES:-0}"
DRY_RUN="${DRY_RUN:-0}"

CF_API="https://api.cloudflare.com/client/v4"
CF_MANAGED_RULESET_ID="efb7b8c949ac4650a09736fc376e9aee"
OWASP_RULESET_ID="4814384a9e5d4991b9815dcfc25d2f1f"

for bin in curl jq; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: '$bin' is required." >&2; exit 1; }
done

cf_api() {
  local method="$1" path="$2" data="${3:-}"
  if [[ "$DRY_RUN" == "1" && "$method" != "GET" ]]; then
    echo "    [DRY-RUN] ${method} ${path}" >&2
    echo '{"success":true,"result":{"id":"dry-run"}}'
    return 0
  fi
  if [[ -n "$data" ]]; then
    curl -sS -X "$method" "${CF_API}${path}" \
      -H "Authorization: Bearer ${CF_API_TOKEN}" \
      -H "Content-Type: application/json" \
      --data "$data"
  else
    curl -sS -X "$method" "${CF_API}${path}" \
      -H "Authorization: Bearer ${CF_API_TOKEN}"
  fi
}

urlencode() {
  jq -rn --arg v "$1" '$v|@uri'
}

ENCODED_SECRET="$(urlencode "$INGEST_SECRET")"
FW_DEST="${INGEST_URL}/v1/firewall-events?header_Authorization=Bearer%20${ENCODED_SECRET}&header_X-Source-Account-Id=${TARGET_ACCOUNT_ID}"
HTTP_DEST="${INGEST_URL}/v1/http-requests?header_Authorization=Bearer%20${ENCODED_SECRET}&header_X-Source-Account-Id=${TARGET_ACCOUNT_ID}"

# ------------------------------------------------------------------------------
# 0. Pre-flight check & zone discovery
# ------------------------------------------------------------------------------
echo "==> Step 0: Checking ingest gateway & discovering zones in account ${TARGET_ACCOUNT_ID}..."
HEALTH="$(curl -sS "${INGEST_URL}/healthz" || true)"
if [[ "$(echo "$HEALTH" | jq -r '.ok // false' 2>/dev/null)" == "true" ]]; then
  echo "    [ok]   Ingest gateway reachable: ${INGEST_URL}"
else
  echo "    [warn] Could not verify ${INGEST_URL}/healthz (continuing)"
fi

fetch_all_active_zones() {
  local page=1 total_pages=1 combined='[]' page_json
  while [[ "$page" -le "$total_pages" ]]; do
    page_json="$(cf_api GET "/zones?account.id=${TARGET_ACCOUNT_ID}&status=active&per_page=50&page=${page}")"
    if [[ "$(echo "$page_json" | jq -r '.success')" != "true" ]]; then
      echo "ERROR listing zones (page ${page}): $(echo "$page_json" | jq -c '.errors')" >&2
      return 1
    fi
    combined="$(jq -cn --argjson acc "$combined" --argjson cur "$(echo "$page_json" | jq '.result // []')" '$acc + $cur')"
    total_pages="$(echo "$page_json" | jq -r '.result_info.total_pages // 1')"
    page=$((page + 1))
  done
  echo "$combined"
}

ALL_ZONES_ARRAY="$(fetch_all_active_zones)"

TARGET_ZONES_JSON="$(echo "$ALL_ZONES_ARRAY" | jq --arg allow "$ZONES" --arg excl "$EXCLUDE_ZONES" '
  ($allow | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))) as $allowList |
  ($excl  | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))) as $exclList |
  [.[] | select(
    (($allowList | length) == 0 or (.name as $n | $allowList | index($n) != null))
    and (.name as $n | $exclList | index($n) == null)
  ) | {id, name}]
')"

ZONE_COUNT="$(echo "$TARGET_ZONES_JSON" | jq 'length')"
if [[ "$ZONE_COUNT" -eq 0 ]]; then
  echo "ERROR: No active zones matched ZONES/EXCLUDE_ZONES filter." >&2
  exit 1
fi
echo "    Target zones (${ZONE_COUNT}): $(echo "$TARGET_ZONES_JSON" | jq -r 'map(.name) | join(", ")')"

# ------------------------------------------------------------------------------
# 1. Logpush Jobs (Account-level preferred; per-zone fallback)
# ------------------------------------------------------------------------------
FW_FIELDS="$(jq -c '.output_options.field_names' "${SCRIPT_DIR}/logpush/firewall-events.json")"
FW_FIELDS_BASIC='["Action","ClientASN","ClientCountry","ClientIP","ClientRequestHost","ClientRequestMethod","ClientRequestPath","ClientRequestQuery","ClientRequestUserAgent","Datetime","Description","EdgeResponseStatus","Kind","MatchIndex","Metadata","OriginResponseStatus","RayID","Ref","RuleID","Source","ZoneName"]'

HTTP_FIELDS="$(jq -c '.output_options.field_names' "${SCRIPT_DIR}/logpush/http-requests-security.json")"
HTTP_FIELDS_BASIC='["CacheCacheStatus","ClientASN","ClientCountry","ClientIP","ClientRequestHost","ClientRequestMethod","ClientRequestPath","ClientRequestURI","ClientRequestUserAgent","EdgeEndTimestamp","EdgeResponseStatus","EdgeStartTimestamp","OriginResponseStatus","RayID","SecurityAction","SecurityActions","SecurityRuleID","SecurityRuleIDs","SecuritySources","ZoneName"]'

HTTP_FILTER_FULL="$(jq -r '.filter' "${SCRIPT_DIR}/logpush/http-requests-security.json")"
HTTP_FILTER_BASIC='{"where":{"or":[{"key":"SecurityAction","operator":"!eq","value":""},{"key":"SecuritySources","operator":"contains","value":"firewallManaged"},{"key":"SecuritySources","operator":"contains","value":"waf"},{"key":"EdgeResponseStatus","operator":"geq","value":400}]}}'

create_logpush_job() {
  local scope_path="$1" name="$2" dataset="$3" dest="$4" fields_json="$5" filter_str="${6:-}"
  local existing
  existing="$(cf_api GET "${scope_path}/logpush/jobs" | jq -r --arg n "$name" '.result[]? | select(.name == $n) | .id' | head -n1)"
  if [[ -n "$existing" ]]; then
    echo "    [skip] Logpush job '${name}' already exists (id=${existing})"
    return 0
  fi

  local payload
  if [[ -n "$filter_str" ]]; then
    payload="$(jq -n --arg name "$name" --arg dataset "$dataset" --arg dest "$dest" \
      --argjson fields "$fields_json" --arg filter "$filter_str" '{
        name: $name, dataset: $dataset, enabled: true, destination_conf: $dest,
        max_upload_bytes: 5000000, max_upload_interval_seconds: 30,
        filter: $filter,
        output_options: { output_type: "ndjson", timestamp_format: "rfc3339", field_names: $fields }
      }')"
  else
    payload="$(jq -n --arg name "$name" --arg dataset "$dataset" --arg dest "$dest" \
      --argjson fields "$fields_json" '{
        name: $name, dataset: $dataset, enabled: true, destination_conf: $dest,
        max_upload_bytes: 5000000, max_upload_interval_seconds: 30,
        output_options: { output_type: "ndjson", timestamp_format: "rfc3339", field_names: $fields }
      }')"
  fi

  local res
  res="$(cf_api POST "${scope_path}/logpush/jobs" "$payload")"
  if [[ "$(echo "$res" | jq -r '.success')" == "true" ]]; then
    echo "    [ok]   Created Logpush job '${name}' (id=$(echo "$res" | jq -r '.result.id // "dry-run"'))"
    return 0
  fi
  return 1
}

echo "==> Step 1: Configuring Logpush jobs..."
ACCOUNT_LP_OK=0
if [[ -z "$ZONES" && -z "$EXCLUDE_ZONES" ]]; then
  if create_logpush_job "/accounts/${TARGET_ACCOUNT_ID}" "waf-analyzer-firewall-events-acct" "firewall_events" "$FW_DEST" "$FW_FIELDS" ""; then
    create_logpush_job "/accounts/${TARGET_ACCOUNT_ID}" "waf-analyzer-http-requests-acct" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS" "$HTTP_FILTER_FULL" \
      || create_logpush_job "/accounts/${TARGET_ACCOUNT_ID}" "waf-analyzer-http-requests-acct" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS_BASIC" "$HTTP_FILTER_BASIC"
    ACCOUNT_LP_OK=1
  fi
fi

if [[ "$ACCOUNT_LP_OK" -eq 0 ]]; then
  echo "    Configuring per-zone Logpush jobs..."
  echo "$TARGET_ZONES_JSON" | jq -c '.[]' | while read -r z; do
    zid="$(echo "$z" | jq -r '.id')"
    zname="$(echo "$z" | jq -r '.name')"
    slug="${zname//./-}"
    create_logpush_job "/zones/${zid}" "waf-analyzer-firewall-events-${slug}" "firewall_events" "$FW_DEST" "$FW_FIELDS" "" \
      || create_logpush_job "/zones/${zid}" "waf-analyzer-firewall-events-${slug}" "firewall_events" "$FW_DEST" "$FW_FIELDS_BASIC" ""
    create_logpush_job "/zones/${zid}" "waf-analyzer-http-requests-${slug}" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS" "$HTTP_FILTER_FULL" \
      || create_logpush_job "/zones/${zid}" "waf-analyzer-http-requests-${slug}" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS_BASIC" "$HTTP_FILTER_BASIC"
  done
fi

# ------------------------------------------------------------------------------
# 2. WAF Matched Payload Logging Public Key (HPKE X25519)
# ------------------------------------------------------------------------------
patch_managed_entrypoint_key() {
  local label="$1" base_path="$2"
  local ep_json rs_id
  ep_json="$(cf_api GET "${base_path}/phases/http_request_firewall_managed/entrypoint")"
  if [[ "$(echo "$ep_json" | jq -r '.success')" != "true" ]]; then
    echo "    [skip] ${label}: no http_request_firewall_managed entrypoint"
    return 0
  fi
  rs_id="$(echo "$ep_json" | jq -r '.result.id')"
  echo "$ep_json" | jq -c --arg m1 "$CF_MANAGED_RULESET_ID" --arg m2 "$OWASP_RULESET_ID" '
    .result.rules[]? | select(.action == "execute" and (.action_parameters.id == $m1 or .action_parameters.id == $m2))
  ' | while read -r rule; do
    local rid current_key body res
    rid="$(echo "$rule" | jq -r '.id')"
    current_key="$(echo "$rule" | jq -r '.action_parameters.matched_data.public_key // ""')"
    if [[ "$current_key" == "$HPKE_PUBLIC_KEY" ]]; then
      echo "    [skip] ${label} rule ${rid}: matched_data.public_key already set"
      continue
    fi
    body="$(echo "$rule" | jq --arg pk "$HPKE_PUBLIC_KEY" '{
      action, expression, enabled, description: (.description // ""), ref,
      action_parameters: (.action_parameters + { matched_data: { public_key: $pk } })
    }')"
    res="$(cf_api PATCH "${base_path}/${rs_id}/rules/${rid}" "$body")"
    if [[ "$(echo "$res" | jq -r '.success')" == "true" ]]; then
      echo "    [ok]   ${label} rule ${rid}: attached matched_data.public_key"
    else
      echo "    [warn] ${label} rule ${rid}: $(echo "$res" | jq -c '.errors')"
    fi
  done
}

if [[ "$SKIP_PAYLOAD_KEY" != "1" ]]; then
  echo "==> Step 2: Installing WAF Matched Payload Logging public key..."
  patch_managed_entrypoint_key "account-root" "/accounts/${TARGET_ACCOUNT_ID}/rulesets"
  echo "$TARGET_ZONES_JSON" | jq -c '.[]' | while read -r z; do
    zid="$(echo "$z" | jq -r '.id')"
    zname="$(echo "$z" | jq -r '.name')"
    cf_api PUT "/zones/${zid}/firewall/payload_logging/key" \
      "$(jq -n --arg pk "$HPKE_PUBLIC_KEY" '{public_key: $pk}')" >/dev/null || true
    patch_managed_entrypoint_key "$zname" "/zones/${zid}/rulesets"
  done
fi

# ------------------------------------------------------------------------------
# 3. Account-Level Passive Canary Rulesets (log-only)
# ------------------------------------------------------------------------------
deploy_canary_ruleset() {
  local json_file="$1" phase="$2" zone_expr="$3"
  local rs_name existing_id payload_full payload_core res rs_id

  rs_name="$(jq -r '.name' "$json_file")"
  existing_id="$(cf_api GET "/accounts/${TARGET_ACCOUNT_ID}/rulesets" | jq -r --arg n "$rs_name" '.result[]? | select(.name == $n) | .id' | head -n1)"

  # Strip internal `entitlement` annotation before sending to Cloudflare API
  payload_full="$(jq '{name, description, kind, phase, rules: [.rules[] | del(.entitlement)]}' "$json_file")"
  payload_core="$(jq '{name, description, kind, phase, rules: [.rules[] | select(.entitlement == null) | del(.entitlement)]}' "$json_file")"

  if [[ -n "$existing_id" ]]; then
    echo "    [skip] Ruleset '${rs_name}' already exists (id=${existing_id})"
    rs_id="$existing_id"
  else
    res="$(cf_api POST "/accounts/${TARGET_ACCOUNT_ID}/rulesets" "$payload_full")"
    if [[ "$(echo "$res" | jq -r '.success')" == "true" ]]; then
      rs_id="$(echo "$res" | jq -r '.result.id')"
      echo "    [ok]   Created '${rs_name}' (all rules, id=${rs_id})"
    else
      echo "    [info] Full ruleset rejected (optional entitlement missing); retrying core rules..."
      res="$(cf_api POST "/accounts/${TARGET_ACCOUNT_ID}/rulesets" "$payload_core")"
      if [[ "$(echo "$res" | jq -r '.success')" == "true" ]]; then
        rs_id="$(echo "$res" | jq -r '.result.id')"
        echo "    [ok]   Created '${rs_name}' (core rules, id=${rs_id})"
      else
        echo "    [warn] Could not create '${rs_name}': $(echo "$res" | jq -c '.errors')"
        return 0
      fi
    fi
  fi

  if [[ -n "${rs_id:-}" && "$rs_id" != "null" ]]; then
    local root_json root_id already_attached attach_body attach_res
    root_json="$(cf_api GET "/accounts/${TARGET_ACCOUNT_ID}/rulesets/phases/${phase}/entrypoint")"
    root_id="$(echo "$root_json" | jq -r '.result.id // ""')"
    already_attached="$(echo "$root_json" | jq -r --arg cid "$rs_id" '.result.rules[]? | select(.action == "execute" and .action_parameters.id == $cid) | .id' | head -n1)"

    if [[ -n "$already_attached" ]]; then
      echo "    [skip] '${rs_name}' already attached to account root ${phase} (rule=${already_attached})"
    elif [[ -n "$root_id" ]]; then
      attach_body="$(jq -n --arg cid "$rs_id" --arg expr "$zone_expr" --arg desc "Execute ${rs_name}" '{
        action: "execute",
        expression: $expr,
        enabled: true,
        description: $desc,
        action_parameters: { id: $cid, version: "latest" }
      }')"
      attach_res="$(cf_api POST "/accounts/${TARGET_ACCOUNT_ID}/rulesets/${root_id}/rules" "$attach_body")"
      if [[ "$(echo "$attach_res" | jq -r '.success')" == "true" ]]; then
        echo "    [ok]   Attached '${rs_name}' to account root ${phase} (${root_id})"
      else
        echo "    [warn] Failed attaching '${rs_name}': $(echo "$attach_res" | jq -c '.errors')"
      fi
    else
      echo "    [info] No existing account root for ${phase}; creating root entrypoint..."
      attach_body="$(jq -n --arg cid "$rs_id" --arg expr "$zone_expr" --arg phase "$phase" --arg desc "Execute ${rs_name}" '{
        name: "root",
        kind: "root",
        phase: $phase,
        rules: [{
          action: "execute",
          expression: $expr,
          enabled: true,
          description: $desc,
          action_parameters: { id: $cid, version: "latest" }
        }]
      }')"
      attach_res="$(cf_api PUT "/accounts/${TARGET_ACCOUNT_ID}/rulesets/phases/${phase}/entrypoint" "$attach_body")"
      if [[ "$(echo "$attach_res" | jq -r '.success')" == "true" ]]; then
        echo "    [ok]   Created root ${phase} entrypoint with '${rs_name}'"
      else
        echo "    [warn] Failed creating root ${phase} entrypoint: $(echo "$attach_res" | jq -c '.errors')"
      fi
    fi
  fi
}

if [[ "$SKIP_CANARIES" != "1" ]]; then
  echo "==> Step 3: Deploying Account-Level Passive Canary Rulesets (log-only)..."
  ZONE_EXPR="cf.zone.name in {$(echo "$TARGET_ZONES_JSON" | jq -r 'map("\"" + .name + "\"") | join(" ")')}"
  deploy_canary_ruleset "${SCRIPT_DIR}/rulesets/canary-custom-rules.json" "http_request_firewall_custom" "$ZONE_EXPR"
  if [[ "$SKIP_RATE_LIMIT_CANARIES" != "1" ]]; then
    deploy_canary_ruleset "${SCRIPT_DIR}/rulesets/canary-rate-limit-rules.json" "http_ratelimit" "$ZONE_EXPR"
  fi
fi

echo ""
echo "==> Onboarding complete for account ${TARGET_ACCOUNT_ID}."
echo "    Next: run ./verify.sh to confirm all components are active."
