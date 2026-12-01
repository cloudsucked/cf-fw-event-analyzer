#!/usr/bin/env bash
# ==============================================================================
# Cloudflare WAF Analyzer — Single-Command Account Onboarding Script
# ==============================================================================
# Configures a target Cloudflare account to stream telemetry to the central
# WAF Analyzer (logpush.example.com):
#   1. Logpush Jobs: firewall_events + security_first http_requests
#      (tries Account-Level first; automatically falls back to per-zone jobs)
#   2. WAF Matched Payload Logging: registers shared X25519 public key and
#      attaches matched_data.public_key to Managed WAF + OWASP rulesets
#   3. Account-Level Canary Rulesets (log-only): deploys passive recon/scanner/
#      evasion/ML custom + rate-limit canary rules to enrich attacker scoring
#
# Required env vars:
#   CF_API_TOKEN       Cloudflare API token for the TARGET account with:
#                      - Account: Logs Edit, Account WAF/Rulesets Edit
#                      - Zone: Zone Read, Logs Edit, Firewall Services Edit, Zone WAF Edit
#   TARGET_ACCOUNT_ID  Cloudflare Account ID being onboarded
#   INGEST_SECRET      Shared Bearer secret for https://logpush.example.com
#
# Optional env vars:
#   INGEST_URL         Default: https://logpush.example.com
#   HPKE_PUBLIC_KEY    Default: <YOUR_HPKE_PUBLIC_KEY_BASE64>
#   ZONES              Comma-separated allowlist of zone names (default: all active zones)
#   EXCLUDE_ZONES      Comma-separated zone names to skip (e.g. "example.com")
#   SKIP_PAYLOAD_KEY   Set to 1 to skip WAF Payload Logging public key setup
#   SKIP_CANARIES      Set to 1 to skip Account-Level Canary rulesets
#   DRY_RUN            Set to 1 to preview actions without mutating Cloudflare
#
# Dependencies: bash 4+, curl, jq
# ==============================================================================
set -euo pipefail

: "${CF_API_TOKEN:?CF_API_TOKEN is required}"
: "${TARGET_ACCOUNT_ID:?TARGET_ACCOUNT_ID is required}"
: "${INGEST_SECRET:?INGEST_SECRET is required}"

INGEST_URL="${INGEST_URL:-https://logpush.example.com}"
HPKE_PUBLIC_KEY="${HPKE_PUBLIC_KEY:-<YOUR_HPKE_PUBLIC_KEY_BASE64>}"
ZONES="${ZONES:-}"
EXCLUDE_ZONES="${EXCLUDE_ZONES:-}"
SKIP_PAYLOAD_KEY="${SKIP_PAYLOAD_KEY:-0}"
SKIP_CANARIES="${SKIP_CANARIES:-0}"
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
    echo "[DRY-RUN] $method $path" >&2
    echo '{"success":true,"result":{}}'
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
# 0. Discover target zones
# ------------------------------------------------------------------------------
echo "==> Discovering active zones in account ${TARGET_ACCOUNT_ID}..."
ALL_ZONES_JSON="$(cf_api GET "/zones?account.id=${TARGET_ACCOUNT_ID}&status=active&per_page=50")"
if [[ "$(echo "$ALL_ZONES_JSON" | jq -r '.success')" != "true" ]]; then
  echo "ERROR listing zones: $(echo "$ALL_ZONES_JSON" | jq -c '.errors')" >&2
  exit 1
fi

TARGET_ZONES_JSON="$(echo "$ALL_ZONES_JSON" | jq --arg allow "$ZONES" --arg excl "$EXCLUDE_ZONES" '
  ($allow | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))) as $allowList |
  ($excl  | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))) as $exclList |
  [.result[] | select(
    (($allowList | length) == 0 or (.name as $n | $allowList | index($n) != null))
    and (.name as $n | $exclList | index($n) == null)
  ) | {id, name}]
')"

ZONE_COUNT="$(echo "$TARGET_ZONES_JSON" | jq 'length')"
if [[ "$ZONE_COUNT" -eq 0 ]]; then
  echo "ERROR: No active target zones matched." >&2
  exit 1
fi
echo "    Target zones (${ZONE_COUNT}): $(echo "$TARGET_ZONES_JSON" | jq -r 'map(.name) | join(", ")')"

# ------------------------------------------------------------------------------
# 1. Logpush Jobs (Account-level preferred, automatic per-zone fallback)
# ------------------------------------------------------------------------------
FW_FIELDS='["Action","AISecurityInjectionScore","ClientASN","ClientASNDescription","ClientCountry","ClientIP","ClientIPClass","ClientRequestHost","ClientRequestMethod","ClientRequestPath","ClientRequestQuery","ClientRequestUserAgent","Datetime","Description","EdgeResponseStatus","Kind","LeakedCredentialCheckResult","MatchIndex","Metadata","OriginResponseStatus","OriginatorRayID","RayID","Ref","RuleID","Source","WAFAttackScore","WAFRCEAttackScore","WAFSQLiAttackScore","WAFXSSAttackScore","ZoneName"]'
FW_FIELDS_BASIC='["Action","ClientASN","ClientCountry","ClientIP","ClientRequestHost","ClientRequestMethod","ClientRequestPath","ClientRequestQuery","ClientRequestUserAgent","Datetime","Description","EdgeResponseStatus","Kind","MatchIndex","Metadata","OriginResponseStatus","RayID","Ref","RuleID","Source","ZoneName"]'

HTTP_FIELDS='["BotDetectionIDs","BotDetectionTags","BotScore","BotScoreSrc","BotTags","CacheCacheStatus","ClientASN","ClientCountry","ClientIP","ClientMTLSAuthStatus","ClientRequestHost","ClientRequestMethod","ClientRequestPath","ClientRequestURI","ClientRequestUserAgent","EdgeEndTimestamp","EdgeResponseStatus","EdgeStartTimestamp","JA3Hash","JA4","JA4Signals","JSDetectionPassed","OriginResponseStatus","ParentRayID","RayID","SecurityAction","SecurityActions","SecurityRuleID","SecurityRuleIDs","SecuritySources","VerifiedBotCategory","WAFAttackScore","ZoneName"]'
HTTP_FIELDS_BASIC='["CacheCacheStatus","ClientASN","ClientCountry","ClientIP","ClientRequestHost","ClientRequestMethod","ClientRequestPath","ClientRequestURI","ClientRequestUserAgent","EdgeEndTimestamp","EdgeResponseStatus","EdgeStartTimestamp","OriginResponseStatus","RayID","SecurityAction","SecurityActions","SecurityRuleID","SecurityRuleIDs","SecuritySources","ZoneName"]'

HTTP_FILTER_FULL='{"where":{"or":[{"key":"SecurityAction","operator":"!eq","value":""},{"and":[{"key":"BotScore","operator":"gt","value":0},{"key":"BotScore","operator":"lt","value":30}]},{"and":[{"key":"WAFAttackScore","operator":"gt","value":0},{"key":"WAFAttackScore","operator":"leq","value":80}]},{"key":"EdgeResponseStatus","operator":"geq","value":400}]}}'
HTTP_FILTER_BASIC='{"where":{"or":[{"key":"SecurityAction","operator":"!eq","value":""},{"key":"EdgeResponseStatus","operator":"geq","value":400}]}}'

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
  echo "$res" | jq -c '.errors'
  return 1
}

echo "==> Step 1: Configuring Logpush jobs..."
ACCOUNT_LP_OK=0
if create_logpush_job "/accounts/${TARGET_ACCOUNT_ID}" "waf-analyzer-firewall-events-acct" "firewall_events" "$FW_DEST" "$FW_FIELDS" "" >/dev/null 2>&1; then
  create_logpush_job "/accounts/${TARGET_ACCOUNT_ID}" "waf-analyzer-http-requests-acct" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS" "$HTTP_FILTER_FULL" \
    || create_logpush_job "/accounts/${TARGET_ACCOUNT_ID}" "waf-analyzer-http-requests-acct" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS_BASIC" "$HTTP_FILTER_BASIC"
  echo "    [ok]   Account-level Logpush jobs active."
  ACCOUNT_LP_OK=1
fi

if [[ "$ACCOUNT_LP_OK" -eq 0 ]]; then
  echo "    Account-level Logpush unavailable on plan; configuring per-zone Logpush jobs..."
  echo "$TARGET_ZONES_JSON" | jq -c '.[]' | while read -r z; do
    zid="$(echo "$z" | jq -r '.id')"
    zname="$(echo "$z" | jq -r '.name')"
    slug="$(echo "$zname" | tr '.' '-')"
    create_logpush_job "/zones/${zid}" "waf-analyzer-fw-${slug}" "firewall_events" "$FW_DEST" "$FW_FIELDS" "" \
      || create_logpush_job "/zones/${zid}" "waf-analyzer-fw-${slug}" "firewall_events" "$FW_DEST" "$FW_FIELDS_BASIC" ""
    create_logpush_job "/zones/${zid}" "waf-analyzer-http-${slug}" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS" "$HTTP_FILTER_FULL" \
      || create_logpush_job "/zones/${zid}" "waf-analyzer-http-${slug}" "http_requests" "$HTTP_DEST" "$HTTP_FIELDS_BASIC" "$HTTP_FILTER_BASIC"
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
      echo "    [skip] ${label} rule ${rid}: public_key already configured"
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
if [[ "$SKIP_CANARIES" != "1" ]]; then
  echo "==> Step 3: Deploying passive Account-Level Canary Ruleset (log-only)..."
  ZONE_EXPR="cf.zone.name in {$(echo "$TARGET_ZONES_JSON" | jq -r 'map("\"" + .name + "\"") | join(" ")')}"

  CANARY_RS_PAYLOAD="$(jq -n '{
    name: "WAF Analyzer Passive Canaries",
    description: "Passive log-only recon, scanner, evasion, and ML canary signals for WAF Analyzer",
    kind: "custom",
    phase: "http_request_firewall_custom",
    rules: [
      { ref: "canary_recon_sensitive_dot_and_vcs_crit", action: "log", enabled: true, description: "Canary: Sensitive dotfile or VCS probe", expression: "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (http.request.uri.path contains \"/.svn\") or (http.request.uri.path contains \"/.aws\")" },
      { ref: "canary_recon_php_admin_backup_high", action: "log", enabled: true, description: "Canary: PHP/admin/backup file probe", expression: "(http.request.uri.path contains \"/wp-config\") or (http.request.uri.path contains \"/phpinfo.php\") or (http.request.uri.path contains \"/phpmyadmin\") or (http.request.uri.path contains \".sql.gz\") or (http.request.uri.path contains \".bak\")" },
      { ref: "canary_scanner_known_tools_high", action: "log", enabled: true, description: "Canary: Known offensive scanner User-Agent", expression: "(lower(http.user_agent) contains \"sqlmap\") or (lower(http.user_agent) contains \"nuclei\") or (lower(http.user_agent) contains \"nikto\") or (lower(http.user_agent) contains \"masscan\") or (lower(http.user_agent) contains \"zgrab\") or (lower(http.user_agent) contains \"acunetix\")" },
      { ref: "canary_evasion_traversal_double_enc_crit", action: "log", enabled: true, description: "Canary: Path traversal or double encoding evasion", expression: "(raw.http.request.uri.path contains \"../\") or (lower(raw.http.request.uri.path) contains \"%2e%2e\") or (lower(raw.http.request.uri.path) contains \"%252f\") or (lower(raw.http.request.uri.path) contains \"%00\")" },
      { ref: "canary_ml_low_waf_score_high", action: "log", enabled: true, description: "Canary: Very low WAF Attack Score (<=20)", expression: "(cf.waf.score gt 0 and cf.waf.score le 20)" }
    ]
  }')"

  EXISTING_RS_ID="$(cf_api GET "/accounts/${TARGET_ACCOUNT_ID}/rulesets" | jq -r '.result[]? | select(.name == "WAF Analyzer Passive Canaries") | .id' | head -n1)"
  if [[ -n "$EXISTING_RS_ID" ]]; then
    echo "    [skip] Custom canary ruleset already exists (id=${EXISTING_RS_ID})"
    CANARY_RS_ID="$EXISTING_RS_ID"
  else
    RS_RES="$(cf_api POST "/accounts/${TARGET_ACCOUNT_ID}/rulesets" "$CANARY_RS_PAYLOAD")"
    if [[ "$(echo "$RS_RES" | jq -r '.success')" == "true" ]]; then
      CANARY_RS_ID="$(echo "$RS_RES" | jq -r '.result.id')"
      echo "    [ok]   Created Custom Canary Ruleset (id=${CANARY_RS_ID})"
    else
      echo "    [warn] Could not create account canary ruleset: $(echo "$RS_RES" | jq -c '.errors')"
      CANARY_RS_ID=""
    fi
  fi

  if [[ -n "${CANARY_RS_ID:-}" && "$CANARY_RS_ID" != "null" ]]; then
    ROOT_CUSTOM="$(cf_api GET "/accounts/${TARGET_ACCOUNT_ID}/rulesets/phases/http_request_firewall_custom/entrypoint")"
    ROOT_ID="$(echo "$ROOT_CUSTOM" | jq -r '.result.id // ""')"
    ALREADY_ATTACHED="$(echo "$ROOT_CUSTOM" | jq -r --arg cid "$CANARY_RS_ID" '.result.rules[]? | select(.action == "execute" and .action_parameters.id == $cid) | .id' | head -n1)"
    if [[ -n "$ALREADY_ATTACHED" ]]; then
      echo "    [skip] Canary ruleset already attached to account root (rule=${ALREADY_ATTACHED})"
    elif [[ -n "$ROOT_ID" ]]; then
      ATTACH_BODY="$(jq -n --arg cid "$CANARY_RS_ID" --arg expr "$ZONE_EXPR" '{
        action: "execute",
        expression: $expr,
        enabled: true,
        description: "Execute WAF Analyzer Passive Canaries",
        action_parameters: { id: $cid, version: "latest" }
      }')"
      ATTACH_RES="$(cf_api POST "/accounts/${TARGET_ACCOUNT_ID}/rulesets/${ROOT_ID}/rules" "$ATTACH_BODY")"
      if [[ "$(echo "$ATTACH_RES" | jq -r '.success')" == "true" ]]; then
        echo "    [ok]   Attached Canary Ruleset to account root (${ROOT_ID})"
      else
        echo "    [warn] Failed attaching canary ruleset: $(echo "$ATTACH_RES" | jq -c '.errors')"
      fi
    fi
  fi
fi

echo "==> Onboarding complete for account ${TARGET_ACCOUNT_ID}."
echo "    Verify delivery at: https://analyzer.example.com"
