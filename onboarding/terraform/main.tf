terraform {
  required_version = ">= 1.6.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
  }
}

provider "cloudflare" {
  api_token = var.cloudflare_api_token
}

locals {
  encoded_secret = urlencode(var.ingest_secret)
  fw_dest        = "${var.ingest_url}/v1/firewall-events?header_Authorization=Bearer%20${local.encoded_secret}&header_X-Source-Account-Id=${var.account_id}"
  http_dest      = "${var.ingest_url}/v1/http-requests?header_Authorization=Bearer%20${local.encoded_secret}&header_X-Source-Account-Id=${var.account_id}"

  fw_fields_full   = jsondecode(file("${path.module}/../logpush/firewall-events.json")).output_options.field_names
  http_fields_full = jsondecode(file("${path.module}/../logpush/http-requests-security.json")).output_options.field_names
  http_filter_full = jsondecode(file("${path.module}/../logpush/http-requests-security.json")).filter

  fw_fields_basic = [
    "Action", "ClientASN", "ClientCountry", "ClientIP", "ClientRequestHost",
    "ClientRequestMethod", "ClientRequestPath", "ClientRequestQuery",
    "ClientRequestUserAgent", "Datetime", "Description", "EdgeResponseStatus",
    "Kind", "MatchIndex", "Metadata", "OriginResponseStatus", "RayID",
    "Ref", "RuleID", "Source", "ZoneName"
  ]

  http_fields_basic = [
    "CacheCacheStatus", "ClientASN", "ClientCountry", "ClientIP",
    "ClientRequestHost", "ClientRequestMethod", "ClientRequestPath",
    "ClientRequestURI", "ClientRequestUserAgent", "EdgeEndTimestamp",
    "EdgeResponseStatus", "EdgeStartTimestamp", "OriginResponseStatus",
    "RayID", "SecurityAction", "SecurityActions", "SecurityRuleID",
    "SecurityRuleIDs", "SecuritySources", "ZoneName"
  ]

  http_filter_basic = jsonencode({
    where = {
      or = [
        { key = "SecurityAction", operator = "!eq", value = "" },
        { key = "SecuritySources", operator = "contains", value = "firewallManaged" },
        { key = "SecuritySources", operator = "contains", value = "waf" },
        { key = "EdgeResponseStatus", operator = "geq", value = 400 }
      ]
    }
  })

  fw_fields   = var.enable_bot_and_attack_score_fields ? local.fw_fields_full : local.fw_fields_basic
  http_fields = var.enable_bot_and_attack_score_fields ? local.http_fields_full : local.http_fields_basic
  http_filter = var.enable_bot_and_attack_score_fields ? local.http_filter_full : local.http_filter_basic

  custom_canary_spec = jsondecode(file("${path.module}/../rulesets/canary-custom-rules.json"))
  rl_canary_spec     = jsondecode(file("${path.module}/../rulesets/canary-rate-limit-rules.json"))
}

# ------------------------------------------------------------------------------
# 1a. Account-Level Logpush Jobs (when use_account_level_logpush = true)
# ------------------------------------------------------------------------------
resource "cloudflare_logpush_job" "account_firewall_events" {
  count                       = var.use_account_level_logpush ? 1 : 0
  account_id                  = var.account_id
  name                        = "waf-analyzer-firewall-events-acct"
  dataset                     = "firewall_events"
  enabled                     = true
  destination_conf            = local.fw_dest
  max_upload_bytes            = 5000000
  max_upload_interval_seconds = 30
  output_options = {
    output_type      = "ndjson"
    timestamp_format = "rfc3339"
    field_names      = local.fw_fields
  }
}

resource "cloudflare_logpush_job" "account_http_requests" {
  count                       = var.use_account_level_logpush ? 1 : 0
  account_id                  = var.account_id
  name                        = "waf-analyzer-http-requests-acct"
  dataset                     = "http_requests"
  enabled                     = true
  destination_conf            = local.http_dest
  filter                      = local.http_filter
  max_upload_bytes            = 5000000
  max_upload_interval_seconds = 30
  output_options = {
    output_type      = "ndjson"
    timestamp_format = "rfc3339"
    field_names      = local.http_fields
  }
}

# ------------------------------------------------------------------------------
# 1b. Per-Zone Logpush Jobs (default when use_account_level_logpush = false)
# ------------------------------------------------------------------------------
resource "cloudflare_logpush_job" "zone_firewall_events" {
  for_each                    = var.use_account_level_logpush ? {} : var.zone_ids
  zone_id                     = each.value
  name                        = "waf-analyzer-firewall-events-${replace(each.key, ".", "-")}"
  dataset                     = "firewall_events"
  enabled                     = true
  destination_conf            = local.fw_dest
  max_upload_bytes            = 5000000
  max_upload_interval_seconds = 30
  output_options = {
    output_type      = "ndjson"
    timestamp_format = "rfc3339"
    field_names      = local.fw_fields
  }
}

resource "cloudflare_logpush_job" "zone_http_requests" {
  for_each                    = var.use_account_level_logpush ? {} : var.zone_ids
  zone_id                     = each.value
  name                        = "waf-analyzer-http-requests-${replace(each.key, ".", "-")}"
  dataset                     = "http_requests"
  enabled                     = true
  destination_conf            = local.http_dest
  filter                      = local.http_filter
  max_upload_bytes            = 5000000
  max_upload_interval_seconds = 30
  output_options = {
    output_type      = "ndjson"
    timestamp_format = "rfc3339"
    field_names      = local.http_fields
  }
}

# ------------------------------------------------------------------------------
# 2. Passive Account-Level Canary Rulesets (log-only)
#    Attach these ruleset IDs as `action = "execute"` rules inside your existing
#    account root `http_request_firewall_custom` and `http_ratelimit` entrypoints
#    (or run ../onboard.sh to attach automatically without overwriting existing rules).
# ------------------------------------------------------------------------------
resource "cloudflare_ruleset" "canary_custom" {
  count       = var.deploy_canary_rulesets ? 1 : 0
  account_id  = var.account_id
  name        = local.custom_canary_spec.name
  description = local.custom_canary_spec.description
  kind        = "custom"
  phase       = "http_request_firewall_custom"

  rules = [
    for r in local.custom_canary_spec.rules : {
      ref         = r.ref
      description = r.description
      action      = r.action
      enabled     = r.enabled
      expression  = r.expression
    }
    if var.enable_bot_and_attack_score_fields || lookup(r, "entitlement", null) == null
  ]
}

resource "cloudflare_ruleset" "canary_ratelimit" {
  count       = var.deploy_canary_rulesets ? 1 : 0
  account_id  = var.account_id
  name        = local.rl_canary_spec.name
  description = local.rl_canary_spec.description
  kind        = "custom"
  phase       = "http_ratelimit"

  rules = [
    for r in local.rl_canary_spec.rules : {
      ref         = r.ref
      description = r.description
      action      = r.action
      enabled     = r.enabled
      expression  = r.expression
      ratelimit   = r.ratelimit
    }
    if var.enable_bot_and_attack_score_fields || lookup(r, "entitlement", null) == null
  ]
}

output "canary_custom_ruleset_id" {
  value = try(cloudflare_ruleset.canary_custom[0].id, null)
}

output "canary_ratelimit_ruleset_id" {
  value = try(cloudflare_ruleset.canary_ratelimit[0].id, null)
}

output "waf_matched_payload_public_key" {
  description = "Set action_parameters.matched_data.public_key on your Cloudflare Managed & OWASP execute rules."
  value       = var.hpke_public_key
}
