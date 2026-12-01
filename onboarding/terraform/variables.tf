variable "cloudflare_api_token" {
  description = "Cloudflare API token scoped to the target account with Logs Edit, Account WAF Edit, and Zone WAF Edit."
  type        = string
  sensitive   = true
}

variable "account_id" {
  description = "Target Cloudflare Account ID being onboarded."
  type        = string
}

variable "zone_ids" {
  description = "Map of zone_name => zone_id to onboard (used for per-zone Logpush fallback and canary scope)."
  type        = map(string)
}

variable "use_account_level_logpush" {
  description = "Set true if the account has Account-Level Logpush entitled for firewall_events and http_requests."
  type        = bool
  default     = false
}

variable "ingest_url" {
  description = "Central WAF Analyzer Logpush ingest base URL."
  type        = string
  default     = "https://logpush.example.com"
}

variable "ingest_secret" {
  description = "Shared Bearer token for WAF Analyzer ingest (provided out-of-band)."
  type        = string
  sensitive   = true
}

variable "hpke_public_key" {
  description = "Shared X25519 public key for WAF Matched Payload Logging."
  type        = string
  default     = "<YOUR_HPKE_PUBLIC_KEY_BASE64>"
}

variable "enable_bot_and_attack_score_fields" {
  description = "Include BotScore, JA4, and WAFAttackScore fields in Logpush jobs (requires Bot Management / WAF Attack Score)."
  type        = bool
  default     = true
}

variable "deploy_canary_rulesets" {
  description = "Deploy Account-Level passive log-only Custom & Rate-Limit Canary rulesets."
  type        = bool
  default     = true
}
