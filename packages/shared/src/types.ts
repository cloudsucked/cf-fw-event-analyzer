/**
 * Shared schemas & domain types across Ingest Worker, Judgement Engine, and Dashboard.
 * Basin row types align 1:1 with config/basin/*.schema.json.
 */

export interface RawFirewallEvent {
  Action?: string;
  AISecurityInjectionScore?: number;
  ClientASN?: number;
  ClientASNDescription?: string;
  ClientCountry?: string;
  ClientIP?: string;
  ClientIPClass?: string;
  ClientRequestHost?: string;
  ClientRequestHTTPHost?: string;
  ClientRequestMethod?: string;
  ClientRequestHTTPMethodName?: string;
  ClientRequestPath?: string;
  ClientRequestQuery?: string;
  ClientRequestUserAgent?: string;
  Datetime?: string | number;
  Description?: string;
  EdgeResponseStatus?: number;
  Kind?: string;
  LeakedCredentialCheckResult?: string;
  MatchIndex?: number;
  Metadata?: Record<string, unknown>;
  OriginResponseStatus?: number;
  OriginatorRayID?: string;
  RayID?: string;
  Ref?: string;
  RuleID?: string;
  RulesetID?: string;
  Source?: string;
  WAFAttackScore?: number;
  WAFRCEAttackScore?: number;
  WAFSQLiAttackScore?: number;
  WAFXSSAttackScore?: number;
  ZoneName?: string;
  AccountID?: string;
  [key: string]: unknown;
}

export interface RawHttpRequestEvent {
  BotDetectionIDs?: number[];
  BotDetectionTags?: string[];
  BotScore?: number;
  BotScoreSrc?: string;
  BotTags?: string[];
  CacheCacheStatus?: string;
  ClientASN?: number;
  ClientCountry?: string;
  ClientIP?: string;
  ClientMTLSAuthStatus?: string;
  ClientRequestHost?: string;
  ClientRequestMethod?: string;
  ClientRequestPath?: string;
  ClientRequestURI?: string;
  ClientRequestUserAgent?: string;
  EdgeEndTimestamp?: string | number;
  EdgeResponseStatus?: number;
  EdgeStartTimestamp?: string | number;
  JA3Hash?: string;
  JA4?: string;
  JA4Signals?: Record<string, unknown>;
  JSDetectionPassed?: boolean | string;
  OriginResponseStatus?: number;
  ParentRayID?: string;
  RayID?: string;
  SecurityAction?: string;
  SecurityActions?: string[];
  SecurityRuleID?: string;
  SecurityRuleIDs?: string[];
  SecuritySources?: string[];
  VerifiedBotCategory?: string;
  WAFAttackScore?: number;
  ZoneName?: string;
  AccountID?: string;
  [key: string]: unknown;
}

export interface BasinFirewallEventRow {
  event_date: string;
  event_ts: string;
  account_id: string;
  zone_name: string;
  ray_id: string;
  originator_ray_id?: string | null;
  match_index?: number | null;
  action: string;
  source: string;
  rule_id?: string | null;
  ruleset_id?: string | null;
  ref?: string | null;
  description?: string | null;
  canary_category?: string | null;
  canary_severity?: string | null;
  client_ip: string;
  client_asn?: number | null;
  client_asn_desc?: string | null;
  client_country?: string | null;
  client_ip_class?: string | null;
  method?: string | null;
  host?: string | null;
  path?: string | null;
  path_template?: string | null;
  query?: string | null;
  user_agent?: string | null;
  edge_response_status?: number | null;
  origin_response_status?: number | null;
  waf_attack_score?: number | null;
  waf_sqli_score?: number | null;
  waf_xss_score?: number | null;
  waf_rce_score?: number | null;
  waf_sig_categories?: string[] | null;
  waf_sig_refs?: string[] | null;
  leaked_cred_result?: string | null;
  ai_injection_score?: number | null;
  has_matched_payload: boolean;
  matched_locations?: string[] | null;
  matched_data_decrypted?: string | null;
  extra_json?: string | null;
}

export interface BasinHttpRequestRow {
  event_date: string;
  event_ts: string;
  account_id: string;
  zone_name: string;
  ray_id: string;
  parent_ray_id?: string | null;
  client_ip: string;
  client_asn?: number | null;
  client_country?: string | null;
  method?: string | null;
  host?: string | null;
  path?: string | null;
  path_template?: string | null;
  uri?: string | null;
  user_agent?: string | null;
  cache_status?: string | null;
  edge_response_status?: number | null;
  origin_response_status?: number | null;
  bot_score?: number | null;
  bot_score_src?: string | null;
  bot_detection_ids?: number[] | null;
  bot_detection_tags?: string[] | null;
  bot_tags?: string[] | null;
  verified_bot_category?: string | null;
  ja3_hash?: string | null;
  ja4?: string | null;
  ja4_signals_json?: string | null;
  js_detection_passed?: string | null;
  mtls_status?: string | null;
  waf_attack_score?: number | null;
  security_action?: string | null;
  security_rule_id?: string | null;
  security_rule_ids?: string[] | null;
  security_sources?: string[] | null;
  extra_json?: string | null;
}

export interface OwaspRuleContribution {
  rule_id: string;
  description?: string | null;
  paranoia_level?: 1 | 2 | 3 | 4 | null;
  increment: number;
}

export interface OwaspParanoiaBreakdown {
  total: number;
  threshold: number | null;
  per_level: {
    pl1: number;
    pl2: number;
    pl3: number;
    pl4: number;
    unknown: number;
  };
  /** Additive cumulative OWASP score at each paranoia level (PL1, PL1+PL2, PL1+PL2+PL3, PL1..PL4) */
  cumulative: {
    pl1: number;
    pl2: number;
    pl3: number;
    pl4: number;
  };
  matched_rules: OwaspRuleContribution[];
}

export interface TriageEventItem {
  account_id: string;
  zone_name: string;
  ray_id: string;
  event_ts: string;
  action: string;
  source: string;
  rule_id: string;
  ruleset_id?: string | null;
  ruleset_name?: string | null;
  description?: string | null;
  client_ip: string;
  client_asn?: number | null;
  client_asn_desc?: string | null;
  client_country?: string | null;
  client_ip_class?: string | null;
  method?: string | null;
  host?: string | null;
  path?: string | null;
  path_template: string;
  query?: string | null;
  user_agent?: string | null;
  edge_response_status?: number | null;
  origin_response_status?: number | null;
  waf_attack_score?: number | null;
  waf_sqli_score?: number | null;
  waf_xss_score?: number | null;
  waf_rce_score?: number | null;
  ai_injection_score?: number | null;
  leaked_cred_result?: string | null;
  matched_locations?: string[] | null;
  matched_data_decrypted?: string | null;
  owasp_score?: number | null;
  owasp_threshold?: number | null;
  owasp_subrules?: OwaspRuleContribution[] | null;
}

export interface TriageQueueMessage {
  schemaVersion: 1;
  receivedAt: string;
  events: TriageEventItem[];
}

export type VerdictLabel =
  | "TRUE_POSITIVE"
  | "LIKELY_TP"
  | "NEEDS_REVIEW"
  | "LIKELY_FP"
  | "FALSE_POSITIVE";

export type ExposureRisk = "critical" | "high" | "medium" | "low" | "none";

export interface BasinVerdictRow {
  event_date: string;
  decided_at: string;
  incident_id: string;
  account_id: string;
  zone_name: string;
  rule_id: string;
  path_template: string;
  sample_ray_id: string;
  client_ip: string;
  event_count: number;
  decision_source: "deterministic" | "ensemble_with_ai" | "analyst_override";
  verdict: VerdictLabel;
  tp_probability: number;
  confidence: number;
  conflict_kappa: number;
  prior_l0: number;
  llr_attack_score?: number | null;
  llr_payload?: number | null;
  llr_bot_fp?: number | null;
  llr_canary?: number | null;
  llr_cve_intel?: number | null;
  llr_population?: number | null;
  llr_org_domain?: number | null;
  exposure_risk?: ExposureRisk | null;
  analyst_email?: string | null;
  override_reason?: string | null;
  extra_json?: string | null;
}

export interface HpkeKeyring {
  activeKeyId: string;
  keys: Record<string, string>;
}
