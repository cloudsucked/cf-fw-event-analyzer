import type { ExposureRisk, OwaspParanoiaBreakdown, VerdictLabel } from "@firewall-analyzer/shared";

export interface OverviewResponse {
  ok: boolean;
  kpis: {
    totalIncidents: number;
    totalEvents: number;
    truePositives: number;
    needsReview: number;
    falsePositives: number;
    highExposure: number;
    activeCanaryIps: number;
    canaryHits6h: number;
    cveCatalogCount: number;
    kevCount: number;
  };
  zones: Array<{
    zone_name: string;
    incidents: number;
    events: number;
    tp_count: number;
    review_count: number;
  }>;
  recentAudit: Array<{
    analyst_email: string;
    action: string;
    target_id: string | null;
    details_json: string | null;
    created_at: string;
  }>;
}

export interface IncidentSummary {
  incident_id: string;
  account_id: string;
  zone_name: string;
  rule_id: string;
  ruleset_id: string | null;
  ruleset_name?: string | null;
  rule_description: string | null;
  action: string;
  source: string;
  path_template: string;
  sample_path: string | null;
  sample_method: string | null;
  sample_ray_id: string;
  client_ip: string;
  client_asn: number | null;
  client_country: string | null;
  user_agent: string | null;
  waf_attack_score: number | null;
  owasp_score_total?: number | null;
  owasp_breakdown_json?: string | null;
  has_payload: number;
  event_count: number;
  status: string;
  verdict: VerdictLabel | null;
  decision_source: string | null;
  tp_probability: number | null;
  confidence: number | null;
  conflict_kappa: number | null;
  prior_l0: number | null;
  exposure_risk: ExposureRisk | null;
  analyst_email: string | null;
  override_reason: string | null;
  first_seen_ts: string;
  last_seen_ts: string;
  decided_at: string | null;
}

export interface CollapsedCampaignSummary {
  collapseKey: string;
  attackFamily: string;
  attackLabel: string;
  ruleset_id: string | null;
  ruleset_name: string | null;
  owasp_score_total: number | null;
  owasp_breakdown: OwaspParanoiaBreakdown | null;
  zone_name: string;
  client_ip: string;
  verdict: VerdictLabel | string;
  status: string;
  representative: IncidentSummary;
  collapsedCount: number;
  totalEvents: number;
  maxTpProbability: number | null;
  hasPayload: boolean;
  distinctPaths: string[];
  distinctRules: Array<{ rule_id: string; rule_description: string | null }>;
  firstSeenTs: string;
  lastSeenTs: string;
  incidentIds: string[];
  members: IncidentSummary[];
}

export interface JudgeEvidenceRow {
  judge_group: string;
  judge_name: string;
  llr: number;
  confidence: number;
  rationale: string | null;
  evidence_json: string | null;
  created_at: string;
}

export interface IncidentDetailResponse {
  ok: boolean;
  incident: IncidentSummary & {
    matched_data_decrypted: string | null;
    matched_locations_json: string | null;
    sample_host: string | null;
    sample_query?: string | null;
    client_asn_description?: string | null;
    client_ip_class?: string | null;
    waf_sqli_score?: number | null;
    waf_xss_score?: number | null;
    waf_rce_score?: number | null;
    ai_injection_score?: number | null;
    leaked_credential_result?: string | null;
    edge_response_status?: number | null;
    origin_response_status?: number | null;
  };
  evidence: JudgeEvidenceRow[];
  rayContext: Record<string, unknown> | null;
  canaries: CanaryRow[];
  audit: Array<{
    analyst_email: string;
    action: string;
    details_json: string | null;
    created_at: string;
  }>;
}

export interface CanaryRow {
  client_ip: string;
  canary_category: string;
  max_severity: string;
  hit_count: number;
  zones_json: string;
  last_rule_ref: string | null;
  first_seen_ts?: string;
  last_seen_ts: string;
}

export interface CveRow {
  cve_id: string;
  kev_flag: number;
  epss_score: number | null;
  cvss_score: number | null;
  affected_paths_json: string;
  summary: string | null;
  published_at: string | null;
  updated_at: string;
}
