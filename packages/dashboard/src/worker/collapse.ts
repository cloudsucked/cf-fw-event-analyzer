import type { OwaspParanoiaBreakdown } from "@firewall-analyzer/shared";

export interface CollapsibleIncidentRow {
  incident_id: string;
  account_id: string;
  account_name?: string | null;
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
  has_payload: number | boolean;
  event_count: number;
  status: string;
  verdict: string | null;
  decision_source: string | null;
  tp_probability: number | null;
  confidence: number | null;
  conflict_kappa: number | null;
  prior_l0: number | null;
  exposure_risk: string | null;
  analyst_email: string | null;
  override_reason: string | null;
  first_seen_ts: string;
  last_seen_ts: string;
  decided_at: string | null;
}

export interface CollapsedCampaign {
  collapseKey: string;
  account_id: string;
  account_name: string | null;
  attackFamily: string;
  attackLabel: string;
  ruleset_id: string | null;
  ruleset_name: string | null;
  owasp_score_total: number | null;
  owasp_breakdown: OwaspParanoiaBreakdown | null;
  zone_name: string;
  client_ip: string;
  verdict: string;
  status: string;
  representative: CollapsibleIncidentRow;
  collapsedCount: number;
  totalEvents: number;
  maxTpProbability: number | null;
  hasPayload: boolean;
  distinctPaths: string[];
  distinctRules: Array<{ rule_id: string; rule_description: string | null }>;
  firstSeenTs: string;
  lastSeenTs: string;
  incidentIds: string[];
  members: CollapsibleIncidentRow[];
}

const FAMILY_LABELS: Record<string, string> = {
  xss: "XSS / Script Injection",
  sqli: "SQL Injection",
  rce_cmdi: "RCE / Command Injection",
  secret_vcs_probe: "Secret / VCS / Common File Probe",
  traversal_lfi: "Path Traversal / LFI",
  ssrf_xxe: "SSRF / XXE",
};

/**
 * Classifies an incident into a canonical attack family so co-triggered WAF rules
 * (e.g. Managed XSS + Log WAF Attack Score + zone log rule) and sibling probe paths
 * (`/.env`, `/api/.env`, `/.git/HEAD`) from the same IP with the same verdict collapse cleanly.
 */
export function classifyAttackFamily(inc: Pick<CollapsibleIncidentRow, "rule_id" | "rule_description" | "path_template" | "sample_path" | "zone_name">): string {
  const desc = (inc.rule_description ?? "").toLowerCase();
  const path = `${inc.path_template ?? ""} ${inc.sample_path ?? ""}`.toLowerCase();

  if (/\bxss\b|cross-site|javascript events|<svg|<script|%3csvg|%3cscript|onload=|onerror=/i.test(`${desc} ${path}`)) {
    return "xss";
  }
  if (/\bsqli\b|sql injection|union(%20|\s|\+)select|information_schema|sleep\(\d+\)/i.test(`${desc} ${path}`)) {
    return "sqli";
  }
  if (/\brce\b|command injection|remote code|jndi:|log4j|ssti|deserializ/i.test(`${desc} ${path}`)) {
    return "rce_cmdi";
  }
  if (
    /version control|information disclosure|common files|file extension|\.env(\.|$|\s)|\.git(\/|$|\s)|phpinfo|wp-config|\.htaccess|\.DS_Store/i.test(
      `${desc} ${path}`,
    )
  ) {
    return "secret_vcs_probe";
  }
  if (/traversal|\.\.\/|\.\.%2f|\/etc\/passwd|\blfi\b/i.test(`${desc} ${path}`)) {
    return "traversal_lfi";
  }
  if (/\bssrf\b|\bxxe\b|169\.254\.169\.254/i.test(`${desc} ${path}`)) {
    return "ssrf_xxe";
  }

  return `rule:${inc.rule_id}`;
}

function representativeScore(row: CollapsibleIncidentRow): number {
  let score = 0;
  if (Boolean(row.has_payload)) score += 50;
  if (row.source === "firewallManaged") score += 30;
  if (row.decision_source === "analyst_override") score += 25;
  if (row.decision_source === "ensemble_with_ai") score += 20;
  if (row.action === "block" || row.action === "managed_challenge") score += 10;
  const desc = (row.rule_description ?? "").toLowerCase();
  if (desc && desc !== row.zone_name.toLowerCase() && !desc.startsWith("log waf attack score")) {
    score += 10;
  }
  return score;
}

/**
 * Collapses repeated verdicts for the same (zone, client_ip, attack_family, verdict) into
 * single campaign rows while preserving full access to every underlying incident cluster.
 */
export function collapseIncidentRows(rows: CollapsibleIncidentRow[]): CollapsedCampaign[] {
  const groups = new Map<string, CollapsibleIncidentRow[]>();

  for (const row of rows) {
    const family = classifyAttackFamily(row);
    const effectiveVerdict = row.verdict ?? (row.status === "pending" ? "PENDING" : "UNKNOWN");
    const rulesetKey = row.ruleset_name ?? row.ruleset_id ?? "managed";
    const key = `${row.zone_name}|${row.client_ip}|${rulesetKey}|${family}|${effectiveVerdict}`;
    const list = groups.get(key);
    if (list) list.push(row);
    else groups.set(key, [row]);
  }

  const campaigns: CollapsedCampaign[] = [];
  for (const [collapseKey, members] of groups.entries()) {
    // Pick best representative: highest signal richness, breaking ties by most recent last_seen_ts
    const sortedForRep = [...members].sort((a, b) => {
      const diff = representativeScore(b) - representativeScore(a);
      if (diff !== 0) return diff;
      return b.last_seen_ts.localeCompare(a.last_seen_ts);
    });
    const representative = sortedForRep[0];
    const attackFamily = classifyAttackFamily(representative);

    // Order members most-recent first for drawer display
    const orderedMembers = [...members].sort((a, b) => b.last_seen_ts.localeCompare(a.last_seen_ts));

    let totalEvents = 0;
    let firstSeenTs = representative.first_seen_ts;
    let lastSeenTs = representative.last_seen_ts;
    let maxTpProbability: number | null = null;
    let hasPayload = false;
    const pathSet = new Set<string>();
    const ruleMap = new Map<string, string | null>();

    for (const m of orderedMembers) {
      totalEvents += Number(m.event_count ?? 1);
      if (m.first_seen_ts < firstSeenTs) firstSeenTs = m.first_seen_ts;
      if (m.last_seen_ts > lastSeenTs) lastSeenTs = m.last_seen_ts;
      if (typeof m.tp_probability === "number") {
        maxTpProbability =
          maxTpProbability === null ? m.tp_probability : Math.max(maxTpProbability, m.tp_probability);
      }
      if (Boolean(m.has_payload)) hasPayload = true;
      if (m.path_template) pathSet.add(m.path_template);
      if (!ruleMap.has(m.rule_id)) {
        ruleMap.set(m.rule_id, m.rule_description ?? null);
      }
    }

    const distinctRules = Array.from(ruleMap.entries()).map(([rule_id, rule_description]) => ({
      rule_id,
      rule_description,
    }));

    const baseLabel =
      FAMILY_LABELS[attackFamily] ??
      representative.rule_description ??
      representative.rule_id;
    const attackLabel =
      distinctRules.length > 1
        ? `${baseLabel} (${distinctRules.length} rules)`
        : baseLabel;

    let maxOwaspScore: number | null = null;
    let bestOwaspBreakdown: OwaspParanoiaBreakdown | null = null;
    for (const m of orderedMembers) {
      if (typeof m.owasp_score_total === "number") {
        if (maxOwaspScore === null || m.owasp_score_total >= maxOwaspScore) {
          maxOwaspScore = m.owasp_score_total;
          if (m.owasp_breakdown_json) {
            try {
              bestOwaspBreakdown = JSON.parse(m.owasp_breakdown_json) as OwaspParanoiaBreakdown;
            } catch {
              // ignore malformed json
            }
          }
        }
      }
    }

    campaigns.push({
      collapseKey,
      account_id: representative.account_id,
      account_name: representative.account_name ?? null,
      attackFamily,
      attackLabel,
      ruleset_id: representative.ruleset_id ?? null,
      ruleset_name: representative.ruleset_name ?? null,
      owasp_score_total: maxOwaspScore,
      owasp_breakdown: bestOwaspBreakdown,
      zone_name: representative.zone_name,
      client_ip: representative.client_ip,
      verdict: representative.verdict ?? "PENDING",
      status: representative.status,
      representative,
      collapsedCount: orderedMembers.length,
      totalEvents,
      maxTpProbability,
      hasPayload,
      distinctPaths: Array.from(pathSet),
      distinctRules,
      firstSeenTs,
      lastSeenTs,
      incidentIds: orderedMembers.map((m) => m.incident_id),
      members: orderedMembers,
    });
  }

  campaigns.sort((a, b) => b.lastSeenTs.localeCompare(a.lastSeenTs));
  return campaigns;
}
