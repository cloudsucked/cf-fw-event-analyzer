import {
  OWASP_CRS_RULESET_ID,
  OWASP_INBOUND_ANOMALY_RULE_ID,
  type OwaspParanoiaBreakdown,
  resolveManagedRulesetName,
} from "@firewall-analyzer/shared";

export interface FpCandidateInput {
  zone_name: string;
  ruleset_id: string | null;
  ruleset_name: string | null;
  rule_id: string;
  rule_description: string | null;
  path_template: string;
  sample_host: string | null;
  sample_path: string | null;
  sample_method: string | null;
  fp_incidents: number;
  fp_events: number;
  tp_incidents: number;
  tp_events: number;
  review_incidents: number;
  distinct_ips: number;
  distinct_asns: number;
  avg_tp_probability: number | null;
  has_analyst_fp_override: boolean;
  matched_locations: string[];
  owasp_breakdown: OwaspParanoiaBreakdown | null;
  last_seen_ts: string;
}

export interface WafExceptionDraft {
  scopeType: "owasp_subrule" | "managed_rule";
  safetyStatus: "safe" | "narrow_recommended" | "review_first";
  safetyNote: string;
  targetRulesetId: string | null;
  targetRulesetName: string;
  targetRuleIds: string[];
  matchedLocations: string[];
  wirefilterExpression: string;
  dashboardSteps: string[];
  apiPayloadJson: string;
  terraformSnippet: string;
}

export interface FpTuningCandidate extends FpCandidateInput {
  fp_ratio: number;
  exceptionDraft: WafExceptionDraft;
}

function escapeWirefilterString(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function escapeRegexLiteral(val: string): string {
  return val.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildPathWirefilterClause(pathTemplate: string, samplePath: string | null): string {
  const raw = (pathTemplate || samplePath || "/").trim();
  const hasPlaceholder = /:(id|uuid|hex|token|any|exploit_payload)\b/.test(raw);
  if (!hasPlaceholder) {
    return `http.request.uri.path eq "${escapeWirefilterString(raw)}"`;
  }

  // If the only placeholder is a trailing segment (e.g. /api/users/:id), starts_with is simplest and fastest
  const prefixMatch = /^(\/[A-Za-z0-9._/-]+)\/:(id|uuid|hex|token)$/.exec(raw);
  if (prefixMatch) {
    return `starts_with(http.request.uri.path, "${escapeWirefilterString(prefixMatch[1])}/")`;
  }

  // Convert normalized placeholders to bounded regex pattern
  const pattern =
    "^" +
    escapeRegexLiteral(raw)
      .replace(/:uuid/g, "[0-9a-fA-F-]{36}")
      .replace(/:id/g, "[0-9]+")
      .replace(/:hex/g, "[0-9a-fA-F]{16,}")
      .replace(/:token/g, "[A-Za-z0-9_-]{24,}")
      .replace(/:any/g, "[^/]+")
      .replace(/:exploit_payload/g, ".*") +
    "$";
  return `http.request.uri.path matches "${escapeWirefilterString(pattern)}"`;
}

export function draftWafException(candidate: FpCandidateInput): WafExceptionDraft {
  const resolvedRs = resolveManagedRulesetName(
    candidate.ruleset_id,
    candidate.rule_id,
    candidate.rule_description,
  );
  const targetRulesetId = candidate.ruleset_id ?? resolvedRs.rulesetId;
  const targetRulesetName = candidate.ruleset_name ?? resolvedRs.rulesetName ?? "Managed WAF";

  // For OWASP 949110 terminal anomalies, prefer skipping the specific contributing sub-rules
  const isOwaspTerminal =
    targetRulesetId === OWASP_CRS_RULESET_ID &&
    candidate.rule_id === OWASP_INBOUND_ANOMALY_RULE_ID;
  const owaspSubIds =
    isOwaspTerminal && candidate.owasp_breakdown?.matched_rules?.length
      ? candidate.owasp_breakdown.matched_rules.slice(0, 5).map((r) => r.rule_id)
      : [];

  const scopeType: WafExceptionDraft["scopeType"] =
    owaspSubIds.length > 0 ? "owasp_subrule" : "managed_rule";
  const targetRuleIds = owaspSubIds.length > 0 ? owaspSubIds : [candidate.rule_id];

  // Build minimal Wirefilter expression
  const host = (candidate.sample_host || candidate.zone_name).trim();
  const clauses: string[] = [`http.host eq "${escapeWirefilterString(host)}"`];
  const method = (candidate.sample_method ?? "").trim().toUpperCase();
  if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(method)) {
    clauses.push(`http.request.method eq "${method}"`);
  }
  clauses.push(buildPathWirefilterClause(candidate.path_template, candidate.sample_path));

  let safetyStatus: WafExceptionDraft["safetyStatus"];
  let safetyNote: string;
  if (candidate.tp_incidents > 0) {
    safetyStatus = "narrow_recommended";
    safetyNote = `Caution: ${candidate.tp_incidents} TP/Likely-TP incident(s) also matched this rule+path in 7d. Added Bot Score >= 50 guard — verify before deploying.`;
    clauses.push("cf.bot_management.score ge 50");
  } else if (candidate.has_analyst_fp_override || candidate.distinct_ips >= 3) {
    safetyStatus = "safe";
    safetyNote = `0 TP collisions in 7d across ${candidate.distinct_ips} distinct IP(s) / ${candidate.distinct_asns} ASN(s) — safe for narrow rule+path exception.`;
  } else {
    safetyStatus = "review_first";
    safetyNote = `0 TP collisions, but only ${candidate.distinct_ips} distinct IP(s) observed so far. Confirm payload is benign before deploying exception.`;
  }

  const wirefilterExpression = `(${clauses.join(" and ")})`;
  const rulesetKey = targetRulesetId ?? "<MANAGED_RULESET_ID>";
  const description = `WAF Analyzer FP Exception: ${targetRulesetName} (${targetRuleIds[0].slice(0, 8)}) on ${candidate.path_template}`.slice(
    0,
    180,
  );

  const apiPayload = {
    action: "skip",
    expression: wirefilterExpression,
    description,
    enabled: true,
    action_parameters: {
      rules: {
        [rulesetKey]: targetRuleIds,
      },
    },
    logging: { enabled: true },
  };

  const tfRulesList = targetRuleIds.map((id) => `"${id}"`).join(", ");
  const terraformSnippet = `resource "cloudflare_ruleset" "waf_fp_exceptions" {
  zone_id = var.zone_id # ${candidate.zone_name}
  name    = "WAF Managed Ruleset Exceptions"
  kind    = "zone"
  phase   = "http_request_firewall_managed"

  rules = [{
    action      = "skip"
    enabled     = true
    description = "${escapeWirefilterString(description)}"
    expression  = "${escapeWirefilterString(wirefilterExpression)}"
    action_parameters = {
      rules = {
        "${rulesetKey}" = [${tfRulesList}]
      }
    }
    logging = { enabled = true }
  }]
}`;

  const matchedLocNote =
    candidate.matched_locations.length > 0
      ? `Matched field(s): ${candidate.matched_locations.join(", ")}`
      : null;

  const dashboardSteps = [
    `Open Cloudflare Dashboard → ${candidate.zone_name} → Security → WAF → Managed rules → Add exception.`,
    `Paste the Wirefilter expression: ${wirefilterExpression}`,
    `Choose "Skip specific rules from a Managed Ruleset" → select "${targetRulesetName}" → check rule ID(s): ${targetRuleIds.join(", ")}.`,
    ...(matchedLocNote ? [matchedLocNote] : []),
    `Keep exception logging enabled and verify FP drop in Analyzer after 15 minutes.`,
  ];

  return {
    scopeType,
    safetyStatus,
    safetyNote,
    targetRulesetId,
    targetRulesetName,
    targetRuleIds,
    matchedLocations: candidate.matched_locations,
    wirefilterExpression,
    dashboardSteps,
    apiPayloadJson: JSON.stringify(apiPayload, null, 2),
    terraformSnippet,
  };
}

export interface OwaspSimulationCell {
  paranoiaLevel: 1 | 2 | 3 | 4;
  threshold: number;
  fpsEliminated: number;
  fpsRemaining: number;
  tpsPreserved: number;
  tpsMissed: number;
  fpEliminationPct: number;
  tpPreservationPct: number;
}

export interface OwaspSubruleOffender {
  rule_id: string;
  description: string | null;
  paranoia_level: 1 | 2 | 3 | 4 | null;
  increment: number;
  fpIncidents: number;
  fpEvents: number;
  tpIncidents: number;
  tpEvents: number;
  safeToExcept: boolean;
}

export interface ZoneOwaspAdvisor {
  zone_name: string;
  totalOwaspIncidents: number;
  fpIncidents: number;
  tpIncidents: number;
  reviewIncidents: number;
  recommended: OwaspSimulationCell | null;
  recommendationSummary: string;
  matrix: OwaspSimulationCell[];
  topOffendingSubrules: OwaspSubruleOffender[];
}

export interface OwaspIncidentRow {
  zone_name: string;
  verdict: string | null;
  event_count: number;
  owasp_breakdown_json: string | null;
}

const SIM_THRESHOLDS = [25, 40, 60] as const;
const SIM_PARANOIA_LEVELS = [1, 2, 3, 4] as const;

export function simulateOwaspZoneSettings(rows: OwaspIncidentRow[]): ZoneOwaspAdvisor[] {
  const byZone = new Map<string, Array<{ row: OwaspIncidentRow; breakdown: OwaspParanoiaBreakdown }>>();

  for (const row of rows) {
    if (!row.owasp_breakdown_json) continue;
    try {
      const breakdown = JSON.parse(row.owasp_breakdown_json) as OwaspParanoiaBreakdown;
      if (!breakdown || !breakdown.cumulative) continue;
      const list = byZone.get(row.zone_name);
      if (list) list.push({ row, breakdown });
      else byZone.set(row.zone_name, [{ row, breakdown }]);
    } catch {
      // ignore malformed breakdown json
    }
  }

  const out: ZoneOwaspAdvisor[] = [];
  for (const [zone_name, items] of byZone.entries()) {
    const fpItems = items.filter(
      (x) => x.row.verdict === "FALSE_POSITIVE" || x.row.verdict === "LIKELY_FP",
    );
    const tpItems = items.filter(
      (x) => x.row.verdict === "TRUE_POSITIVE" || x.row.verdict === "LIKELY_TP",
    );
    const reviewCount = items.length - fpItems.length - tpItems.length;

    const matrix: OwaspSimulationCell[] = [];
    for (const pl of SIM_PARANOIA_LEVELS) {
      const plKey = `pl${pl}` as keyof OwaspParanoiaBreakdown["cumulative"];
      for (const threshold of SIM_THRESHOLDS) {
        let fpsEliminated = 0;
        let tpsPreserved = 0;

        for (const fp of fpItems) {
          if ((fp.breakdown.cumulative[plKey] ?? 0) < threshold) {
            fpsEliminated += 1;
          }
        }
        for (const tp of tpItems) {
          if ((tp.breakdown.cumulative[plKey] ?? 0) >= threshold) {
            tpsPreserved += 1;
          }
        }

        const fpsRemaining = fpItems.length - fpsEliminated;
        const tpsMissed = tpItems.length - tpsPreserved;
        matrix.push({
          paranoiaLevel: pl,
          threshold,
          fpsEliminated,
          fpsRemaining,
          tpsPreserved,
          tpsMissed,
          fpEliminationPct: fpItems.length > 0 ? Math.round((fpsEliminated / fpItems.length) * 100) : 0,
          tpPreservationPct: tpItems.length > 0 ? Math.round((tpsPreserved / tpItems.length) * 100) : 100,
        });
      }
    }

    // Recommend the strictest setting (highest PL, lowest threshold) that maximizes FP elimination with 0 missed TPs
    const zeroMissCells = matrix.filter((c) => c.tpsMissed === 0);
    const pool = zeroMissCells.length > 0 ? zeroMissCells : matrix;
    const sorted = [...pool].sort((a, b) => {
      if (b.fpsEliminated !== a.fpsEliminated) return b.fpsEliminated - a.fpsEliminated;
      if (a.tpsMissed !== b.tpsMissed) return a.tpsMissed - b.tpsMissed;
      if (b.paranoiaLevel !== a.paranoiaLevel) return b.paranoiaLevel - a.paranoiaLevel;
      return a.threshold - b.threshold;
    });
    const recommended = sorted[0] ?? null;

    let recommendationSummary = "Insufficient labeled OWASP FP/TP incidents to recommend a global setting change.";
    if (recommended && fpItems.length > 0) {
      if (recommended.fpsEliminated > 0 && recommended.tpsMissed === 0) {
        recommendationSummary = `Setting OWASP Paranoia Level to PL${recommended.paranoiaLevel} with Threshold ${recommended.threshold} eliminates ${recommended.fpsEliminated}/${fpItems.length} FP incident(s) (${recommended.fpEliminationPct}%) while preserving 100% of TP blocks (${recommended.tpsPreserved}/${tpItems.length}).`;
      } else if (recommended.fpsEliminated > 0) {
        recommendationSummary = `Global PL/threshold tuning trades off ${recommended.tpsMissed} TP(s); prefer targeted sub-rule exceptions below.`;
      } else {
        recommendationSummary = `FP traffic already scores high at PL1 — use targeted rule/path WAF Exceptions below rather than lowering Paranoia Level.`;
      }
    }

    // Aggregate top offending OWASP sub-rules
    const subMap = new Map<string, OwaspSubruleOffender>();
    for (const { row, breakdown } of items) {
      const isFp = row.verdict === "FALSE_POSITIVE" || row.verdict === "LIKELY_FP";
      const isTp = row.verdict === "TRUE_POSITIVE" || row.verdict === "LIKELY_TP";
      if (!isFp && !isTp) continue;
      for (const r of breakdown.matched_rules ?? []) {
        let entry = subMap.get(r.rule_id);
        if (!entry) {
          entry = {
            rule_id: r.rule_id,
            description: r.description ?? null,
            paranoia_level: r.paranoia_level ?? null,
            increment: r.increment ?? 0,
            fpIncidents: 0,
            fpEvents: 0,
            tpIncidents: 0,
            tpEvents: 0,
            safeToExcept: false,
          };
          subMap.set(r.rule_id, entry);
        }
        if (isFp) {
          entry.fpIncidents += 1;
          entry.fpEvents += Number(row.event_count ?? 1);
        } else if (isTp) {
          entry.tpIncidents += 1;
          entry.tpEvents += Number(row.event_count ?? 1);
        }
        if (!entry.description && r.description) entry.description = r.description;
        if (entry.paranoia_level == null && r.paranoia_level != null) entry.paranoia_level = r.paranoia_level;
      }
    }

    const topOffendingSubrules = Array.from(subMap.values())
      .map((s) => ({ ...s, safeToExcept: s.fpIncidents > 0 && s.tpIncidents === 0 }))
      .filter((s) => s.fpIncidents > 0)
      .sort((a, b) => {
        if (Number(b.safeToExcept) !== Number(a.safeToExcept)) {
          return Number(b.safeToExcept) - Number(a.safeToExcept);
        }
        return b.fpEvents - a.fpEvents || b.fpIncidents - a.fpIncidents;
      })
      .slice(0, 12);

    out.push({
      zone_name,
      totalOwaspIncidents: items.length,
      fpIncidents: fpItems.length,
      tpIncidents: tpItems.length,
      reviewIncidents: reviewCount,
      recommended,
      recommendationSummary,
      matrix,
      topOffendingSubrules,
    });
  }

  out.sort((a, b) => b.fpIncidents - a.fpIncidents || b.totalOwaspIncidents - a.totalOwaspIncidents);
  return out;
}
