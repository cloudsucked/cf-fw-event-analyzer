import { POPULATION_REGIME_CONFIG, type ExposureRisk } from "@firewall-analyzer/shared";
import type { JudgeSignal } from "../bayesian";

export interface IncidentRecord {
  incident_id: string;
  account_id: string;
  zone_name: string;
  rule_id: string;
  ruleset_id: string | null;
  rule_description: string | null;
  action: string;
  source: string;
  path_template: string;
  sample_path: string | null;
  sample_query?: string | null;
  sample_method: string | null;
  sample_host: string | null;
  sample_ray_id: string;
  client_ip: string;
  client_asn: number | null;
  client_asn_description?: string | null;
  client_country: string | null;
  client_ip_class?: string | null;
  user_agent: string | null;
  waf_attack_score: number | null;
  waf_sqli_score?: number | null;
  waf_xss_score?: number | null;
  waf_rce_score?: number | null;
  ai_injection_score?: number | null;
  leaked_credential_result?: string | null;
  edge_response_status?: number | null;
  origin_response_status?: number | null;
  owasp_score_total?: number | null;
  owasp_breakdown_json?: string | null;
  matched_data_decrypted: string | null;
  matched_locations_json: string | null;
  event_count: number;
}

export interface RayContextRecord {
  bot_score: number | null;
  bot_score_src: string | null;
  bot_detection_ids_json: string | null;
  bot_detection_tags_json: string | null;
  bot_tags_json: string | null;
  verified_bot_category: string | null;
  ja4: string | null;
  js_detection_passed: string | null;
  mtls_status: string | null;
  waf_attack_score: number | null;
  edge_response_status: number | null;
  origin_response_status: number | null;
}

export interface CanaryIpRecord {
  canary_category: string;
  max_severity: string;
  hit_count: number;
  zones_json: string;
  last_rule_ref: string | null;
}

export interface PopulationBaselineRecord {
  total_events_7d: number;
  distinct_ips_7d: number;
  distinct_asns_7d?: number;
  days_seen: number;
}

export interface CveIntelRecord {
  cve_id: string;
  kev_flag: number;
  epss_score: number | null;
  cvss_score: number | null;
  waf_rule_ids_json: string;
  affected_paths_json: string;
  summary: string | null;
}

function validWafScore(v: number | null | undefined): number | null {
  return typeof v === "number" && Number.isFinite(v) && v > 0 && v < 100 ? v : null;
}

/** Group 1: Vector-Aligned WAF ML Attack Score & AI Injection Score Judge */
export function runAttackScoreJudge(
  incident: IncidentRecord,
  rayCtx: RayContextRecord | null,
): JudgeSignal {
  const globalScore = validWafScore(incident.waf_attack_score) ?? validWafScore(rayCtx?.waf_attack_score);
  const desc = (incident.rule_description ?? "").toLowerCase();

  // Select vector-aligned sub-score when rule matches SQLi / XSS / RCE
  let vectorName: string | null = null;
  let vectorScore: number | null = null;
  if (/\bsqli\b|sql injection|942\d{3}/i.test(desc)) {
    vectorScore = validWafScore(incident.waf_sqli_score);
    if (vectorScore !== null) vectorName = "sqli";
  } else if (/\bxss\b|cross-site|941\d{3}/i.test(desc)) {
    vectorScore = validWafScore(incident.waf_xss_score);
    if (vectorScore !== null) vectorName = "xss";
  } else if (/\brce\b|command injection|932\d{3}|933\d{3}/i.test(desc)) {
    vectorScore = validWafScore(incident.waf_rce_score);
    if (vectorScore !== null) vectorName = "rce";
  }

  // Prefer vector-aligned sub-score when present; otherwise use global WAF Attack Score
  const score = vectorScore ?? globalScore;
  const aiInj =
    typeof incident.ai_injection_score === "number" && Number.isFinite(incident.ai_injection_score) && incident.ai_injection_score > 0
      ? incident.ai_injection_score
      : null;

  // Score 0, 100, or null = unscored by Cloudflare WAF ML
  if (score === null && aiInj === null) {
    return {
      group: "attack_score",
      judgeName: "attack_score",
      llr: 0,
      confidence: 0,
      rationale: "Request was not scored by Cloudflare WAF ML Attack Score.",
    };
  }

  let llr = 0;
  const parts: string[] = [];
  if (score !== null) {
    const label = vectorName ? `WAF ${vectorName.toUpperCase()} Score` : "WAF Attack Score";
    if (score <= 10) {
      llr = 2.4;
      parts.push(`Severe ${label} (${score}/100: definite attack band)`);
    } else if (score <= 20) {
      llr = 1.9;
      parts.push(`Very low ${label} (${score}/100: attack band)`);
    } else if (score <= 35) {
      llr = 1.1;
      parts.push(`Low ${label} (${score}/100: likely attack band)`);
    } else if (score <= 50) {
      llr = 0.4;
      parts.push(`Borderline ${label} (${score}/100)`);
    } else if (score <= 75) {
      llr = -0.6;
      parts.push(`Moderate-clean ${label} (${score}/100)`);
    } else if (score <= 90) {
      llr = -1.3;
      parts.push(`Clean ${label} (${score}/100: likely clean band)`);
    } else {
      llr = -1.9;
      parts.push(`Very clean ${label} (${score}/100)`);
    }
  }

  if (aiInj !== null && aiInj >= 80) {
    llr = Math.min(2.5, llr + 1.6);
    parts.push(`High AI prompt-injection score (${aiInj}/100)`);
  }

  return {
    group: "attack_score",
    judgeName: "attack_score",
    llr: Number(llr.toFixed(3)),
    confidence: score !== null ? 0.9 : 0.75,
    rationale: `${parts.join("; ")}.`,
    evidence: {
      waf_attack_score: globalScore,
      vector: vectorName,
      vector_score: vectorScore,
      ai_injection_score: aiInj,
    },
  };
}

const HIGH_CONF_EXPLOIT_PATTERNS: Array<{ name: string; re: RegExp; weight: number }> = [
  { name: "sqli_union_select", re: /\bunion\s+(all\s+)?select\b/i, weight: 2.6 },
  { name: "sqli_tautology", re: /(['"`]\s*(or|and)\s+['"`]?\d+['"`]?\s*=\s*['"`]?\d+|'\s*or\s+1\s*=\s*1\b)/i, weight: 2.3 },
  { name: "sqli_time_blind", re: /\b(sleep\s*\(\s*\d+\s*\)|waitfor\s+delay|pg_sleep\s*\(|benchmark\s*\()/i, weight: 2.7 },
  { name: "xss_script_event", re: /(<script\b[^>]*>|javascript\s*:|on(error|load|mouseover|focus)\s*=\s*['"`]?\w)/i, weight: 2.4 },
  { name: "rce_jndi", re: /\$\{jndi:(ldap|ldaps|rmi|dns|iiop):/i, weight: 3.1 },
  { name: "rce_shellshock", re: /\(\)\s*\{\s*:;\s*\};/, weight: 3.1 },
  { name: "rce_cmd_chain", re: /(;|\|\||&&|\$\()\s*(cat|id|whoami|uname|curl|wget|bash|sh|nc|python3?|perl|powershell)\b/i, weight: 2.5 },
  { name: "path_traversal", re: /(\.\.[\/\\]){2,}(etc\/passwd|win\.ini|windows\/system32|proc\/self)/i, weight: 2.8 },
  { name: "xxe_entity", re: /<!ENTITY\s+\w+\s+SYSTEM\s+["'](file|http|php|expect):\/\//i, weight: 3.0 },
  { name: "ssrf_imds", re: /169\.254\.169\.254\/latest\/(meta-data|user-data)/i, weight: 2.8 },
  { name: "ssti_expr", re: /(\{\{\s*7\s*\*\s*7\s*\}\}|\{\{[^}]*__class__[^}]*\}\})/i, weight: 2.5 },
  { name: "php_wrapper", re: /(php:\/\/(filter|input)|phar:\/\/|expect:\/\/)/i, weight: 2.6 },
];

const BENIGN_FP_PATTERNS: Array<{ name: string; re: RegExp; weight: number }> = [
  { name: "jwt_bearer_token", re: /^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/, weight: -1.4 },
  { name: "uuid_only", re: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, weight: -1.3 },
  { name: "natural_prose_apostrophe", re: /\b(don't|can't|won't|o'brien|o'connor|select\s+a\s+(plan|date|option|country|state))\b/i, weight: -1.1 },
  { name: "oauth_return_url", re: /\b(redirect_uri|return_url|callback|next|continue)=https?(%3A%2F%2F|:\/\/)[a-z0-9.-]+/i, weight: -1.1 },
  { name: "graphql_operation", re: /\b(query|mutation)\s+[A-Za-z_]\w*\s*(\([^)]*\))?\s*\{[\s\S]{5,}\}/, weight: -1.1 },
  { name: "analytics_or_cf_cookie", re: /\b(_ga|_gid|_fbp|__cf_bm|cf_clearance|_gcl_au)=[A-Za-z0-9._-]{8,}/, weight: -1.2 },
  { name: "saml_or_oauth_blob", re: /\b(SAMLResponse|SAMLRequest|id_token|code_challenge|state)=[A-Za-z0-9+/=_%-]{32,}/, weight: -1.2 },
  { name: "benign_rich_text_html", re: /<(p|strong|em|ul|ol|li|br|h[1-6]|blockquote)\b[^>]*>[^<]{3,}/i, weight: -0.9 },
];

/** Group 2 (Deterministic): Payload, Path & Query Heuristic Judge */
export function runPayloadHeuristicJudge(incident: IncidentRecord): JudgeSignal {
  const payload = incident.matched_data_decrypted ?? "";
  const query = incident.sample_query ?? "";
  const inspectText = [payload, incident.sample_path ?? "", query].filter(Boolean).join("\n");

  if (!inspectText.trim()) {
    return {
      group: "payload_semantics",
      judgeName: "payload_heuristic",
      llr: 0,
      confidence: 0,
      rationale: "No decrypted matched payload or URI available for inspection.",
    };
  }

  const matchedExploits: string[] = [];
  let exploitScore = 0;
  for (const pat of HIGH_CONF_EXPLOIT_PATTERNS) {
    if (pat.re.test(inspectText)) {
      matchedExploits.push(pat.name);
      exploitScore = Math.max(exploitScore, pat.weight);
    }
  }
  if (matchedExploits.length > 1) {
    exploitScore = Math.min(3.2, exploitScore + 0.35 * (matchedExploits.length - 1));
  }

  if (matchedExploits.length > 0) {
    return {
      group: "payload_semantics",
      judgeName: "payload_heuristic",
      llr: Number(exploitScore.toFixed(3)),
      confidence: payload ? 0.9 : 0.7,
      rationale: `Matched high-precision exploit primitive(s): ${matchedExploits.join(", ")}.`,
      evidence: { matchedExploits, hasDecryptedPayload: Boolean(payload) },
    };
  }

  // Check benign FP signatures inside matched snippet
  const matchedBenign: string[] = [];
  let benignScore = 0;
  for (const pat of BENIGN_FP_PATTERNS) {
    if (pat.re.test(payload || inspectText)) {
      matchedBenign.push(pat.name);
      benignScore = Math.min(benignScore, pat.weight);
    }
  }
  if (matchedBenign.length > 0) {
    return {
      group: "payload_semantics",
      judgeName: "payload_heuristic",
      llr: Number(benignScore.toFixed(3)),
      confidence: payload ? 0.75 : 0.5,
      rationale: `Matched benign false-positive pattern(s): ${matchedBenign.join(", ")}.`,
      evidence: { matchedBenign },
    };
  }

  // Payload present but ambiguous -> leave mild low-confidence signal so Workers AI gate can inspect
  return {
    group: "payload_semantics",
    judgeName: "payload_heuristic",
    llr: 0.15,
    confidence: payload ? 0.35 : 0.2,
    rationale: payload
      ? "Decrypted matched payload contains no conclusive exploit primitive; eligible for AI semantic review."
      : "No decrypted payload logged; URI alone is inconclusive.",
    evidence: { hasDecryptedPayload: Boolean(payload) },
  };
}

/** Group 3: Bot, TLS/JA4, mTLS & Client Authenticity Judge */
export function runBotFingerprintJudge(
  incident: IncidentRecord,
  rayCtx: RayContextRecord | null,
): JudgeSignal {
  if (!rayCtx) {
    return {
      group: "client_authenticity",
      judgeName: "bot_fingerprint",
      llr: 0,
      confidence: 0,
      rationale: "No correlated http_requests context found in D1 hot_ray_context.",
    };
  }

  let llr = 0;
  const reasons: string[] = [];
  let signalsSeen = 0;

  if (rayCtx.mtls_status && rayCtx.mtls_status.toUpperCase() === "OK") {
    llr -= 1.6;
    signalsSeen++;
    reasons.push("Valid client mTLS certificate presented");
  }

  if (rayCtx.verified_bot_category && rayCtx.verified_bot_category.trim() !== "") {
    llr -= 1.4;
    signalsSeen++;
    reasons.push(`Verified bot (${rayCtx.verified_bot_category})`);
  }

  if (rayCtx.bot_score !== null && rayCtx.bot_score > 0) {
    signalsSeen++;
    if (rayCtx.bot_score <= 5) {
      llr += 1.6;
      reasons.push(`Definite automated bot score (${rayCtx.bot_score})`);
    } else if (rayCtx.bot_score < 30) {
      llr += 1.0;
      reasons.push(`Likely automated bot score (${rayCtx.bot_score})`);
    } else if (rayCtx.bot_score >= 85) {
      llr -= 0.9;
      reasons.push(`Likely human bot score (${rayCtx.bot_score})`);
    }
  }

  if (rayCtx.js_detection_passed === "true") {
    llr -= 0.4;
    signalsSeen++;
    reasons.push("Passed Cloudflare JS Detection");
  }

  const ua = (incident.user_agent ?? "").toLowerCase();
  if (!ua || /sqlmap|nuclei|nikto|ffuf|gobuster|dirbuster|zgrab|masscan|python-requests|go-http-client|curl\//i.test(ua)) {
    llr += 0.6;
    signalsSeen++;
    reasons.push(`Scripted/scanner User-Agent (${incident.user_agent || "empty"})`);
  }

  if (signalsSeen === 0) {
    return {
      group: "client_authenticity",
      judgeName: "bot_fingerprint",
      llr: 0,
      confidence: 0,
      rationale: "Correlated HTTP request lacked bot score / fingerprint signals.",
    };
  }

  return {
    group: "client_authenticity",
    judgeName: "bot_fingerprint",
    llr: Number(llr.toFixed(3)),
    confidence: Math.min(0.95, 0.55 + signalsSeen * 0.15),
    rationale: reasons.join("; "),
    evidence: {
      bot_score: rayCtx.bot_score,
      verified_bot_category: rayCtx.verified_bot_category,
      ja4: rayCtx.ja4,
      mtls_status: rayCtx.mtls_status,
    },
  };
}

const CANARY_WEIGHTS: Record<string, number> = {
  critical: 1.6,
  crit: 1.6,
  high: 1.1,
  medium: 0.5,
  med: 0.5,
  low: 0.25,
};

/** Group 4: Canary & Cross-Zone Bad-Actor Reputation Judge (ensemble.yaml) */
export function runCanaryReputationJudge(canaries: CanaryIpRecord[]): JudgeSignal {
  if (canaries.length === 0) {
    return {
      group: "canary_reputation",
      judgeName: "canary_reputation",
      llr: -0.15, // zero_canary_floor from ensemble.yaml
      confidence: 0.55,
      rationale: "Zero canary hits observed for source IP in 6h rolling window.",
      evidence: { categories: [], distinctZones: 0, totalHits: 0 },
    };
  }

  let llr = 0;
  const distinctZones = new Set<string>();
  const categories: string[] = [];
  let totalHits = 0;

  for (const row of canaries) {
    const w = CANARY_WEIGHTS[row.max_severity.toLowerCase()] ?? 0.5;
    // Diminishing returns for repeated hits within the same category: w * (1 + 0.25 * ln(hits))
    llr += w * (1 + 0.25 * Math.log(Math.max(1, row.hit_count)));
    categories.push(`${row.canary_category}:${row.max_severity}(${row.hit_count})`);
    totalHits += row.hit_count;
    try {
      const z = JSON.parse(row.zones_json) as unknown;
      if (Array.isArray(z)) {
        for (const zn of z) {
          if (typeof zn === "string") distinctZones.add(zn);
        }
      }
    } catch {
      // ignore malformed json
    }
  }

  if (distinctZones.size >= 5) {
    llr += 1.2; // multi_zone_spread_bonus
  }

  return {
    group: "canary_reputation",
    judgeName: "canary_reputation",
    llr: Number(Math.min(3.8, llr).toFixed(3)),
    confidence: 0.95,
    rationale: `Source IP triggered ${totalHits} canary hit(s) across ${distinctZones.size} zone(s): ${categories.join(", ")}.`,
    evidence: {
      categories,
      distinctZones: distinctZones.size,
      totalHits,
    },
  };
}

/** Group 5: CVE & Exploit Intel Judge (D1 cve_intel + origin exposure check) */
export function runCveIntelJudge(
  incident: IncidentRecord,
  rayCtx: RayContextRecord | null,
  cveRows: CveIntelRecord[],
): { signal: JudgeSignal; exposureRisk: ExposureRisk } {
  const desc = (incident.rule_description ?? "").toUpperCase();
  const pathLower = `${incident.sample_path ?? ""} ${incident.sample_query ?? ""}`.toLowerCase();
  const payloadLower = (incident.matched_data_decrypted ?? "").toLowerCase();

  const matchedCves: CveIntelRecord[] = [];
  for (const cve of cveRows) {
    let matched = false;
    if (desc.includes(cve.cve_id.toUpperCase())) matched = true;

    if (!matched) {
      try {
        const ruleIds = JSON.parse(cve.waf_rule_ids_json) as string[];
        if (Array.isArray(ruleIds) && ruleIds.includes(incident.rule_id)) matched = true;
      } catch {
        // ignore
      }
    }

    if (!matched) {
      try {
        const paths = JSON.parse(cve.affected_paths_json) as string[];
        if (
          Array.isArray(paths) &&
          paths.some((p) => p && (pathLower.includes(p.toLowerCase()) || payloadLower.includes(p.toLowerCase())))
        ) {
          matched = true;
        }
      } catch {
        // ignore
      }
    }

    if (matched) matchedCves.push(cve);
  }

  if (matchedCves.length === 0) {
    return {
      signal: {
        group: "cve_intel",
        judgeName: "cve_intel",
        llr: 0,
        confidence: 0,
        rationale: "No active CVE/KEV correlation matched this rule or URI.",
      },
      exposureRisk: "none",
    };
  }

  const hasKev = matchedCves.some((c) => c.kev_flag === 1);
  const maxEpss = Math.max(...matchedCves.map((c) => c.epss_score ?? 0));
  const llr = Math.min(3.5, (hasKev ? 2.4 : 1.2) + maxEpss * 1.1);

  const originStatus = rayCtx?.origin_response_status ?? incident.origin_response_status ?? null;
  const edgeStatus = rayCtx?.edge_response_status ?? incident.edge_response_status ?? null;
  const wasBlocked = incident.action.toLowerCase().includes("block") || edgeStatus === 403;

  let exposureRisk: ExposureRisk = "low";
  if (!wasBlocked && originStatus !== null && originStatus >= 200 && originStatus < 300) {
    exposureRisk = hasKev ? "critical" : "high";
  } else if (!wasBlocked && hasKev) {
    exposureRisk = "high";
  } else if (hasKev) {
    exposureRisk = "medium";
  }

  return {
    signal: {
      group: "cve_intel",
      judgeName: "cve_intel",
      llr: Number(llr.toFixed(3)),
      confidence: 0.9,
      rationale: `Correlated with ${matchedCves.map((c) => c.cve_id).join(", ")} (KEV=${hasKev}, maxEPSS=${maxEpss.toFixed(2)}, exposure=${exposureRisk}).`,
      evidence: {
        cves: matchedCves.map((c) => c.cve_id),
        hasKev,
        maxEpss,
        originStatus,
        wasBlocked,
      },
    },
    exposureRisk,
  };
}

/** Group 6: Population Consensus & Baseline Judge (D1 7-day rolling rollup with ASN diversity) */
export function runPopulationBaselineJudge(
  baseline: PopulationBaselineRecord | null,
  rayCtx: RayContextRecord | null,
  canaryCount: number,
  incident?: Pick<IncidentRecord, "waf_attack_score" | "origin_response_status" | "action"> | null,
): JudgeSignal {
  if (!baseline || baseline.total_events_7d < 3) {
    return {
      group: "population_consensus",
      judgeName: "population_consensus",
      llr: 0.25,
      confidence: 0.35,
      rationale: "Isolated rule+path trigger (insufficient 7-day population history for FP consensus).",
      evidence: {
        total_events_7d: baseline?.total_events_7d ?? 0,
        distinct_ips_7d: baseline?.distinct_ips_7d ?? 0,
        distinct_asns_7d: baseline?.distinct_asns_7d ?? null,
      },
    };
  }

  const botScore = rayCtx?.bot_score ?? null;
  const wafScore = rayCtx?.waf_attack_score ?? incident?.waf_attack_score ?? null;
  const distinctAsns = baseline.distinct_asns_7d;
  const cfg = POPULATION_REGIME_CONFIG;

  // Reject FP consensus if all traffic comes from a single ASN with low/absent bot score (datacenter/proxy cluster)
  const asnDiverseForStrongFp =
    distinctAsns === undefined || distinctAsns >= cfg.fpConsensus.minUniqueAsns;
  const asnDiverseForModerateFp =
    distinctAsns === undefined || distinctAsns >= cfg.moderateFp.minUniqueAsns;

  // FP consensus regime: >= 15 distinct IPs across diverse ASNs with clean bot/WAF signals and no canaries
  if (
    baseline.distinct_ips_7d >= cfg.fpConsensus.minUniqueIps &&
    asnDiverseForStrongFp &&
    canaryCount === 0 &&
    (botScore === null || botScore >= cfg.fpConsensus.minBotScore) &&
    (wafScore === null || wafScore === 0 || wafScore >= cfg.fpConsensus.minWafScore)
  ) {
    const asnNote = distinctAsns !== undefined ? ` across ${distinctAsns} ASN(s)` : "";
    return {
      group: "population_consensus",
      judgeName: "population_consensus",
      llr: -2.8,
      confidence: 0.9,
      rationale: `Strong FP population consensus: ${baseline.distinct_ips_7d} distinct clean IPs${asnNote} triggered this rule+path over ${baseline.days_seen}d.`,
      evidence: { ...baseline, regime: "fp_consensus" },
    };
  }

  // Moderate FP signal: >= 6 distinct clean IPs across >= 2 days (and >= 2 ASNs when available)
  if (
    baseline.distinct_ips_7d >= cfg.moderateFp.minUniqueIps &&
    baseline.days_seen >= cfg.moderateFp.minDaysSeen &&
    asnDiverseForModerateFp &&
    canaryCount === 0 &&
    (botScore === null || botScore >= cfg.moderateFp.minBotScore)
  ) {
    const asnNote = distinctAsns !== undefined ? ` across ${distinctAsns} ASN(s)` : "";
    return {
      group: "population_consensus",
      judgeName: "population_consensus",
      llr: -1.4,
      confidence: 0.75,
      rationale: `Moderate FP population pattern: ${baseline.distinct_ips_7d} distinct IPs${asnNote} over ${baseline.days_seen}d with clean signals.`,
      evidence: { ...baseline, regime: "moderate_fp" },
    };
  }

  // Botnet / distributed attack surge: >= 30 distinct IPs with low bot score or canary hits
  if (
    baseline.distinct_ips_7d >= cfg.botnetSurge.minUniqueIps &&
    ((botScore !== null && botScore > 0 && botScore <= cfg.botnetSurge.maxBotScore) || canaryCount > 0)
  ) {
    return {
      group: "population_consensus",
      judgeName: "population_consensus",
      llr: 1.7,
      confidence: 0.85,
      rationale: `Distributed botnet campaign surge: ${baseline.distinct_ips_7d} automated/canary IPs targeting this rule+path.`,
      evidence: { ...baseline, regime: "botnet_surge" },
    };
  }

  return {
    group: "population_consensus",
    judgeName: "population_consensus",
    llr: 0,
    confidence: 0.45,
    rationale: `Baseline shows ${baseline.total_events_7d} events across ${baseline.distinct_ips_7d} IP(s)${distinctAsns !== undefined ? ` / ${distinctAsns} ASN(s)` : ""} in 7d (neutral).`,
    evidence: { ...baseline, regime: "neutral" },
  };
}
