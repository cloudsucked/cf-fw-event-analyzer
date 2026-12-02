import {
  OWASP_CRS_RULESET_ID,
  OWASP_INBOUND_ANOMALY_RULE_ID,
  type OwaspRuleContribution,
  type TriageEventItem,
  computeOwaspBreakdown,
  resolveManagedRulesetName,
} from "@firewall-analyzer/shared";

const BUCKET_MS = 60 * 60 * 1000; // 60-minute incident clustering window
const INCIDENT_TTL_SECONDS = 7 * 24 * 3600; // 7-day rolling D1 hot retention

export interface ClusteredIncident {
  clusterKey: string;
  incidentId: string;
  windowDay: string;
  sample: TriageEventItem;
  eventCount: number;
  firstSeenTs: string;
  lastSeenTs: string;
  owaspSubrules: OwaspRuleContribution[];
  owaspScore: number | null;
  owaspThreshold: number | null;
}

interface CatalogRuleRow {
  rule_id: string;
  ruleset_id: string;
  ruleset_name: string;
  description: string | null;
  paranoia_level: number | null;
  owasp_increment: number | null;
}

export function floorTo60MinBucket(isoTs: string): string {
  const ms = Date.parse(isoTs);
  const safeMs = Number.isFinite(ms) ? ms : Date.now();
  const floored = Math.floor(safeMs / BUCKET_MS) * BUCKET_MS;
  return new Date(floored).toISOString().slice(0, 13); // YYYY-MM-DDTHH
}

/** Legacy alias preserved for callers/tests referencing 15-min helper name */
export const floorTo15MinBucket = floorTo60MinBucket;

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Ranks multiple WAF rules triggered on the exact same RayID so we keep the richest,
 * highest-signal rule (OWASP terminal 949110 or Managed WAF + decrypted HPKE payload > sub-rule).
 */
function eventSignalPriority(ev: TriageEventItem): number {
  let score = 0;
  if (ev.rule_id === OWASP_INBOUND_ANOMALY_RULE_ID) score += 60;
  if (ev.matched_data_decrypted) score += 40;
  if (ev.source === "firewallManaged" || ev.source.toLowerCase() === "firewallmanaged") score += 30;
  if (ev.action === "block" || ev.action === "managed_challenge") score += 15;
  if (ev.action.toLowerCase() === "score") score -= 25;
  const desc = (ev.description ?? "").toLowerCase();
  if (desc && desc !== ev.zone_name.toLowerCase() && !desc.startsWith("log waf attack score")) {
    score += 10;
  }
  return score;
}

function isOwaspEvent(ev: TriageEventItem): boolean {
  if (ev.ruleset_id === OWASP_CRS_RULESET_ID || ev.rule_id === OWASP_INBOUND_ANOMALY_RULE_ID) {
    return true;
  }
  if (ev.action.toLowerCase() === "score") return true;
  return resolveManagedRulesetName(ev.ruleset_id, ev.rule_id, ev.description).rulesetId === OWASP_CRS_RULESET_ID;
}

/**
 * Collapses multiple WAF rule firings that occurred on the exact same HTTP request (ray_id)
 * into a single canonical event per ruleset family, keeping the highest-priority rule and
 * preserving co-triggered rule references and OWASP sub-rule contributions.
 */
export function deduplicateSameRayEvents(events: TriageEventItem[]): TriageEventItem[] {
  const byRay = new Map<string, TriageEventItem[]>();
  const passthrough: TriageEventItem[] = [];

  for (const ev of events) {
    if (!ev.ray_id) {
      passthrough.push(ev);
      continue;
    }
    const key = `${ev.account_id}|${ev.zone_name}|${ev.ray_id}`;
    const list = byRay.get(key);
    if (list) list.push(ev);
    else byRay.set(key, [ev]);
  }

  const deduped: TriageEventItem[] = [...passthrough];
  for (const group of byRay.values()) {
    if (group.length === 1) {
      deduped.push(group[0]);
      continue;
    }
    group.sort((a, b) => eventSignalPriority(b) - eventSignalPriority(a));
    const winner = { ...group[0] };
    const coTriggered: string[] = [];
    const owaspSubs: OwaspRuleContribution[] = [...(winner.owasp_subrules ?? [])];

    for (let i = 1; i < group.length; i++) {
      const other = group[i];
      if (!winner.matched_data_decrypted && other.matched_data_decrypted) {
        winner.matched_data_decrypted = other.matched_data_decrypted;
      }
      if (winner.waf_attack_score == null && other.waf_attack_score != null) {
        winner.waf_attack_score = other.waf_attack_score;
      }
      if (winner.owasp_score == null && other.owasp_score != null) {
        winner.owasp_score = other.owasp_score;
      }
      if (winner.owasp_threshold == null && other.owasp_threshold != null) {
        winner.owasp_threshold = other.owasp_threshold;
      }
      if (other.owasp_subrules && other.owasp_subrules.length > 0) {
        owaspSubs.push(...other.owasp_subrules);
      }
      if (isOwaspEvent(other) && other.rule_id !== OWASP_INBOUND_ANOMALY_RULE_ID) {
        owaspSubs.push({
          rule_id: other.rule_id,
          description: other.description ?? null,
          paranoia_level: null,
          increment: other.owasp_score ?? 0,
        });
      }
      coTriggered.push(`co_rule:${other.rule_id}:${other.description ?? other.action}`);
    }
    if (owaspSubs.length > 0) {
      winner.owasp_subrules = owaspSubs;
    }
    winner.matched_locations = [
      ...(winner.matched_locations ?? []),
      ...coTriggered,
    ];
    deduped.push(winner);
  }
  return deduped;
}

/**
 * Normalizes noisy exploit/scanner path variants into a canonical cluster path so sibling
 * probes from the same IP collapse into one incident instead of N duplicate workflows:
 *  - `/api/.env`, `/config/.env`, `/.env.bak` -> `/:any/.env`
 *  - `/.git/HEAD`, `/.git/config` -> `/:any/.git`
 *  - `/test/%3Csvg%20onload=alert(1)%3E` -> `/:exploit_payload`
 */
export function normalizeClusterPath(pathTemplate: string): string {
  const raw = (pathTemplate || "/").replace(/\/{2,}/g, "/");
  const lower = raw.toLowerCase();
  if (/\/\.env(\.[a-z0-9_-]+)?$/.test(lower)) return "/:any/.env";
  if (/\/\.git(\/|$)/.test(lower)) return "/:any/.git";
  if (/%3c|<script|<svg|union(%20|\+)|select(%20|\+)|\.\.%2f|\.\.\//i.test(raw)) {
    return "/:exploit_payload";
  }
  return raw;
}

export function isManagedWafSource(source: string | null | undefined): boolean {
  const src = (source ?? "").trim().toLowerCase();
  return src === "firewallmanaged" || src === "waf" || src === "managed" || src === "firewall_managed";
}

/**
 * Clusters raw Managed WAF triage events into deterministic 60-minute incident clusters
 * keyed by (account_id, zone_name, rule_id, canonical_path, client_ip, bucket60m),
 * after filtering strictly to Managed WAF sources and collapsing co-triggered rules on the same ray_id.
 */
export async function clusterTriageEvents(events: TriageEventItem[]): Promise<ClusteredIncident[]> {
  const managedOnly = events.filter((ev) => isManagedWafSource(ev.source));
  const deduped = deduplicateSameRayEvents(managedOnly);
  const map = new Map<string, Omit<ClusteredIncident, "incidentId">>();

  for (const ev of deduped) {
    const bucket = floorTo60MinBucket(ev.event_ts);
    const canonicalPath = normalizeClusterPath(ev.path_template);
    const clusterKey = `${ev.account_id}|${ev.zone_name}|${ev.rule_id}|${canonicalPath}|${ev.client_ip}|${bucket}`;
    const existing = map.get(clusterKey);
    const evSubs = ev.owasp_subrules ?? [];

    if (existing) {
      existing.eventCount += 1;
      if (ev.event_ts < existing.firstSeenTs) existing.firstSeenTs = ev.event_ts;
      if (ev.event_ts > existing.lastSeenTs) existing.lastSeenTs = ev.event_ts;
      if (!existing.sample.matched_data_decrypted && ev.matched_data_decrypted) {
        existing.sample = ev;
      }
      if (evSubs.length > 0) {
        existing.owaspSubrules.push(...evSubs);
      }
      if (ev.owasp_score != null) {
        existing.owaspScore =
          existing.owaspScore == null ? ev.owasp_score : Math.max(existing.owaspScore, ev.owasp_score);
      }
      if (existing.owaspThreshold == null && ev.owasp_threshold != null) {
        existing.owaspThreshold = ev.owasp_threshold;
      }
    } else {
      map.set(clusterKey, {
        clusterKey,
        windowDay: ev.event_ts.slice(0, 10),
        sample: ev,
        eventCount: 1,
        firstSeenTs: ev.event_ts,
        lastSeenTs: ev.event_ts,
        owaspSubrules: [...evSubs],
        owaspScore: ev.owasp_score ?? null,
        owaspThreshold: ev.owasp_threshold ?? null,
      });
    }
  }

  const out: ClusteredIncident[] = [];
  for (const item of map.values()) {
    const hash = await sha256Hex(item.clusterKey);
    out.push({
      ...item,
      incidentId: `inc_${hash.slice(0, 24)}`,
    });
  }
  return out;
}

/**
 * Looks up Managed Ruleset ownership and OWASP PL1-PL4 increments from D1 `managed_rule_catalog`.
 */
async function loadCatalogRules(
  db: D1Database,
  ruleIds: string[],
): Promise<Map<string, CatalogRuleRow>> {
  const unique = Array.from(new Set(ruleIds.filter((id) => Boolean(id) && id !== "unknown")));
  const map = new Map<string, CatalogRuleRow>();
  if (unique.length === 0) return map;

  for (let i = 0; i < unique.length; i += 40) {
    const slice = unique.slice(i, i + 40);
    const placeholders = slice.map((_, idx) => `?${idx + 1}`).join(", ");
    try {
      const res = await db
        .prepare(
          `SELECT rule_id, ruleset_id, ruleset_name, description, paranoia_level, owasp_increment
           FROM managed_rule_catalog WHERE rule_id IN (${placeholders})`,
        )
        .bind(...slice)
        .all<CatalogRuleRow>();
      for (const row of res.results ?? []) {
        map.set(row.rule_id, row);
      }
    } catch (err) {
      // Gracefully tolerate missing table in isolated unit tests
      console.warn("managed_rule_catalog lookup skipped:", err);
    }
  }
  return map;
}

/**
 * Upserts clustered incidents into D1 `incidents` (enriched with managed ruleset identity
 * and additive OWASP paranoia-level breakdown) and updates rolling `population_baseline`.
 * Returns the list of newly created incident IDs that need Workflow adjudication.
 */
export async function upsertClustersAndBaseline(
  db: D1Database,
  clusters: ClusteredIncident[],
): Promise<string[]> {
  if (clusters.length === 0) return [];
  const expiresAt = Math.floor(Date.now() / 1000) + INCIDENT_TTL_SECONDS;
  const nowIso = new Date().toISOString();

  // Resolve all primary + OWASP sub-rule IDs against D1 managed_rule_catalog in one pass
  const allRuleIds: string[] = [];
  for (const c of clusters) {
    allRuleIds.push(c.sample.rule_id);
    for (const sub of c.owaspSubrules) allRuleIds.push(sub.rule_id);
  }
  const catalog = await loadCatalogRules(db, allRuleIds);

  const upsertIncStmt = db.prepare(`
    INSERT INTO incidents (
      incident_id, cluster_key, account_id, zone_name, rule_id, ruleset_id, ruleset_name,
      rule_description, action, source, path_template, sample_path, sample_method,
      sample_host, sample_ray_id, client_ip, client_asn, client_country, user_agent,
      waf_attack_score, owasp_score_total, owasp_breakdown_json,
      matched_data_decrypted, matched_locations_json,
      event_count, status, first_seen_ts, last_seen_ts, expires_at,
      sample_query, client_asn_description, client_ip_class,
      waf_sqli_score, waf_xss_score, waf_rce_score, ai_injection_score,
      leaked_credential_result, edge_response_status, origin_response_status
    ) VALUES (
      ?1, ?2, ?3, ?4, ?5, ?6, ?7,
      ?8, ?9, ?10, ?11, ?12, ?13,
      ?14, ?15, ?16, ?17, ?18, ?19,
      ?20, ?21, ?22,
      ?23, ?24,
      ?25, 'pending', ?26, ?27, ?28,
      ?29, ?30, ?31,
      ?32, ?33, ?34, ?35,
      ?36, ?37, ?38
    )
    ON CONFLICT(incident_id) DO UPDATE SET
      ruleset_id = COALESCE(incidents.ruleset_id, excluded.ruleset_id),
      ruleset_name = COALESCE(incidents.ruleset_name, excluded.ruleset_name),
      owasp_score_total = COALESCE(excluded.owasp_score_total, incidents.owasp_score_total),
      owasp_breakdown_json = COALESCE(excluded.owasp_breakdown_json, incidents.owasp_breakdown_json),
      event_count = incidents.event_count + excluded.event_count,
      matched_data_decrypted = COALESCE(incidents.matched_data_decrypted, excluded.matched_data_decrypted),
      matched_locations_json = COALESCE(incidents.matched_locations_json, excluded.matched_locations_json),
      sample_query = COALESCE(incidents.sample_query, excluded.sample_query),
      client_asn_description = COALESCE(incidents.client_asn_description, excluded.client_asn_description),
      client_ip_class = COALESCE(incidents.client_ip_class, excluded.client_ip_class),
      waf_sqli_score = COALESCE(incidents.waf_sqli_score, excluded.waf_sqli_score),
      waf_xss_score = COALESCE(incidents.waf_xss_score, excluded.waf_xss_score),
      waf_rce_score = COALESCE(incidents.waf_rce_score, excluded.waf_rce_score),
      ai_injection_score = COALESCE(incidents.ai_injection_score, excluded.ai_injection_score),
      leaked_credential_result = COALESCE(incidents.leaked_credential_result, excluded.leaked_credential_result),
      edge_response_status = COALESCE(incidents.edge_response_status, excluded.edge_response_status),
      origin_response_status = COALESCE(incidents.origin_response_status, excluded.origin_response_status),
      last_seen_ts = MAX(incidents.last_seen_ts, excluded.last_seen_ts),
      expires_at = excluded.expires_at
  `);

  // Aggregate population baseline updates by (account, zone, rule, path_template, window_day)
  const popMap = new Map<
    string,
    { accountId: string; zoneName: string; ruleId: string; pathTemplate: string; windowDay: string; count: number; ips: Set<string> }
  >();
  for (const c of clusters) {
    const k = `${c.sample.account_id}|${c.sample.zone_name}|${c.sample.rule_id}|${c.sample.path_template}|${c.windowDay}`;
    const existing = popMap.get(k);
    if (existing) {
      existing.count += c.eventCount;
      existing.ips.add(c.sample.client_ip);
    } else {
      popMap.set(k, {
        accountId: c.sample.account_id,
        zoneName: c.sample.zone_name,
        ruleId: c.sample.rule_id,
        pathTemplate: c.sample.path_template,
        windowDay: c.windowDay,
        count: c.eventCount,
        ips: new Set([c.sample.client_ip]),
      });
    }
  }

  const upsertPopStmt = db.prepare(`
    INSERT INTO population_baseline (
      account_id, zone_name, rule_id, path_template, window_day,
      event_count, distinct_ip_count, sample_ips_json, updated_at
    ) VALUES (
      ?1, ?2, ?3, ?4, ?5,
      ?6,
      MAX(
        ?7,
        COALESCE(
          (SELECT COUNT(DISTINCT client_ip)
           FROM incidents
           WHERE account_id = ?1
             AND zone_name = ?2
             AND rule_id = ?3
             AND path_template = ?4
             AND substr(first_seen_ts, 1, 10) = ?5),
          ?7
        )
      ),
      ?8, ?9
    )
    ON CONFLICT(account_id, zone_name, rule_id, path_template, window_day) DO UPDATE SET
      event_count = population_baseline.event_count + excluded.event_count,
      distinct_ip_count = MAX(
        1,
        COALESCE(
          (SELECT COUNT(DISTINCT client_ip)
           FROM incidents
           WHERE account_id = excluded.account_id
             AND zone_name = excluded.zone_name
             AND rule_id = excluded.rule_id
             AND path_template = excluded.path_template
             AND substr(first_seen_ts, 1, 10) = excluded.window_day),
          population_baseline.distinct_ip_count
        )
      ),
      updated_at = excluded.updated_at
  `);

  const incidentStmts: D1PreparedStatement[] = [];
  for (const c of clusters) {
    const s = c.sample;
    const catEntry = catalog.get(s.rule_id);
    const fallbackRs = resolveManagedRulesetName(s.ruleset_id, s.rule_id, s.description);
    const rulesetId = catEntry?.ruleset_id ?? fallbackRs.rulesetId ?? s.ruleset_id ?? null;
    const rulesetName = catEntry?.ruleset_name ?? fallbackRs.rulesetName ?? s.ruleset_name ?? null;

    let owaspScoreTotal: number | null = null;
    let owaspBreakdownJson: string | null = null;

    if (rulesetId === OWASP_CRS_RULESET_ID) {
      const enrichedSubs: OwaspRuleContribution[] = [];
      for (const sub of c.owaspSubrules) {
        const subCat = catalog.get(sub.rule_id);
        const pl = (sub.paranoia_level ?? subCat?.paranoia_level ?? null) as 1 | 2 | 3 | 4 | null;
        const inc = sub.increment > 0 ? sub.increment : (subCat?.owasp_increment ?? 0);
        enrichedSubs.push({
          rule_id: sub.rule_id,
          description: sub.description ?? subCat?.description ?? null,
          paranoia_level: pl,
          increment: inc,
        });
      }
      // If the incident itself is an individual OWASP scoring rule (no 949110 parent), include it
      if (s.rule_id !== OWASP_INBOUND_ANOMALY_RULE_ID) {
        const selfPl = (catEntry?.paranoia_level ?? null) as 1 | 2 | 3 | 4 | null;
        const selfInc = catEntry?.owasp_increment ?? c.owaspScore ?? 0;
        enrichedSubs.push({
          rule_id: s.rule_id,
          description: s.description ?? catEntry?.description ?? null,
          paranoia_level: selfPl,
          increment: selfInc,
        });
      }

      const breakdown = computeOwaspBreakdown(enrichedSubs, c.owaspScore, c.owaspThreshold);
      owaspScoreTotal = breakdown.total;
      owaspBreakdownJson = JSON.stringify(breakdown);
    }

    incidentStmts.push(
      upsertIncStmt.bind(
        c.incidentId,
        c.clusterKey,
        s.account_id,
        s.zone_name,
        s.rule_id,
        rulesetId,
        rulesetName,
        s.description ?? catEntry?.description ?? null,
        s.action,
        s.source,
        s.path_template,
        s.path ?? null,
        s.method ?? null,
        s.host ?? null,
        s.ray_id,
        s.client_ip,
        s.client_asn ?? null,
        s.client_country ?? null,
        s.user_agent ?? null,
        s.waf_attack_score ?? null,
        owaspScoreTotal,
        owaspBreakdownJson,
        s.matched_data_decrypted ?? null,
        s.matched_locations ? JSON.stringify(s.matched_locations) : null,
        c.eventCount,
        c.firstSeenTs,
        c.lastSeenTs,
        expiresAt,
        s.query ?? null,
        s.client_asn_desc ?? null,
        s.client_ip_class ?? null,
        s.waf_sqli_score ?? null,
        s.waf_xss_score ?? null,
        s.waf_rce_score ?? null,
        s.ai_injection_score ?? null,
        s.leaked_cred_result ?? null,
        s.edge_response_status ?? null,
        s.origin_response_status ?? null,
      ),
    );
  }

  // Write incidents first so population_baseline's exact COUNT(DISTINCT client_ip) sees this batch
  for (let i = 0; i < incidentStmts.length; i += 50) {
    await db.batch(incidentStmts.slice(i, i + 50));
  }

  const popStmts: D1PreparedStatement[] = [];
  for (const p of popMap.values()) {
    popStmts.push(
      upsertPopStmt.bind(
        p.accountId,
        p.zoneName,
        p.ruleId,
        p.pathTemplate,
        p.windowDay,
        p.count,
        p.ips.size,
        JSON.stringify(Array.from(p.ips).slice(0, 10)),
        nowIso,
      ),
    );
  }

  for (let i = 0; i < popStmts.length; i += 50) {
    await db.batch(popStmts.slice(i, i + 50));
  }

  // Return all clusters in this batch that still need a workflow spawned (status='pending' & no workflow_instance_id)
  const pendingIds: string[] = [];
  for (let i = 0; i < clusters.length; i += 40) {
    const slice = clusters.slice(i, i + 40);
    const placeholders = slice.map((_, idx) => `?${idx + 1}`).join(", ");
    const res = await db
      .prepare(
        `SELECT incident_id FROM incidents
         WHERE incident_id IN (${placeholders})
           AND status = 'pending'
           AND workflow_instance_id IS NULL`,
      )
      .bind(...slice.map((c) => c.incidentId))
      .all<{ incident_id: string }>();
    for (const row of res.results) {
      pendingIds.push(row.incident_id);
    }
  }
  return pendingIds;
}
