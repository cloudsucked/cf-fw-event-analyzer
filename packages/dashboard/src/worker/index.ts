import {
  type BasinVerdictRow,
  OWASP_CRS_RULESET_ID,
  type OwaspParanoiaBreakdown,
  type VerdictLabel,
  d1ReadSession,
  recordWorkerError,
  resolveHotCacheDb,
  retryOnceOnTransient,
} from "@firewall-analyzer/shared";
import { extractAccessJwt, verifyAccessJwt, type VerifiedAccessIdentity } from "./access-auth";
import { type CollapsibleIncidentRow, collapseIncidentRows } from "./collapse";
import type { DashboardEnv } from "./env";
import {
  type FpTuningCandidate,
  type OwaspIncidentRow,
  draftWafException,
  simulateOwaspZoneSettings,
} from "./fp-tuning";
import { validateAndNormalizeBasinSql } from "./sql-guard";

const VALID_OVERRIDE_VERDICTS = new Set<VerdictLabel>([
  "TRUE_POSITIVE",
  "LIKELY_TP",
  "NEEDS_REVIEW",
  "LIKELY_FP",
  "FALSE_POSITIVE",
]);

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

async function recordAudit(
  db: D1Database,
  analystEmail: string,
  action: string,
  targetId: string | null,
  details: Record<string, unknown>,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO analyst_audit_log (analyst_email, action, target_id, details_json, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5)`,
    )
    .bind(analystEmail, action, targetId, JSON.stringify(details), new Date().toISOString())
    .run();
}

function verdictPolarity(verdict: unknown): "tp" | "fp" | "neutral" {
  const v = String(verdict ?? "");
  if (v === "TRUE_POSITIVE" || v === "LIKELY_TP") return "tp";
  if (v === "FALSE_POSITIVE" || v === "LIKELY_FP") return "fp";
  return "neutral";
}

/**
 * Updates non-expiring `rule_override_stats` (global, zone, and path scopes) idempotently so
 * analyst FP/TP feedback feeds the empirical-Bayes prior without double-counting repeated
 * confirmations or polarity flips (TP <-> FP).
 */
export async function recordPersistentOverrideStats(
  db: D1Database,
  rows: Array<Record<string, unknown>>,
  newVerdict: VerdictLabel,
  nowIso: string,
): Promise<void> {
  const nextPolarity = verdictPolarity(newVerdict);

  const stmt = db.prepare(`
    INSERT INTO rule_override_stats (
      scope_key, scope_type, zone_name, rule_id, path_template, tp_count, fp_count, updated_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, MAX(0, ?6), MAX(0, ?7), ?8)
    ON CONFLICT(scope_key) DO UPDATE SET
      tp_count = MAX(0, rule_override_stats.tp_count + ?6),
      fp_count = MAX(0, rule_override_stats.fp_count + ?7),
      updated_at = excluded.updated_at
  `);

  const batch: D1PreparedStatement[] = [];
  for (const row of rows) {
    const zone = String(row.zone_name ?? "");
    const ruleId = String(row.rule_id ?? "");
    const pathTemplate = String(row.path_template ?? "/");
    if (!ruleId) continue;

    const wasAnalystOverride = String(row.decision_source ?? "") === "analyst_override";
    const prevPolarity = wasAnalystOverride ? verdictPolarity(row.verdict) : "neutral";
    if (prevPolarity === nextPolarity) continue;

    const tpDelta = (nextPolarity === "tp" ? 1 : 0) - (prevPolarity === "tp" ? 1 : 0);
    const fpDelta = (nextPolarity === "fp" ? 1 : 0) - (prevPolarity === "fp" ? 1 : 0);
    if (tpDelta === 0 && fpDelta === 0) continue;

    batch.push(
      stmt.bind(`global|${ruleId}`, "global", null, ruleId, null, tpDelta, fpDelta, nowIso),
      stmt.bind(`zone|${zone}|${ruleId}`, "zone", zone, ruleId, null, tpDelta, fpDelta, nowIso),
      stmt.bind(`path|${zone}|${ruleId}|${pathTemplate}`, "path", zone, ruleId, pathTemplate, tpDelta, fpDelta, nowIso),
    );
  }

  if (batch.length === 0) return;

  try {
    for (let i = 0; i < batch.length; i += 50) {
      await db.batch(batch.slice(i, i + 50));
    }
  } catch (err) {
    console.warn("rule_override_stats upsert skipped (non-fatal):", err);
  }
}

async function emitVerdictsWithRetry(
  env: DashboardEnv,
  verdictRows: BasinVerdictRow[],
  route: string,
): Promise<void> {
  try {
    const { retried, firstError } = await retryOnceOnTransient(() =>
      env.VERDICTS_STREAM.send(verdictRows as unknown as Record<string, unknown>[]),
    );
    if (retried && firstError) {
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-dashboard",
        stage: "basin_verdicts_stream_send",
        route,
        httpStatus: 200,
        error: firstError,
        recovered: true,
        metadata: { count: verdictRows.length },
      });
    }
  } catch (err) {
    console.error("VERDICTS_STREAM.send failed after retry (D1 override already saved):", err);
    await recordWorkerError(env.OPS_DB, {
      worker: "waf-analyzer-dashboard",
      stage: "basin_verdicts_stream_send",
      route,
      httpStatus: 200,
      error: err,
      recovered: false,
      metadata: { count: verdictRows.length },
    });
  }
}

function extractCleanMatchedLocations(rawJson: unknown): string[] {
  if (typeof rawJson !== "string" || !rawJson) return [];
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((v): v is string => typeof v === "string" && !v.startsWith("co_rule:"));
  } catch {
    return [];
  }
}

export async function handleApiRequest(
  request: Request,
  env: DashboardEnv,
  identity: VerifiedAccessIdentity,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  const opsRead = d1ReadSession(env.OPS_DB);
  const hotRead = d1ReadSession(resolveHotCacheDb(env));

  // GET /api/me
  if (method === "GET" && path === "/api/me") {
    return json({
      ok: true,
      analyst: {
        email: identity.email,
        sub: identity.sub,
      },
      environment: {
        accountId: env.ACCOUNT_ID,
        basinBucket: env.BASIN_BUCKET,
      },
    });
  }

  // GET /api/overview
  if (method === "GET" && path === "/api/overview") {
    const nowSec = Math.floor(Date.now() / 1000);
    const [verdictCounts, exposureCounts, zoneBreakdown, canaryCount, cveCount, recentAudit] =
      await Promise.all([
        opsRead
          .prepare(
            `SELECT COALESCE(verdict, 'PENDING') AS verdict, COUNT(*) AS cnt, COALESCE(SUM(event_count), 0) AS events
             FROM incidents GROUP BY COALESCE(verdict, 'PENDING')`,
          )
          .all<{ verdict: string; cnt: number; events: number }>(),
        opsRead
          .prepare(
            `SELECT COALESCE(exposure_risk, 'none') AS risk, COUNT(*) AS cnt
             FROM incidents WHERE exposure_risk IN ('critical', 'high') GROUP BY exposure_risk`,
          )
          .all<{ risk: string; cnt: number }>(),
        opsRead
          .prepare(
            `SELECT zone_name, COUNT(*) AS incidents, COALESCE(SUM(event_count), 0) AS events,
                    SUM(CASE WHEN verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN 1 ELSE 0 END) AS tp_count,
                    SUM(CASE WHEN verdict = 'NEEDS_REVIEW' OR status = 'pending' THEN 1 ELSE 0 END) AS review_count
             FROM incidents GROUP BY zone_name ORDER BY incidents DESC LIMIT 20`,
          )
          .all(),
        hotRead
          .prepare(
            `SELECT COUNT(DISTINCT client_ip) AS active_ips, COALESCE(SUM(hit_count), 0) AS total_hits
             FROM hot_canary_ips WHERE expires_at >= ?1`,
          )
          .bind(nowSec)
          .first<{ active_ips: number; total_hits: number }>(),
        opsRead
          .prepare(
            `SELECT COUNT(*) AS total_cves, COALESCE(SUM(kev_flag), 0) AS kev_cves FROM cve_intel`,
          )
          .first<{ total_cves: number; kev_cves: number }>(),
        opsRead
          .prepare(
          `SELECT analyst_email, action, target_id, details_json, created_at
           FROM analyst_audit_log ORDER BY id DESC LIMIT 12`,
        ).all(),
      ]);

    const byVerdict: Record<string, { incidents: number; events: number }> = {};
    let totalIncidents = 0;
    let totalEvents = 0;
    for (const r of verdictCounts.results ?? []) {
      byVerdict[r.verdict] = { incidents: r.cnt, events: r.events };
      totalIncidents += r.cnt;
      totalEvents += r.events;
    }

    return json({
      ok: true,
      kpis: {
        totalIncidents,
        totalEvents,
        truePositives:
          (byVerdict.TRUE_POSITIVE?.incidents ?? 0) + (byVerdict.LIKELY_TP?.incidents ?? 0),
        needsReview:
          (byVerdict.NEEDS_REVIEW?.incidents ?? 0) + (byVerdict.PENDING?.incidents ?? 0),
        falsePositives:
          (byVerdict.FALSE_POSITIVE?.incidents ?? 0) + (byVerdict.LIKELY_FP?.incidents ?? 0),
        highExposure: (exposureCounts.results ?? []).reduce((a, b) => a + b.cnt, 0),
        activeCanaryIps: canaryCount?.active_ips ?? 0,
        canaryHits6h: canaryCount?.total_hits ?? 0,
        cveCatalogCount: cveCount?.total_cves ?? 0,
        kevCount: cveCount?.kev_cves ?? 0,
      },
      byVerdict,
      zones: zoneBreakdown.results ?? [],
      recentAudit: recentAudit.results ?? [],
    });
  }

  // GET /api/incidents
  if (method === "GET" && path === "/api/incidents") {
    const verdict = url.searchParams.get("verdict")?.trim();
    const zone = url.searchParams.get("zone")?.trim();
    const search = url.searchParams.get("search")?.trim();
    const rawLimit = Number(url.searchParams.get("limit") ?? 300);
    const limit = Number.isFinite(rawLimit) ? Math.min(500, Math.max(1, Math.trunc(rawLimit))) : 300;
    const rawOffset = Number(url.searchParams.get("offset") ?? 0);
    const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.trunc(rawOffset)) : 0;

    const where: string[] = [];
    const params: unknown[] = [];

    if (verdict && verdict !== "ALL") {
      if (verdict === "PENDING") {
        where.push("i.status = 'pending'");
      } else {
        params.push(verdict);
        where.push(`i.verdict = ?${params.length}`);
      }
    }
    if (zone && zone !== "ALL") {
      params.push(zone);
      where.push(`i.zone_name = ?${params.length}`);
    }
    if (search) {
      const like = `%${search}%`;
      params.push(like, like, like, like, like);
      const b = params.length - 4;
      where.push(
        `(i.client_ip LIKE ?${b} OR i.path_template LIKE ?${b + 1} OR i.rule_id LIKE ?${b + 2} OR COALESCE(i.rule_description, '') LIKE ?${b + 3} OR COALESCE(ad.account_name, '') LIKE ?${b + 4})`,
      );
    }

    const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const filterParams = [...params];
    const limitIdx = params.length + 1;
    const offsetIdx = params.length + 2;

    const [res, countRow] = await Promise.all([
      opsRead
        .prepare(
          `SELECT i.incident_id, i.account_id, ad.account_name AS account_name, i.zone_name, i.rule_id,
                  COALESCE(i.ruleset_id, c.ruleset_id) AS ruleset_id,
                  COALESCE(i.ruleset_name, c.ruleset_name) AS ruleset_name,
                  i.rule_description, i.action, i.source, i.path_template, i.sample_path,
                  i.sample_method, i.sample_ray_id, i.client_ip, i.client_asn, i.client_country,
                  i.user_agent, i.waf_attack_score, i.owasp_score_total, i.owasp_breakdown_json,
                  (i.matched_data_decrypted IS NOT NULL) AS has_payload,
                  i.event_count, i.status, i.verdict, i.decision_source, i.tp_probability,
                  i.confidence, i.conflict_kappa, i.prior_l0, i.exposure_risk,
                  i.analyst_email, i.override_reason, i.first_seen_ts, i.last_seen_ts, i.decided_at
           FROM incidents i
           LEFT JOIN managed_rule_catalog c ON c.rule_id = i.rule_id
           LEFT JOIN account_directory ad ON ad.account_id = i.account_id
           ${whereSql}
           ORDER BY i.last_seen_ts DESC
           LIMIT ?${limitIdx} OFFSET ?${offsetIdx}`,
        )
        .bind(...filterParams, limit, offset)
        .all<CollapsibleIncidentRow>(),
      opsRead
        .prepare(
          `SELECT COUNT(*) AS total
           FROM incidents i
           LEFT JOIN account_directory ad ON ad.account_id = i.account_id
           ${whereSql}`,
        )
        .bind(...filterParams)
        .first<{ total: number }>()
        .catch(() => null),
    ]);

    const incidents = res.results ?? [];
    const totalMatching = Number(countRow?.total ?? incidents.length);
    const campaigns = collapseIncidentRows(incidents);
    return json({
      ok: true,
      incidents,
      campaigns,
      totalRawIncidents: incidents.length,
      totalMatching,
      limit,
      offset,
      truncated: offset + incidents.length < totalMatching,
      totalCampaigns: campaigns.length,
    });
  }

  // POST /api/incidents/bulk-override (override all collapsed verdicts in a campaign)
  if (method === "POST" && path === "/api/incidents/bulk-override") {
    const body = (await request.json().catch(() => null)) as {
      incidentIds?: unknown;
      verdict?: string;
      reason?: string;
    } | null;

    const newVerdict = body?.verdict as VerdictLabel | undefined;
    const reason = (body?.reason ?? "").trim().slice(0, 500);
    const rawIds = Array.isArray(body?.incidentIds)
      ? body.incidentIds.filter((id): id is string => typeof id === "string" && /^[a-zA-Z0-9_-]+$/.test(id))
      : [];
    const uniqueIds = Array.from(new Set(rawIds)).slice(0, 100);

    if (!newVerdict || !VALID_OVERRIDE_VERDICTS.has(newVerdict)) {
      return json({ ok: false, error: "Invalid verdict value" }, 400);
    }
    if (uniqueIds.length === 0) {
      return json({ ok: false, error: "At least one valid incidentId is required" }, 400);
    }

    const placeholders = uniqueIds.map((_, i) => `?${i + 1}`).join(", ");
    const existingRes = await env.OPS_DB.prepare(
      `SELECT * FROM incidents WHERE incident_id IN (${placeholders})`,
    )
      .bind(...uniqueIds)
      .all<Record<string, unknown>>();
    const rows = existingRes.results ?? [];
    if (rows.length === 0) {
      return json({ ok: false, error: "No matching incidents found" }, 404);
    }

    const decidedAt = new Date().toISOString();
    const tpProb =
      newVerdict === "TRUE_POSITIVE"
        ? 0.99
        : newVerdict === "LIKELY_TP"
          ? 0.8
          : newVerdict === "FALSE_POSITIVE"
            ? 0.01
            : newVerdict === "LIKELY_FP"
              ? 0.2
              : 0.5;

    const updateStmt = env.OPS_DB.prepare(`
      UPDATE incidents SET
        status = 'overridden',
        verdict = ?1,
        decision_source = 'analyst_override',
        tp_probability = ?2,
        confidence = 1.0,
        analyst_email = ?3,
        override_reason = ?4,
        decided_at = ?5
      WHERE incident_id = ?6
    `);

    const stmts = rows.map((inc) =>
      updateStmt.bind(
        newVerdict,
        tpProb,
        identity.email,
        reason || "Campaign bulk adjudication",
        decidedAt,
        String(inc.incident_id),
      ),
    );
    for (let i = 0; i < stmts.length; i += 50) {
      await env.OPS_DB.batch(stmts.slice(i, i + 50));
    }

    await Promise.all([
      recordPersistentOverrideStats(env.OPS_DB, rows, newVerdict, decidedAt),
      recordAudit(env.OPS_DB, identity.email, "bulk_override_verdict", String(rows[0].incident_id), {
        count: rows.length,
        incidentIds: rows.map((r) => String(r.incident_id)),
        previousVerdicts: rows.map((r) => String(r.verdict ?? "UNKNOWN")),
        newVerdict,
        reason,
      }),
    ]);

    const verdictRows: BasinVerdictRow[] = rows.map((inc) => ({
      event_date: decidedAt.slice(0, 10),
      decided_at: decidedAt,
      incident_id: String(inc.incident_id),
      account_id: String(inc.account_id),
      zone_name: String(inc.zone_name),
      rule_id: String(inc.rule_id),
      path_template: String(inc.path_template),
      sample_ray_id: String(inc.sample_ray_id),
      client_ip: String(inc.client_ip),
      event_count: Number(inc.event_count ?? 1),
      decision_source: "analyst_override",
      verdict: newVerdict,
      tp_probability: tpProb,
      confidence: 1.0,
      conflict_kappa: 0,
      prior_l0: Number(inc.prior_l0 ?? 0),
      exposure_risk: (inc.exposure_risk as BasinVerdictRow["exposure_risk"]) ?? "none",
      analyst_email: identity.email,
      override_reason: reason || "Campaign bulk adjudication",
      extra_json: JSON.stringify({
        previous_verdict: inc.verdict ?? null,
        bulk_override_count: rows.length,
      }),
    }));

    await emitVerdictsWithRetry(env, verdictRows, path);

    return json({
      ok: true,
      overriddenCount: rows.length,
      verdict: newVerdict,
      analystEmail: identity.email,
      decidedAt,
    });
  }

  // Match /api/incidents/:id(/override|/rejudge)?
  const incMatch = /^\/api\/incidents\/([a-zA-Z0-9_-]+)(?:\/(override|rejudge))?$/.exec(path);
  if (incMatch) {
    const incidentId = incMatch[1];
    const subAction = incMatch[2];

    if (method === "GET" && !subAction) {
      const incident = await opsRead
        .prepare(
          `SELECT i.*, ad.account_name AS account_name,
                  COALESCE(i.ruleset_id, c.ruleset_id) AS ruleset_id,
                  COALESCE(i.ruleset_name, c.ruleset_name) AS ruleset_name
           FROM incidents i
           LEFT JOIN managed_rule_catalog c ON c.rule_id = i.rule_id
           LEFT JOIN account_directory ad ON ad.account_id = i.account_id
           WHERE i.incident_id = ?1`,
        )
        .bind(incidentId)
        .first<Record<string, unknown>>();
      if (!incident) return json({ ok: false, error: "Incident not found" }, 404);

      const nowSec = Math.floor(Date.now() / 1000);
      const dedupKey = `${incident.account_id}|${incident.zone_name}|${incident.rule_id}|${incident.client_ip}`;

      const [evidenceRes, rayByRay, rayByDedup, canariesRes, auditRes, collisionStats] = await Promise.all([
        opsRead
          .prepare(
            `SELECT judge_group, judge_name, llr, confidence, rationale, evidence_json, created_at
             FROM judge_evidence WHERE incident_id = ?1 ORDER BY id ASC`,
          )
          .bind(incidentId)
          .all(),
        hotRead
          .prepare("SELECT * FROM hot_ray_context WHERE ray_id = ?1 LIMIT 1")
          .bind(incident.sample_ray_id)
          .first(),
        hotRead
          .prepare("SELECT * FROM hot_ray_context WHERE dedup_key = ?1 ORDER BY event_ts DESC LIMIT 1")
          .bind(dedupKey)
          .first(),
        hotRead
          .prepare(
            `SELECT canary_category, max_severity, hit_count, zones_json, last_rule_ref, last_seen_ts
             FROM hot_canary_ips WHERE client_ip = ?1 AND expires_at >= ?2 ORDER BY hit_count DESC`,
          )
          .bind(incident.client_ip, nowSec)
          .all(),
        opsRead
          .prepare(
            `SELECT analyst_email, action, details_json, created_at
             FROM analyst_audit_log WHERE target_id = ?1 ORDER BY id DESC LIMIT 10`,
          )
          .bind(incidentId)
          .all(),
        opsRead
          .prepare(
            `SELECT
               SUM(CASE WHEN verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN 1 ELSE 0 END) AS fp_incidents,
               SUM(CASE WHEN verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN event_count ELSE 0 END) AS fp_events,
               SUM(CASE WHEN verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN 1 ELSE 0 END) AS tp_incidents,
               SUM(CASE WHEN verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN event_count ELSE 0 END) AS tp_events,
               COUNT(DISTINCT client_ip) AS distinct_ips,
               COUNT(DISTINCT client_asn) AS distinct_asns
             FROM incidents
             WHERE zone_name = ?1 AND rule_id = ?2 AND path_template = ?3`,
          )
          .bind(incident.zone_name, incident.rule_id, incident.path_template)
          .first<{
            fp_incidents: number | null;
            fp_events: number | null;
            tp_incidents: number | null;
            tp_events: number | null;
            distinct_ips: number | null;
            distinct_asns: number | null;
          }>(),
      ]);

      let parsedOwasp: OwaspParanoiaBreakdown | null = null;
      if (typeof incident.owasp_breakdown_json === "string" && incident.owasp_breakdown_json) {
        try {
          parsedOwasp = JSON.parse(incident.owasp_breakdown_json) as OwaspParanoiaBreakdown;
        } catch {
          parsedOwasp = null;
        }
      }

      const verdictStr = String(incident.verdict ?? "");
      const showDraft =
        verdictStr === "FALSE_POSITIVE" ||
        verdictStr === "LIKELY_FP" ||
        verdictStr === "NEEDS_REVIEW";
      const exceptionDraft = showDraft
        ? draftWafException({
            zone_name: String(incident.zone_name ?? ""),
            ruleset_id: incident.ruleset_id ? String(incident.ruleset_id) : null,
            ruleset_name: incident.ruleset_name ? String(incident.ruleset_name) : null,
            rule_id: String(incident.rule_id ?? ""),
            rule_description: incident.rule_description ? String(incident.rule_description) : null,
            path_template: String(incident.path_template ?? "/"),
            sample_host: incident.sample_host ? String(incident.sample_host) : null,
            sample_path: incident.sample_path ? String(incident.sample_path) : null,
            sample_method: incident.sample_method ? String(incident.sample_method) : null,
            fp_incidents: Number(collisionStats?.fp_incidents ?? 1),
            fp_events: Number(collisionStats?.fp_events ?? incident.event_count ?? 1),
            tp_incidents: Number(collisionStats?.tp_incidents ?? 0),
            tp_events: Number(collisionStats?.tp_events ?? 0),
            review_incidents: 0,
            distinct_ips: Number(collisionStats?.distinct_ips ?? 1),
            distinct_asns: Number(collisionStats?.distinct_asns ?? 0),
            avg_tp_probability:
              typeof incident.tp_probability === "number" ? incident.tp_probability : null,
            has_analyst_fp_override:
              incident.decision_source === "analyst_override" &&
              (verdictStr === "FALSE_POSITIVE" || verdictStr === "LIKELY_FP"),
            matched_locations: extractCleanMatchedLocations(incident.matched_locations_json),
            owasp_breakdown: parsedOwasp,
            last_seen_ts: String(incident.last_seen_ts ?? ""),
          })
        : null;

      return json({
        ok: true,
        incident,
        evidence: evidenceRes.results ?? [],
        rayContext: rayByRay ?? rayByDedup ?? null,
        canaries: canariesRes.results ?? [],
        audit: auditRes.results ?? [],
        exceptionDraft,
      });
    }

    if (method === "POST" && subAction === "override") {
      const body = (await request.json().catch(() => null)) as {
        verdict?: string;
        reason?: string;
      } | null;
      const newVerdict = body?.verdict as VerdictLabel | undefined;
      const reason = (body?.reason ?? "").trim().slice(0, 500);

      if (!newVerdict || !VALID_OVERRIDE_VERDICTS.has(newVerdict)) {
        return json({ ok: false, error: "Invalid verdict value" }, 400);
      }

      const inc = await env.OPS_DB.prepare("SELECT * FROM incidents WHERE incident_id = ?1")
        .bind(incidentId)
        .first<Record<string, unknown>>();
      if (!inc) return json({ ok: false, error: "Incident not found" }, 404);

      const decidedAt = new Date().toISOString();
      const tpProb =
        newVerdict === "TRUE_POSITIVE"
          ? 0.99
          : newVerdict === "LIKELY_TP"
            ? 0.8
            : newVerdict === "FALSE_POSITIVE"
              ? 0.01
              : newVerdict === "LIKELY_FP"
                ? 0.2
                : 0.5;

      await env.OPS_DB.prepare(`
        UPDATE incidents SET
          status = 'overridden',
          verdict = ?1,
          decision_source = 'analyst_override',
          tp_probability = ?2,
          confidence = 1.0,
          analyst_email = ?3,
          override_reason = ?4,
          decided_at = ?5
        WHERE incident_id = ?6
      `)
        .bind(newVerdict, tpProb, identity.email, reason || "Analyst adjudication", decidedAt, incidentId)
        .run();

      await Promise.all([
        recordPersistentOverrideStats(env.OPS_DB, [inc], newVerdict, decidedAt),
        recordAudit(env.OPS_DB, identity.email, "override_verdict", incidentId, {
          previousVerdict: inc.verdict ?? null,
          newVerdict,
          reason,
        }),
      ]);

      const verdictRow: BasinVerdictRow = {
        event_date: decidedAt.slice(0, 10),
        decided_at: decidedAt,
        incident_id: incidentId,
        account_id: String(inc.account_id),
        zone_name: String(inc.zone_name),
        rule_id: String(inc.rule_id),
        path_template: String(inc.path_template),
        sample_ray_id: String(inc.sample_ray_id),
        client_ip: String(inc.client_ip),
        event_count: Number(inc.event_count ?? 1),
        decision_source: "analyst_override",
        verdict: newVerdict,
        tp_probability: tpProb,
        confidence: 1.0,
        conflict_kappa: 0,
        prior_l0: Number(inc.prior_l0 ?? 0),
        exposure_risk: (inc.exposure_risk as BasinVerdictRow["exposure_risk"]) ?? "none",
        analyst_email: identity.email,
        override_reason: reason || "Analyst adjudication",
        extra_json: JSON.stringify({ previous_verdict: inc.verdict ?? null }),
      };

      await emitVerdictsWithRetry(env, [verdictRow], path);

      return json({
        ok: true,
        incidentId,
        verdict: newVerdict,
        analystEmail: identity.email,
        decidedAt,
      });
    }

    if (method === "POST" && subAction === "rejudge") {
      const body = (await request.json().catch(() => ({}))) as { forceAi?: boolean };
      const forceAi = Boolean(body?.forceAi);
      const res = await env.JUDGE_ENGINE.rejudgeIncident(incidentId, forceAi);
      await recordAudit(env.OPS_DB, identity.email, "rejudge_incident", incidentId, {
        forceAi,
        workflowId: res.workflowId,
      });
      return json({ ok: true, ...res });
    }
  }

  // GET /api/fp-candidates (FP Tuning Workbench grouped by zone + rule_id + path_template)
  if (method === "GET" && path === "/api/fp-candidates") {
    const zone = url.searchParams.get("zone")?.trim();
    const includeReview = url.searchParams.get("includeReview") !== "false";
    const where: string[] = [];
    const params: unknown[] = [];
    if (zone && zone !== "ALL") {
      params.push(zone);
      where.push(`i.zone_name = ?${params.length}`);
    }
    const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";

    const havingSql = includeReview
      ? "HAVING SUM(CASE WHEN i.verdict IN ('FALSE_POSITIVE', 'LIKELY_FP', 'NEEDS_REVIEW') THEN 1 ELSE 0 END) > 0"
      : "HAVING SUM(CASE WHEN i.verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN 1 ELSE 0 END) > 0";

    const aggRes = await opsRead.prepare(
      `SELECT
         i.zone_name,
         MAX(COALESCE(i.ruleset_id, c.ruleset_id)) AS ruleset_id,
         MAX(COALESCE(i.ruleset_name, c.ruleset_name)) AS ruleset_name,
         i.rule_id,
         MAX(i.rule_description) AS rule_description,
         i.path_template,
         MAX(i.sample_host) AS sample_host,
         MAX(i.sample_path) AS sample_path,
         MAX(i.sample_method) AS sample_method,
         SUM(CASE WHEN i.verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN 1 ELSE 0 END) AS fp_incidents,
         SUM(CASE WHEN i.verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN i.event_count ELSE 0 END) AS fp_events,
         SUM(CASE WHEN i.verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN 1 ELSE 0 END) AS tp_incidents,
         SUM(CASE WHEN i.verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN i.event_count ELSE 0 END) AS tp_events,
         SUM(CASE WHEN i.verdict = 'NEEDS_REVIEW' THEN 1 ELSE 0 END) AS review_incidents,
         COUNT(DISTINCT i.client_ip) AS distinct_ips,
         COUNT(DISTINCT i.client_asn) AS distinct_asns,
         AVG(i.tp_probability) AS avg_tp_probability,
         MAX(CASE WHEN i.decision_source = 'analyst_override' AND i.verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN 1 ELSE 0 END) AS has_analyst_fp_override,
         MAX(i.matched_locations_json) AS sample_locations_json,
         MAX(i.owasp_breakdown_json) AS sample_owasp_json,
         MAX(i.last_seen_ts) AS last_seen_ts
       FROM incidents i
       LEFT JOIN managed_rule_catalog c ON c.rule_id = i.rule_id
       ${whereSql}
       GROUP BY i.zone_name, i.rule_id, i.path_template
       ${havingSql}
       ORDER BY fp_incidents DESC, distinct_ips DESC, fp_events DESC, last_seen_ts DESC
       LIMIT 100`,
    )
      .bind(...params)
      .all<Record<string, unknown>>();

    const candidates: FpTuningCandidate[] = (aggRes.results ?? []).map((row) => {
      const fpInc = Number(row.fp_incidents ?? 0);
      const tpInc = Number(row.tp_incidents ?? 0);
      const revInc = Number(row.review_incidents ?? 0);
      const total = Math.max(1, fpInc + tpInc + revInc);
      let owaspBreakdown: OwaspParanoiaBreakdown | null = null;
      if (typeof row.sample_owasp_json === "string" && row.sample_owasp_json) {
        try {
          owaspBreakdown = JSON.parse(row.sample_owasp_json) as OwaspParanoiaBreakdown;
        } catch {
          owaspBreakdown = null;
        }
      }
      const base = {
        zone_name: String(row.zone_name ?? ""),
        ruleset_id: row.ruleset_id ? String(row.ruleset_id) : null,
        ruleset_name: row.ruleset_name ? String(row.ruleset_name) : null,
        rule_id: String(row.rule_id ?? ""),
        rule_description: row.rule_description ? String(row.rule_description) : null,
        path_template: String(row.path_template ?? "/"),
        sample_host: row.sample_host ? String(row.sample_host) : null,
        sample_path: row.sample_path ? String(row.sample_path) : null,
        sample_method: row.sample_method ? String(row.sample_method) : null,
        fp_incidents: fpInc,
        fp_events: Number(row.fp_events ?? 0),
        tp_incidents: tpInc,
        tp_events: Number(row.tp_events ?? 0),
        review_incidents: revInc,
        distinct_ips: Number(row.distinct_ips ?? 0),
        distinct_asns: Number(row.distinct_asns ?? 0),
        avg_tp_probability:
          typeof row.avg_tp_probability === "number" ? Number(row.avg_tp_probability.toFixed(4)) : null,
        has_analyst_fp_override: Number(row.has_analyst_fp_override ?? 0) === 1,
        matched_locations: extractCleanMatchedLocations(row.sample_locations_json),
        owasp_breakdown: owaspBreakdown,
        last_seen_ts: String(row.last_seen_ts ?? ""),
      };
      return {
        ...base,
        fp_ratio: Number((fpInc / total).toFixed(3)),
        exceptionDraft: draftWafException(base),
      };
    });

    return json({ ok: true, candidates });
  }

  // GET /api/owasp-advisor (Per-Zone OWASP Paranoia Level & Threshold Simulator)
  if (method === "GET" && path === "/api/owasp-advisor") {
    const zone = url.searchParams.get("zone")?.trim();
    const params: unknown[] = [OWASP_CRS_RULESET_ID];
    let zoneClause = "";
    if (zone && zone !== "ALL") {
      params.push(zone);
      zoneClause = ` AND i.zone_name = ?${params.length}`;
    }

    const res = await opsRead.prepare(
      `SELECT i.zone_name, i.verdict, i.event_count, i.owasp_breakdown_json
       FROM incidents i
       LEFT JOIN managed_rule_catalog c ON c.rule_id = i.rule_id
       WHERE COALESCE(i.ruleset_id, c.ruleset_id) = ?1
         AND i.owasp_breakdown_json IS NOT NULL${zoneClause}
       ORDER BY i.last_seen_ts DESC
       LIMIT 1000`,
    )
      .bind(...params)
      .all<OwaspIncidentRow>();

    const zones = simulateOwaspZoneSettings(res.results ?? []);
    return json({ ok: true, zones });
  }

  // GET /api/canaries
  if (method === "GET" && path === "/api/canaries") {
    const nowSec = Math.floor(Date.now() / 1000);
    const res = await hotRead.prepare(
      `SELECT client_ip, canary_category, max_severity, hit_count, zones_json,
              last_rule_ref, first_seen_ts, last_seen_ts
       FROM hot_canary_ips WHERE expires_at >= ?1
       ORDER BY hit_count DESC, last_seen_ts DESC LIMIT 150`,
    )
      .bind(nowSec)
      .all();
    return json({ ok: true, canaries: res.results ?? [] });
  }

  // GET /api/cves
  if (method === "GET" && path === "/api/cves") {
    const res = await opsRead.prepare(
      `SELECT cve_id, kev_flag, epss_score, cvss_score, affected_paths_json, summary, published_at, updated_at
       FROM cve_intel ORDER BY kev_flag DESC, COALESCE(epss_score, 0) DESC, published_at DESC LIMIT 200`,
    ).all();
    return json({ ok: true, cves: res.results ?? [] });
  }

  // POST /api/cves/sync
  if (method === "POST" && path === "/api/cves/sync") {
    const res = await env.JUDGE_ENGINE.triggerCveSync(`manual:${identity.email}`);
    await recordAudit(env.OPS_DB, identity.email, "trigger_cve_sync", null, {
      workflowId: res.workflowId,
    });
    return json({ ok: true, ...res });
  }

  // POST /api/reconcile
  if (method === "POST" && path === "/api/reconcile") {
    const res = await env.JUDGE_ENGINE.reconcilePendingIncidents(50);
    await recordAudit(env.OPS_DB, identity.email, "reconcile_pending", null, res);
    return json({ ok: true, ...res });
  }

  // POST /api/sql (Guardrailed read-only Basin SQL Explorer)
  if (method === "POST" && path === "/api/sql") {
    const body = (await request.json().catch(() => null)) as { query?: string } | null;
    const validation = validateAndNormalizeBasinSql(body?.query ?? "");
    if (!validation.ok) {
      return json({ ok: false, error: validation.error }, 400);
    }

    const token = await env.BASIN_SQL_TOKEN.get();
    if (!token) {
      return json({ ok: false, error: "Basin SQL token not configured" }, 500);
    }

    await recordAudit(env.OPS_DB, identity.email, "basin_sql_query", env.BASIN_BUCKET, {
      sql: validation.sql.slice(0, 500),
    });

    const sqlUrl = `https://api.sql.cloudflarestorage.com/api/v1/accounts/${env.ACCOUNT_ID}/basin-sql/query/${env.BASIN_BUCKET}`;
    const sqlRes = await fetch(sqlUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ query: validation.sql }),
    });

    const text = await sqlRes.text();
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }

    if (!sqlRes.ok) {
      return json(
        {
          ok: false,
          error: `Basin SQL returned HTTP ${sqlRes.status}`,
          details: parsed,
          sql: validation.sql,
        },
        sqlRes.status >= 400 && sqlRes.status < 500 ? sqlRes.status : 502,
      );
    }

    return json({
      ok: true,
      sql: validation.sql,
      result: parsed,
    });
  }

  return json({ ok: false, error: "Not found" }, 404);
}

export default {
  async fetch(request: Request, env: DashboardEnv): Promise<Response> {
    const url = new URL(request.url);
    try {
      // Every /api/* route requires cryptographically verified Cloudflare Access JWT
      if (url.pathname.startsWith("/api/")) {
        const jwt = extractAccessJwt(request);
        if (!jwt) {
          return json({ ok: false, error: "Missing Cloudflare Access JWT assertion" }, 401);
        }

        const verified = await verifyAccessJwt(jwt, {
          teamDomain: env.ACCESS_TEAM_DOMAIN,
          expectedAud: env.ACCESS_AUD,
          allowedEmailDomain: env.ALLOWED_EMAIL_DOMAIN?.trim() || undefined,
        });

        if (!verified.ok) {
          return json({ ok: false, error: `Access JWT verification failed: ${verified.error}` }, 403);
        }

        return await handleApiRequest(request, env, verified.identity);
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }
      return json({ ok: false, error: "Static assets binding unavailable" }, 404);
    } catch (err) {
      const rayId = request.headers.get("cf-ray");
      console.error("waf-analyzer-dashboard unhandled error:", err);
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-dashboard",
        stage: "api_fetch",
        route: url.pathname,
        httpStatus: 500,
        rayId,
        error: err,
        recovered: false,
      });
      return json(
        {
          ok: false,
          error: "Internal server error",
          ...(rayId ? { rayId } : {}),
        },
        500,
      );
    }
  },
};
