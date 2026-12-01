import { type BasinVerdictRow, type VerdictLabel, recordWorkerError } from "@firewall-analyzer/shared";
import { extractAccessJwt, verifyAccessJwt, type VerifiedAccessIdentity } from "./access-auth";
import { type CollapsibleIncidentRow, collapseIncidentRows } from "./collapse";
import type { DashboardEnv } from "./env";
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

export async function handleApiRequest(
  request: Request,
  env: DashboardEnv,
  identity: VerifiedAccessIdentity,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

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
        env.OPS_DB.prepare(
          `SELECT COALESCE(verdict, 'PENDING') AS verdict, COUNT(*) AS cnt, COALESCE(SUM(event_count), 0) AS events
           FROM incidents GROUP BY COALESCE(verdict, 'PENDING')`,
        ).all<{ verdict: string; cnt: number; events: number }>(),
        env.OPS_DB.prepare(
          `SELECT COALESCE(exposure_risk, 'none') AS risk, COUNT(*) AS cnt
           FROM incidents WHERE exposure_risk IN ('critical', 'high') GROUP BY exposure_risk`,
        ).all<{ risk: string; cnt: number }>(),
        env.OPS_DB.prepare(
          `SELECT zone_name, COUNT(*) AS incidents, COALESCE(SUM(event_count), 0) AS events,
                  SUM(CASE WHEN verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN 1 ELSE 0 END) AS tp_count,
                  SUM(CASE WHEN verdict = 'NEEDS_REVIEW' OR status = 'pending' THEN 1 ELSE 0 END) AS review_count
           FROM incidents GROUP BY zone_name ORDER BY incidents DESC LIMIT 20`,
        ).all(),
        env.OPS_DB.prepare(
          `SELECT COUNT(DISTINCT client_ip) AS active_ips, COALESCE(SUM(hit_count), 0) AS total_hits
           FROM hot_canary_ips WHERE expires_at >= ?1`,
        )
          .bind(nowSec)
          .first<{ active_ips: number; total_hits: number }>(),
        env.OPS_DB.prepare(
          `SELECT COUNT(*) AS total_cves, COALESCE(SUM(kev_flag), 0) AS kev_cves FROM cve_intel`,
        ).first<{ total_cves: number; kev_cves: number }>(),
        env.OPS_DB.prepare(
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

    const where: string[] = [];
    const params: unknown[] = [];

    if (verdict && verdict !== "ALL") {
      if (verdict === "PENDING") {
        where.push("status = 'pending'");
      } else {
        params.push(verdict);
        where.push(`verdict = ?${params.length}`);
      }
    }
    if (zone && zone !== "ALL") {
      params.push(zone);
      where.push(`zone_name = ?${params.length}`);
    }
    if (search) {
      const like = `%${search}%`;
      params.push(like, like, like, like);
      const b = params.length - 3;
      where.push(`(client_ip LIKE ?${b} OR path_template LIKE ?${b + 1} OR rule_id LIKE ?${b + 2} OR COALESCE(rule_description, '') LIKE ?${b + 3})`);
    }

    params.push(limit);
    const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const res = await env.OPS_DB.prepare(
      `SELECT i.incident_id, i.account_id, i.zone_name, i.rule_id,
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
       ${whereSql.replace(/\b(status|verdict|zone_name|client_ip|path_template|rule_id|rule_description)\b/g, "i.$1")}
       ORDER BY i.last_seen_ts DESC
       LIMIT ?${params.length}`,
    )
      .bind(...params)
      .all<CollapsibleIncidentRow>();

    const incidents = res.results ?? [];
    const campaigns = collapseIncidentRows(incidents);
    return json({
      ok: true,
      incidents,
      campaigns,
      totalRawIncidents: incidents.length,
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

    await recordAudit(env.OPS_DB, identity.email, "bulk_override_verdict", String(rows[0].incident_id), {
      count: rows.length,
      incidentIds: rows.map((r) => String(r.incident_id)),
      newVerdict,
      reason,
    });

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

    await env.VERDICTS_STREAM.send(verdictRows as unknown as Record<string, unknown>[]);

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
      const incident = await env.OPS_DB.prepare(
        `SELECT i.*, COALESCE(i.ruleset_id, c.ruleset_id) AS ruleset_id,
                COALESCE(i.ruleset_name, c.ruleset_name) AS ruleset_name
         FROM incidents i
         LEFT JOIN managed_rule_catalog c ON c.rule_id = i.rule_id
         WHERE i.incident_id = ?1`,
      )
        .bind(incidentId)
        .first<Record<string, unknown>>();
      if (!incident) return json({ ok: false, error: "Incident not found" }, 404);

      const nowSec = Math.floor(Date.now() / 1000);
      const dedupKey = `${incident.account_id}|${incident.zone_name}|${incident.rule_id}|${incident.client_ip}`;

      const [evidenceRes, rayByRay, rayByDedup, canariesRes, auditRes] = await Promise.all([
        env.OPS_DB.prepare(
          `SELECT judge_group, judge_name, llr, confidence, rationale, evidence_json, created_at
           FROM judge_evidence WHERE incident_id = ?1 ORDER BY id ASC`,
        )
          .bind(incidentId)
          .all(),
        env.OPS_DB.prepare("SELECT * FROM hot_ray_context WHERE ray_id = ?1 LIMIT 1")
          .bind(incident.sample_ray_id)
          .first(),
        env.OPS_DB.prepare(
          "SELECT * FROM hot_ray_context WHERE dedup_key = ?1 ORDER BY event_ts DESC LIMIT 1",
        )
          .bind(dedupKey)
          .first(),
        env.OPS_DB.prepare(
          `SELECT canary_category, max_severity, hit_count, zones_json, last_rule_ref, last_seen_ts
           FROM hot_canary_ips WHERE client_ip = ?1 AND expires_at >= ?2 ORDER BY hit_count DESC`,
        )
          .bind(incident.client_ip, nowSec)
          .all(),
        env.OPS_DB.prepare(
          `SELECT analyst_email, action, details_json, created_at
           FROM analyst_audit_log WHERE target_id = ?1 ORDER BY id DESC LIMIT 10`,
        )
          .bind(incidentId)
          .all(),
      ]);

      return json({
        ok: true,
        incident,
        evidence: evidenceRes.results ?? [],
        rayContext: rayByRay ?? rayByDedup ?? null,
        canaries: canariesRes.results ?? [],
        audit: auditRes.results ?? [],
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

      await recordAudit(env.OPS_DB, identity.email, "override_verdict", incidentId, {
        previousVerdict: inc.verdict ?? null,
        newVerdict,
        reason,
      });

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

      await env.VERDICTS_STREAM.send([verdictRow as unknown as Record<string, unknown>]);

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

  // GET /api/canaries
  if (method === "GET" && path === "/api/canaries") {
    const nowSec = Math.floor(Date.now() / 1000);
    const res = await env.OPS_DB.prepare(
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
    const res = await env.OPS_DB.prepare(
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
      console.error("waf-analyzer-dashboard unhandled error:", err);
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-dashboard",
        stage: "api_fetch",
        route: url.pathname,
        httpStatus: 500,
        rayId: request.headers.get("cf-ray"),
        error: err,
        recovered: false,
      });
      return json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 500);
    }
  },
};
