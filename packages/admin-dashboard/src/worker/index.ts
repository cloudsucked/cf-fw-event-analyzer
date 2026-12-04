import {
  chunkedDelete,
  d1ReadSession,
  recordWorkerError,
  resolveHotCacheDb,
} from "@firewall-analyzer/shared";
import { extractAccessJwt, verifyAccessJwt, type VerifiedAccessIdentity } from "./access-auth";
import type { AdminEnv } from "./env";
import { buildOnboardingZip } from "./onboarding-bundle";
import {
  type AdminHealthPayload,
  type TelemetryWindow,
  collectAdminHealth,
  dispatchAlertWebhook,
  parseTelemetryWindow,
  syncAccountNamesFromCloudflare,
} from "./telemetry";

const HEALTH_CACHE_TTL_SECONDS = 60;
const isolateHealthCache = new Map<string, { expiresAt: number; payload: AdminHealthPayload }>();

export function clearAdminHealthCache(): void {
  isolateHealthCache.clear();
}

async function getCachedAdminHealth(
  env: AdminEnv,
  window: TelemetryWindow,
  bypassCache = false,
): Promise<{ payload: AdminHealthPayload; cacheStatus: "HIT_KV" | "HIT_MEM" | "MISS" }> {
  const cacheKey = `admin-health:v1:${env.ACCOUNT_ID}:${window}`;
  const now = Date.now();

  if (!bypassCache) {
    // 1. Check isolate memory cache first (sub-ms)
    const mem = isolateHealthCache.get(cacheKey);
    if (mem && mem.expiresAt > now) {
      return { payload: mem.payload, cacheStatus: "HIT_MEM" };
    }

    // 2. Check optional cross-POP KV cache (`ADMIN_CACHE`) if bound
    if (env.ADMIN_CACHE) {
      try {
        const kvVal = await env.ADMIN_CACHE.get<AdminHealthPayload>(cacheKey, "json");
        if (kvVal) {
          isolateHealthCache.set(cacheKey, {
            expiresAt: now + HEALTH_CACHE_TTL_SECONDS * 1000,
            payload: kvVal,
          });
          return { payload: kvVal, cacheStatus: "HIT_KV" };
        }
      } catch (err) {
        console.warn("ADMIN_CACHE KV get failed (non-fatal):", err);
      }
    }
  }

  const payload = await collectAdminHealth(env, window);
  isolateHealthCache.set(cacheKey, {
    expiresAt: now + HEALTH_CACHE_TTL_SECONDS * 1000,
    payload,
  });

  if (env.ADMIN_CACHE) {
    try {
      await env.ADMIN_CACHE.put(cacheKey, JSON.stringify(payload), {
        expirationTtl: HEALTH_CACHE_TTL_SECONDS,
      });
    } catch (err) {
      console.warn("ADMIN_CACHE KV put failed (non-fatal):", err);
    }
  }

  return { payload, cacheStatus: "MISS" };
}

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

async function authenticateAdmin(
  request: Request,
  env: AdminEnv,
): Promise<{ ok: true; identity: VerifiedAccessIdentity } | { ok: false; response: Response }> {
  const token = extractAccessJwt(request);
  if (!token) {
    return {
      ok: false,
      response: jsonResponse(
        { ok: false, error: "Cloudflare Access JWT required (Cf-Access-Jwt-Assertion)" },
        401,
      ),
    };
  }
  const verified = await verifyAccessJwt(token, {
    teamDomain: env.ACCESS_TEAM_DOMAIN,
    expectedAud: env.ACCESS_AUD,
    allowedEmailDomain: env.ALLOWED_EMAIL_DOMAIN?.trim() || undefined,
  });
  if (!verified.ok) {
    return {
      ok: false,
      response: jsonResponse({ ok: false, error: verified.error }, 403),
    };
  }
  return { ok: true, identity: verified.identity };
}

async function writeAuditLog(
  db: D1Database,
  email: string,
  action: string,
  details: Record<string, unknown>,
  targetId = "platform-admin",
): Promise<void> {
  try {
    await db
      .prepare(
        `INSERT INTO analyst_audit_log (analyst_email, action, target_id, details_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)`,
      )
      .bind(email, action, targetId, JSON.stringify(details), new Date().toISOString())
      .run();
  } catch (err) {
    console.error("Failed writing analyst_audit_log:", err);
  }
}

export default {
  async fetch(request: Request, env: AdminEnv): Promise<Response> {
    try {
      const url = new URL(request.url);

      if (url.pathname === "/healthz" && request.method === "GET") {
        return jsonResponse({ ok: true, service: "waf-analyzer-admin" });
      }

      if (!url.pathname.startsWith("/api/")) {
        if (env.ASSETS) {
          return env.ASSETS.fetch(request);
        }
        return jsonResponse({ ok: false, error: "Static assets binding unavailable" }, 404);
      }

      const auth = await authenticateAdmin(request, env);
      if (!auth.ok) return auth.response;
      const { email } = auth.identity;

      // 1. Authenticated admin profile + platform endpoints
      if (url.pathname === "/api/me" && request.method === "GET") {
        return jsonResponse({
          ok: true,
          email,
          platform: {
            accountId: env.ACCOUNT_ID,
            ingestUrl: env.INGEST_URL,
            analystUrl: env.ANALYST_URL,
            calculatorUrl: env.CALCULATOR_URL,
            hpkePublicKey: env.HPKE_PUBLIC_KEY,
          },
        });
      }

      // 2. Aggregated live System Health & Ops Telemetry (60s cached to protect CF API & Basin SQL)
      if (url.pathname === "/api/health" && request.method === "GET") {
        const window = parseTelemetryWindow(url.searchParams.get("window"));
        const bypassCache = url.searchParams.get("refresh") === "1";
        const { payload, cacheStatus } = await getCachedAdminHealth(env, window, bypassCache);
        return jsonResponse({ ok: true, data: payload }, 200, {
          "x-admin-health-cache": cacheStatus,
        });
      }

      // 3. Download Customer Onboarding Package (.zip) — opt-in INGEST_SECRET pre-fill (server defaults to false)
      if (url.pathname === "/api/onboarding/download" && request.method === "POST") {
        let includeSecret = false;
        try {
          const body = (await request.json()) as { includeSecret?: unknown };
          if (typeof body.includeSecret === "boolean") {
            includeSecret = body.includeSecret;
          }
        } catch {
          // Safer default: require explicit `{ includeSecret: true }` to embed shared secret
        }

        let ingestSecret: string | undefined;
        if (includeSecret) {
          ingestSecret = await env.LOGPUSH_INGEST_SECRET.get();
        }

        let adminHost: string | undefined;
        try {
          adminHost = env.ADMIN_URL ? new URL(env.ADMIN_URL).host : url.host;
        } catch {
          adminHost = url.host;
        }

        const zip = buildOnboardingZip({
          includeSecret,
          ingestEndpoint: env.INGEST_URL,
          hpkePublicKey: env.HPKE_PUBLIC_KEY,
          ingestSecret,
          adminHost,
        });

        await writeAuditLog(
          env.OPS_DB,
          email,
          includeSecret
            ? "download_onboarding_zip_with_secret"
            : "download_onboarding_zip_template_only",
          {
            filename: zip.filename,
            fileCount: zip.fileCount,
            prefilledSecret: includeSecret,
          },
          "onboarding-kit",
        );

        return new Response(zip.bytes.buffer as ArrayBuffer, {
          status: 200,
          headers: {
            "content-type": "application/zip",
            "content-disposition": `attachment; filename="${zip.filename}"`,
            "cache-control": "no-store, private",
            "x-onboarding-file-count": String(zip.fileCount),
          },
        });
      }

      // 4. Ops Action: Trigger CVE Feed Sync Workflow (Workers RPC)
      if (url.pathname === "/api/ops/cve-sync" && request.method === "POST") {
        const result = await env.JUDGE_ENGINE.triggerCveSync(`admin:${email}`);
        await writeAuditLog(env.OPS_DB, email, "ops_trigger_cve_sync", {
          workflowId: result.workflowId,
        });
        return jsonResponse({ ok: true, workflowId: result.workflowId });
      }

      // 5. Ops Action: Re-judge up to 25 genuinely pending/undecided incidents (excludes analyst overrides)
      if (url.pathname === "/api/ops/rejudge-pending" && request.method === "POST") {
        const opsRead = d1ReadSession(env.OPS_DB);
        const pending = await opsRead
          .prepare(
            `SELECT incident_id FROM incidents
             WHERE (status = 'pending' OR verdict IS NULL)
               AND COALESCE(decision_source, '') != 'analyst_override'
             ORDER BY last_seen_ts DESC
             LIMIT 25`,
          )
          .all<{ incident_id: string }>();

        const ids = (pending.results ?? []).map((r) => r.incident_id);
        let triggered = 0;
        for (const incidentId of ids) {
          try {
            await env.JUDGE_ENGINE.rejudgeIncident(incidentId, false);
            triggered++;
          } catch (err) {
            console.error("rejudgeIncident failed for", incidentId, err);
          }
        }

        await writeAuditLog(env.OPS_DB, email, "ops_rejudge_pending", {
          found: ids.length,
          triggered,
        });
        return jsonResponse({ ok: true, found: ids.length, triggered });
      }

      // 6. Ops Action: Prune expired D1 hot-window rows immediately (chunked for D1 30s safety)
      if (url.pathname === "/api/ops/prune-d1" && request.method === "POST") {
        const nowSec = Math.floor(Date.now() / 1000);
        const hotCacheDb = resolveHotCacheDb(env);
        const [rayDel, canaryDel, ingestDel, aiDel] = await Promise.all([
          chunkedDelete(
            hotCacheDb,
            "DELETE FROM hot_ray_context WHERE rowid IN (SELECT rowid FROM hot_ray_context WHERE expires_at < ?1 LIMIT 2000)",
            [nowSec],
            2000,
            10,
          ),
          chunkedDelete(
            hotCacheDb,
            "DELETE FROM hot_canary_ips WHERE rowid IN (SELECT rowid FROM hot_canary_ips WHERE expires_at < ?1 LIMIT 2000)",
            [nowSec],
            2000,
            10,
          ),
          chunkedDelete(
            env.OPS_DB,
            "DELETE FROM ingest_metrics_1m WHERE rowid IN (SELECT rowid FROM ingest_metrics_1m WHERE expires_at < ?1 LIMIT 2000)",
            [nowSec],
            2000,
            10,
          ),
          chunkedDelete(
            env.OPS_DB,
            "DELETE FROM ai_metrics_1m WHERE rowid IN (SELECT rowid FROM ai_metrics_1m WHERE expires_at < ?1 LIMIT 2000)",
            [nowSec],
            2000,
            10,
          ),
        ]);
        const changes = rayDel + canaryDel + ingestDel + aiDel;
        await writeAuditLog(env.OPS_DB, email, "ops_prune_d1", { deletedRows: changes });
        return jsonResponse({ ok: true, deletedRows: changes });
      }

      // 7. Ops Action: Inspect DLQ Backlog & Queue Health
      if (url.pathname === "/api/ops/dlq-inspect" && request.method === "POST") {
        const token = await env.ADMIN_API_TOKEN.get();
        const queuesRes = await fetch(
          `https://api.cloudflare.com/client/v4/accounts/${env.ACCOUNT_ID}/queues`,
          { headers: { Authorization: `Bearer ${token}` } },
        );
        const queuesData = (await queuesRes.json().catch(() => ({}))) as {
          result?: Array<{
            queue_id: string;
            queue_name: string;
            producers_total_count?: number;
            consumers_total_count?: number;
          }>;
        };
        const dlq = (queuesData.result ?? []).find(
          (q) => q.queue_name.includes("waf-triage") && q.queue_name.includes("dlq"),
        );
        if (!dlq) {
          return jsonResponse({ ok: true, found: false, message: "No waf-triage DLQ queue found." });
        }

        // Pull non-destructively (visibility_timeout_ms=1000) if consumer pull is enabled, or return queue metadata
        let sampleMessages: Array<{ id?: string; attempts?: number; timestamp_ms?: number; preview?: string }> = [];
        try {
          const pullRes = await fetch(
            `https://api.cloudflare.com/client/v4/accounts/${env.ACCOUNT_ID}/queues/${dlq.queue_id}/messages/pull`,
            {
              method: "POST",
              headers: {
                Authorization: `Bearer ${token}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({ batch_size: 5, visibility_timeout_ms: 1000 }),
            },
          );
          if (pullRes.ok) {
            const pullData = (await pullRes.json().catch(() => ({}))) as {
              result?: {
                messages?: Array<{
                  id?: string;
                  attempts?: number;
                  timestamp_ms?: number;
                  body?: unknown;
                }>;
              };
            };
            sampleMessages = (pullData.result?.messages ?? []).map((m) => ({
              id: m.id,
              attempts: m.attempts,
              timestamp_ms: m.timestamp_ms,
              preview: typeof m.body === "string" ? m.body.slice(0, 200) : JSON.stringify(m.body ?? null).slice(0, 200),
            }));
          }
        } catch {
          // Pull requires an http_pull consumer; gracefully fall back to metadata inspection
        }

        await writeAuditLog(env.OPS_DB, email, "ops_dlq_inspect", {
          queueId: dlq.queue_id,
          queueName: dlq.queue_name,
          sampled: sampleMessages.length,
        });
        return jsonResponse({
          ok: true,
          found: true,
          queueId: dlq.queue_id,
          queueName: dlq.queue_name,
          producers: dlq.producers_total_count ?? 0,
          consumers: dlq.consumers_total_count ?? 0,
          sampledCount: sampleMessages.length,
          sampleMessages,
        });
      }

      // 8. Ops Action: Set/Update friendly Account Name in D1 account_directory
      if (url.pathname === "/api/ops/account-name" && request.method === "POST") {
        const body = (await request.json().catch(() => ({}))) as {
          accountId?: string;
          accountName?: string;
        };
        const accountId = (body.accountId ?? "").trim();
        const accountName = (body.accountName ?? "").trim().slice(0, 120);
        if (!accountId || !accountName) {
          return jsonResponse({ ok: false, error: "accountId and accountName are required" }, 400);
        }
        const nowIso = new Date().toISOString();
        await env.OPS_DB.prepare(
          `INSERT INTO account_directory (account_id, account_name, updated_at)
           VALUES (?1, ?2, ?3)
           ON CONFLICT(account_id) DO UPDATE SET
             account_name = excluded.account_name,
             updated_at = excluded.updated_at`,
        )
          .bind(accountId, accountName, nowIso)
          .run();
        clearAdminHealthCache();
        await writeAuditLog(
          env.OPS_DB,
          email,
          "ops_set_account_name",
          {
            accountId,
            accountName,
          },
          accountId,
        );
        return jsonResponse({ ok: true, accountId, accountName });
      }

      return jsonResponse({ ok: false, error: "Not found" }, 404);
    } catch (err) {
      const rayId = request.headers.get("cf-ray");
      console.error("waf-analyzer-admin unhandled error:", err);
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-admin",
        stage: "api_fetch",
        route: new URL(request.url).pathname,
        httpStatus: 500,
        rayId,
        error: err,
        recovered: false,
      });
      return jsonResponse(
        {
          ok: false,
          error: "Internal admin error",
          ...(rayId ? { rayId } : {}),
        },
        500,
      );
    }
  },

  // Proactive SLO Webhook Dispatcher + Cloudflare Account Name Directory Sync (every 15 min)
  async scheduled(_controller: ScheduledController, env: AdminEnv): Promise<void> {
    try {
      await syncAccountNamesFromCloudflare(env);
    } catch (err) {
      console.warn("Scheduled account name sync failed:", err);
    }

    if (!env.ALERT_WEBHOOK_URL) return;
    try {
      const payload = await collectAdminHealth(env, "60m");
      if (payload.overallStatus !== "healthy") {
        const res = await dispatchAlertWebhook(env.ALERT_WEBHOOK_URL, payload);
        if (!res.sent && res.error) {
          await recordWorkerError(env.OPS_DB, {
            worker: "waf-analyzer-admin",
            stage: "scheduled_alert_webhook",
            route: "cron:alert-check",
            error: new Error(res.error),
            recovered: false,
          });
        }
      }
    } catch (err) {
      console.error("Scheduled SLO alert check failed:", err);
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-admin",
        stage: "scheduled_alert_check",
        route: "cron:alert-check",
        error: err,
        recovered: false,
      });
    }
  },
};
