import { recordWorkerError } from "@firewall-analyzer/shared";
import { extractAccessJwt, verifyAccessJwt, type VerifiedAccessIdentity } from "./access-auth";
import type { AdminEnv } from "./env";
import { buildOnboardingZip } from "./onboarding-bundle";
import { collectAdminHealth, parseTelemetryWindow } from "./telemetry";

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

      // 2. Aggregated live System Health & Ops Telemetry
      if (url.pathname === "/api/health" && request.method === "GET") {
        const window = parseTelemetryWindow(url.searchParams.get("window"));
        const payload = await collectAdminHealth(env, window);
        return jsonResponse({ ok: true, data: payload });
      }

      // 3. Download Account Onboarding Package (.zip) with opt-out INGEST_SECRET pre-fill
      if (url.pathname === "/api/onboarding/download" && request.method === "POST") {
        let includeSecret = true;
        try {
          const body = (await request.json()) as { includeSecret?: unknown };
          if (typeof body.includeSecret === "boolean") {
            includeSecret = body.includeSecret;
          }
        } catch {
          // Default to includeSecret=true (opt-out checkbox behavior)
        }

        let ingestSecret: string | undefined;
        if (includeSecret) {
          ingestSecret = await env.LOGPUSH_INGEST_SECRET.get();
        }

        const zip = buildOnboardingZip({
          includeSecret,
          ingestEndpoint: env.INGEST_URL,
          hpkePublicKey: env.HPKE_PUBLIC_KEY,
          ingestSecret,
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

      // 5. Ops Action: Re-judge up to 25 pending/undecided incidents (Workers RPC)
      if (url.pathname === "/api/ops/rejudge-pending" && request.method === "POST") {
        const pending = await env.OPS_DB.prepare(
          `SELECT incident_id FROM incidents
           WHERE status != 'decided' OR verdict IS NULL
           ORDER BY last_seen_ts DESC
           LIMIT 25`,
        ).all<{ incident_id: string }>();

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

      // 6. Ops Action: Prune expired D1 hot-window rows immediately
      if (url.pathname === "/api/ops/prune-d1" && request.method === "POST") {
        const nowSec = Math.floor(Date.now() / 1000);
        const results = await env.OPS_DB.batch([
          env.OPS_DB.prepare("DELETE FROM hot_ray_context WHERE expires_at < ?1").bind(nowSec),
          env.OPS_DB.prepare("DELETE FROM hot_canary_ips WHERE expires_at < ?1").bind(nowSec),
          env.OPS_DB.prepare("DELETE FROM ingest_metrics_1m WHERE expires_at < ?1").bind(nowSec),
          env.OPS_DB.prepare("DELETE FROM ai_metrics_1m WHERE expires_at < ?1").bind(nowSec),
        ]);
        const changes = results.reduce((acc, r) => acc + (r.meta?.changes ?? 0), 0);
        await writeAuditLog(env.OPS_DB, email, "ops_prune_d1", { deletedRows: changes });
        return jsonResponse({ ok: true, deletedRows: changes });
      }

      return jsonResponse({ ok: false, error: "Not found" }, 404);
    } catch (err) {
      console.error("waf-analyzer-admin unhandled error:", err);
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-admin",
        stage: "api_fetch",
        route: new URL(request.url).pathname,
        httpStatus: 500,
        rayId: request.headers.get("cf-ray"),
        error: err,
        recovered: false,
      });
      return jsonResponse(
        {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        },
        500,
      );
    }
  },
};
