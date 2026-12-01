import {
  HpkeDecryptor,
  type RawFirewallEvent,
  type RawHttpRequestEvent,
  type TriageQueueMessage,
  chunkByJsonBytes,
  parseHpkeKeyring,
  recordWorkerError,
  retryOnceOnTransient,
  timingSafeEqualStr,
} from "@firewall-analyzer/shared";
import type { IngestEnv } from "./env";
import {
  type CanaryRollupItem,
  type HotRayContextItem,
  transformFirewallBatch,
  transformHttpRequestsBatch,
} from "./transform";

const TRIAGE_EVENTS_PER_MSG = 40;
const HOT_RAY_TTL_SECONDS = 3600; // 1 hour
const HOT_CANARY_TTL_SECONDS = 6 * 3600; // 6 hours
const INGEST_METRICS_TTL_SECONDS = 7 * 86400; // 7 days (supports 7d admin telemetry view)
const D1_BATCH_CHUNK = 50;

// Isolate-level decryptor cache keyed by raw secret string (auto-invalidates on Secrets Store rotation)
let cachedKeyringRaw: string | null = null;
let cachedDecryptor: HpkeDecryptor | null = null;

async function getDecryptor(env: IngestEnv): Promise<HpkeDecryptor | null> {
  try {
    const raw = await env.HPKE_KEYRING.get();
    if (!raw) return null;
    if (raw === cachedKeyringRaw && cachedDecryptor) return cachedDecryptor;
    cachedDecryptor = new HpkeDecryptor(parseHpkeKeyring(raw));
    cachedKeyringRaw = raw;
    return cachedDecryptor;
  } catch (err) {
    console.error("Failed to initialize HPKE decryptor:", err);
    return null;
  }
}

function extractBearerOrHeaderSecret(request: Request): string | null {
  const auth = request.headers.get("authorization");
  if (auth) {
    const trimmed = auth.trim();
    if (trimmed.toLowerCase().startsWith("bearer ")) {
      return trimmed.slice(7).trim();
    }
    return trimmed;
  }
  const alt = request.headers.get("x-ingest-secret");
  return alt ? alt.trim() : null;
}

async function isAuthorized(request: Request, env: IngestEnv): Promise<boolean> {
  const provided = extractBearerOrHeaderSecret(request);
  if (!provided) return false;
  const expected = await env.LOGPUSH_INGEST_SECRET.get();
  if (!expected) return false;
  return timingSafeEqualStr(provided, expected);
}

/**
 * Reads an HTTP body that may be gzip-compressed (via header or gzip magic bytes 0x1f 0x8b)
 * or uncompressed plain text / NDJSON.
 */
async function readBodyText(request: Request): Promise<{ text: string; rawBytes: number }> {
  const buf = await request.arrayBuffer();
  if (buf.byteLength === 0) return { text: "", rawBytes: 0 };
  const bytes = new Uint8Array(buf);
  const hasGzipMagic = bytes.byteLength >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  const contentEncoding = (request.headers.get("content-encoding") ?? "").toLowerCase();

  if (hasGzipMagic || contentEncoding.includes("gzip")) {
    try {
      const ds = new DecompressionStream("gzip");
      const stream = new Blob([bytes]).stream().pipeThrough(ds);
      return { text: await new Response(stream).text(), rawBytes: buf.byteLength };
    } catch {
      // Logpush validation sometimes sends plain text with a gzip header
      return { text: new TextDecoder().decode(bytes), rawBytes: buf.byteLength };
    }
  }
  return { text: new TextDecoder().decode(bytes), rawBytes: buf.byteLength };
}

/**
 * Parses NDJSON or JSON array body; detects Cloudflare Logpush ownership test probes
 * (`{"content":"test"}`).
 */
function parseRecords<T>(text: string): { isTestProbe: boolean; records: T[] } {
  const trimmed = text.trim();
  if (!trimmed) return { isTestProbe: true, records: [] };

  // Single JSON array support
  if (trimmed.startsWith("[")) {
    const arr = JSON.parse(trimmed) as unknown;
    if (Array.isArray(arr)) return { isTestProbe: false, records: arr as T[] };
    return { isTestProbe: false, records: [] };
  }

  const lines = trimmed.split(/\r?\n/);
  const records: T[] = [];
  for (const line of lines) {
    const s = line.trim();
    if (!s) continue;
    try {
      const parsed = JSON.parse(s) as Record<string, unknown>;
      if (lines.length === 1 && parsed && parsed.content === "test" && Object.keys(parsed).length <= 2) {
        return { isTestProbe: true, records: [] };
      }
      records.push(parsed as T);
    } catch {
      // Skip malformed line without failing the entire Logpush batch
    }
  }
  return { isTestProbe: false, records };
}

async function upsertCanaryRollups(db: D1Database, rollups: CanaryRollupItem[]): Promise<void> {
  if (rollups.length === 0) return;
  const expiresAt = Math.floor(Date.now() / 1000) + HOT_CANARY_TTL_SECONDS;
  const stmt = db.prepare(`
    INSERT INTO hot_canary_ips (
      client_ip, canary_category, max_severity, hit_count, zones_json,
      last_rule_ref, first_seen_ts, last_seen_ts, expires_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
    ON CONFLICT(client_ip, canary_category) DO UPDATE SET
      max_severity = CASE
        WHEN excluded.max_severity = 'critical' OR hot_canary_ips.max_severity = 'critical' THEN 'critical'
        WHEN excluded.max_severity = 'high' OR hot_canary_ips.max_severity = 'high' THEN 'high'
        WHEN excluded.max_severity = 'medium' OR hot_canary_ips.max_severity = 'medium' THEN 'medium'
        ELSE 'low'
      END,
      hit_count = CASE
        WHEN hot_canary_ips.expires_at < unixepoch() THEN excluded.hit_count
        ELSE hot_canary_ips.hit_count + excluded.hit_count
      END,
      zones_json = excluded.zones_json,
      last_rule_ref = COALESCE(excluded.last_rule_ref, hot_canary_ips.last_rule_ref),
      last_seen_ts = MAX(hot_canary_ips.last_seen_ts, excluded.last_seen_ts),
      expires_at = excluded.expires_at
  `);

  for (let i = 0; i < rollups.length; i += D1_BATCH_CHUNK) {
    const slice = rollups.slice(i, i + D1_BATCH_CHUNK);
    await db.batch(
      slice.map((item) =>
        stmt.bind(
          item.client_ip,
          item.canary_category,
          item.max_severity,
          item.hit_count,
          JSON.stringify(Array.from(item.zones).slice(0, 20)),
          item.last_rule_ref,
          item.first_seen_ts,
          item.last_seen_ts,
          expiresAt,
        ),
      ),
    );
  }
}

async function upsertHotRayContexts(db: D1Database, items: HotRayContextItem[]): Promise<void> {
  if (items.length === 0) return;
  const expiresAt = Math.floor(Date.now() / 1000) + HOT_RAY_TTL_SECONDS;
  const stmt = db.prepare(`
    INSERT INTO hot_ray_context (
      ray_id, dedup_key, account_id, zone_name, rule_id, client_ip, event_ts,
      bot_score, bot_score_src, bot_detection_ids_json, bot_detection_tags_json,
      bot_tags_json, verified_bot_category, ja3_hash, ja4, ja4_signals_json,
      js_detection_passed, mtls_status, waf_attack_score,
      edge_response_status, origin_response_status, expires_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)
    ON CONFLICT(ray_id) DO UPDATE SET
      bot_score = COALESCE(excluded.bot_score, hot_ray_context.bot_score),
      ja4 = COALESCE(excluded.ja4, hot_ray_context.ja4),
      expires_at = excluded.expires_at
  `);

  for (let i = 0; i < items.length; i += D1_BATCH_CHUNK) {
    const slice = items.slice(i, i + D1_BATCH_CHUNK);
    await db.batch(
      slice.map((item) =>
        stmt.bind(
          item.ray_id,
          item.dedup_key,
          item.account_id,
          item.zone_name,
          item.rule_id,
          item.client_ip,
          item.event_ts,
          item.bot_score,
          item.bot_score_src,
          item.bot_detection_ids_json,
          item.bot_detection_tags_json,
          item.bot_tags_json,
          item.verified_bot_category,
          item.ja3_hash,
          item.ja4,
          item.ja4_signals_json,
          item.js_detection_passed,
          item.mtls_status,
          item.waf_attack_score,
          item.edge_response_status,
          item.origin_response_status,
          expiresAt,
        ),
      ),
    );
  }
}

async function sendTriageQueueBatches(
  queue: Queue<TriageQueueMessage>,
  items: ReturnType<typeof Array.prototype.slice>,
): Promise<number> {
  if (items.length === 0) return 0;
  const nowIso = new Date().toISOString();
  const messages: MessageSendRequest<TriageQueueMessage>[] = [];
  for (let i = 0; i < items.length; i += TRIAGE_EVENTS_PER_MSG) {
    messages.push({
      body: {
        schemaVersion: 1,
        receivedAt: nowIso,
        events: items.slice(i, i + TRIAGE_EVENTS_PER_MSG),
      },
    });
  }
  // Cloudflare Queues sendBatch limit is 100 messages per call
  for (let i = 0; i < messages.length; i += 100) {
    await queue.sendBatch(messages.slice(i, i + 100));
  }
  return messages.length;
}

interface IngestMetricAccum {
  accountId: string;
  zoneName: string;
  dataset: "firewall_events" | "http_requests";
  batches: number;
  records: number;
  bytesRaw: number;
  bytesUncompressed: number;
  decryptedOk: number;
  decryptedFail: number;
  canaryHits: number;
  triageQueued: number;
}

async function upsertIngestMetrics(
  db: D1Database,
  metrics: IngestMetricAccum[],
): Promise<void> {
  if (metrics.length === 0) return;
  const nowIso = new Date().toISOString();
  const bucketMinute = nowIso.slice(0, 16); // YYYY-MM-DDTHH:MM (UTC)
  const expiresAt = Math.floor(Date.now() / 1000) + INGEST_METRICS_TTL_SECONDS;

  const stmt = db.prepare(`
    INSERT INTO ingest_metrics_1m (
      bucket_minute, account_id, zone_name, dataset,
      batches, records, bytes_raw, bytes_uncompressed,
      decrypted_ok, decrypted_fail, canary_hits, triage_queued,
      last_seen_ts, expires_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
    ON CONFLICT(bucket_minute, account_id, zone_name, dataset) DO UPDATE SET
      batches = batches + excluded.batches,
      records = records + excluded.records,
      bytes_raw = bytes_raw + excluded.bytes_raw,
      bytes_uncompressed = bytes_uncompressed + excluded.bytes_uncompressed,
      decrypted_ok = decrypted_ok + excluded.decrypted_ok,
      decrypted_fail = decrypted_fail + excluded.decrypted_fail,
      canary_hits = canary_hits + excluded.canary_hits,
      triage_queued = triage_queued + excluded.triage_queued,
      last_seen_ts = excluded.last_seen_ts,
      expires_at = excluded.expires_at
  `);

  try {
    for (let i = 0; i < metrics.length; i += D1_BATCH_CHUNK) {
      const slice = metrics.slice(i, i + D1_BATCH_CHUNK);
      await db.batch(
        slice.map((m) =>
          stmt.bind(
            bucketMinute,
            m.accountId,
            m.zoneName,
            m.dataset,
            m.batches,
            m.records,
            m.bytesRaw,
            m.bytesUncompressed,
            m.decryptedOk,
            m.decryptedFail,
            m.canaryHits,
            m.triageQueued,
            nowIso,
            expiresAt,
          ),
        ),
      );
    }
  } catch (err) {
    console.error("ingest_metrics_1m upsert failed (non-fatal):", err);
  }
}

function buildFirewallMetrics(
  basinRows: Array<{
    account_id: string;
    zone_name: string;
    has_matched_payload: boolean;
    matched_data_decrypted?: string | null;
    canary_category?: string | null;
  }>,
  triageItems: Array<{ account_id: string; zone_name: string }>,
  rawBytes: number,
  uncompressedBytes: number,
  decryptFailedCount: number,
): IngestMetricAccum[] {
  const byKey = new Map<string, IngestMetricAccum>();
  const totalRows = Math.max(basinRows.length, 1);

  for (const row of basinRows) {
    const key = `${row.account_id}|${row.zone_name}`;
    let m = byKey.get(key);
    if (!m) {
      m = {
        accountId: row.account_id,
        zoneName: row.zone_name,
        dataset: "firewall_events",
        batches: 1,
        records: 0,
        bytesRaw: 0,
        bytesUncompressed: 0,
        decryptedOk: 0,
        decryptedFail: 0,
        canaryHits: 0,
        triageQueued: 0,
      };
      byKey.set(key, m);
    }
    m.records += 1;
    if (row.has_matched_payload && row.matched_data_decrypted) m.decryptedOk += 1;
    if (row.canary_category) m.canaryHits += 1;
  }

  for (const t of triageItems) {
    const key = `${t.account_id}|${t.zone_name}`;
    const m = byKey.get(key);
    if (m) m.triageQueued += 1;
  }

  const list = Array.from(byKey.values());
  let remainingRaw = rawBytes;
  let remainingUncomp = uncompressedBytes;
  let remainingFail = decryptFailedCount;

  list.forEach((m, idx) => {
    const isLast = idx === list.length - 1;
    const share = m.records / totalRows;
    m.bytesRaw = isLast ? remainingRaw : Math.round(rawBytes * share);
    m.bytesUncompressed = isLast ? remainingUncomp : Math.round(uncompressedBytes * share);
    m.decryptedFail = isLast ? remainingFail : Math.round(decryptFailedCount * share);
    remainingRaw = Math.max(0, remainingRaw - m.bytesRaw);
    remainingUncomp = Math.max(0, remainingUncomp - m.bytesUncompressed);
    remainingFail = Math.max(0, remainingFail - m.decryptedFail);
  });

  return list;
}

function buildHttpMetrics(
  basinRows: Array<{ account_id: string; zone_name: string }>,
  rawBytes: number,
  uncompressedBytes: number,
): IngestMetricAccum[] {
  const byKey = new Map<string, IngestMetricAccum>();
  const totalRows = Math.max(basinRows.length, 1);

  for (const row of basinRows) {
    const key = `${row.account_id}|${row.zone_name}`;
    let m = byKey.get(key);
    if (!m) {
      m = {
        accountId: row.account_id,
        zoneName: row.zone_name,
        dataset: "http_requests",
        batches: 1,
        records: 0,
        bytesRaw: 0,
        bytesUncompressed: 0,
        decryptedOk: 0,
        decryptedFail: 0,
        canaryHits: 0,
        triageQueued: 0,
      };
      byKey.set(key, m);
    }
    m.records += 1;
  }

  const list = Array.from(byKey.values());
  let remainingRaw = rawBytes;
  let remainingUncomp = uncompressedBytes;
  list.forEach((m, idx) => {
    const isLast = idx === list.length - 1;
    const share = m.records / totalRows;
    m.bytesRaw = isLast ? remainingRaw : Math.round(rawBytes * share);
    m.bytesUncompressed = isLast ? remainingUncomp : Math.round(uncompressedBytes * share);
    remainingRaw = Math.max(0, remainingRaw - m.bytesRaw);
    remainingUncomp = Math.max(0, remainingUncomp - m.bytesUncompressed);
  });

  return list;
}

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export default {
  async fetch(request: Request, env: IngestEnv): Promise<Response> {
    const url = new URL(request.url);
    const rayId = request.headers.get("cf-ray");
    let stage = "init";
    let recordCount = 0;

    try {
      if (url.pathname === "/healthz" && request.method === "GET") {
        return jsonResponse({ ok: true, service: "waf-analyzer-ingest" });
      }

      if (request.method !== "POST" && request.method !== "PUT") {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
      }

      stage = "auth";
      if (!(await isAuthorized(request, env))) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
      }

      const accountIdHint =
        request.headers.get("x-source-account-id")?.trim() ||
        url.searchParams.get("account_id")?.trim() ||
        env.DEFAULT_ACCOUNT_ID;

      if (url.pathname === "/v1/firewall-events") {
        stage = "parse_firewall_body";
        const { text, rawBytes } = await readBodyText(request);
        const { isTestProbe, records } = parseRecords<RawFirewallEvent>(text);
        recordCount = records.length;
        if (isTestProbe) {
          return jsonResponse({ ok: true, testProbe: true, accepted: 0 });
        }

        stage = "hpke_transform";
        const decryptor = await getDecryptor(env);
        const { basinRows, canaryRollups, triageItems, decryptedCount, decryptFailedCount } =
          await transformFirewallBatch(records, accountIdHint, decryptor);

        // 1. Write to Basin firewall_events_stream in <= 4.2 MB chunks (with transient retry)
        stage = "basin_firewall_stream_send";
        const chunks = chunkByJsonBytes(basinRows);
        for (const chunk of chunks) {
          const { retried, firstError } = await retryOnceOnTransient(() =>
            env.FIREWALL_STREAM.send(chunk as unknown as Record<string, unknown>[]),
          );
          if (retried && firstError) {
            await recordWorkerError(env.OPS_DB, {
              worker: "waf-analyzer-ingest",
              stage,
              route: url.pathname,
              httpStatus: 200,
              rayId,
              error: firstError,
              recovered: true,
              metadata: { dataset: "firewall_events", chunkRows: chunk.length, totalRecords: recordCount },
            });
          }
        }

        // 2. Upsert D1 hot canary cache, ingest telemetry rollup & fan out Managed WAF triage queue
        stage = "d1_and_triage_queue";
        const metrics = buildFirewallMetrics(
          basinRows,
          triageItems,
          rawBytes,
          text.length,
          decryptFailedCount,
        );
        const [, , queueRes] = await Promise.all([
          upsertCanaryRollups(env.OPS_DB, canaryRollups),
          upsertIngestMetrics(env.OPS_DB, metrics),
          retryOnceOnTransient(() => sendTriageQueueBatches(env.TRIAGE_QUEUE, triageItems)),
        ]);
        if (queueRes.retried && queueRes.firstError) {
          await recordWorkerError(env.OPS_DB, {
            worker: "waf-analyzer-ingest",
            stage: "triage_queue_send",
            route: url.pathname,
            httpStatus: 200,
            rayId,
            error: queueRes.firstError,
            recovered: true,
            metadata: { triageItems: triageItems.length },
          });
        }

        return jsonResponse({
          ok: true,
          dataset: "firewall_events",
          received: records.length,
          streamed: basinRows.length,
          decryptedPayloads: decryptedCount,
          decryptFailed: decryptFailedCount,
          canaryRollups: canaryRollups.length,
          triageQueuedEvents: triageItems.length,
          triageQueueMessages: queueRes.result,
        });
      }

      if (url.pathname === "/v1/http-requests") {
        stage = "parse_http_body";
        const { text, rawBytes } = await readBodyText(request);
        const { isTestProbe, records } = parseRecords<RawHttpRequestEvent>(text);
        recordCount = records.length;
        if (isTestProbe) {
          return jsonResponse({ ok: true, testProbe: true, accepted: 0 });
        }

        stage = "transform_http";
        const { basinRows, hotRayContexts } = transformHttpRequestsBatch(records, accountIdHint);

        // 1. Write to Basin http_requests_stream in <= 4.2 MB chunks (with transient retry)
        stage = "basin_http_stream_send";
        const chunks = chunkByJsonBytes(basinRows);
        for (const chunk of chunks) {
          const { retried, firstError } = await retryOnceOnTransient(() =>
            env.HTTP_STREAM.send(chunk as unknown as Record<string, unknown>[]),
          );
          if (retried && firstError) {
            await recordWorkerError(env.OPS_DB, {
              worker: "waf-analyzer-ingest",
              stage,
              route: url.pathname,
              httpStatus: 200,
              rayId,
              error: firstError,
              recovered: true,
              metadata: { dataset: "http_requests", chunkRows: chunk.length, totalRecords: recordCount },
            });
          }
        }

        // 2. Upsert deduplicated security-tagged RayIDs & ingest telemetry into D1
        stage = "d1_hot_ray_upsert";
        const metrics = buildHttpMetrics(basinRows, rawBytes, text.length);
        await Promise.all([
          upsertHotRayContexts(env.OPS_DB, hotRayContexts),
          upsertIngestMetrics(env.OPS_DB, metrics),
        ]);

        return jsonResponse({
          ok: true,
          dataset: "http_requests",
          received: records.length,
          streamed: basinRows.length,
          hotRayContextsCached: hotRayContexts.length,
        });
      }

      return jsonResponse({ ok: false, error: "Not found" }, 404);
    } catch (err) {
      console.error(`waf-analyzer-ingest failed at stage=${stage}:`, err);
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-ingest",
        stage,
        route: url.pathname,
        httpStatus: 500,
        rayId,
        error: err,
        recovered: false,
        metadata: { recordCount },
      });
      return jsonResponse(
        { ok: false, stage, error: err instanceof Error ? err.message : String(err) },
        500,
      );
    }
  },

  /**
   * Periodic D1 hot-window pruning (every 30m) keeping D1 well below the 10 GB per-DB cap.
   */
  async scheduled(_controller: ScheduledController, env: IngestEnv): Promise<void> {
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      await env.OPS_DB.batch([
        env.OPS_DB.prepare("DELETE FROM hot_ray_context WHERE expires_at < ?1").bind(nowSec),
        env.OPS_DB.prepare("DELETE FROM hot_canary_ips WHERE expires_at < ?1").bind(nowSec),
        env.OPS_DB.prepare(
          "DELETE FROM judge_evidence WHERE incident_id IN (SELECT incident_id FROM incidents WHERE expires_at < ?1)",
        ).bind(nowSec),
        env.OPS_DB.prepare("DELETE FROM incidents WHERE expires_at < ?1").bind(nowSec),
        env.OPS_DB.prepare("DELETE FROM ingest_metrics_1m WHERE expires_at < ?1").bind(nowSec),
        env.OPS_DB.prepare("DELETE FROM ai_metrics_1m WHERE expires_at < ?1").bind(nowSec),
        env.OPS_DB.prepare("DELETE FROM worker_errors WHERE expires_at < ?1").bind(nowSec),
      ]);
    } catch (err) {
      console.error("waf-analyzer-ingest scheduled prune failed:", err);
      await recordWorkerError(env.OPS_DB, {
        worker: "waf-analyzer-ingest",
        stage: "scheduled_d1_prune",
        route: "cron:*/30 * * * *",
        error: err,
        recovered: false,
      });
    }
  },
};
