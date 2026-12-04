import {
  HpkeDecryptor,
  type RawFirewallEvent,
  type RawHttpRequestEvent,
  type TriageEventItem,
  type TriageQueueMessage,
  chunkByJsonBytes,
  chunkedDelete,
  parseHpkeKeyring,
  recordWorkerError,
  resolveHotCacheDb,
  retryOnceOnTransient,
  timingSafeEqualStr,
  writeAnalyticsPoint,
} from "@firewall-analyzer/shared";
import type { IngestEnv } from "./env";
import {
  type CanaryRollupItem,
  type HotRayContextItem,
  createOwaspUploadState,
  flushDeferredOwaspTriageItems,
  transformFirewallBatch,
  transformHttpRequestsBatch,
} from "./transform";

export const TRIAGE_EVENTS_PER_MSG = 40;
export const TRIAGE_MAX_MSG_BYTES = 60_000; // <= 64 KB single Queue op billing tier & safely below 128 KB limit
export const TRIAGE_HARD_MSG_BYTES = 115_000; // Hard safety ceiling below Cloudflare Queues 128 KB/message limit
export const TRIAGE_MAX_BATCH_MESSAGES = 100; // Cloudflare Queues sendBatch max message count
export const TRIAGE_MAX_BATCH_BYTES = 220_000; // Safely below Cloudflare Queues 256 KB sendBatch total limit

const INGEST_SLICE_MAX_RECORDS = 1_000;
const INGEST_SLICE_MAX_BYTES = 2_500_000; // ~2.5 MB uncompressed per streaming slice to keep isolate RAM low
const MAX_JSON_ARRAY_BYTES = 16_000_000; // Safety guard for non-NDJSON single JSON array bodies
const MAX_NDJSON_LINE_BYTES = 2_000_000; // Prevent unbounded `carry` OOM on newline-less payloads

const HOT_RAY_TTL_SECONDS = 3600; // 1 hour
const HOT_CANARY_TTL_SECONDS = 6 * 3600; // 6 hours
const INGEST_METRICS_TTL_SECONDS = 7 * 86400; // 7 days (supports 7d admin telemetry view)
const D1_BATCH_CHUNK = 50;

const utf8Encoder = new TextEncoder();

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

function isLogpushProbeObject(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return false;
  const obj = parsed as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length > 2) return false;
  // Cloudflare Logpush ownership validation probe sends `{"content":"tests"}`
  // (also accept legacy `"test"` for backwards compatibility with internal tests/scripts).
  return obj.content === "tests" || obj.content === "test";
}

interface StreamParseResult {
  isTestProbe: boolean;
  probeReason: "empty_body" | "validation_probe" | null;
  rawBytes: number;
  uncompressedBytes: number;
  receivedRecords: number;
  malformedLines: number;
  firstMalformedSample: string | null;
}

/**
 * Streams an HTTP body (gzip-compressed or plain UTF-8 NDJSON / JSON array) in bounded
 * micro-batches (`<= INGEST_SLICE_MAX_RECORDS` or `<= INGEST_SLICE_MAX_BYTES`), keeping
 * Worker isolate memory constant even for 5 MB+ gzipped Logpush uploads.
 *
 * Detects gzip via magic bytes (`0x1f 0x8b`) on the first 2 bytes of the stream so plain-text
 * Logpush validation probes (`{"content":"tests"}`) sent with `Content-Encoding: gzip` are
 * decoded cleanly without buffering the full body.
 */
async function streamRequestRecords<T>(
  request: Request,
  route: string,
  onSlice: (records: T[]) => Promise<void>,
): Promise<StreamParseResult> {
  if (!request.body) {
    console.info(`waf-analyzer-ingest: empty body received on ${route} (treated as test probe)`);
    return {
      isTestProbe: true,
      probeReason: "empty_body",
      rawBytes: 0,
      uncompressedBytes: 0,
      receivedRecords: 0,
      malformedLines: 0,
      firstMalformedSample: null,
    };
  }

  const rawReader = request.body.getReader();
  const headChunks: Uint8Array[] = [];
  let headBytes = 0;
  let eofDuringPeek = false;

  while (headBytes < 2) {
    const { done, value } = await rawReader.read();
    if (done) {
      eofDuringPeek = true;
      break;
    }
    if (value && value.byteLength > 0) {
      headChunks.push(value);
      headBytes += value.byteLength;
    }
  }

  if (headBytes === 0) {
    rawReader.releaseLock();
    console.info(`waf-analyzer-ingest: zero-byte body received on ${route} (treated as test probe)`);
    return {
      isTestProbe: true,
      probeReason: "empty_body",
      rawBytes: 0,
      uncompressedBytes: 0,
      receivedRecords: 0,
      malformedLines: 0,
      firstMalformedSample: null,
    };
  }

  // Extract first two bytes across potentially fragmented initial chunks
  let b0 = 0;
  let b1 = 0;
  if (headChunks[0].byteLength >= 2) {
    b0 = headChunks[0][0];
    b1 = headChunks[0][1];
  } else {
    b0 = headChunks[0][0];
    b1 = headChunks[1]?.[0] ?? 0;
  }
  const hasGzipMagic = headBytes >= 2 && b0 === 0x1f && b1 === 0x8b;

  let rawBytes = 0;
  let uncompressedBytes = 0;

  let headIdx = 0;
  const rawStream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (headIdx < headChunks.length) {
        const chunk = headChunks[headIdx++];
        rawBytes += chunk.byteLength;
        controller.enqueue(chunk);
        if (headIdx === headChunks.length && eofDuringPeek) {
          controller.close();
          rawReader.releaseLock();
        }
        return;
      }
      if (eofDuringPeek) {
        controller.close();
        rawReader.releaseLock();
        return;
      }
      const { done, value } = await rawReader.read();
      if (done) {
        controller.close();
        rawReader.releaseLock();
      } else if (value && value.byteLength > 0) {
        rawBytes += value.byteLength;
        controller.enqueue(value);
      }
    },
    cancel(reason) {
      return rawReader.cancel(reason);
    },
  });

  const byteStream: ReadableStream<Uint8Array> = hasGzipMagic
    ? rawStream.pipeThrough(new DecompressionStream("gzip") as unknown as TransformStream<Uint8Array, Uint8Array>)
    : rawStream;

  const countingByteStream = byteStream.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        uncompressedBytes += chunk.byteLength;
        controller.enqueue(chunk);
      },
    }),
  );

  const textReader = countingByteStream
    .pipeThrough(new TextDecoderStream("utf-8") as unknown as ReadableWritablePair<string, Uint8Array>)
    .getReader();

  let format: "unknown" | "ndjson" | "json_array" = "unknown";
  let arrayBuf = "";
  let carry = "";
  let sliceRecords: T[] = [];
  let sliceChars = 0;
  let receivedRecords = 0;
  let malformedLines = 0;
  let firstMalformedSample: string | null = null;
  let totalNonEmptyLines = 0;
  let probeCandidateSeen = false;
  let seenNonProbe = false;

  const flushSlice = async (): Promise<void> => {
    if (sliceRecords.length === 0) return;
    const batch = sliceRecords;
    sliceRecords = [];
    sliceChars = 0;
    await onSlice(batch);
  };

  const processNdjsonLine = async (rawLine: string): Promise<void> => {
    const line = rawLine.trim();
    if (!line) return;
    totalNonEmptyLines += 1;
    try {
      const parsed = JSON.parse(line) as unknown;
      if (!seenNonProbe && !probeCandidateSeen && totalNonEmptyLines === 1 && isLogpushProbeObject(parsed)) {
        probeCandidateSeen = true;
        return;
      }
      seenNonProbe = true;
      sliceRecords.push(parsed as T);
      sliceChars += line.length;
      receivedRecords += 1;
      if (sliceRecords.length >= INGEST_SLICE_MAX_RECORDS || sliceChars >= INGEST_SLICE_MAX_BYTES) {
        await flushSlice();
      }
    } catch {
      malformedLines += 1;
      if (!firstMalformedSample) {
        firstMalformedSample = line.slice(0, 120);
      }
    }
  };

  try {
    while (true) {
      const { done, value } = await textReader.read();
      if (done) break;
      if (!value) continue;

      if (format === "unknown") {
        carry += value;
        const trimmedStart = carry.trimStart();
        if (!trimmedStart) {
          // Whitespace only so far — keep carry tiny
          carry = "";
          continue;
        }
        if (trimmedStart.startsWith("[")) {
          format = "json_array";
          arrayBuf = trimmedStart;
          carry = "";
          if (arrayBuf.length > MAX_JSON_ARRAY_BYTES) {
            throw new Error(`JSON array body exceeds ${MAX_JSON_ARRAY_BYTES} bytes; use NDJSON streaming.`);
          }
          continue;
        }
        format = "ndjson";
        // Fall through to process `carry` as NDJSON
      } else if (format === "json_array") {
        arrayBuf += value;
        if (arrayBuf.length > MAX_JSON_ARRAY_BYTES) {
          throw new Error(`JSON array body exceeds ${MAX_JSON_ARRAY_BYTES} bytes; use NDJSON streaming.`);
        }
        continue;
      } else {
        carry += value;
      }

      // Split complete NDJSON lines while keeping trailing partial line in `carry`
      let start = 0;
      while (true) {
        const nl = carry.indexOf("\n", start);
        if (nl === -1) break;
        const line = carry.slice(start, nl);
        start = nl + 1;
        await processNdjsonLine(line);
      }
      if (start > 0) {
        carry = carry.slice(start);
      }
      if (carry.length > MAX_NDJSON_LINE_BYTES) {
        throw new Error(`NDJSON line exceeds ${MAX_NDJSON_LINE_BYTES} bytes without newline delimiter.`);
      }
    }
  } finally {
    textReader.releaseLock();
  }

  if (format === "json_array") {
    const arr = JSON.parse(arrayBuf) as unknown;
    if (Array.isArray(arr)) {
      for (let i = 0; i < arr.length; i += INGEST_SLICE_MAX_RECORDS) {
        const slice = arr.slice(i, i + INGEST_SLICE_MAX_RECORDS) as T[];
        receivedRecords += slice.length;
        await onSlice(slice);
      }
    }
    return {
      isTestProbe: false,
      probeReason: null,
      rawBytes,
      uncompressedBytes,
      receivedRecords,
      malformedLines,
      firstMalformedSample,
    };
  }

  // Process any trailing line without newline
  if (carry.trim().length > 0) {
    await processNdjsonLine(carry);
  }
  await flushSlice();

  if (malformedLines > 0) {
    console.warn(
      `waf-analyzer-ingest: skipped ${malformedLines} malformed NDJSON line(s) on ${route} (sample="${firstMalformedSample ?? ""}")`,
    );
  }

  if (!seenNonProbe && probeCandidateSeen && malformedLines === 0) {
    return {
      isTestProbe: true,
      probeReason: "validation_probe",
      rawBytes,
      uncompressedBytes,
      receivedRecords: 0,
      malformedLines: 0,
      firstMalformedSample: null,
    };
  }

  if (totalNonEmptyLines === 0) {
    console.info(`waf-analyzer-ingest: whitespace-only body received on ${route} (treated as test probe)`);
    return {
      isTestProbe: true,
      probeReason: "empty_body",
      rawBytes,
      uncompressedBytes,
      receivedRecords: 0,
      malformedLines: 0,
      firstMalformedSample: null,
    };
  }

  return {
    isTestProbe: false,
    probeReason: null,
    rawBytes,
    uncompressedBytes,
    receivedRecords,
    malformedLines,
    firstMalformedSample,
  };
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
      zones_json = CASE
        WHEN hot_canary_ips.expires_at < unixepoch() THEN excluded.zones_json
        ELSE COALESCE(
          (SELECT json_group_array(v) FROM (
             SELECT value AS v FROM json_each(hot_canary_ips.zones_json)
             UNION
             SELECT value AS v FROM json_each(excluded.zones_json)
             LIMIT 20
           )),
          excluded.zones_json
        )
      END,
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
      dedup_key = COALESCE(excluded.dedup_key, hot_ray_context.dedup_key),
      event_ts = MAX(hot_ray_context.event_ts, excluded.event_ts),
      bot_score = COALESCE(excluded.bot_score, hot_ray_context.bot_score),
      bot_score_src = COALESCE(excluded.bot_score_src, hot_ray_context.bot_score_src),
      bot_detection_ids_json = COALESCE(excluded.bot_detection_ids_json, hot_ray_context.bot_detection_ids_json),
      bot_detection_tags_json = COALESCE(excluded.bot_detection_tags_json, hot_ray_context.bot_detection_tags_json),
      bot_tags_json = COALESCE(excluded.bot_tags_json, hot_ray_context.bot_tags_json),
      verified_bot_category = COALESCE(excluded.verified_bot_category, hot_ray_context.verified_bot_category),
      ja3_hash = COALESCE(excluded.ja3_hash, hot_ray_context.ja3_hash),
      ja4 = COALESCE(excluded.ja4, hot_ray_context.ja4),
      ja4_signals_json = COALESCE(excluded.ja4_signals_json, hot_ray_context.ja4_signals_json),
      js_detection_passed = COALESCE(excluded.js_detection_passed, hot_ray_context.js_detection_passed),
      mtls_status = COALESCE(excluded.mtls_status, hot_ray_context.mtls_status),
      waf_attack_score = COALESCE(excluded.waf_attack_score, hot_ray_context.waf_attack_score),
      edge_response_status = COALESCE(excluded.edge_response_status, hot_ray_context.edge_response_status),
      origin_response_status = COALESCE(excluded.origin_response_status, hot_ray_context.origin_response_status),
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

function truncateUtf8String(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value;
  const suffix = "...[truncated]";
  return value.slice(0, Math.max(0, maxChars - suffix.length)) + suffix;
}

/**
 * Ensures a single triage event can never exceed Cloudflare Queues' 128 KB per-message limit.
 * Full un-truncated payloads remain preserved in Basin `waf.firewall_events`.
 */
function boundTriageEventForQueue(
  item: TriageEventItem,
  maxBytes = TRIAGE_HARD_MSG_BYTES - 1024,
): { event: TriageEventItem; bytes: number } {
  const initialBytes = utf8Encoder.encode(JSON.stringify(item)).byteLength;
  if (initialBytes <= maxBytes) {
    return { event: item, bytes: initialBytes };
  }

  let bounded: TriageEventItem = { ...item };
  if (bounded.matched_data_decrypted && bounded.matched_data_decrypted.length > 16_000) {
    bounded.matched_data_decrypted = truncateUtf8String(bounded.matched_data_decrypted, 16_000);
  }
  if (bounded.query && bounded.query.length > 4_000) {
    bounded.query = truncateUtf8String(bounded.query, 4_000);
  }
  if (bounded.path && bounded.path.length > 2_000) {
    bounded.path = truncateUtf8String(bounded.path, 2_000);
  }
  if (bounded.user_agent && bounded.user_agent.length > 1_000) {
    bounded.user_agent = truncateUtf8String(bounded.user_agent, 1_000);
  }

  let bytes = utf8Encoder.encode(JSON.stringify(bounded)).byteLength;
  if (bytes > maxBytes && bounded.matched_data_decrypted) {
    bounded = {
      ...bounded,
      matched_data_decrypted: truncateUtf8String(bounded.matched_data_decrypted, 2_000),
    };
    bytes = utf8Encoder.encode(JSON.stringify(bounded)).byteLength;
  }
  if (bytes > maxBytes && bounded.owasp_subrules && bounded.owasp_subrules.length > 20) {
    bounded = {
      ...bounded,
      owasp_subrules: bounded.owasp_subrules.slice(0, 20),
    };
    bytes = utf8Encoder.encode(JSON.stringify(bounded)).byteLength;
  }
  return { event: bounded, bytes };
}

export interface PackedQueueMessage {
  request: MessageSendRequest<TriageQueueMessage>;
  bytes: number;
}

/**
 * Packs Managed WAF triage events into Queue messages bounded by both event count
 * (`<= TRIAGE_EVENTS_PER_MSG`) and serialized UTF-8 byte size (`<= TRIAGE_MAX_MSG_BYTES`,
 * hard ceiling `<= TRIAGE_HARD_MSG_BYTES` safely below Cloudflare Queues' 128 KB/message cap).
 */
export function packTriageQueueMessages(
  items: TriageEventItem[],
  receivedAt = new Date().toISOString(),
  maxEventsPerMsg = TRIAGE_EVENTS_PER_MSG,
  maxMsgBytes = TRIAGE_MAX_MSG_BYTES,
): PackedQueueMessage[] {
  if (items.length === 0) return [];
  const envelopeBytes = utf8Encoder.encode(
    JSON.stringify({ schemaVersion: 1, receivedAt, events: [] }),
  ).byteLength;

  const packed: PackedQueueMessage[] = [];
  let currentEvents: TriageEventItem[] = [];
  let currentBytes = envelopeBytes;

  for (const rawItem of items) {
    const { event, bytes: eventBytes } = boundTriageEventForQueue(rawItem);
    const addedBytes = eventBytes + (currentEvents.length > 0 ? 1 : 0); // JSON comma separator

    if (
      currentEvents.length > 0 &&
      (currentEvents.length >= maxEventsPerMsg || currentBytes + addedBytes > maxMsgBytes)
    ) {
      packed.push({
        request: {
          body: {
            schemaVersion: 1,
            receivedAt,
            events: currentEvents,
          },
        },
        bytes: currentBytes,
      });
      currentEvents = [event];
      currentBytes = envelopeBytes + eventBytes;
    } else {
      currentEvents.push(event);
      currentBytes += addedBytes;
    }
  }

  if (currentEvents.length > 0) {
    packed.push({
      request: {
        body: {
          schemaVersion: 1,
          receivedAt,
          events: currentEvents,
        },
      },
      bytes: currentBytes,
    });
  }

  return packed;
}

/**
 * Chunks packed Queue messages into `sendBatch` calls respecting BOTH Cloudflare Queues limits:
 * `<= 100` messages AND `<= 220 KB` total serialized bytes (safely below the 256 KB hard limit).
 */
export function chunkQueueSendBatches(
  messages: PackedQueueMessage[],
  maxBatchMessages = TRIAGE_MAX_BATCH_MESSAGES,
  maxBatchBytes = TRIAGE_MAX_BATCH_BYTES,
): MessageSendRequest<TriageQueueMessage>[][] {
  if (messages.length === 0) return [];
  const batches: MessageSendRequest<TriageQueueMessage>[][] = [];
  let currentBatch: MessageSendRequest<TriageQueueMessage>[] = [];
  let currentBytes = 0;

  for (const msg of messages) {
    if (
      currentBatch.length > 0 &&
      (currentBatch.length >= maxBatchMessages || currentBytes + msg.bytes > maxBatchBytes)
    ) {
      batches.push(currentBatch);
      currentBatch = [msg.request];
      currentBytes = msg.bytes;
    } else {
      currentBatch.push(msg.request);
      currentBytes += msg.bytes;
    }
  }

  if (currentBatch.length > 0) {
    batches.push(currentBatch);
  }
  return batches;
}

async function sendTriageQueueBatches(
  queue: Queue<TriageQueueMessage>,
  items: TriageEventItem[],
): Promise<{ messageCount: number; retried: boolean; firstError?: unknown }> {
  if (items.length === 0) return { messageCount: 0, retried: false };
  const packed = packTriageQueueMessages(items);
  const batches = chunkQueueSendBatches(packed);
  let anyRetried = false;
  let firstError: unknown;
  for (const batch of batches) {
    // Retry each individual sub-batch so earlier already-delivered sub-batches are never duplicated
    const res = await retryOnceOnTransient(() => queue.sendBatch(batch));
    if (res.retried) {
      anyRetried = true;
      if (firstError === undefined) firstError = res.firstError;
    }
  }
  return { messageCount: packed.length, retried: anyRetried, firstError };
}

interface IngestMetricAccum {
  accountId: string;
  zoneName: string;
  dataset: "firewall_events" | "http_requests";
  batches: number;
  records: number;
  malformedLines: number;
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
      batches, records, malformed_lines, bytes_raw, bytes_uncompressed,
      decrypted_ok, decrypted_fail, canary_hits, triage_queued,
      last_seen_ts, expires_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
    ON CONFLICT(bucket_minute, account_id, zone_name, dataset) DO UPDATE SET
      batches = batches + excluded.batches,
      records = records + excluded.records,
      malformed_lines = malformed_lines + excluded.malformed_lines,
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
            m.malformedLines,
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

function accumulateFirewallMetrics(
  byKey: Map<string, IngestMetricAccum>,
  basinRows: Array<{
    account_id: string;
    zone_name: string;
    has_matched_payload: boolean;
    matched_data_decrypted?: string | null;
    canary_category?: string | null;
  }>,
  triageItems: Array<{ account_id: string; zone_name: string }>,
): void {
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
        malformedLines: 0,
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
}

function accumulateHttpMetrics(
  byKey: Map<string, IngestMetricAccum>,
  basinRows: Array<{ account_id: string; zone_name: string }>,
): void {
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
        malformedLines: 0,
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
}

function finalizeIngestMetrics(
  byKey: Map<string, IngestMetricAccum>,
  rawBytes: number,
  uncompressedBytes: number,
  decryptFailedCount = 0,
  malformedLines = 0,
): IngestMetricAccum[] {
  const list = Array.from(byKey.values());
  const totalRows = Math.max(
    list.reduce((sum, m) => sum + m.records, 0),
    1,
  );

  let remainingRaw = rawBytes;
  let remainingUncomp = uncompressedBytes;
  let remainingFail = decryptFailedCount;
  let remainingMalformed = malformedLines;

  list.forEach((m, idx) => {
    const isLast = idx === list.length - 1;
    const share = m.records / totalRows;
    m.bytesRaw = isLast ? remainingRaw : Math.round(rawBytes * share);
    m.bytesUncompressed = isLast ? remainingUncomp : Math.round(uncompressedBytes * share);
    m.decryptedFail = isLast ? remainingFail : Math.round(decryptFailedCount * share);
    m.malformedLines = isLast ? remainingMalformed : Math.round(malformedLines * share);
    remainingRaw = Math.max(0, remainingRaw - m.bytesRaw);
    remainingUncomp = Math.max(0, remainingUncomp - m.bytesUncompressed);
    remainingFail = Math.max(0, remainingFail - m.decryptedFail);
    remainingMalformed = Math.max(0, remainingMalformed - m.malformedLines);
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

      const hotCacheDb = resolveHotCacheDb(env);

      if (url.pathname === "/v1/firewall-events") {
        stage = "init_hpke_decryptor";
        const decryptor = await getDecryptor(env);
        const metricsByKey = new Map<string, IngestMetricAccum>();
        const owaspState = createOwaspUploadState();
        const decryptCache = new Map<string, string | null>();

        let totalStreamed = 0;
        let totalDecrypted = 0;
        let totalDecryptFailed = 0;
        let totalCanaryRollups = 0;
        let totalTriageQueued = 0;
        let totalTriageMessages = 0;

        stage = "parse_firewall_body";
        const parseStats = await streamRequestRecords<RawFirewallEvent>(
          request,
          url.pathname,
          async (sliceRecords) => {
            recordCount += sliceRecords.length;

            stage = "hpke_transform";
            const { basinRows, canaryRollups, triageItems, decryptedCount, decryptFailedCount } =
              await transformFirewallBatch(sliceRecords, accountIdHint, decryptor, {
                owaspState,
                decryptCache,
              });

            totalStreamed += basinRows.length;
            totalDecrypted += decryptedCount;
            totalDecryptFailed += decryptFailedCount;
            totalCanaryRollups += canaryRollups.length;
            totalTriageQueued += triageItems.length;
            accumulateFirewallMetrics(metricsByKey, basinRows, triageItems);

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

            // 2. Upsert D1 hot canary cache & fan out byte-bounded Managed WAF triage queue
            stage = "d1_and_triage_queue";
            const [, queueRes] = await Promise.all([
              upsertCanaryRollups(hotCacheDb, canaryRollups),
              sendTriageQueueBatches(env.TRIAGE_QUEUE, triageItems),
            ]);
            totalTriageMessages += queueRes.messageCount;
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

            stage = "parse_firewall_body";
          },
        );

        // Flush any deferred OWASP `action="score"` items whose RayID never saw terminal 949110
        const deferredOwaspItems = flushDeferredOwaspTriageItems(owaspState);
        if (deferredOwaspItems.length > 0) {
          stage = "triage_queue_deferred_owasp";
          totalTriageQueued += deferredOwaspItems.length;
          accumulateFirewallMetrics(metricsByKey, [], deferredOwaspItems);
          const deferredRes = await sendTriageQueueBatches(env.TRIAGE_QUEUE, deferredOwaspItems);
          totalTriageMessages += deferredRes.messageCount;
        }

        if (parseStats.isTestProbe) {
          return jsonResponse({
            ok: true,
            testProbe: true,
            probeReason: parseStats.probeReason,
            accepted: 0,
          });
        }

        stage = "ingest_metrics_upsert";
        const metrics = finalizeIngestMetrics(
          metricsByKey,
          parseStats.rawBytes,
          parseStats.uncompressedBytes,
          totalDecryptFailed,
          parseStats.malformedLines,
        );
        for (const m of metrics) {
          writeAnalyticsPoint(env.TELEMETRY_AE, {
            indexes: [m.accountId],
            blobs: ["ingest", m.dataset, m.accountId, m.zoneName],
            doubles: [m.records, m.bytesRaw, m.triageQueued, m.canaryHits, m.decryptedOk, m.decryptedFail],
          });
        }
        await upsertIngestMetrics(env.OPS_DB, metrics);

        return jsonResponse({
          ok: true,
          dataset: "firewall_events",
          received: parseStats.receivedRecords,
          malformedLines: parseStats.malformedLines,
          streamed: totalStreamed,
          decryptedPayloads: totalDecrypted,
          decryptFailed: totalDecryptFailed,
          canaryRollups: totalCanaryRollups,
          triageQueuedEvents: totalTriageQueued,
          triageQueueMessages: totalTriageMessages,
        });
      }

      if (url.pathname === "/v1/http-requests") {
        const metricsByKey = new Map<string, IngestMetricAccum>();
        let totalStreamed = 0;
        let totalHotRays = 0;

        stage = "parse_http_body";
        const parseStats = await streamRequestRecords<RawHttpRequestEvent>(
          request,
          url.pathname,
          async (sliceRecords) => {
            recordCount += sliceRecords.length;

            stage = "transform_http";
            const { basinRows, hotRayContexts } = transformHttpRequestsBatch(sliceRecords, accountIdHint);

            totalStreamed += basinRows.length;
            totalHotRays += hotRayContexts.length;
            accumulateHttpMetrics(metricsByKey, basinRows);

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

            // 2. Upsert deduplicated security-tagged RayIDs into D1 (HOT_CACHE_DB or OPS_DB)
            stage = "d1_hot_ray_upsert";
            await upsertHotRayContexts(hotCacheDb, hotRayContexts);

            stage = "parse_http_body";
          },
        );

        if (parseStats.isTestProbe) {
          return jsonResponse({
            ok: true,
            testProbe: true,
            probeReason: parseStats.probeReason,
            accepted: 0,
          });
        }

        stage = "ingest_metrics_upsert";
        const metrics = finalizeIngestMetrics(
          metricsByKey,
          parseStats.rawBytes,
          parseStats.uncompressedBytes,
          0,
          parseStats.malformedLines,
        );
        for (const m of metrics) {
          writeAnalyticsPoint(env.TELEMETRY_AE, {
            indexes: [m.accountId],
            blobs: ["ingest", m.dataset, m.accountId, m.zoneName],
            doubles: [m.records, m.bytesRaw, 0, 0, 0, 0],
          });
        }
        await upsertIngestMetrics(env.OPS_DB, metrics);

        return jsonResponse({
          ok: true,
          dataset: "http_requests",
          received: parseStats.receivedRecords,
          malformedLines: parseStats.malformedLines,
          streamed: totalStreamed,
          hotRayContextsCached: totalHotRays,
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
        {
          ok: false,
          stage,
          error: "Internal ingest error",
          ...(rayId ? { rayId } : {}),
        },
        500,
      );
    }
  },

  /**
   * Periodic D1 hot-window pruning (every 30m) using chunked LIMIT deletes so large
   * retention sweeps stay well below D1's 30s query limit and 10 GB per-DB cap.
   */
  async scheduled(_controller: ScheduledController, env: IngestEnv): Promise<void> {
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const fourteenDaysAgo = new Date(Date.now() - 14 * 86400 * 1000).toISOString().slice(0, 10);
      const hotCacheDb = resolveHotCacheDb(env);

      // Prune high-churn hot-cache tables in bounded chunks of 2,000 rows
      await chunkedDelete(
        hotCacheDb,
        "DELETE FROM hot_ray_context WHERE rowid IN (SELECT rowid FROM hot_ray_context WHERE expires_at < ?1 LIMIT 2000)",
        [nowSec],
      );
      await chunkedDelete(
        hotCacheDb,
        "DELETE FROM hot_canary_ips WHERE rowid IN (SELECT rowid FROM hot_canary_ips WHERE expires_at < ?1 LIMIT 2000)",
        [nowSec],
      );

      // Prune control-plane operational tables in bounded chunks
      await chunkedDelete(
        env.OPS_DB,
        "DELETE FROM judge_evidence WHERE rowid IN (SELECT ge.rowid FROM judge_evidence ge JOIN incidents i ON i.incident_id = ge.incident_id WHERE i.expires_at < ?1 LIMIT 2000)",
        [nowSec],
      );
      await chunkedDelete(
        env.OPS_DB,
        "DELETE FROM incidents WHERE rowid IN (SELECT rowid FROM incidents WHERE expires_at < ?1 LIMIT 2000)",
        [nowSec],
      );
      await chunkedDelete(
        env.OPS_DB,
        "DELETE FROM population_baseline WHERE rowid IN (SELECT rowid FROM population_baseline WHERE window_day < ?1 LIMIT 2000)",
        [fourteenDaysAgo],
      );
      await chunkedDelete(
        env.OPS_DB,
        "DELETE FROM ingest_metrics_1m WHERE rowid IN (SELECT rowid FROM ingest_metrics_1m WHERE expires_at < ?1 LIMIT 2000)",
        [nowSec],
      );
      await chunkedDelete(
        env.OPS_DB,
        "DELETE FROM ai_metrics_1m WHERE rowid IN (SELECT rowid FROM ai_metrics_1m WHERE expires_at < ?1 LIMIT 2000)",
        [nowSec],
      );
      await chunkedDelete(
        env.OPS_DB,
        "DELETE FROM worker_errors WHERE rowid IN (SELECT rowid FROM worker_errors WHERE expires_at < ?1 LIMIT 2000)",
        [nowSec],
      );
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
