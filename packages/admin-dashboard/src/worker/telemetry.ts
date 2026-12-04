import { d1ReadSession, resolveHotCacheDb } from "@firewall-analyzer/shared";
import type { AdminEnv } from "./env";

export type TelemetryWindow = "5m" | "60m" | "24h" | "7d";

export interface ServiceProbe {
  name: string;
  url: string;
  ok: boolean;
  status: number;
  latencyMs: number;
  error?: string;
}

export interface IngestTimeBucket {
  bucketMinute: string;
  firewallRecords: number;
  httpRecords: number;
  bytesRaw: number;
  decryptedOk: number;
  decryptedFail: number;
  triageQueued: number;
}

export interface OnboardedZoneRow {
  accountId: string;
  accountName: string | null;
  accountNameSource: "cloudflare_api" | "directory" | "none";
  isPlatformAccount: boolean;
  zoneName: string;
  firewallRecords: number;
  httpRecords: number;
  bytesRaw: number;
  decryptedOk: number;
  decryptedFail: number;
  canaryHits: number;
  triageQueued: number;
  incidentsTotal: number;
  incidentsWindow: number;
  lastSeenTs: string | null;
  hpkeHealth: "healthy" | "mismatch" | "none";
}

export interface LogpushJobSummary {
  zoneId: string;
  zoneName: string;
  jobId: number;
  name: string;
  dataset: string;
  enabled: boolean;
  destination: string;
  lastComplete: string | null;
  lastError: string | null;
  errorMessage: string | null;
}

export interface WorkerMetricsSummary {
  scriptName: string;
  requests: number;
  errors: number;
  subrequests: number;
  errorRatePct: number;
  errors15m: number;
  requests15m: number;
  lastErrorAt: string | null;
  cpuP50Ms: number;
  cpuP99Ms: number;
  wallTimeP50Ms: number;
}

export interface WorkerErrorOutcome {
  scriptName: string;
  status: string;
  errors: number;
  requests: number;
}

export interface WorkerErrorLogEvent {
  id: string;
  source: "d1" | "observability";
  timestamp: string;
  service: string;
  stage: string | null;
  outcome: string;
  level: string;
  recovered: boolean;
  eventType: string;
  method: string | null;
  url: string | null;
  httpStatus: number | null;
  rayId: string | null;
  message: string;
  rawJson: string;
}

export interface QueueSummary {
  queueId: string;
  queueName: string;
  role: "primary" | "dlq" | "other";
  producers: number;
  consumers: number;
  backlogMessages: number | null;
}

export interface WorkflowSummary {
  name: string;
  totalRecent: number;
  running: number;
  queued: number;
  complete: number;
  errored: number;
  latestRunAt: string | null;
  latestStatus: string | null;
}

export interface BasinTableHealth {
  table: string;
  rowCount: number | null;
  latestEventTs: string | null;
  ok: boolean;
  error?: string;
}

export interface PipelineSummary {
  id: string;
  name: string;
  type: "stream" | "pipeline";
  status: string;
  endpoint?: string | null;
}

export interface AiTierMetrics {
  tier: string;
  model: string;
  invocations: number;
  successes: number;
  errors: number;
  avgLatencyMs: number;
  inputTokens: number;
  outputTokens: number;
  tpVotes: number;
  fpVotes: number;
  uncertainVotes: number;
  lastSeenTs: string | null;
}

export interface AdminHealthPayload {
  generatedAt: string;
  window: TelemetryWindow;
  overallStatus: "healthy" | "degraded" | "critical";
  alerts: Array<{ severity: "critical" | "warning" | "info"; title: string; detail: string }>;
  warnings: string[];
  platform: {
    accountId: string;
    ingestUrl: string;
    analystUrl: string;
    calculatorUrl: string;
    hpkePublicKey: string;
    basinBucket: string;
  };
  services: ServiceProbe[];
  ingest: {
    totals: {
      batches: number;
      firewallRecords: number;
      httpRecords: number;
      malformedLines: number;
      bytesRaw: number;
      bytesUncompressed: number;
      decryptedOk: number;
      decryptedFail: number;
      canaryHits: number;
      triageQueued: number;
      lastSeenTs: string | null;
    };
    series: IngestTimeBucket[];
    logpushJobs: LogpushJobSummary[];
    controlPlaneZones: string[];
  };
  basin: {
    bucketName: string;
    objectCount: number | null;
    payloadBytes: number | null;
    metadataBytes: number | null;
    pipelines: PipelineSummary[];
    tables: BasinTableHealth[];
  };
  compute: {
    workers: WorkerMetricsSummary[];
    workerErrorOutcomes: WorkerErrorOutcome[];
    workerErrorLogs: WorkerErrorLogEvent[];
    queues: QueueSummary[];
    workflows: WorkflowSummary[];
  };
  ai: {
    tiers: AiTierMetrics[];
    verdictBreakdown: Array<{ verdict: string; count: number }>;
    decisionSourceBreakdown: Array<{ source: string; count: number }>;
    pendingIncidents: number;
    totalIncidents: number;
    enrichment: {
      hitCount: number;
      missCount: number;
      hitRatePct: number | null;
    };
    calibration: {
      totalOverrides: number;
      autoTpToFp: number;
      autoFpToTp: number;
      confirmed: number;
      persistentRuleScopes: number;
    };
  };
  accounts: OnboardedZoneRow[];
  d1: {
    databaseId: string;
    sizeBytes: number | null;
    capBytes: number;
    utilizationPct: number | null;
    tables: Array<{ name: string; rows: number }>;
    recentAudit: Array<{
      id: number;
      analyst_email: string;
      action: string;
      target_id: string | null;
      details_json: string | null;
      created_at: string;
    }>;
  };
}

const MONITORED_WORKERS = [
  "waf-analyzer-ingest",
  "waf-analyzer-judge",
  "waf-analyzer-dashboard",
  "waf-analyzer-cost-calculator",
  "waf-analyzer-admin",
];

const D1_CAP_BYTES = 10 * 1024 * 1024 * 1024; // 10 GB

export function windowToMinutes(window: TelemetryWindow): number {
  if (window === "5m") return 5;
  if (window === "24h") return 1440;
  if (window === "7d") return 7 * 1440;
  return 60;
}

export function parseTelemetryWindow(raw: string | null): TelemetryWindow {
  if (raw === "5m" || raw === "60m" || raw === "24h" || raw === "7d") return raw;
  return "60m";
}

export function sanitizeDestination(dest: string): string {
  // Never expose query/header secrets if present in a destination_conf
  return dest
    .replace(/(header_Authorization=)[^&]+/gi, "$1[REDACTED]")
    .replace(/(header_X-Ingest-Secret=)[^&]+/gi, "$1[REDACTED]");
}

async function fetchJsonWithTimeout<T>(
  url: string,
  init: RequestInit,
  timeoutMs = 7000,
): Promise<{ ok: boolean; status: number; data: T | null; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    const text = await res.text();
    let parsed: T | null = null;
    try {
      parsed = JSON.parse(text) as T;
    } catch {
      parsed = null;
    }
    return {
      ok: res.ok,
      status: res.status,
      data: parsed,
      error: res.ok ? undefined : `HTTP ${res.status}: ${text.slice(0, 180)}`,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: null,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function probeService(name: string, fetcher: Fetcher, url: string): Promise<ServiceProbe> {
  const t0 = Date.now();
  try {
    const res = await fetcher.fetch("https://internal/healthz");
    return {
      name,
      url,
      ok: res.ok,
      status: res.status,
      latencyMs: Date.now() - t0,
    };
  } catch (err) {
    return {
      name,
      url,
      ok: false,
      status: 0,
      latencyMs: Date.now() - t0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function probeJudgeRpc(env: AdminEnv): Promise<ServiceProbe> {
  const t0 = Date.now();
  try {
    const res = await env.JUDGE_ENGINE.ping();
    return {
      name: "waf-analyzer-judge",
      url: "rpc://waf-analyzer-judge",
      ok: Boolean(res?.ok),
      status: res?.ok ? 200 : 500,
      latencyMs: Date.now() - t0,
    };
  } catch (err) {
    return {
      name: "waf-analyzer-judge",
      url: "rpc://waf-analyzer-judge",
      ok: false,
      status: 0,
      latencyMs: Date.now() - t0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function safeD1All<T>(
  promise: Promise<D1Result<T>>,
  label: string,
  warnings: string[],
): Promise<T[]> {
  try {
    const res = await promise;
    return res.results ?? [];
  } catch (err) {
    warnings.push(`D1 ${label} failed: ${err instanceof Error ? err.message : String(err)}`);
    return [];
  }
}

async function safeD1First<T>(
  promise: Promise<T | null>,
  label: string,
  warnings: string[],
): Promise<T | null> {
  try {
    return await promise;
  } catch (err) {
    warnings.push(`D1 ${label} failed: ${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}

async function collectD1TableCounts(
  env: AdminEnv,
  warnings: string[],
): Promise<Array<{ name: string; rows: number }>> {
  const opsTables = [
    "incidents",
    "judge_evidence",
    "population_baseline",
    "rule_override_stats",
    "cve_intel",
    "managed_rule_catalog",
    "ingest_metrics_1m",
    "ai_metrics_1m",
    "worker_errors",
    "analyst_audit_log",
    "account_directory",
  ];
  const hotTables = ["hot_ray_context", "hot_canary_ips"];

  try {
    const opsRead = d1ReadSession(env.OPS_DB);
    const hotRead = d1ReadSession(resolveHotCacheDb(env));

    const [opsResults, hotResults] = await Promise.all([
      opsRead.batch<{ rows: number }>(
        opsTables.map((name) => opsRead.prepare(`SELECT COUNT(*) AS rows FROM ${name}`)),
      ),
      hotRead.batch<{ rows: number }>(
        hotTables.map((name) => hotRead.prepare(`SELECT COUNT(*) AS rows FROM ${name}`)),
      ),
    ]);

    return [
      ...opsTables.map((name, i) => ({
        name,
        rows: Number(opsResults[i]?.results?.[0]?.rows ?? 0),
      })),
      ...hotTables.map((name, i) => ({
        name,
        rows: Number(hotResults[i]?.results?.[0]?.rows ?? 0),
      })),
    ];
  } catch (err) {
    warnings.push(`D1 table counts failed: ${err instanceof Error ? err.message : String(err)}`);
    return [];
  }
}

async function collectWorkersGraphql(
  token: string,
  accountId: string,
  sinceIso: string,
  untilIso: string,
  since15mIso: string,
): Promise<{
  workers: WorkerMetricsSummary[];
  errorOutcomes: WorkerErrorOutcome[];
  warning?: string;
}> {
  const query = `
    query WorkersTelemetry(
      $accountTag: string!,
      $since: Time!,
      $until: Time!,
      $since15m: Time!,
      $scripts: [string!]
    ) {
      viewer {
        accounts(filter: { accountTag: $accountTag }) {
          byScript: workersInvocationsAdaptive(
            limit: 100
            filter: {
              datetime_geq: $since
              datetime_leq: $until
              scriptName_in: $scripts
            }
          ) {
            dimensions {
              scriptName
            }
            sum {
              requests
              errors
              subrequests
            }
            quantiles {
              cpuTimeP50
              cpuTimeP99
              wallTimeP50
            }
          }
          recent15m: workersInvocationsAdaptive(
            limit: 100
            filter: {
              datetime_geq: $since15m
              datetime_leq: $until
              scriptName_in: $scripts
            }
          ) {
            dimensions {
              scriptName
            }
            sum {
              requests
              errors
            }
          }
          byStatus: workersInvocationsAdaptive(
            limit: 100
            filter: {
              datetime_geq: $since
              datetime_leq: $until
              scriptName_in: $scripts
              status_neq: "success"
            }
          ) {
            dimensions {
              scriptName
              status
            }
            sum {
              requests
              errors
            }
          }
          lastErrHours: workersInvocationsAdaptive(
            limit: 100
            orderBy: [datetimeHour_DESC]
            filter: {
              datetime_geq: $since
              datetime_leq: $until
              scriptName_in: $scripts
              status_neq: "success"
            }
          ) {
            dimensions {
              scriptName
              datetimeHour
            }
            sum {
              errors
            }
          }
        }
      }
    }
  `;

  const res = await fetchJsonWithTimeout<{
    data?: {
      viewer?: {
        accounts?: Array<{
          byScript?: Array<{
            dimensions?: { scriptName?: string };
            sum?: { requests?: number; errors?: number; subrequests?: number };
            quantiles?: { cpuTimeP50?: number; cpuTimeP99?: number; wallTimeP50?: number };
          }>;
          recent15m?: Array<{
            dimensions?: { scriptName?: string };
            sum?: { requests?: number; errors?: number };
          }>;
          byStatus?: Array<{
            dimensions?: { scriptName?: string; status?: string };
            sum?: { requests?: number; errors?: number };
          }>;
          lastErrHours?: Array<{
            dimensions?: { scriptName?: string; datetimeHour?: string };
            sum?: { errors?: number };
          }>;
        }>;
      };
    };
    errors?: Array<{ message?: string }>;
  }>(
    "https://api.cloudflare.com/client/v4/graphql",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        query,
        variables: {
          accountTag: accountId,
          since: sinceIso,
          until: untilIso,
          since15m: since15mIso,
          scripts: MONITORED_WORKERS,
        },
      }),
    },
    8000,
  );

  const byScript = new Map<string, WorkerMetricsSummary>();
  for (const scriptName of MONITORED_WORKERS) {
    byScript.set(scriptName, {
      scriptName,
      requests: 0,
      errors: 0,
      subrequests: 0,
      errorRatePct: 0,
      errors15m: 0,
      requests15m: 0,
      lastErrorAt: null,
      cpuP50Ms: 0,
      cpuP99Ms: 0,
      wallTimeP50Ms: 0,
    });
  }

  if (!res.ok || res.data?.errors?.length) {
    return {
      workers: Array.from(byScript.values()),
      errorOutcomes: [],
      warning: `Workers GraphQL telemetry degraded: ${res.error ?? res.data?.errors?.[0]?.message ?? "unknown"}`,
    };
  }

  const acctData = res.data?.data?.viewer?.accounts?.[0];
  for (const row of acctData?.byScript ?? []) {
    const name = row.dimensions?.scriptName;
    if (!name || !byScript.has(name)) continue;
    const reqs = Number(row.sum?.requests ?? 0);
    const errs = Number(row.sum?.errors ?? 0);
    const subs = Number(row.sum?.subrequests ?? 0);
    const cpuP50Ms = Number(((row.quantiles?.cpuTimeP50 ?? 0) / 1000).toFixed(2));
    const cpuP99Ms = Number(((row.quantiles?.cpuTimeP99 ?? 0) / 1000).toFixed(2));
    const wallTimeP50Ms = Number(((row.quantiles?.wallTimeP50 ?? 0) / 1000).toFixed(2));
    const entry = byScript.get(name)!;
    entry.requests = reqs;
    entry.errors = errs;
    entry.subrequests = subs;
    entry.errorRatePct = reqs > 0 ? Number(((errs / reqs) * 100).toFixed(2)) : 0;
    entry.cpuP50Ms = cpuP50Ms;
    entry.cpuP99Ms = cpuP99Ms;
    entry.wallTimeP50Ms = wallTimeP50Ms;
  }

  for (const row of acctData?.recent15m ?? []) {
    const name = row.dimensions?.scriptName;
    if (!name || !byScript.has(name)) continue;
    const entry = byScript.get(name)!;
    entry.requests15m = Number(row.sum?.requests ?? 0);
    entry.errors15m = Number(row.sum?.errors ?? 0);
  }

  for (const row of acctData?.lastErrHours ?? []) {
    const name = row.dimensions?.scriptName;
    const hour = row.dimensions?.datetimeHour;
    if (!name || !hour || !byScript.has(name) || Number(row.sum?.errors ?? 0) <= 0) continue;
    const entry = byScript.get(name)!;
    if (!entry.lastErrorAt || hour > entry.lastErrorAt) {
      entry.lastErrorAt = hour;
    }
  }

  const errorOutcomes: WorkerErrorOutcome[] = (acctData?.byStatus ?? [])
    .filter((r) => (r.sum?.errors ?? 0) > 0 || (r.sum?.requests ?? 0) > 0)
    .map((r) => ({
      scriptName: r.dimensions?.scriptName ?? "unknown",
      status: r.dimensions?.status ?? "unknown",
      errors: Number(r.sum?.errors ?? 0),
      requests: Number(r.sum?.requests ?? 0),
    }))
    .sort((a, b) => b.errors - a.errors || b.requests - a.requests);

  return { workers: Array.from(byScript.values()), errorOutcomes };
}

async function collectWorkerErrorLogs(
  token: string,
  accountId: string,
  sinceMs: number,
  untilMs: number,
): Promise<{ logs: WorkerErrorLogEvent[]; warning?: string }> {
  const url = `https://api.cloudflare.com/client/v4/accounts/${accountId}/workers/observability/telemetry/query`;
  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  };

  // Run two focused queries in parallel:
  // 1) Events with error level or explicit $metadata.error
  // 2) Invocations with non-ok $workers.outcome (exception, exceededCpu, exceededMemory, etc.)
  const makeBody = (
    queryId: string,
    extraFilter: { key: string; operation: string; type: string; value?: string },
  ) =>
    JSON.stringify({
      queryId,
      timeframe: { from: sinceMs, to: untilMs },
      view: "events",
      limit: 50,
      parameters: {
        filters: [
          {
            key: "$metadata.service",
            operation: "starts_with",
            type: "string",
            value: "waf-analyzer-",
          },
          extraFilter,
        ],
      },
    });

  type ObsEvent = {
    timestamp?: number | string;
    $metadata?: {
      id?: string;
      service?: string;
      level?: string;
      message?: string;
      error?: string;
      trigger?: string;
      type?: string;
    };
    $workers?: {
      outcome?: string;
      eventType?: string;
      scriptName?: string;
      exceptions?: Array<{ name?: string; message?: string }>;
      event?: {
        request?: { method?: string; url?: string; path?: string };
        response?: { status?: number };
        rayId?: string;
        cron?: string;
        queue?: string;
      };
    };
    source?: Record<string, unknown>;
  };

  type ObsResponse = {
    success?: boolean;
    result?: {
      events?: {
        events?: ObsEvent[];
      };
    };
    errors?: Array<{ message?: string }>;
  };

  const [errLogsRes, nonOkRes] = await Promise.all([
    fetchJsonWithTimeout<ObsResponse>(
      url,
      {
        method: "POST",
        headers,
        body: makeBody("waf-admin-error-logs", {
          key: "$metadata.level",
          operation: "eq",
          type: "string",
          value: "error",
        }),
      },
      7000,
    ),
    fetchJsonWithTimeout<ObsResponse>(
      url,
      {
        method: "POST",
        headers,
        body: makeBody("waf-admin-nonok-outcomes", {
          key: "$workers.outcome",
          operation: "neq",
          type: "string",
          value: "ok",
        }),
      },
      7000,
    ),
  ]);

  if (!errLogsRes.ok && !nonOkRes.ok) {
    return {
      logs: [],
      warning: `Workers Observability error logs unavailable: ${errLogsRes.error ?? nonOkRes.error ?? "unknown"}`,
    };
  }

  const dedup = new Map<string, WorkerErrorLogEvent>();
  const combined: ObsEvent[] = [
    ...(errLogsRes.data?.result?.events?.events ?? []),
    ...(nonOkRes.data?.result?.events?.events ?? []),
  ];

  for (const ev of combined) {
    const meta = ev.$metadata ?? {};
    const workers = ev.$workers ?? {};
    const service = meta.service ?? workers.scriptName ?? "unknown";
    if (!MONITORED_WORKERS.includes(service)) continue;

    const tsIso =
      typeof ev.timestamp === "number"
        ? new Date(ev.timestamp).toISOString()
        : ev.timestamp
          ? new Date(ev.timestamp).toISOString()
          : new Date().toISOString();

    const outcome = workers.outcome ?? (meta.level === "error" ? "error" : "unknown");
    const level = meta.level ?? (outcome !== "ok" ? "error" : "info");
    const eventType = workers.eventType ?? meta.type ?? "fetch";
    const req = workers.event?.request;
    const method = req?.method ?? null;
    const reqUrl = req?.url ?? req?.path ?? (workers.event?.cron ? `cron:${workers.event.cron}` : workers.event?.queue ? `queue:${workers.event.queue}` : null);
    const httpStatus = workers.event?.response?.status ?? null;
    const rayId = workers.event?.rayId ?? null;

    const exText = workers.exceptions
      ?.map((x) => [x.name, x.message].filter(Boolean).join(": "))
      .filter(Boolean)
      .join(" | ");
    const message =
      meta.error ||
      exText ||
      meta.message ||
      (typeof ev.source?.message === "string" ? ev.source.message : "") ||
      `Worker invocation finished with outcome=${outcome}`;

    const id =
      meta.id ||
      `${service}|${tsIso}|${outcome}|${rayId ?? ""}|${message.slice(0, 64)}`;

    if (!dedup.has(id)) {
      dedup.set(id, {
        id,
        source: "observability",
        timestamp: tsIso,
        service,
        stage: null,
        outcome,
        level,
        recovered: false,
        eventType,
        method,
        url: reqUrl ? sanitizeDestination(reqUrl) : null,
        httpStatus,
        rayId,
        message: message.slice(0, 500),
        rawJson: JSON.stringify(ev, null, 2).slice(0, 4000),
      });
    }
  }

  const logs = Array.from(dedup.values())
    .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
    .slice(0, 50);

  return { logs };
}

const MAX_ZONE_DISCOVERY_PAGES = 5;
const MAX_PER_ZONE_LOGPUSH_PROBES = 40;

async function collectLogpushJobs(
  token: string,
  accountId: string,
): Promise<{ jobs: LogpushJobSummary[]; controlPlaneZones: string[]; warning?: string }> {
  const headers = { Authorization: `Bearer ${token}` };
  const jobs: LogpushJobSummary[] = [];
  const controlPlaneZones: string[] = [];
  const warnings: string[] = [];

  // 1. Check account-level Logpush jobs first (1 API call, scales to 1,500+ zones safely)
  const acctJobsRes = await fetchJsonWithTimeout<{
    success?: boolean;
    result?: Array<{
      id: number;
      name?: string;
      dataset?: string;
      enabled?: boolean;
      destination_conf?: string;
      last_complete?: string | null;
      last_error?: string | null;
      error_message?: string | null;
    }>;
  }>(`https://api.cloudflare.com/client/v4/accounts/${accountId}/logpush/jobs`, { headers });

  let hasAccountWafJobs = false;
  if (acctJobsRes.ok && Array.isArray(acctJobsRes.data?.result)) {
    for (const j of acctJobsRes.data.result) {
      const jobName = j.name || `acct-job-${j.id}`;
      if (jobName.startsWith("waf-analyzer-") || j.dataset === "firewall_events" || j.dataset === "http_requests") {
        if (jobName.startsWith("waf-analyzer-")) hasAccountWafJobs = true;
        jobs.push({
          zoneId: `account:${accountId}`,
          zoneName: "[account-wide]",
          jobId: j.id,
          name: jobName,
          dataset: j.dataset || "unknown",
          enabled: Boolean(j.enabled),
          destination: sanitizeDestination(j.destination_conf || ""),
          lastComplete: j.last_complete ?? null,
          lastError: j.last_error ?? null,
          errorMessage: j.error_message ?? null,
        });
      }
    }
  }

  // 2. Paginate active zones (up to 250 zones)
  const allZones: Array<{ id: string; name: string; status: string }> = [];
  let totalZonesReported = 0;
  for (let page = 1; page <= MAX_ZONE_DISCOVERY_PAGES; page++) {
    const zonesRes = await fetchJsonWithTimeout<{
      success?: boolean;
      result?: Array<{ id: string; name: string; status: string }>;
      result_info?: { total_pages?: number; total_count?: number };
    }>(
      `https://api.cloudflare.com/client/v4/zones?account.id=${accountId}&status=active&per_page=50&page=${page}`,
      { headers },
    );
    if (!zonesRes.ok || !Array.isArray(zonesRes.data?.result)) {
      if (page === 1 && jobs.length === 0) {
        return {
          jobs: [],
          controlPlaneZones: [],
          warning: `Zone Logpush discovery unavailable: ${zonesRes.error ?? "no result"}`,
        };
      }
      break;
    }
    allZones.push(...zonesRes.data.result);
    totalZonesReported = zonesRes.data.result_info?.total_count ?? allZones.length;
    const totalPages = zonesRes.data.result_info?.total_pages ?? 1;
    if (page >= totalPages || zonesRes.data.result.length < 50) break;
  }

  // 3. Only fan out per-zone Logpush API calls when account-level jobs are not covering the account,
  //    and cap fan-out at MAX_PER_ZONE_LOGPUSH_PROBES to protect Cloudflare's 1,200 req/5min limit.
  if (!hasAccountWafJobs) {
    const zonesToProbe = allZones.slice(0, MAX_PER_ZONE_LOGPUSH_PROBES);
    if (totalZonesReported > MAX_PER_ZONE_LOGPUSH_PROBES) {
      warnings.push(
        `Account has ${totalZonesReported} zones without account-level Logpush; capped per-zone Logpush probes at ${MAX_PER_ZONE_LOGPUSH_PROBES} to protect Cloudflare API rate limits. Prefer account-level Logpush jobs.`,
      );
    }

    // Probe in small concurrent batches of 6 (matching Workers' 6 simultaneous open connections limit)
    for (let i = 0; i < zonesToProbe.length; i += 6) {
      const batch = zonesToProbe.slice(i, i + 6);
      await Promise.all(
        batch.map(async (zone) => {
          const res = await fetchJsonWithTimeout<{
            success?: boolean;
            result?: Array<{
              id: number;
              name?: string;
              dataset?: string;
              enabled?: boolean;
              destination_conf?: string;
              last_complete?: string | null;
              last_error?: string | null;
              error_message?: string | null;
            }>;
          }>(`https://api.cloudflare.com/client/v4/zones/${zone.id}/logpush/jobs`, { headers });

          const zoneJobs = res.data?.result ?? [];
          if (zoneJobs.length === 0) {
            controlPlaneZones.push(zone.name);
            return;
          }

          for (const j of zoneJobs) {
            jobs.push({
              zoneId: zone.id,
              zoneName: zone.name,
              jobId: j.id,
              name: j.name || `job-${j.id}`,
              dataset: j.dataset || "unknown",
              enabled: Boolean(j.enabled),
              destination: sanitizeDestination(j.destination_conf || ""),
              lastComplete: j.last_complete ?? null,
              lastError: j.last_error ?? null,
              errorMessage: j.error_message ?? null,
            });
          }
        }),
      );
    }
  }

  jobs.sort((a, b) => a.zoneName.localeCompare(b.zoneName) || a.dataset.localeCompare(b.dataset));
  return {
    jobs,
    controlPlaneZones: controlPlaneZones.sort(),
    warning: warnings.length > 0 ? warnings.join("; ") : undefined,
  };
}

async function collectQueues(
  token: string,
  accountId: string,
): Promise<{ queues: QueueSummary[]; warning?: string }> {
  const headers = { Authorization: `Bearer ${token}` };
  const res = await fetchJsonWithTimeout<{
    success?: boolean;
    result?: Array<{
      queue_id: string;
      queue_name: string;
      producers_total_count?: number;
      consumers_total_count?: number;
    }>;
  }>(`https://api.cloudflare.com/client/v4/accounts/${accountId}/queues`, { headers });

  if (!res.ok || !res.data?.result) {
    return { queues: [], warning: `Queues API unavailable: ${res.error ?? "no result"}` };
  }

  const relevant = res.data.result.filter((q) => q.queue_name.includes("waf-triage"));
  const list = relevant.length > 0 ? relevant : res.data.result;

  // Query GraphQL queueBacklogAdaptiveGroups for latest backlog count per queue
  const backlogByQueue = new Map<string, number>();
  const since = new Date(Date.now() - 15 * 60 * 1000).toISOString();
  const until = new Date().toISOString();
  const gqlRes = await fetchJsonWithTimeout<{
    data?: {
      viewer?: {
        accounts?: Array<{
          queuesBacklogAdaptiveGroups?: Array<{
            dimensions?: { queueId?: string };
            avg?: { messages?: number };
            max?: { messages?: number };
          }>;
        }>;
      };
    };
  }>(
    "https://api.cloudflare.com/client/v4/graphql",
    {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        query: `query QueueBacklog($accountTag: string!, $since: Time!, $until: Time!) {
          viewer {
            accounts(filter: { accountTag: $accountTag }) {
              queuesBacklogAdaptiveGroups(limit: 20, filter: { datetime_geq: $since, datetime_leq: $until }) {
                dimensions { queueId }
                max { messages }
              }
            }
          }
        }`,
        variables: { accountTag: accountId, since, until },
      }),
    },
    5000,
  );
  for (const row of gqlRes.data?.data?.viewer?.accounts?.[0]?.queuesBacklogAdaptiveGroups ?? []) {
    if (row.dimensions?.queueId) {
      backlogByQueue.set(row.dimensions.queueId, Math.round(row.max?.messages ?? 0));
    }
  }

  return {
    queues: list.map((q) => ({
      queueId: q.queue_id,
      queueName: q.queue_name,
      role: q.queue_name.includes("dlq")
        ? "dlq"
        : q.queue_name.includes("triage")
          ? "primary"
          : "other",
      producers: q.producers_total_count ?? 0,
      consumers: q.consumers_total_count ?? 0,
      backlogMessages: backlogByQueue.has(q.queue_id) ? (backlogByQueue.get(q.queue_id) ?? 0) : null,
    })),
  };
}

async function collectWorkflows(
  token: string,
  accountId: string,
  targetNames: string[] = ["waf-incident-judgement", "waf-cve-feed-sync"],
): Promise<{ workflows: WorkflowSummary[]; warning?: string }> {
  const headers = { Authorization: `Bearer ${token}` };
  const workflows: WorkflowSummary[] = [];
  const warnings: string[] = [];

  await Promise.all(
    targetNames.map(async (name) => {
      const res = await fetchJsonWithTimeout<{
        success?: boolean;
        result?: Array<{
          id: string;
          status: string;
          created_on?: string;
        }>;
      }>(
        `https://api.cloudflare.com/client/v4/accounts/${accountId}/workflows/${name}/instances?per_page=25`,
        { headers },
      );

      if (!res.ok || !res.data?.result) {
        warnings.push(`Workflow ${name} query failed (${res.status || "err"})`);
        workflows.push({
          name,
          totalRecent: 0,
          running: 0,
          queued: 0,
          complete: 0,
          errored: 0,
          latestRunAt: null,
          latestStatus: "unavailable",
        });
        return;
      }

      const items = res.data.result;
      let running = 0;
      let queued = 0;
      let complete = 0;
      let errored = 0;
      for (const item of items) {
        const s = (item.status || "").toLowerCase();
        if (s === "running" || s === "waiting" || s === "waitingforpause") running++;
        else if (s === "queued") queued++;
        else if (s === "complete") complete++;
        else if (s === "errored" || s === "terminated") errored++;
      }

      workflows.push({
        name,
        totalRecent: items.length,
        running,
        queued,
        complete,
        errored,
        latestRunAt: items[0]?.created_on ?? null,
        latestStatus: items[0]?.status ?? null,
      });
    }),
  );

  workflows.sort((a, b) => a.name.localeCompare(b.name));
  return { workflows, warning: warnings.length ? warnings.join("; ") : undefined };
}

async function collectR2AndPipelines(
  token: string,
  accountId: string,
  bucketName: string,
): Promise<{
  objectCount: number | null;
  payloadBytes: number | null;
  metadataBytes: number | null;
  pipelines: PipelineSummary[];
  warning?: string;
}> {
  const headers = { Authorization: `Bearer ${token}` };
  const [usageRes, streamsRes, pipesRes] = await Promise.all([
    fetchJsonWithTimeout<{
      success?: boolean;
      result?: {
        objectCount?: string | number;
        payloadSize?: string | number;
        metadataSize?: string | number;
      };
    }>(`https://api.cloudflare.com/client/v4/accounts/${accountId}/r2/buckets/${bucketName}/usage`, {
      headers,
    }),
    fetchJsonWithTimeout<{
      success?: boolean;
      result?: Array<{ id: string; name: string; endpoint?: string }>;
    }>(`https://api.cloudflare.com/client/v4/accounts/${accountId}/pipelines/v1/streams`, {
      headers,
    }),
    fetchJsonWithTimeout<{
      success?: boolean;
      result?: Array<{ id: string; name: string; status?: string }>;
    }>(`https://api.cloudflare.com/client/v4/accounts/${accountId}/pipelines/v1/pipelines`, {
      headers,
    }),
  ]);

  const pipelines: PipelineSummary[] = [];
  for (const s of streamsRes.data?.result ?? []) {
    pipelines.push({
      id: s.id,
      name: s.name,
      type: "stream",
      status: "active",
      endpoint: s.endpoint ?? null,
    });
  }
  for (const p of pipesRes.data?.result ?? []) {
    pipelines.push({
      id: p.id,
      name: p.name,
      type: "pipeline",
      status: p.status ?? "running",
    });
  }

  const warns: string[] = [];
  if (!usageRes.ok) warns.push(`R2 usage unavailable (${usageRes.status})`);
  if (!streamsRes.ok && !pipesRes.ok) warns.push(`Pipelines API unavailable (${streamsRes.status})`);

  return {
    objectCount:
      usageRes.data?.result?.objectCount !== undefined
        ? Number(usageRes.data.result.objectCount)
        : null,
    payloadBytes:
      usageRes.data?.result?.payloadSize !== undefined
        ? Number(usageRes.data.result.payloadSize)
        : null,
    metadataBytes:
      usageRes.data?.result?.metadataSize !== undefined
        ? Number(usageRes.data.result.metadataSize)
        : null,
    pipelines,
    warning: warns.length ? warns.join("; ") : undefined,
  };
}

async function runBasinSqlQuery(
  basinToken: string,
  accountId: string,
  bucketName: string,
  query: string,
): Promise<{
  ok: boolean;
  rows: Array<Record<string, unknown>>;
  error?: string;
}> {
  const url = `https://api.sql.cloudflarestorage.com/api/v1/accounts/${accountId}/basin-sql/query/${bucketName}`;
  const res = await fetchJsonWithTimeout<{
    success?: boolean;
    result?: {
      rows?: Array<Record<string, unknown>>;
      data?: Array<Record<string, unknown>>;
    };
    errors?: Array<{ message?: string }>;
  }>(
    url,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${basinToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ query }),
    },
    8000,
  );

  if (!res.ok || res.data?.success === false) {
    return {
      ok: false,
      rows: [],
      error: res.data?.errors?.[0]?.message ?? res.error ?? "Query failed",
    };
  }

  const rows = res.data?.result?.rows ?? res.data?.result?.data ?? [];
  return { ok: true, rows };
}

async function collectBasinTables(
  basinToken: string,
  accountId: string,
  bucketName: string,
): Promise<BasinTableHealth[]> {
  const tables = [
    { name: "waf.firewall_events", tsCol: "event_ts" },
    { name: "waf.canary_events", tsCol: "event_ts" },
    { name: "waf.http_requests", tsCol: "event_ts" },
    { name: "waf.verdicts", tsCol: "decided_at" },
  ];

  // Scope health probes to the last 2 UTC calendar days (`event_date >= sinceDate`) so
  // Basin SQL uses Iceberg partition pruning instead of full-table scans on every refresh.
  const today = new Date().toISOString().slice(0, 10);
  const sinceDate = new Date(Date.now() - 24 * 3600 * 1000).toISOString().slice(0, 10);

  return Promise.all(
    tables.map(async ({ name, tsCol }): Promise<BasinTableHealth> => {
      // 1. Partition-pruned COUNT(*) + MAX(tsCol) over recent 24-48h window
      const agg = await runBasinSqlQuery(
        basinToken,
        accountId,
        bucketName,
        `SELECT COUNT(*) AS cnt, MAX(${tsCol}) AS latest_ts FROM ${name} WHERE event_date >= '${sinceDate}'`,
      );
      if (agg.ok) {
        const row = agg.rows[0] ?? {};
        const cntKey = Object.keys(row).find((k) => k.toLowerCase().includes("cnt") || k.toLowerCase().includes("count"));
        const tsKey = Object.keys(row).find((k) => k.toLowerCase().includes("latest") || k.toLowerCase().includes("max"));
        return {
          table: name,
          rowCount: cntKey && row[cntKey] !== undefined && row[cntKey] !== null ? Number(row[cntKey]) : 0,
          latestEventTs: tsKey && row[tsKey] ? String(row[tsKey]) : null,
          ok: true,
        };
      }

      // 2. Fallback: partition-pruned COUNT(*) + sample probe
      const [cntRes, sampleRes] = await Promise.all([
        runBasinSqlQuery(
          basinToken,
          accountId,
          bucketName,
          `SELECT COUNT(*) AS cnt FROM ${name} WHERE event_date >= '${sinceDate}'`,
        ),
        runBasinSqlQuery(
          basinToken,
          accountId,
          bucketName,
          `SELECT ${tsCol} FROM ${name} WHERE event_date = '${today}' LIMIT 1`,
        ),
      ]);

      if (cntRes.ok || sampleRes.ok) {
        const cntRow = cntRes.rows[0] ?? {};
        const cntVal = Object.values(cntRow)[0];
        const sampleRow = sampleRes.rows[0] ?? {};
        const tsVal = sampleRow[tsCol] ?? Object.values(sampleRow)[0] ?? null;
        return {
          table: name,
          rowCount: cntRes.ok && cntVal !== undefined && cntVal !== null ? Number(cntVal) : null,
          latestEventTs: tsVal ? String(tsVal) : null,
          ok: true,
        };
      }

      return {
        table: name,
        rowCount: null,
        latestEventTs: null,
        ok: false,
        error: agg.error ?? cntRes.error ?? "Query failed",
      };
    }),
  );
}

async function collectAccountNamesFromApi(
  token: string,
): Promise<Map<string, string>> {
  const names = new Map<string, string>();
  const maxPages = 5;
  for (let page = 1; page <= maxPages; page++) {
    const res = await fetchJsonWithTimeout<{
      success?: boolean;
      result?: Array<{ id?: string; name?: string }>;
      result_info?: { total_pages?: number };
    }>(`https://api.cloudflare.com/client/v4/accounts?per_page=50&page=${page}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok || !Array.isArray(res.data?.result)) break;
    for (const acc of res.data.result) {
      if (acc.id && acc.name) {
        names.set(acc.id, acc.name);
      }
    }
    const totalPages = res.data.result_info?.total_pages;
    if (res.data.result.length < 50 || (typeof totalPages === "number" && page >= totalPages)) {
      break;
    }
  }
  return names;
}

async function upsertSyncedAccountNames(
  db: D1Database,
  apiAccountNames: Map<string, string>,
  existingDirNames: Map<string, string>,
): Promise<number> {
  const changed: Array<[string, string]> = [];
  for (const [id, liveName] of apiAccountNames.entries()) {
    if (existingDirNames.get(id) !== liveName) {
      changed.push([id, liveName]);
    }
  }
  if (changed.length === 0) return 0;

  try {
    const nowIso = new Date().toISOString();
    const stmt = db.prepare(
      `INSERT INTO account_directory (account_id, account_name, updated_at)
       VALUES (?1, ?2, ?3)
       ON CONFLICT(account_id) DO UPDATE SET
         account_name = excluded.account_name,
         updated_at = excluded.updated_at`,
    );
    const batch = changed.map(([id, name]) => stmt.bind(id, name, nowIso));
    for (let i = 0; i < batch.length; i += 50) {
      await db.batch(batch.slice(i, i + 50));
    }
    return changed.length;
  } catch (err) {
    console.warn("Failed syncing live Cloudflare account names to D1 account_directory:", err);
    return 0;
  }
}

export async function syncAccountNamesFromCloudflare(env: AdminEnv): Promise<number> {
  const token = await env.ADMIN_API_TOKEN.get().catch(() => null);
  if (!token) return 0;
  const [apiNames, dirRes] = await Promise.all([
    collectAccountNamesFromApi(token),
    env.OPS_DB.prepare(`SELECT account_id, account_name FROM account_directory`)
      .all<{ account_id: string; account_name: string }>()
      .catch(() => ({ results: [] as Array<{ account_id: string; account_name: string }> })),
  ]);
  if (apiNames.size === 0) return 0;
  const existing = new Map<string, string>();
  for (const row of dirRes.results ?? []) {
    if (row.account_id && row.account_name) {
      existing.set(row.account_id, row.account_name);
    }
  }
  return upsertSyncedAccountNames(env.OPS_DB, apiNames, existing);
}

async function collectD1Metadata(
  token: string,
  accountId: string,
  databaseId: string,
): Promise<{ sizeBytes: number | null; warning?: string }> {
  const res = await fetchJsonWithTimeout<{
    success?: boolean;
    result?: { file_size?: number };
  }>(`https://api.cloudflare.com/client/v4/accounts/${accountId}/d1/database/${databaseId}`, {
    headers: { Authorization: `Bearer ${token}` },
  });

  if (!res.ok || res.data?.result?.file_size === undefined) {
    return { sizeBytes: null, warning: `D1 metadata unavailable (${res.status})` };
  }
  return { sizeBytes: Number(res.data.result.file_size) };
}

export async function collectAdminHealth(
  env: AdminEnv,
  window: TelemetryWindow,
): Promise<AdminHealthPayload> {
  const now = new Date();
  const minutes = windowToMinutes(window);
  const sinceDate = new Date(now.getTime() - minutes * 60 * 1000);
  const since15mDate = new Date(now.getTime() - 15 * 60 * 1000);
  const sinceBucket = sinceDate.toISOString().slice(0, 16);
  const since15mBucket = since15mDate.toISOString().slice(0, 16);
  const sinceIso = sinceDate.toISOString();
  const since15mIso = since15mDate.toISOString();
  const untilIso = now.toISOString();

  const warnings: string[] = [];

  const [adminToken, basinToken] = await Promise.all([
    env.ADMIN_API_TOKEN.get().catch((e) => {
      warnings.push(`ADMIN_API_TOKEN fetch failed: ${String(e)}`);
      return "";
    }),
    env.BASIN_SQL_TOKEN.get().catch((e) => {
      warnings.push(`BASIN_SQL_TOKEN fetch failed: ${String(e)}`);
      return "";
    }),
  ]);

  const opsRead = d1ReadSession(env.OPS_DB);
  const workflowNames = [
    env.INCIDENT_WORKFLOW_NAME?.trim() || "waf-incident-judgement",
    env.CVE_WORKFLOW_NAME?.trim() || "waf-cve-feed-sync",
  ];

  // Run all telemetry collectors in parallel (every D1 query is fail-open and read-replica eligible)
  const [
    ingestProbe,
    judgeProbe,
    ingestSeriesRows,
    ingestByZoneRows,
    aiMetricsRows,
    incidentsByZoneRows,
    verdictsRows,
    sourcesRows,
    pendingRes,
    enrichmentRes,
    overrideAuditRows,
    overrideStatsCountRes,
    accountDirRows,
    tableCountsRows,
    auditRows,
    d1WorkerErrorRows,
    recentHpkeFailRow,
    workersGql,
    workerErrorLogsData,
    logpushData,
    queuesData,
    workflowsData,
    r2PipesData,
    basinTables,
    d1Meta,
    apiAccountNames,
  ] = await Promise.all([
    probeService("waf-analyzer-ingest", env.INGEST_WORKER, env.INGEST_URL),
    probeJudgeRpc(env),
    safeD1All(
      opsRead.prepare(
        window === "7d"
          ? `SELECT (SUBSTR(bucket_minute, 1, 13) || ':00') AS bucket_minute,
                    SUM(CASE WHEN dataset = 'firewall_events' THEN records ELSE 0 END) AS fw_records,
                    SUM(CASE WHEN dataset = 'http_requests' THEN records ELSE 0 END) AS http_records,
                    SUM(batches) AS batches,
                    SUM(COALESCE(malformed_lines, 0)) AS malformed_lines,
                    SUM(bytes_raw) AS bytes_raw,
                    SUM(bytes_uncompressed) AS bytes_uncompressed,
                    SUM(decrypted_ok) AS decrypted_ok,
                    SUM(decrypted_fail) AS decrypted_fail,
                    SUM(canary_hits) AS canary_hits,
                    SUM(triage_queued) AS triage_queued,
                    MAX(last_seen_ts) AS last_seen_ts
             FROM ingest_metrics_1m
             WHERE bucket_minute >= ?1
             GROUP BY SUBSTR(bucket_minute, 1, 13)
             ORDER BY bucket_minute ASC`
          : `SELECT bucket_minute,
                    SUM(CASE WHEN dataset = 'firewall_events' THEN records ELSE 0 END) AS fw_records,
                    SUM(CASE WHEN dataset = 'http_requests' THEN records ELSE 0 END) AS http_records,
                    SUM(batches) AS batches,
                    SUM(COALESCE(malformed_lines, 0)) AS malformed_lines,
                    SUM(bytes_raw) AS bytes_raw,
                    SUM(bytes_uncompressed) AS bytes_uncompressed,
                    SUM(decrypted_ok) AS decrypted_ok,
                    SUM(decrypted_fail) AS decrypted_fail,
                    SUM(canary_hits) AS canary_hits,
                    SUM(triage_queued) AS triage_queued,
                    MAX(last_seen_ts) AS last_seen_ts
             FROM ingest_metrics_1m
             WHERE bucket_minute >= ?1
             GROUP BY bucket_minute
             ORDER BY bucket_minute ASC`,
      )
        .bind(sinceBucket)
        .all<Record<string, unknown>>(),
      "ingest_metrics_1m series",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(
        `SELECT account_id, zone_name,
                SUM(CASE WHEN dataset = 'firewall_events' THEN records ELSE 0 END) AS fw_records,
                SUM(CASE WHEN dataset = 'http_requests' THEN records ELSE 0 END) AS http_records,
                SUM(bytes_raw) AS bytes_raw,
                SUM(decrypted_ok) AS decrypted_ok,
                SUM(decrypted_fail) AS decrypted_fail,
                SUM(canary_hits) AS canary_hits,
                SUM(triage_queued) AS triage_queued,
                MAX(last_seen_ts) AS last_seen_ts
         FROM ingest_metrics_1m
         WHERE bucket_minute >= ?1
         GROUP BY account_id, zone_name
         ORDER BY fw_records DESC, http_records DESC`,
      )
        .bind(sinceBucket)
        .all<Record<string, unknown>>(),
      "ingest_metrics_1m by zone",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(
        `SELECT tier, model,
                SUM(invocations) AS invocations,
                SUM(successes) AS successes,
                SUM(errors) AS errors,
                SUM(total_latency_ms) AS total_latency_ms,
                SUM(input_tokens) AS input_tokens,
                SUM(output_tokens) AS output_tokens,
                SUM(tp_votes) AS tp_votes,
                SUM(fp_votes) AS fp_votes,
                SUM(uncertain_votes) AS uncertain_votes,
                MAX(last_seen_ts) AS last_seen_ts
         FROM ai_metrics_1m
         WHERE bucket_minute >= ?1
         GROUP BY tier, model
         ORDER BY tier ASC`,
      )
        .bind(sinceBucket)
        .all<Record<string, unknown>>(),
      "ai_metrics_1m",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(
        `SELECT account_id, zone_name,
                COUNT(*) AS total_incidents,
                SUM(CASE WHEN last_seen_ts >= ?1 THEN 1 ELSE 0 END) AS window_incidents,
                MAX(last_seen_ts) AS last_seen_ts
         FROM incidents
         GROUP BY account_id, zone_name`,
      )
        .bind(sinceIso)
        .all<Record<string, unknown>>(),
      "incidents by zone",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(
        `SELECT COALESCE(verdict, 'PENDING') AS verdict, COUNT(*) AS cnt
         FROM incidents
         GROUP BY COALESCE(verdict, 'PENDING')
         ORDER BY cnt DESC`,
      ).all<{ verdict: string; cnt: number }>(),
      "verdict breakdown",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(
        `SELECT COALESCE(decision_source, 'pending') AS source, COUNT(*) AS cnt
         FROM incidents
         GROUP BY COALESCE(decision_source, 'pending')
         ORDER BY cnt DESC`,
      ).all<{ source: string; cnt: number }>(),
      "decision source breakdown",
      warnings,
    ),
    safeD1First(
      opsRead.prepare(
        `SELECT
           COUNT(*) AS total_incidents,
           SUM(CASE WHEN (status = 'pending' OR verdict IS NULL) AND COALESCE(decision_source, '') != 'analyst_override' THEN 1 ELSE 0 END) AS pending_incidents
         FROM incidents`,
      ).first<{ total_incidents: number; pending_incidents: number }>(),
      "pending incidents",
      warnings,
    ),
    safeD1First(
      opsRead.prepare(
        `SELECT
           SUM(CASE WHEN ray_ctx_hit = 1 THEN 1 ELSE 0 END) AS hit_count,
           SUM(CASE WHEN ray_ctx_hit = 0 THEN 1 ELSE 0 END) AS miss_count
         FROM incidents
         WHERE ray_ctx_hit IS NOT NULL`,
      ).first<{ hit_count: number | null; miss_count: number | null }>(),
      "ray_ctx_hit enrichment",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(
        `SELECT action, details_json
         FROM analyst_audit_log
         WHERE action IN ('override_verdict', 'bulk_override_verdict')
         ORDER BY id DESC
         LIMIT 500`,
      ).all<{ action: string; details_json: string | null }>(),
      "override calibration audit",
      warnings,
    ),
    safeD1First(
      opsRead.prepare(`SELECT COUNT(*) AS cnt FROM rule_override_stats`).first<{ cnt: number }>(),
      "rule_override_stats count",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(`SELECT account_id, account_name FROM account_directory`).all<{
        account_id: string;
        account_name: string;
      }>(),
      "account_directory",
      warnings,
    ),
    collectD1TableCounts(env, warnings),
    safeD1All(
      opsRead.prepare(
        `SELECT id, analyst_email, action, target_id, details_json, created_at
         FROM analyst_audit_log
         ORDER BY created_at DESC
         LIMIT 15`,
      ).all<{
        id: number;
        analyst_email: string;
        action: string;
        target_id: string | null;
        details_json: string | null;
        created_at: string;
      }>(),
      "analyst_audit_log",
      warnings,
    ),
    safeD1All(
      opsRead.prepare(
        `SELECT id, created_at, worker, stage, route, http_status, ray_id,
                error_name, error_message, recovered, metadata_json
         FROM worker_errors
         WHERE created_at >= ?1
         ORDER BY created_at DESC
         LIMIT 50`,
      )
        .bind(sinceIso)
        .all<{
          id: number;
          created_at: string;
          worker: string;
          stage: string;
          route: string | null;
          http_status: number | null;
          ray_id: string | null;
          error_name: string;
          error_message: string;
          recovered: number;
          metadata_json: string | null;
        }>(),
      "worker_errors",
      warnings,
    ),
    safeD1First(
      opsRead.prepare(
        `SELECT COALESCE(SUM(decrypted_fail), 0) AS fail_15m
         FROM ingest_metrics_1m
         WHERE bucket_minute >= ?1`,
      )
        .bind(since15mBucket)
        .first<{ fail_15m: number }>(),
      "recent hpke fail 15m",
      warnings,
    ),
    adminToken
      ? collectWorkersGraphql(adminToken, env.ACCOUNT_ID, sinceIso, untilIso, since15mIso)
      : Promise.resolve({ workers: [], errorOutcomes: [], warning: "Missing ADMIN_API_TOKEN" }),
    adminToken
      ? collectWorkerErrorLogs(adminToken, env.ACCOUNT_ID, sinceDate.getTime(), now.getTime())
      : Promise.resolve({ logs: [], warning: "Missing ADMIN_API_TOKEN" }),
    adminToken
      ? collectLogpushJobs(adminToken, env.ACCOUNT_ID)
      : Promise.resolve({ jobs: [], controlPlaneZones: [], warning: "Missing ADMIN_API_TOKEN" }),
    adminToken
      ? collectQueues(adminToken, env.ACCOUNT_ID)
      : Promise.resolve({ queues: [], warning: "Missing ADMIN_API_TOKEN" }),
    adminToken
      ? collectWorkflows(adminToken, env.ACCOUNT_ID, workflowNames)
      : Promise.resolve({ workflows: [], warning: "Missing ADMIN_API_TOKEN" }),
    adminToken
      ? collectR2AndPipelines(adminToken, env.ACCOUNT_ID, env.BASIN_BUCKET)
      : Promise.resolve({
          objectCount: null,
          payloadBytes: null,
          metadataBytes: null,
          pipelines: [],
          warning: "Missing ADMIN_API_TOKEN",
        }),
    basinToken
      ? collectBasinTables(basinToken, env.ACCOUNT_ID, env.BASIN_BUCKET)
      : Promise.resolve([]),
    adminToken
      ? collectD1Metadata(adminToken, env.ACCOUNT_ID, env.D1_DATABASE_ID)
      : Promise.resolve({ sizeBytes: null, warning: "Missing ADMIN_API_TOKEN" }),
    adminToken ? collectAccountNamesFromApi(adminToken) : Promise.resolve(new Map<string, string>()),
  ]);

  if (workersGql.warning) warnings.push(workersGql.warning);
  if (workerErrorLogsData.warning) warnings.push(workerErrorLogsData.warning);
  if (logpushData.warning) warnings.push(logpushData.warning);
  if (queuesData.warning) warnings.push(queuesData.warning);
  if (workflowsData.warning) warnings.push(workflowsData.warning);
  if (r2PipesData.warning) warnings.push(r2PipesData.warning);
  if (d1Meta.warning) warnings.push(d1Meta.warning);

  // Aggregate ingest series & totals
  const series: IngestTimeBucket[] = [];
  const totals = {
    batches: 0,
    firewallRecords: 0,
    httpRecords: 0,
    malformedLines: 0,
    bytesRaw: 0,
    bytesUncompressed: 0,
    decryptedOk: 0,
    decryptedFail: 0,
    canaryHits: 0,
    triageQueued: 0,
    lastSeenTs: null as string | null,
  };

  for (const row of ingestSeriesRows) {
    const fw = Number(row.fw_records ?? 0);
    const http = Number(row.http_records ?? 0);
    const malformed = Number(row.malformed_lines ?? 0);
    const bRaw = Number(row.bytes_raw ?? 0);
    const bUncomp = Number(row.bytes_uncompressed ?? 0);
    const dOk = Number(row.decrypted_ok ?? 0);
    const dFail = Number(row.decrypted_fail ?? 0);
    const can = Number(row.canary_hits ?? 0);
    const tri = Number(row.triage_queued ?? 0);
    const ts = row.last_seen_ts ? String(row.last_seen_ts) : null;

    totals.batches += Number(row.batches ?? 0);
    totals.firewallRecords += fw;
    totals.httpRecords += http;
    totals.malformedLines += malformed;
    totals.bytesRaw += bRaw;
    totals.bytesUncompressed += bUncomp;
    totals.decryptedOk += dOk;
    totals.decryptedFail += dFail;
    totals.canaryHits += can;
    totals.triageQueued += tri;
    if (ts && (!totals.lastSeenTs || ts > totals.lastSeenTs)) {
      totals.lastSeenTs = ts;
    }

    series.push({
      bucketMinute: String(row.bucket_minute),
      firewallRecords: fw,
      httpRecords: http,
      bytesRaw: bRaw,
      decryptedOk: dOk,
      decryptedFail: dFail,
      triageQueued: tri,
    });
  }

  // Build resolved account name map: D1 account_directory baseline, overridden by live Cloudflare API names
  const accountDirById = new Map<string, string>();
  for (const row of accountDirRows) {
    if (row.account_id && row.account_name) {
      accountDirById.set(row.account_id, row.account_name);
    }
  }

  // Keep D1 account_directory automatically synced with live Cloudflare API renames so the Analyzer Dashboard reflects them too
  if (apiAccountNames.size > 0) {
    await upsertSyncedAccountNames(env.OPS_DB, apiAccountNames, accountDirById);
  }

  const accountNameById = new Map<string, string>(accountDirById);
  for (const [id, name] of apiAccountNames.entries()) {
    accountNameById.set(id, name);
  }

  const resolveAccountNameSource = (accountId: string): "cloudflare_api" | "directory" | "none" => {
    if (apiAccountNames.has(accountId)) return "cloudflare_api";
    if (accountDirById.has(accountId)) return "directory";
    return "none";
  };

  // Merge onboarded accounts/zones from ingest_metrics_1m + incidents
  const zoneMap = new Map<string, OnboardedZoneRow>();
  for (const row of ingestByZoneRows) {
    const accountId = String(row.account_id);
    const zoneName = String(row.zone_name);
    const dOk = Number(row.decrypted_ok ?? 0);
    const dFail = Number(row.decrypted_fail ?? 0);
    const key = `${accountId}|${zoneName}`;
    zoneMap.set(key, {
      accountId,
      accountName: accountNameById.get(accountId) ?? null,
      accountNameSource: resolveAccountNameSource(accountId),
      isPlatformAccount: accountId === env.ACCOUNT_ID,
      zoneName,
      firewallRecords: Number(row.fw_records ?? 0),
      httpRecords: Number(row.http_records ?? 0),
      bytesRaw: Number(row.bytes_raw ?? 0),
      decryptedOk: dOk,
      decryptedFail: dFail,
      canaryHits: Number(row.canary_hits ?? 0),
      triageQueued: Number(row.triage_queued ?? 0),
      incidentsTotal: 0,
      incidentsWindow: 0,
      lastSeenTs: row.last_seen_ts ? String(row.last_seen_ts) : null,
      hpkeHealth: dFail > 0 ? "mismatch" : dOk > 0 ? "healthy" : "none",
    });
  }

  for (const row of incidentsByZoneRows) {
    const accountId = String(row.account_id);
    const zoneName = String(row.zone_name);
    const key = `${accountId}|${zoneName}`;
    const existing = zoneMap.get(key);
    const incLast = row.last_seen_ts ? String(row.last_seen_ts) : null;
    if (existing) {
      existing.incidentsTotal = Number(row.total_incidents ?? 0);
      existing.incidentsWindow = Number(row.window_incidents ?? 0);
      if (incLast && (!existing.lastSeenTs || incLast > existing.lastSeenTs)) {
        existing.lastSeenTs = incLast;
      }
    } else {
      zoneMap.set(key, {
        accountId,
        accountName: accountNameById.get(accountId) ?? null,
        accountNameSource: resolveAccountNameSource(accountId),
        isPlatformAccount: accountId === env.ACCOUNT_ID,
        zoneName,
        firewallRecords: 0,
        httpRecords: 0,
        bytesRaw: 0,
        decryptedOk: 0,
        decryptedFail: 0,
        canaryHits: 0,
        triageQueued: 0,
        incidentsTotal: Number(row.total_incidents ?? 0),
        incidentsWindow: Number(row.window_incidents ?? 0),
        lastSeenTs: incLast,
        hpkeHealth: "none",
      });
    }
  }

  const accounts = Array.from(zoneMap.values()).sort(
    (a, b) =>
      Number(a.isPlatformAccount) - Number(b.isPlatformAccount) ||
      b.firewallRecords + b.httpRecords - (a.firewallRecords + a.httpRecords) ||
      b.incidentsTotal - a.incidentsTotal,
  );

  // Format AI tier metrics
  const tiers: AiTierMetrics[] = aiMetricsRows.map((row) => {
    const inv = Number(row.invocations ?? 0);
    const lat = Number(row.total_latency_ms ?? 0);
    return {
      tier: String(row.tier),
      model: String(row.model),
      invocations: inv,
      successes: Number(row.successes ?? 0),
      errors: Number(row.errors ?? 0),
      avgLatencyMs: inv > 0 ? Math.round(lat / inv) : 0,
      inputTokens: Number(row.input_tokens ?? 0),
      outputTokens: Number(row.output_tokens ?? 0),
      tpVotes: Number(row.tp_votes ?? 0),
      fpVotes: Number(row.fp_votes ?? 0),
      uncertainVotes: Number(row.uncertain_votes ?? 0),
      lastSeenTs: row.last_seen_ts ? String(row.last_seen_ts) : null,
    };
  });

  // Merge structured D1 worker_errors + Cloudflare Observability logs
  const d1ErrorEvents: WorkerErrorLogEvent[] = d1WorkerErrorRows.map((row) => ({
    id: `d1-${row.id}`,
    source: "d1",
    timestamp: row.created_at,
    service: row.worker,
    stage: row.stage,
    outcome: row.recovered ? "recovered_on_retry" : row.error_name,
    level: row.recovered ? "warn" : "error",
    recovered: Boolean(row.recovered),
    eventType: row.stage,
    method: null,
    url: row.route,
    httpStatus: row.http_status,
    rayId: row.ray_id,
    message: `[${row.stage}] ${row.error_name}: ${row.error_message}`,
    rawJson: JSON.stringify(
      {
        source: "d1:worker_errors",
        ...row,
        metadata: row.metadata_json
          ? (() => {
              try {
                return JSON.parse(row.metadata_json);
              } catch {
                return row.metadata_json;
              }
            })()
          : null,
      },
      null,
      2,
    ),
  }));

  // Refine per-worker lastErrorAt using exact D1 timestamps if newer than hourly GraphQL bucket
  for (const ev of d1ErrorEvents) {
    if (ev.recovered) continue;
    const w = workersGql.workers.find((x) => x.scriptName === ev.service);
    if (w && (!w.lastErrorAt || ev.timestamp > w.lastErrorAt)) {
      w.lastErrorAt = ev.timestamp;
    }
  }

  const mergedWorkerErrorLogs = [...d1ErrorEvents, ...workerErrorLogsData.logs]
    .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
    .slice(0, 60);

  // Evaluate SLO alerts & overall health status
  // Live status (healthy / degraded / critical) is driven strictly by ACTIVE / 15-minute burn signals,
  // never by historical resolved blips inside 24h / 7d lookback views!
  const alerts: AdminHealthPayload["alerts"] = [];
  if (!ingestProbe.ok) {
    alerts.push({
      severity: "critical",
      title: "Ingest Gateway Unreachable",
      detail: `waf-analyzer-ingest /healthz returned ${ingestProbe.status || ingestProbe.error}`,
    });
  }
  if (!judgeProbe.ok) {
    alerts.push({
      severity: "critical",
      title: "Judge Engine Unreachable",
      detail: `waf-analyzer-judge RPC ping failed (${judgeProbe.status || judgeProbe.error})`,
    });
  }
  const hpkeFail15m = Number(recentHpkeFailRow?.fail_15m ?? 0);
  if (hpkeFail15m > 0) {
    alerts.push({
      severity: "warning",
      title: `Active HPKE Decryption Failures (${hpkeFail15m} in last 15m)`,
      detail:
        "One or more zones sent encrypted_matched_data that could not be decrypted. Verify the zone's public key matches the platform HPKE key.",
    });
  } else if (totals.decryptedFail > 0) {
    alerts.push({
      severity: "info",
      title: `Historical HPKE Decryption Failures (${totals.decryptedFail} in ${window}, 0 in last 15m)`,
      detail: "No recent decryption failures in the last 15 minutes.",
    });
  }
  const dlq = queuesData.queues.find((q) => q.role === "dlq");
  if (dlq && (dlq.backlogMessages ?? 0) > 0) {
    alerts.push({
      severity: "critical",
      title: `DLQ Backlog Detected (${dlq.backlogMessages} msgs)`,
      detail: `${dlq.queueName} has failed triage messages awaiting inspection.`,
    });
  }
  const erroredJobs = logpushData.jobs.filter((j) => j.enabled && Boolean(j.errorMessage));
  if (erroredJobs.length > 0) {
    alerts.push({
      severity: "warning",
      title: `Logpush Delivery Error on ${erroredJobs.length} Job(s)`,
      detail: erroredJobs.map((j) => `${j.zoneName}/${j.dataset}: ${j.errorMessage}`).join(" · "),
    });
  }

  // Worker SLO burn: only degrade live status on ACTIVE 15m error burn (>= 5 errors, or >= 3 errors & >= 1% rate)
  const totalErrors15m = workersGql.workers.reduce((acc, w) => acc + w.errors15m, 0);
  const totalReqs15m = workersGql.workers.reduce((acc, w) => acc + w.requests15m, 0);
  const errRate15mPct = totalReqs15m > 0 ? Number(((totalErrors15m / totalReqs15m) * 100).toFixed(2)) : 0;
  const totalWorkerErrorsWindow = workersGql.workers.reduce((acc, w) => acc + w.errors, 0);

  if (totalErrors15m >= 5 || (totalErrors15m >= 3 && errRate15mPct >= 1)) {
    const activeAffected = workersGql.workers
      .filter((w) => w.errors15m > 0)
      .map((w) => `${w.scriptName}: ${w.errors15m}`)
      .join(" · ");
    alerts.push({
      severity: "warning",
      title: `Active Worker Error Burn (${totalErrors15m} in last 15m · ${errRate15mPct}%)`,
      detail: `${activeAffected} — inspect the Worker Errors & Exceptions panel below.`,
    });
  } else if (totalWorkerErrorsWindow > 0) {
    const histAffected = workersGql.workers
      .filter((w) => w.errors > 0)
      .map((w) => `${w.scriptName}: ${w.errors}`)
      .join(" · ");
    const selfHealedNote =
      totalErrors15m === 0 && erroredJobs.length === 0
        ? "0 in last 15m · Logpush healthy (self-healed)"
        : `${totalErrors15m} in last 15m (below burn threshold)`;
    alerts.push({
      severity: "info",
      title: `Historical Worker Exceptions (${totalWorkerErrorsWindow} in ${window})`,
      detail: `${histAffected} — ${selfHealedNote}.`,
    });
  }
  const utilizationPct =
    d1Meta.sizeBytes !== null ? Number(((d1Meta.sizeBytes / D1_CAP_BYTES) * 100).toFixed(2)) : null;
  if (utilizationPct !== null && utilizationPct >= 75) {
    alerts.push({
      severity: utilizationPct >= 90 ? "critical" : "warning",
      title: `D1 Storage Guardrail at ${utilizationPct}%`,
      detail: "Trigger D1 pruning or shorten hot-window TTLs to stay below the 10 GB cap.",
    });
  }
  const pendingCount = Number(pendingRes?.pending_incidents ?? 0);
  if (pendingCount > 0) {
    alerts.push({
      severity: "info",
      title: `${pendingCount} Pending Incident(s) Awaiting Judgement`,
      detail: "Use the Re-Judge Pending ops action if Workflow runs are stalled.",
    });
  }

  // Compute hot_ray_context join hit rate & analyst override calibration metrics
  const rayHit = Number(enrichmentRes?.hit_count ?? 0);
  const rayMiss = Number(enrichmentRes?.miss_count ?? 0);
  const rayTotal = rayHit + rayMiss;
  const rayHitRatePct = rayTotal > 0 ? Number(((rayHit / rayTotal) * 100).toFixed(1)) : null;

  if (rayTotal >= 10 && rayHitRatePct !== null && rayHitRatePct < 50) {
    alerts.push({
      severity: "warning",
      title: `Low HTTP Enrichment Join Rate (${rayHitRatePct}%)`,
      detail: `Only ${rayHit}/${rayTotal} judged incidents matched hot_ray_context. Verify http_requests Logpush includes SecuritySources contains firewallManaged/waf.`,
    });
  }
  if (totals.malformedLines > 0) {
    alerts.push({
      severity: "warning",
      title: `Malformed NDJSON Lines Dropped (${totals.malformedLines} in ${window})`,
      detail: "One or more Logpush batches contained unparseable JSON lines. Inspect worker_errors / ingest logs.",
    });
  }

  let totalOverrides = 0;
  let autoTpToFp = 0;
  let autoFpToTp = 0;
  let confirmedOverrides = 0;
  const isTpLabel = (v: unknown) => v === "TRUE_POSITIVE" || v === "LIKELY_TP";
  const isFpLabel = (v: unknown) => v === "FALSE_POSITIVE" || v === "LIKELY_FP";
  for (const row of overrideAuditRows) {
    if (!row.details_json) continue;
    try {
      const d = JSON.parse(row.details_json) as {
        previousVerdict?: string;
        previousVerdicts?: string[];
        newVerdict?: string;
      };
      const newV = d.newVerdict;
      const prevList = Array.isArray(d.previousVerdicts)
        ? d.previousVerdicts
        : d.previousVerdict !== undefined
          ? [d.previousVerdict]
          : [];
      for (const prev of prevList) {
        totalOverrides += 1;
        if (isTpLabel(prev) && isFpLabel(newV)) autoTpToFp += 1;
        else if (isFpLabel(prev) && isTpLabel(newV)) autoFpToTp += 1;
        else if ((isTpLabel(prev) && isTpLabel(newV)) || (isFpLabel(prev) && isFpLabel(newV))) {
          confirmedOverrides += 1;
        }
      }
    } catch {
      // ignore malformed audit json
    }
  }

  const overallStatus: AdminHealthPayload["overallStatus"] = alerts.some(
    (a) => a.severity === "critical",
  )
    ? "critical"
    : alerts.some((a) => a.severity === "warning")
      ? "degraded"
      : "healthy";

  return {
    generatedAt: now.toISOString(),
    window,
    overallStatus,
    alerts,
    warnings,
    platform: {
      accountId: env.ACCOUNT_ID,
      ingestUrl: env.INGEST_URL,
      analystUrl: env.ANALYST_URL,
      calculatorUrl: env.CALCULATOR_URL,
      hpkePublicKey: env.HPKE_PUBLIC_KEY,
      basinBucket: env.BASIN_BUCKET,
    },
    services: [
      ingestProbe,
      judgeProbe,
      {
        name: "waf-analyzer-admin",
        url: env.ADMIN_URL ?? "https://admin.local",
        ok: true,
        status: 200,
        latencyMs: 0,
      },
    ],
    ingest: {
      totals,
      series,
      logpushJobs: logpushData.jobs,
      controlPlaneZones: logpushData.controlPlaneZones,
    },
    basin: {
      bucketName: env.BASIN_BUCKET,
      objectCount: r2PipesData.objectCount,
      payloadBytes: r2PipesData.payloadBytes,
      metadataBytes: r2PipesData.metadataBytes,
      pipelines: r2PipesData.pipelines,
      tables: basinTables,
    },
    compute: {
      workers: workersGql.workers,
      workerErrorOutcomes: workersGql.errorOutcomes,
      workerErrorLogs: mergedWorkerErrorLogs,
      queues: queuesData.queues,
      workflows: workflowsData.workflows,
    },
    ai: {
      tiers,
      verdictBreakdown: verdictsRows.map((r) => ({
        verdict: r.verdict,
        count: Number(r.cnt),
      })),
      decisionSourceBreakdown: sourcesRows.map((r) => ({
        source: r.source,
        count: Number(r.cnt),
      })),
      pendingIncidents: pendingCount,
      totalIncidents: Number(pendingRes?.total_incidents ?? 0),
      enrichment: {
        hitCount: rayHit,
        missCount: rayMiss,
        hitRatePct: rayHitRatePct,
      },
      calibration: {
        totalOverrides,
        autoTpToFp,
        autoFpToTp,
        confirmed: confirmedOverrides,
        persistentRuleScopes: Number(overrideStatsCountRes?.cnt ?? 0),
      },
    },
    accounts,
    d1: {
      databaseId: env.D1_DATABASE_ID,
      sizeBytes: d1Meta.sizeBytes,
      capBytes: D1_CAP_BYTES,
      utilizationPct,
      tables: tableCountsRows.map((t) => ({
        name: t.name,
        rows: Number(t.rows),
      })),
      recentAudit: auditRows,
    },
  };
}

/**
 * Sends a compact Slack/Teams/Generic JSON webhook summary when proactive scheduled SLO
 * evaluation detects critical or warning alerts (configured via ALERT_WEBHOOK_URL).
 */
export async function dispatchAlertWebhook(
  webhookUrl: string,
  payload: AdminHealthPayload,
): Promise<{ sent: boolean; status?: number; error?: string }> {
  const actionable = payload.alerts.filter((a) => a.severity === "critical" || a.severity === "warning");
  if (actionable.length === 0) return { sent: false };

  const lines = actionable.map((a) => `[${a.severity.toUpperCase()}] ${a.title}: ${a.detail}`);
  const body = {
    text: `Cloudflare WAF Analyzer (${payload.overallStatus.toUpperCase()}): ${actionable.length} active alert(s)\n${lines.join("\n")}`,
    status: payload.overallStatus,
    generatedAt: payload.generatedAt,
    alerts: actionable,
    adminUrl: payload.platform.analystUrl.replace("analyzer.", "admin."),
  };

  try {
    const res = await fetch(webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return { sent: res.ok, status: res.status, error: res.ok ? undefined : `HTTP ${res.status}` };
  } catch (err) {
    return { sent: false, error: err instanceof Error ? err.message : String(err) };
  }
}
