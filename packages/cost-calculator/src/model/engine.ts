import {
  BYTES_PER_GB,
  CLOUDFLARE_RATES,
  DAYS_PER_MONTH,
  HTTP_FILTER_MODES,
  PLATFORM_LIMITS,
  SECONDS_PER_MONTH,
  WORKERS_AI_MODELS,
} from "./rates";
import type {
  CalculatorInput,
  CapacityAlert,
  CostEstimate,
  CostLineItem,
  DerivedVolumes,
  OptimizationDelta,
} from "./types";

const BURST_MULTIPLIER = 5;
const MANAGED_WAF_SHARE_OF_FIREWALL = 0.35;
const CANARY_SHARE_OF_FIREWALL = 0.12;
const QUEUE_EVENTS_PER_MSG = 40;
const VERDICT_ROW_BYTES = 700;
const WORKFLOW_STATE_KB = 12;
const D1_HOT_RETENTION_DAYS = 7; // Long-term history lives in Basin waf.verdicts; D1 holds 7d hot ops window
const ROLLUP_QUERIES_PER_MONTH = DAYS_PER_MONTH * 24 * 4; // every 15 minutes = 2,880
const AI_INPUT_TOKENS_PER_EVAL = 900;
const AI_OUTPUT_TOKENS_PER_EVAL = 220;

function finiteClamp(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, value));
}

export function sanitizeInput(input: CalculatorInput): CalculatorInput {
  return {
    ...input,
    accounts: Math.round(finiteClamp(input.accounts, 1, 1_000, 1)),
    zones: Math.round(finiteClamp(input.zones, 1, 100_000, 1)),
    rawHttpRequestsPerZonePerDay: finiteClamp(input.rawHttpRequestsPerZonePerDay, 0, 1e12, 0),
    firewallEventsPerZonePerDay: finiteClamp(input.firewallEventsPerZonePerDay, 0, 1e11, 0),
    uniqueWorkflowsPerZonePerDay: finiteClamp(input.uniqueWorkflowsPerZonePerDay, 0, 1e8, 0),
    monthlyRawHttpRequests: finiteClamp(input.monthlyRawHttpRequests, 0, 1e15, 0),
    monthlyFirewallEvents: finiteClamp(input.monthlyFirewallEvents, 0, 1e14, 0),
    monthlyUniqueWorkflows: finiteClamp(input.monthlyUniqueWorkflows, 0, 1e11, 0),
    avgHttpRowBytes: finiteClamp(input.avgHttpRowBytes, 64, 65_536, 550),
    avgFirewallRowBytes: finiteClamp(input.avgFirewallRowBytes, 64, 65_536, 750),
    parquetCompressionRatio: finiteClamp(input.parquetCompressionRatio, 1, 25, 6.5),
    icebergRetentionDays: Math.round(finiteClamp(input.icebergRetentionDays, 1, 365, 30)),
    workflowRetentionDays: finiteClamp(input.workflowRetentionDays, 0.25, 30, 1),
    customHttpKeepPct: finiteClamp(input.customHttpKeepPct, 0, 100, 10),
    ambiguousWorkflowPct: finiteClamp(input.ambiguousWorkflowPct, 0, 100, 10),
    dashboardSqlQueriesPerDay: finiteClamp(input.dashboardSqlQueriesPerDay, 0, 1e6, 0),
    avgDashboardScanGb: finiteClamp(input.avgDashboardScanGb, 0.01, 10_000, 0.5),
  };
}

export function getHttpKeepRatio(input: CalculatorInput): number {
  if (input.httpFilterMode === "custom") {
    return finiteClamp(input.customHttpKeepPct, 0, 100, 10) / 100;
  }
  return HTTP_FILTER_MODES[input.httpFilterMode].keepRatio;
}

function resolveVolumes(input: CalculatorInput): DerivedVolumes {
  const { accounts, zones } = input;
  const keepRatio = getHttpKeepRatio(input);
  const compression = input.parquetCompressionRatio;
  const retentionFactor = input.icebergRetentionDays / DAYS_PER_MONTH;

  const monthlyRawHttpRequests =
    input.volumeInputMode === "monthly_totals"
      ? input.monthlyRawHttpRequests
      : input.rawHttpRequestsPerZonePerDay * zones * DAYS_PER_MONTH;

  const monthlyFirewallEvents =
    input.volumeInputMode === "monthly_totals"
      ? input.monthlyFirewallEvents
      : input.firewallEventsPerZonePerDay * zones * DAYS_PER_MONTH;

  const monthlyWorkflows =
    input.volumeInputMode === "monthly_totals"
      ? input.monthlyUniqueWorkflows
      : input.uniqueWorkflowsPerZonePerDay * zones * DAYS_PER_MONTH;

  const monthlyFilteredHttpRequests = monthlyRawHttpRequests * keepRatio;
  const monthlyManagedWafEvents = monthlyFirewallEvents * MANAGED_WAF_SHARE_OF_FIREWALL;
  const monthlyCanaryEvents = monthlyFirewallEvents * CANARY_SHARE_OF_FIREWALL;
  const aiRatio = input.workersAiModel === "disabled" ? 0 : input.ambiguousWorkflowPct / 100;
  const monthlyAiEscalations = monthlyWorkflows * aiRatio;

  const monthlyRawHttpGb = (monthlyRawHttpRequests * input.avgHttpRowBytes) / BYTES_PER_GB;
  const monthlyFilteredHttpGb = (monthlyFilteredHttpRequests * input.avgHttpRowBytes) / BYTES_PER_GB;
  const monthlyFirewallGb = (monthlyFirewallEvents * input.avgFirewallRowBytes) / BYTES_PER_GB;
  const monthlyCanaryGb = (monthlyCanaryEvents * 420) / BYTES_PER_GB;
  const monthlyVerdictsGb = (monthlyWorkflows * VERDICT_ROW_BYTES) / BYTES_PER_GB;

  // Fan-out pipeline bills SQL transform ONCE on firewall_events_stream,
  // while sink egress bills uncompressed bytes written to both sinks.
  const totalBasinSqlTransformGb =
    monthlyFilteredHttpGb + monthlyFirewallGb + monthlyVerdictsGb;
  const totalBasinSinkUncompressedGb =
    monthlyFilteredHttpGb + monthlyFirewallGb + monthlyCanaryGb + monthlyVerdictsGb;

  const monthlyCompressedWrittenGb = totalBasinSinkUncompressedGb / compression;
  const steadyStateR2Gb = monthlyCompressedWrittenGb * retentionFactor;

  // D1 holds a rolling 7-day operational window of incidents + judge votes + hot caches
  const d1StorageGb = Math.max(
    0.05,
    (monthlyWorkflows * (D1_HOT_RETENTION_DAYS / DAYS_PER_MONTH) * 4_500) / BYTES_PER_GB,
  );

  // Basin SQL scan calculation (respecting 10 MB per-query billing floor)
  const minScan = CLOUDFLARE_RATES.basinSql.minQueryScanGb;
  const monthlyCompressedHttpGb = monthlyFilteredHttpGb / compression;

  // 1. Population baseline + RayID enrichment queries
  let populationAndRayQueries = 0;
  let populationAndRayScannedGb = 0;
  if (input.enableD1PopulationRollup) {
    // 2,880 15-min incremental rollups + 2% cache-miss fallback RayID lookups
    const rollupSliceGb = Math.max(minScan, monthlyCompressedHttpGb / ROLLUP_QUERIES_PER_MONTH);
    const cacheMissQueries = monthlyWorkflows * 0.02;
    populationAndRayQueries = ROLLUP_QUERIES_PER_MONTH + cacheMissQueries;
    populationAndRayScannedGb =
      ROLLUP_QUERIES_PER_MONTH * rollupSliceGb + cacheMissQueries * minScan;
  } else {
    // Naive mode: every Workflow runs a 24h zone population scan + 5-min RayID scan
    const pruned24hScanGb = Math.max(
      minScan,
      Math.min(0.25, (monthlyCompressedHttpGb / DAYS_PER_MONTH) / Math.max(1, zones * 0.15)),
    );
    populationAndRayQueries = monthlyWorkflows * 2;
    populationAndRayScannedGb = monthlyWorkflows * (pruned24hScanGb + minScan);
  }

  // 2. Cross-account canary lookups
  let canaryQueries = 0;
  let canaryScannedGb = 0;
  if (!input.enableD1HotCanaryCache) {
    const canary6hCompressedGb = (monthlyCanaryGb / compression) / (DAYS_PER_MONTH * 4);
    const perQueryCanaryGb = Math.max(minScan, canary6hCompressedGb);
    canaryQueries = monthlyWorkflows;
    canaryScannedGb = monthlyWorkflows * perQueryCanaryGb;
  }

  // 3. Dashboard interactive SQL + CVE retroactive hunts
  const dashboardQueries = input.dashboardSqlQueriesPerDay * DAYS_PER_MONTH;
  const dashboardScannedGb =
    dashboardQueries * Math.max(minScan, input.avgDashboardScanGb);

  const totalBasinSqlQueries =
    populationAndRayQueries + canaryQueries + dashboardQueries;
  const totalBasinSqlScannedGb =
    populationAndRayScannedGb + canaryScannedGb + dashboardScannedGb;

  const avgWorkflowsPerSec = monthlyWorkflows / SECONDS_PER_MONTH;
  const peakWorkflowsPerSec = avgWorkflowsPerSec * BURST_MULTIPLIER;

  const monthlyQueueMessages = monthlyManagedWafEvents / QUEUE_EVENTS_PER_MSG;
  const peakQueueMsgsPerSec = (monthlyQueueMessages / SECONDS_PER_MONTH) * BURST_MULTIPLIER;

  const avgStreamMbPerSec = (totalBasinSqlTransformGb * 1000) / SECONDS_PER_MONTH;
  const peakStreamMbPerSec = avgStreamMbPerSec * BURST_MULTIPLIER;

  return {
    monthlyRawHttpRequests,
    monthlyFilteredHttpRequests,
    monthlyFirewallEvents,
    monthlyManagedWafEvents,
    monthlyCanaryEvents,
    monthlyWorkflows,
    monthlyAiEscalations,
    monthlyRawHttpGb,
    monthlyFilteredHttpGb,
    monthlyFirewallGb,
    monthlyCanaryGb,
    monthlyVerdictsGb,
    totalBasinSqlTransformGb,
    totalBasinSinkUncompressedGb,
    steadyStateR2Gb,
    d1StorageGb,
    totalBasinSqlScannedGb,
    totalBasinSqlQueries,
    avgWorkflowsPerSec,
    peakWorkflowsPerSec,
    peakQueueMsgsPerSec,
    peakStreamMbPerSec,
    logpushJobsTotal: accounts * 2,
  };
}

function joinParts(parts: Array<string | false | null | undefined>, fallback = "$0.00 (in free tier)"): string {
  const active = parts.filter((p): p is string => Boolean(p));
  return active.length > 0 ? active.join(" · ") : fallback;
}

function calculateCoreLineItems(
  input: CalculatorInput,
  v: DerivedVolumes,
): Omit<CostLineItem, "sharePct">[] {
  const items: Omit<CostLineItem, "sharePct">[] = [];
  const aiRatio = input.workersAiModel === "disabled" ? 0 : input.ambiguousWorkflowPct / 100;

  // 1. Workers Paid (Ingestion HTTP batches + Queue consumer + Workflow invocations + RPC judges + Dashboard)
  const logpushBatches =
    (v.monthlyFilteredHttpRequests + v.monthlyFirewallEvents) / 8_000;
  const queueConsumerBatches = (v.monthlyManagedWafEvents / QUEUE_EVENTS_PER_MSG) / 50;
  const dashboardApiReqs = Math.max(10_000, input.dashboardSqlQueriesPerDay * DAYS_PER_MONTH * 20);
  const totalWorkerRequests =
    logpushBatches + queueConsumerBatches + v.monthlyWorkflows + dashboardApiReqs;

  const totalCpuMs =
    (v.monthlyFilteredHttpRequests + v.monthlyFirewallEvents) * 0.04 +
    v.monthlyWorkflows * 12;

  const billableReqs = Math.max(0, totalWorkerRequests - CLOUDFLARE_RATES.workers.includedRequests);
  const billableCpuMs = Math.max(0, totalCpuMs - CLOUDFLARE_RATES.workers.includedCpuMs);
  const workersCost =
    CLOUDFLARE_RATES.workers.baseMonthlyUsd +
    (billableReqs / 1_000_000) * CLOUDFLARE_RATES.workers.usdPerMillionRequests +
    (billableCpuMs / 1_000_000) * CLOUDFLARE_RATES.workers.usdPerMillionCpuMs;

  items.push({
    id: "workers",
    service: "Workers Paid (Compute & RPC)",
    category: "compute",
    usageSummary: `${formatCompact(totalWorkerRequests)} reqs · ${formatCompact(totalCpuMs)} CPU ms`,
    freeTierNote: "$5 base incl. 10M reqs & 30M CPU ms",
    billableSummary: joinParts(
      [
        "$5.00 base",
        billableReqs > 0 && `${formatCompact(billableReqs)} reqs`,
        billableCpuMs > 0 && `${formatCompact(billableCpuMs)} CPU ms`,
      ],
      "$5.00 base",
    ),
    monthlyUsd: workersCost,
  });

  // 2. Logpush SQL Transformers (optional — $0 when using native Logpush `filter`)
  if (input.useLogpushSqlTransformer) {
    const includedGb = input.accounts * CLOUDFLARE_RATES.logpushTransformers.includedGbPerAccount;
    const rawInputGb = v.monthlyRawHttpGb + v.monthlyFirewallGb;
    const billableGb = Math.max(0, rawInputGb - includedGb);
    const transformerCost = billableGb * CLOUDFLARE_RATES.logpushTransformers.usdPerGbInput;
    items.push({
      id: "logpush_transformers",
      service: "Logpush SQL Transformers",
      category: "ingest",
      usageSummary: `${formatGb(rawInputGb)} raw input`,
      freeTierNote: `${includedGb} GB/mo (${input.accounts} accts × 1 GB)`,
      billableSummary: `${formatGb(billableGb)} @ $0.04/GB`,
      monthlyUsd: transformerCost,
    });
  } else {
    items.push({
      id: "logpush_transformers",
      service: "Logpush Native Filter",
      category: "ingest",
      usageSummary: `${formatGb(v.monthlyRawHttpGb)} filtered at edge`,
      freeTierNote: "Included free on Enterprise",
      billableSummary: "$0.00 (native JSON filter)",
      monthlyUsd: 0,
    });
  }

  // 3. Basin Pipelines (SQL transforms + Iceberg sinks)
  const billableSqlTransformGb = Math.max(
    0,
    v.totalBasinSqlTransformGb - CLOUDFLARE_RATES.basinPipelines.includedSqlTransformGb,
  );
  const billableSinkGb = Math.max(
    0,
    v.totalBasinSinkUncompressedGb - CLOUDFLARE_RATES.basinPipelines.includedSinkGb,
  );
  const basinPipelinesCost =
    billableSqlTransformGb * CLOUDFLARE_RATES.basinPipelines.usdPerGbSqlTransform +
    billableSinkGb * CLOUDFLARE_RATES.basinPipelines.usdPerGbIcebergSink;

  items.push({
    id: "basin_pipelines",
    service: "Basin Pipelines (SQL + Iceberg Sinks)",
    category: "ingest",
    usageSummary: `${formatGb(v.totalBasinSqlTransformGb)} SQL · ${formatGb(v.totalBasinSinkUncompressedGb)} sink (uncomp.)`,
    freeTierNote: "50 GB SQL + 50 GB sink included",
    billableSummary: joinParts([
      billableSqlTransformGb > 0 && `${formatGb(billableSqlTransformGb)} @ $0.04`,
      billableSinkGb > 0 && `${formatGb(billableSinkGb)} @ $0.06`,
    ]),
    monthlyUsd: basinPipelinesCost,
  });

  // 4. R2 Standard Storage & Operations
  const monthlyFilesWritten = Math.max(
    DAYS_PER_MONTH * 24 * 60 * 4 * 0.25,
    (v.totalBasinSinkUncompressedGb / input.parquetCompressionRatio) / 0.08,
  );
  const r2ClassAOps = monthlyFilesWritten * 2.2;
  const r2ClassBOps = v.totalBasinSqlQueries * 6 + monthlyFilesWritten * 2;

  const billableR2Gb = Math.max(0, v.steadyStateR2Gb - CLOUDFLARE_RATES.r2.includedStorageGbMonth);
  const billableClassA = Math.max(0, r2ClassAOps - CLOUDFLARE_RATES.r2.includedClassAOps);
  const billableClassB = Math.max(0, r2ClassBOps - CLOUDFLARE_RATES.r2.includedClassBOps);
  const r2Cost =
    billableR2Gb * CLOUDFLARE_RATES.r2.usdPerGbMonth +
    (billableClassA / 1_000_000) * CLOUDFLARE_RATES.r2.usdPerMillionClassAOps +
    (billableClassB / 1_000_000) * CLOUDFLARE_RATES.r2.usdPerMillionClassBOps;

  items.push({
    id: "r2",
    service: `R2 Storage (${input.icebergRetentionDays}d Parquet+Zstd)`,
    category: "storage",
    usageSummary: `${formatGb(v.steadyStateR2Gb)} stored · ${formatCompact(r2ClassAOps)} A / ${formatCompact(r2ClassBOps)} B ops`,
    freeTierNote: "10 GB + 1M Class A + 10M Class B",
    billableSummary: joinParts([
      billableR2Gb > 0 && `${formatGb(billableR2Gb)} @ $0.015/GB`,
      billableClassA > 0 && `${formatCompact(billableClassA)} A ops`,
      billableClassB > 0 && `${formatCompact(billableClassB)} B ops`,
    ]),
    monthlyUsd: r2Cost,
  });

  // 5. Basin Catalog (Metadata ops + automatic compaction)
  const sinkCommitOps = DAYS_PER_MONTH * 24 * 60 * 4;
  const catalogOps = sinkCommitOps + v.totalBasinSqlQueries;
  const compactionGb = v.totalBasinSinkUncompressedGb / input.parquetCompressionRatio;
  const compactionObjects = monthlyFilesWritten;

  const billableCatalogOps = Math.max(
    0,
    catalogOps - CLOUDFLARE_RATES.basinCatalog.includedCatalogOps,
  );
  const billableCompactionGb = Math.max(
    0,
    compactionGb - CLOUDFLARE_RATES.basinCatalog.includedCompactionGb,
  );
  const billableCompactionObjs = Math.max(
    0,
    compactionObjects - CLOUDFLARE_RATES.basinCatalog.includedCompactionObjects,
  );
  const basinCatalogCost =
    (billableCatalogOps / 1_000_000) * CLOUDFLARE_RATES.basinCatalog.usdPerMillionCatalogOps +
    billableCompactionGb * CLOUDFLARE_RATES.basinCatalog.usdPerGbCompaction +
    (billableCompactionObjs / 1_000_000) *
      CLOUDFLARE_RATES.basinCatalog.usdPerMillionCompactionObjects;

  items.push({
    id: "basin_catalog",
    service: "Basin Catalog (Iceberg Ops & Compaction)",
    category: "storage",
    usageSummary: `${formatCompact(catalogOps)} ops · ${formatGb(compactionGb)} compacted`,
    freeTierNote: "1M ops + 10 GB + 1M objects included",
    billableSummary: joinParts([
      billableCatalogOps > 0 && `${formatCompact(billableCatalogOps)} ops`,
      billableCompactionGb > 0 && `${formatGb(billableCompactionGb)} compacted`,
      billableCompactionObjs > 0 && `${formatCompact(billableCompactionObjs)} objs`,
    ]),
    monthlyUsd: basinCatalogCost,
  });

  // 6. Basin SQL (Data scanned compressed, 10 MB floor per query)
  const billableSqlScanGb = Math.max(
    0,
    v.totalBasinSqlScannedGb - CLOUDFLARE_RATES.basinSql.includedScannedGb,
  );
  const basinSqlCost = billableSqlScanGb * CLOUDFLARE_RATES.basinSql.usdPerGbScanned;

  items.push({
    id: "basin_sql",
    service: "Basin SQL (Analytics & Enrichment)",
    category: "analytics",
    usageSummary: `${formatCompact(v.totalBasinSqlQueries)} queries · ${formatGb(v.totalBasinSqlScannedGb)} scanned`,
    freeTierNote: "10 GB scanned included (10 MB/query min)",
    billableSummary: joinParts([
      billableSqlScanGb > 0 && `${formatGb(billableSqlScanGb)} @ $0.0025/GB`,
    ]),
    monthlyUsd: basinSqlCost,
  });

  // 7. Cloudflare Workflows (6 base steps matching ARCHITECTURE.md + conditional AI step)
  const avgStepsPerWorkflow = 6 + aiRatio;
  const totalWorkflowSteps = v.monthlyWorkflows * avgStepsPerWorkflow;
  const workflowStorageGbMonth =
    (v.monthlyWorkflows * (input.workflowRetentionDays / DAYS_PER_MONTH) * WORKFLOW_STATE_KB) /
    1_000_000;

  const billableSteps = Math.max(0, totalWorkflowSteps - CLOUDFLARE_RATES.workflows.includedSteps);
  const billableWfStorageGb = Math.max(
    0,
    workflowStorageGbMonth - CLOUDFLARE_RATES.workflows.includedStorageGbMonth,
  );
  const workflowsCost =
    (billableSteps / 100_000) * CLOUDFLARE_RATES.workflows.usdPer100kSteps +
    billableWfStorageGb * CLOUDFLARE_RATES.workflows.usdPerGbMonthStorage;

  items.push({
    id: "workflows",
    service: `Workflows (${input.workflowRetentionDays}d retention)`,
    category: "compute",
    usageSummary: `${formatCompact(v.monthlyWorkflows)} runs · ${formatCompact(totalWorkflowSteps)} steps · ${formatGb(workflowStorageGbMonth)}`,
    freeTierNote: "500k steps + 1 GB-mo storage included",
    billableSummary: joinParts([
      billableSteps > 0 && `${formatCompact(billableSteps)} steps @ $0.80/100k`,
      billableWfStorageGb > 0 && `${formatGb(billableWfStorageGb)} storage`,
    ]),
    monthlyUsd: workflowsCost,
  });

  // 8. Cloudflare Queues (40 events packed per <=64KB message)
  const queueMessages = v.monthlyManagedWafEvents / QUEUE_EVENTS_PER_MSG;
  const queueOps = queueMessages * CLOUDFLARE_RATES.queues.opsPerMessageUnder64Kb;
  const billableQueueOps = Math.max(0, queueOps - CLOUDFLARE_RATES.queues.includedOps);
  const queuesCost = (billableQueueOps / 1_000_000) * CLOUDFLARE_RATES.queues.usdPerMillionOps;

  items.push({
    id: "queues",
    service: "Queues (Triage Buffer)",
    category: "compute",
    usageSummary: `${formatCompact(queueMessages)} msgs · ${formatCompact(queueOps)} ops`,
    freeTierNote: "1M ops included (3 ops/msg <= 64 KB)",
    billableSummary: joinParts([
      billableQueueOps > 0 && `${formatCompact(billableQueueOps)} ops @ $0.40/M`,
    ]),
    monthlyUsd: queuesCost,
  });

  // 9. Durable Objects (SQLite IncidentCoalescer — 1 DO per zone, batched RPCs)
  const doRequests = queueMessages;
  const doGbSeconds =
    doRequests * 0.012 * CLOUDFLARE_RATES.durableObjects.memoryGbPerObject;
  const doRowsWritten = v.monthlyWorkflows * 2 + doRequests;
  const billableDoReqs = Math.max(0, doRequests - CLOUDFLARE_RATES.durableObjects.includedRequests);
  const billableDoGbSec = Math.max(
    0,
    doGbSeconds - CLOUDFLARE_RATES.durableObjects.includedGbSeconds,
  );
  const billableDoWrites = Math.max(
    0,
    doRowsWritten - CLOUDFLARE_RATES.durableObjects.includedRowsWritten,
  );
  const doCost =
    (billableDoReqs / 1_000_000) * CLOUDFLARE_RATES.durableObjects.usdPerMillionRequests +
    (billableDoGbSec / 1_000_000) * CLOUDFLARE_RATES.durableObjects.usdPerMillionGbSeconds +
    (billableDoWrites / 1_000_000) * CLOUDFLARE_RATES.durableObjects.usdPerMillionRowsWritten;

  items.push({
    id: "durable_objects",
    service: "Durable Objects (Incident Coalescer)",
    category: "compute",
    usageSummary: `${formatCompact(doRequests)} RPCs · ${formatCompact(doGbSeconds)} GB-s`,
    freeTierNote: "1M reqs + 400k GB-s + 50M writes incl.",
    billableSummary: joinParts([
      billableDoReqs > 0 && `${formatCompact(billableDoReqs)} reqs`,
      billableDoGbSec > 0 && `${formatCompact(billableDoGbSec)} GB-s`,
      billableDoWrites > 0 && `${formatCompact(billableDoWrites)} writes`,
    ]),
    monthlyUsd: doCost,
  });

  // 10. D1 Operational DB (7d hot window: 1 incident + 6 base judge votes + AI vote + deduped hot caches)
  const incidentWrites = v.monthlyWorkflows * (7 + aiRatio);
  const hotRayWrites = input.enableD1PopulationRollup ? v.monthlyWorkflows * 1.5 : 0;
  const hotCanaryWrites = input.enableD1HotCanaryCache ? v.monthlyCanaryEvents * 0.1 : 0;
  const rollupWrites = input.enableD1PopulationRollup ? ROLLUP_QUERIES_PER_MONTH * 120 : 0;
  const totalD1Writes = incidentWrites + hotRayWrites + hotCanaryWrites + rollupWrites;
  const totalD1Reads = v.monthlyWorkflows * 25 + dashboardApiReqs * 200;

  const billableD1Writes = Math.max(0, totalD1Writes - CLOUDFLARE_RATES.d1.includedRowsWritten);
  const billableD1Reads = Math.max(0, totalD1Reads - CLOUDFLARE_RATES.d1.includedRowsRead);
  const billableD1Storage = Math.max(0, v.d1StorageGb - CLOUDFLARE_RATES.d1.includedStorageGbMonth);
  const d1Cost =
    (billableD1Writes / 1_000_000) * CLOUDFLARE_RATES.d1.usdPerMillionRowsWritten +
    (billableD1Reads / 1_000_000) * CLOUDFLARE_RATES.d1.usdPerMillionRowsRead +
    billableD1Storage * CLOUDFLARE_RATES.d1.usdPerGbMonthStorage;

  items.push({
    id: "d1",
    service: `D1 Operational DB (${D1_HOT_RETENTION_DAYS}d Hot Window)`,
    category: "storage",
    usageSummary: `${formatCompact(totalD1Writes)} writes · ${formatCompact(totalD1Reads)} reads · ${formatGb(v.d1StorageGb)}`,
    freeTierNote: "25B reads + 50M writes + 5 GB incl.",
    billableSummary: joinParts([
      billableD1Writes > 0 && `${formatCompact(billableD1Writes)} writes @ $1/M`,
      billableD1Reads > 0 && `${formatCompact(billableD1Reads)} reads`,
      billableD1Storage > 0 && `${formatGb(billableD1Storage)} storage @ $0.75/GB`,
    ]),
    monthlyUsd: d1Cost,
  });

  // 11. Workers AI (Conditional ambiguous payload judge)
  const model = WORKERS_AI_MODELS[input.workersAiModel];
  const monthlyFreeAiUsd =
    ((CLOUDFLARE_RATES.workersAi.freeNeuronsPerDay * DAYS_PER_MONTH) / 1_000) *
    CLOUDFLARE_RATES.workersAi.usdPer1000Neurons;
  const inputTokensM = (v.monthlyAiEscalations * AI_INPUT_TOKENS_PER_EVAL) / 1_000_000;
  const outputTokensM = (v.monthlyAiEscalations * AI_OUTPUT_TOKENS_PER_EVAL) / 1_000_000;
  const rawAiUsd =
    inputTokensM * model.inputPerMillionUsd + outputTokensM * model.outputPerMillionUsd;
  const workersAiCost = input.workersAiModel === "disabled" ? 0 : Math.max(0, rawAiUsd - monthlyFreeAiUsd);

  items.push({
    id: "workers_ai",
    service: `Workers AI (${model.id === "disabled" ? "Off" : model.id.split("/").pop()})`,
    category: "ai",
    usageSummary:
      input.workersAiModel === "disabled"
        ? "Disabled"
        : `${formatCompact(v.monthlyAiEscalations)} evals (${inputTokensM.toFixed(1)}M in / ${outputTokensM.toFixed(1)}M out)`,
    freeTierNote: "10k Neurons/day (~$3.30/mo) included",
    billableSummary:
      input.workersAiModel === "disabled"
        ? "$0.00"
        : `$${model.inputPerMillionUsd}/M in · $${model.outputPerMillionUsd}/M out`,
    monthlyUsd: workersAiCost,
  });

  return items;
}

function buildAlerts(
  input: CalculatorInput,
  v: DerivedVolumes,
  items: CostLineItem[],
): CapacityAlert[] {
  const alerts: CapacityAlert[] = [];

  if (input.useLogpushSqlTransformer) {
    alerts.push({
      severity: "critical",
      title: "Paid Logpush SQL Transformer Enabled ($0.04/GB raw)",
      detail:
        "Switching to native Logpush JSON `filter` performs the exact same filtering for $0 on Enterprise accounts.",
    });
  }

  if (!input.enableD1PopulationRollup) {
    alerts.push({
      severity: "critical",
      title: "Per-Workflow 24h Basin SQL Scans Active",
      detail:
        "Enabling the 15-minute D1 Population Rollup + Hot RayID Cache eliminates millions of Basin SQL scans per month.",
    });
  }

  if (v.d1StorageGb > PLATFORM_LIMITS.d1MaxStorageGbPerDb) {
    alerts.push({
      severity: "critical",
      title: `D1 Storage (${formatGb(v.d1StorageGb)}) Exceeds 10 GB Single-DB Hard Limit`,
      detail:
        "Shard D1 operational databases per source account (Workers Paid includes 100,000 D1 DBs free) or tighten D1 incident TTL below 7 days while retaining 30d+ in Basin waf.verdicts.",
    });
  } else if (v.d1StorageGb >= PLATFORM_LIMITS.d1MaxStorageGbPerDb * 0.7) {
    alerts.push({
      severity: "warn",
      title: `D1 Storage Approaching 10 GB Single-DB Cap (${formatGb(v.d1StorageGb)} / 10 GB)`,
      detail:
        "Plan per-account D1 database sharding before scaling further to stay safely below the 10 GB per-DB hard limit.",
    });
  }

  const pipelineItem = items.find((i) => i.id === "basin_pipelines");
  if (
    pipelineItem &&
    pipelineItem.sharePct >= 55 &&
    getHttpKeepRatio(input) > HTTP_FILTER_MODES.security_first.keepRatio
  ) {
    alerts.push({
      severity: "warn",
      title: `Basin Pipelines is ${pipelineItem.sharePct.toFixed(0)}% of your monthly bill`,
      detail:
        "Switching http_requests to the Security-First Logpush Filter (~5% kept) drops clean 200 OK traffic before Basin's $0.10/GB uncompressed ingest fee.",
    });
  }

  if (v.peakWorkflowsPerSec > PLATFORM_LIMITS.workflowsCreationPerSecPerWorkflow * 0.7) {
    alerts.push({
      severity: v.peakWorkflowsPerSec > PLATFORM_LIMITS.workflowsCreationPerSecPerWorkflow ? "critical" : "warn",
      title: `Peak Workflow Creation Rate (${v.peakWorkflowsPerSec.toFixed(1)}/s vs 100/s limit)`,
      detail:
        "Tighten IncidentCoalescer deduplication window (e.g., 15–30 min) or partition across 2 Workflow bindings to stay comfortably below the 100/sec per-Workflow limit.",
    });
  }

  if (v.peakQueueMsgsPerSec > PLATFORM_LIMITS.queuesMessagesPerSec * 0.7) {
    alerts.push({
      severity: "warn",
      title: `Peak Queue Throughput (${v.peakQueueMsgsPerSec.toFixed(0)} msg/s vs 5,000/s limit)`,
      detail:
        "Increase events packed per Queue message (up to 64 KB) or shard across 2 Triage Queues.",
    });
  }

  if (v.peakStreamMbPerSec > PLATFORM_LIMITS.basinStreamIngestGbPerSec * 1000 * 0.7) {
    alerts.push({
      severity: "warn",
      title: `Peak Basin Stream Throughput (${v.peakStreamMbPerSec.toFixed(0)} MB/s vs 1,000 MB/s limit)`,
      detail: "Shard http_requests ingestion across 2 Basin streams.",
    });
  }

  if (alerts.length === 0) {
    alerts.push({
      severity: "info",
      title: "Well Within All Cloudflare Platform Limits & Cost Best Practices",
      detail: `Peak load uses ${((v.peakWorkflowsPerSec / PLATFORM_LIMITS.workflowsCreationPerSecPerWorkflow) * 100).toFixed(1)}% of Workflow rate limit, ${((v.peakQueueMsgsPerSec / PLATFORM_LIMITS.queuesMessagesPerSec) * 100).toFixed(2)}% of Queue limit, ${formatGb(v.d1StorageGb)} / 10 GB D1, and ${v.logpushJobsTotal} account-scoped Logpush jobs total.`,
    });
  }

  return alerts;
}

export function calculateCost(rawInput: CalculatorInput): CostEstimate {
  const input = sanitizeInput(rawInput);
  const volumes = resolveVolumes(input);
  const rawItems = calculateCoreLineItems(input, volumes);
  const totalMonthlyUsd = rawItems.reduce((sum, item) => sum + item.monthlyUsd, 0);

  const lineItems: CostLineItem[] = rawItems.map((item) => ({
    ...item,
    sharePct: totalMonthlyUsd > 0 ? (item.monthlyUsd / totalMonthlyUsd) * 100 : 0,
  }));

  // Standard baseline: Dynamic-Only (25%), Llama 3.3 70B, D1 population rollup ON, hot canary cache OFF
  const baselineInput: CalculatorInput = {
    ...input,
    httpFilterMode: "dynamic_only",
    useLogpushSqlTransformer: false,
    enableD1PopulationRollup: true,
    enableD1HotCanaryCache: false,
    workersAiModel: "llama-3.3-70b",
  };
  const baselineVolumes = resolveVolumes(baselineInput);
  const standardBaselineMonthlyUsd = calculateCoreLineItems(
    baselineInput,
    baselineVolumes,
  ).reduce((sum, item) => sum + item.monthlyUsd, 0);

  const monthlySavingsVsBaselineUsd = standardBaselineMonthlyUsd - totalMonthlyUsd;
  const savingsPctVsBaseline =
    standardBaselineMonthlyUsd > 0
      ? (monthlySavingsVsBaselineUsd / standardBaselineMonthlyUsd) * 100
      : 0;

  return {
    input,
    volumes,
    lineItems,
    totalMonthlyUsd,
    annualizedUsd: totalMonthlyUsd * 12,
    usdPerZonePerMonth: totalMonthlyUsd / input.zones,
    usdPerAccountPerMonth: totalMonthlyUsd / input.accounts,
    standardBaselineMonthlyUsd,
    monthlySavingsVsBaselineUsd,
    savingsPctVsBaseline,
    alerts: buildAlerts(input, volumes, lineItems),
  };
}

/**
 * Computes exact marginal monthly savings for each optimization lever relative to the active configuration.
 */
export function computeOptimizationDeltas(rawInput: CalculatorInput): OptimizationDelta[] {
  const input = sanitizeInput(rawInput);
  const evalTotal = (override: Partial<CalculatorInput>) => {
    const merged = sanitizeInput({ ...input, ...override });
    const v = resolveVolumes(merged);
    return calculateCoreLineItems(merged, v).reduce((s, i) => s + i.monthlyUsd, 0);
  };

  const currentTotal = evalTotal({});

  // Security-First filter: when ON compare vs dynamic_only; when OFF compare active mode vs security_first
  const isSecurityFirst = input.httpFilterMode === "security_first";
  const securityFirstSavings = isSecurityFirst
    ? evalTotal({ httpFilterMode: "dynamic_only" }) - currentTotal
    : currentTotal - evalTotal({ httpFilterMode: "security_first" });

  const rollupSavings =
    evalTotal({ enableD1PopulationRollup: false }) -
    evalTotal({ enableD1PopulationRollup: true });

  const canaryCacheSavings =
    evalTotal({ enableD1HotCanaryCache: false }) -
    evalTotal({ enableD1HotCanaryCache: true });

  const nativeFilterSavings =
    evalTotal({ useLogpushSqlTransformer: true }) -
    evalTotal({ useLogpushSqlTransformer: false });

  const aiDisabled = input.workersAiModel === "disabled";
  const isLightweightAi =
    input.workersAiModel === "gemma-4-26b" || input.workersAiModel === "qwen3-30b";
  const gemmaSavings = aiDisabled
    ? 0
    : isLightweightAi
      ? evalTotal({ workersAiModel: "llama-3.3-70b" }) - currentTotal
      : currentTotal - evalTotal({ workersAiModel: "gemma-4-26b" });

  return [
    {
      id: "security_first",
      label: "Security-First Logpush Filter (~5% vs Dynamic)",
      enabled: isSecurityFirst,
      monthlySavingsUsd: securityFirstSavings,
      applicable: true,
    },
    {
      id: "d1_rollup",
      label: "D1 15-Min Population Rollup & Hot RayID Cache",
      enabled: input.enableD1PopulationRollup,
      monthlySavingsUsd: rollupSavings,
      applicable: true,
    },
    {
      id: "d1_canary",
      label: "D1 6h Hot Canary IP Summary Cache",
      enabled: input.enableD1HotCanaryCache,
      monthlySavingsUsd: canaryCacheSavings,
      applicable: true,
    },
    {
      id: "native_filter",
      label: "Free Native Logpush Filter (vs $0.04/GB SQL Transformer)",
      enabled: !input.useLogpushSqlTransformer,
      monthlySavingsUsd: nativeFilterSavings,
      applicable: true,
    },
    {
      id: "gemma_ai",
      label: "Gemma 4 26B / Qwen3 30B (vs Llama 3.3 70B)",
      enabled: isLightweightAi,
      monthlySavingsUsd: gemmaSavings,
      applicable: !aiDisabled,
      note: aiDisabled ? "Workers AI disabled ($0/mo)" : undefined,
    },
  ];
}

export function generateScaleCurve(
  rawInput: CalculatorInput,
  zonePoints: number[],
): Array<{ zones: number; standardUsd: number; optimizedUsd: number; currentUsd: number }> {
  const input = sanitizeInput(rawInput);
  const baseZones = input.zones;
  return zonePoints.map((z) => {
    const safeZ = Math.max(1, Math.round(z));
    const scale = safeZ / baseZones;
    const scaled: CalculatorInput = {
      ...input,
      zones: safeZ,
      monthlyRawHttpRequests: input.monthlyRawHttpRequests * scale,
      monthlyFirewallEvents: input.monthlyFirewallEvents * scale,
      monthlyUniqueWorkflows: input.monthlyUniqueWorkflows * scale,
    };

    const currentEst = calculateCost(scaled);
    const optimizedEst = calculateCost({
      ...scaled,
      httpFilterMode: "security_first",
      useLogpushSqlTransformer: false,
      enableD1PopulationRollup: true,
      enableD1HotCanaryCache: true,
      workersAiModel: "gemma-4-26b",
    });

    return {
      zones: safeZ,
      standardUsd: currentEst.standardBaselineMonthlyUsd,
      optimizedUsd: optimizedEst.totalMonthlyUsd,
      currentUsd: currentEst.totalMonthlyUsd,
    };
  });
}

export function formatUsd(amount: number): string {
  const safe = Number.isFinite(amount) ? amount : 0;
  const abs = Math.abs(safe);
  const sign = safe < 0 ? "-" : "";
  if (abs >= 1000) {
    return `${sign}$${abs.toLocaleString("en-US", { minimumFractionDigits: 0, maximumFractionDigits: 0 })}`;
  }
  return `${sign}$${abs.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

export function formatCompact(value: number): string {
  const safe = Number.isFinite(value) ? value : 0;
  if (safe >= 1_000_000_000) return `${(safe / 1_000_000_000).toFixed(2)}B`;
  if (safe >= 1_000_000) return `${(safe / 1_000_000).toFixed(2)}M`;
  if (safe >= 1_000) return `${(safe / 1_000).toFixed(1)}k`;
  return Math.round(safe).toString();
}

export function formatGb(gb: number): string {
  const safe = Number.isFinite(gb) ? gb : 0;
  if (safe >= 1_000) return `${(safe / 1_000).toFixed(2)} TB`;
  if (safe >= 10) return `${safe.toFixed(1)} GB`;
  return `${safe.toFixed(2)} GB`;
}

export function exportMarkdownReport(estimate: CostEstimate): string {
  const { input, volumes, lineItems } = estimate;
  const rows = lineItems
    .map(
      (i) =>
        `| ${i.service} | ${i.usageSummary} | ${i.billableSummary} | ${formatUsd(i.monthlyUsd)} | ${i.sharePct.toFixed(1)}% |`,
    )
    .join("\n");

  return [
    `# WAF Analyzer — Monthly Cost Estimate`,
    ``,
    `- **Scope:** ${input.accounts} accounts · ${input.zones.toLocaleString()} zones (${volumes.logpushJobsTotal} account-scoped Logpush jobs)`,
    `- **Filtered HTTP Ingest:** ${formatGb(volumes.monthlyFilteredHttpGb)}/mo (${input.httpFilterMode})`,
    `- **Firewall Events:** ${formatCompact(volumes.monthlyFirewallEvents)}/mo (${formatGb(volumes.monthlyFirewallGb)}/mo)`,
    `- **Coalesced Workflows:** ${formatCompact(volumes.monthlyWorkflows)}/mo (${volumes.peakWorkflowsPerSec.toFixed(1)} peak/s)`,
    `- **Estimated Monthly Total:** **${formatUsd(estimate.totalMonthlyUsd)}/mo** (${formatUsd(estimate.usdPerZonePerMonth)}/zone · ${formatUsd(estimate.annualizedUsd)}/yr)`,
    `- **Savings vs. Standard Dynamic Baseline:** ${formatUsd(estimate.monthlySavingsVsBaselineUsd)}/mo (${estimate.savingsPctVsBaseline.toFixed(1)}%)`,
    ``,
    `| Service | Usage | Billable | Monthly Cost | Share |`,
    `| :--- | :--- | :--- | ---: | ---: |`,
    rows,
    `| **TOTAL** | | | **${formatUsd(estimate.totalMonthlyUsd)}** | **100%** |`,
  ].join("\n");
}
