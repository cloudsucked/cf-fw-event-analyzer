/**
 * Verified Cloudflare Developer Platform Rate Card & Limits (November 2026).
 * Source: https://developers.cloudflare.com/
 */

export const DAYS_PER_MONTH = 30;
export const SECONDS_PER_MONTH = DAYS_PER_MONTH * 86_400; // 2,592,000
export const BYTES_PER_GB = 1_000_000_000; // Decimal GB per Cloudflare billing

export const WORKERS_AI_MODELS = {
  "clef-inkling-2tier": {
    id: "@cf/cloudflare/clef + @cf/thinkingmachines/inkling-2-small",
    label: "Two-Tier: Clef 27B + Inkling 2 Small (Recommended)",
    // Clef ($0.24/M in, $0 out) on 100% + Inkling 2 Small ($0.30/M in, $1.00/M out) on ~25% escalations
    inputPerMillionUsd: 0.315,
    outputPerMillionUsd: 0.25,
  },
  "clef-only": {
    id: "@cf/cloudflare/clef",
    label: "Clef 27B Decision Model Only ($0 Output)",
    inputPerMillionUsd: 0.24,
    outputPerMillionUsd: 0,
  },
  "gemma-4-26b": {
    id: "@cf/google/gemma-4-26b-a4b-it",
    label: "Gemma 4 26B A4B (Budget Generalist)",
    inputPerMillionUsd: 0.1,
    outputPerMillionUsd: 0.3,
  },
  "gpt-oss-120b": {
    id: "@cf/openai/gpt-oss-120b",
    label: "OpenAI GPT-OSS 120B (High Reasoning)",
    inputPerMillionUsd: 0.35,
    outputPerMillionUsd: 0.75,
  },
  "qwen3-30b": {
    id: "@cf/qwen/qwen3-30b-a3b-fp8",
    label: "Qwen3 30B A3B FP8 (Legacy / Deprecated)",
    inputPerMillionUsd: 0.051,
    outputPerMillionUsd: 0.335,
  },
  "llama-3.3-70b": {
    id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    label: "Llama 3.3 70B FP8 Fast (Higher Cost)",
    inputPerMillionUsd: 0.293,
    outputPerMillionUsd: 2.253,
  },
  disabled: {
    id: "disabled",
    label: "Disabled (Deterministic Judges Only)",
    inputPerMillionUsd: 0,
    outputPerMillionUsd: 0,
  },
} as const;

export type WorkersAiModelKey = keyof typeof WORKERS_AI_MODELS;

export const HTTP_FILTER_MODES = {
  security_first: {
    label: "Security-First Filter (~5% kept)",
    keepRatio: 0.05,
    description:
      "Keeps 100% of SecurityAction != '', BotScore < 30, WAFAttackScore <= 80, and EdgeResponseStatus >= 400.",
  },
  dynamic_only: {
    label: "Dynamic-Only Filter (~25% kept)",
    keepRatio: 0.25,
    description: "Drops static cache hits and static asset extensions (.js/.css/.png/.webp/.woff2).",
  },
  unfiltered: {
    label: "Unfiltered (100% kept)",
    keepRatio: 1.0,
    description: "Sends all account http_requests after filter_attack_traffic (expensive at scale).",
  },
  custom: {
    label: "Custom Keep %",
    keepRatio: 0.1,
    description: "Manually set the percentage of raw HTTP requests kept by your Logpush filter.",
  },
} as const;

export type HttpFilterMode = keyof typeof HTTP_FILTER_MODES;

export const CLOUDFLARE_RATES = {
  workers: {
    baseMonthlyUsd: 5.0,
    includedRequests: 10_000_000,
    usdPerMillionRequests: 0.3,
    includedCpuMs: 30_000_000,
    usdPerMillionCpuMs: 0.02,
  },
  logpushTransformers: {
    includedGbPerAccount: 1,
    usdPerGbInput: 0.04,
  },
  basinPipelines: {
    includedSqlTransformGb: 50,
    usdPerGbSqlTransform: 0.04,
    includedSinkGb: 50,
    usdPerGbIcebergSink: 0.06,
    usdPerGbJsonSink: 0.03,
  },
  r2: {
    includedStorageGbMonth: 10,
    usdPerGbMonth: 0.015,
    includedClassAOps: 1_000_000,
    usdPerMillionClassAOps: 4.5,
    includedClassBOps: 10_000_000,
    usdPerMillionClassBOps: 0.36,
  },
  basinCatalog: {
    includedCatalogOps: 1_000_000,
    usdPerMillionCatalogOps: 9.0,
    includedCompactionGb: 10,
    usdPerGbCompaction: 0.005,
    includedCompactionObjects: 1_000_000,
    usdPerMillionCompactionObjects: 2.0,
  },
  basinSql: {
    includedScannedGb: 10,
    usdPerGbScanned: 0.0025, // $2.50 / TB
    minQueryScanGb: 0.01, // 10 MB minimum per query
  },
  workflows: {
    includedSteps: 500_000,
    usdPer100kSteps: 0.8,
    includedStorageGbMonth: 1,
    usdPerGbMonthStorage: 0.2,
  },
  queues: {
    includedOps: 1_000_000,
    usdPerMillionOps: 0.4,
    opsPerMessageUnder64Kb: 3, // write + read + delete
    maxMessageBytesSingleOp: 64_000,
  },
  durableObjects: {
    includedRequests: 1_000_000,
    usdPerMillionRequests: 0.15,
    includedGbSeconds: 400_000,
    usdPerMillionGbSeconds: 12.5,
    memoryGbPerObject: 0.128, // 128 MB billed allocation
    includedRowsRead: 25_000_000_000,
    usdPerMillionRowsRead: 0.001,
    includedRowsWritten: 50_000_000,
    usdPerMillionRowsWritten: 1.0,
    includedStorageGbMonth: 5,
    usdPerGbMonthStorage: 0.2,
  },
  d1: {
    includedRowsRead: 25_000_000_000,
    usdPerMillionRowsRead: 0.001,
    includedRowsWritten: 50_000_000,
    usdPerMillionRowsWritten: 1.0,
    includedStorageGbMonth: 5,
    usdPerGbMonthStorage: 0.75,
  },
  workersAi: {
    freeNeuronsPerDay: 10_000,
    usdPer1000Neurons: 0.011, // 10k/day * 30 = 300k neurons = $3.30/mo credit
  },
} as const;

export const PLATFORM_LIMITS = {
  workflowsCreationPerSecPerWorkflow: 100,
  workflowsCreationPerSecAccount: 300,
  workflowsConcurrentRunning: 50_000,
  queuesMessagesPerSec: 5_000,
  basinStreamIngestGbPerSec: 1.0,
  basinMaxStreamsPerAccount: 20,
  basinMaxSinksPerAccount: 20,
  basinMaxPipelinesPerAccount: 20,
  logpushMaxJobsPerAccountDataset: 125,
  d1MaxStorageGbPerDb: 10,
} as const;
