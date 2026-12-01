import type { HttpFilterMode, WorkersAiModelKey } from "./rates";

export type VolumeInputMode = "per_zone_daily" | "monthly_totals";

export interface CalculatorInput {
  /** Number of source Cloudflare Enterprise accounts */
  accounts: number;
  /** Total zones across all source accounts */
  zones: number;
  /** Choose between per-zone daily averages or pasting monthly GraphQL totals */
  volumeInputMode: VolumeInputMode;

  // --- Per-zone daily averages (used when volumeInputMode === "per_zone_daily") ---
  rawHttpRequestsPerZonePerDay: number;
  firewallEventsPerZonePerDay: number;
  uniqueWorkflowsPerZonePerDay: number;

  // --- Direct monthly totals (used when volumeInputMode === "monthly_totals") ---
  monthlyRawHttpRequests: number;
  monthlyFirewallEvents: number;
  monthlyUniqueWorkflows: number;

  // --- Record & storage geometry ---
  avgHttpRowBytes: number;
  avgFirewallRowBytes: number;
  parquetCompressionRatio: number;
  icebergRetentionDays: number;
  workflowRetentionDays: number;

  // --- Filter & Optimization levers ---
  httpFilterMode: HttpFilterMode;
  customHttpKeepPct: number; // 0..100, used when httpFilterMode === "custom"
  useLogpushSqlTransformer: boolean; // false = free native filter; true = $0.04/GB raw
  enableD1PopulationRollup: boolean; // true = 15m Basin rollup + hot RayID cache
  enableD1HotCanaryCache: boolean; // true = 6h D1 hot canary IP summary
  workersAiModel: WorkersAiModelKey;
  ambiguousWorkflowPct: number; // % of coalesced workflows escalated to Workers AI (e.g., 10)

  // --- Dashboard & ad-hoc SQL ---
  dashboardSqlQueriesPerDay: number;
  avgDashboardScanGb: number;
}

export interface CostLineItem {
  id: string;
  service: string;
  category: "ingest" | "storage" | "analytics" | "compute" | "ai";
  usageSummary: string;
  freeTierNote: string;
  billableSummary: string;
  monthlyUsd: number;
  sharePct: number;
}

export interface CapacityAlert {
  severity: "info" | "warn" | "critical";
  title: string;
  detail: string;
}

export interface OptimizationDelta {
  id: string;
  label: string;
  enabled: boolean;
  /** Positive means enabling saves USD/month; negative means enabling increases USD/month */
  monthlySavingsUsd: number;
  /** False when the lever is not applicable to the active configuration (e.g., AI disabled) */
  applicable: boolean;
  note?: string;
}

export interface DerivedVolumes {
  monthlyRawHttpRequests: number;
  monthlyFilteredHttpRequests: number;
  monthlyFirewallEvents: number;
  monthlyManagedWafEvents: number;
  monthlyCanaryEvents: number;
  monthlyWorkflows: number;
  monthlyAiEscalations: number;

  monthlyRawHttpGb: number;
  monthlyFilteredHttpGb: number;
  monthlyFirewallGb: number;
  monthlyCanaryGb: number;
  monthlyVerdictsGb: number;
  totalBasinSqlTransformGb: number;
  totalBasinSinkUncompressedGb: number;
  steadyStateR2Gb: number;
  d1StorageGb: number;
  totalBasinSqlScannedGb: number;
  totalBasinSqlQueries: number;

  avgWorkflowsPerSec: number;
  peakWorkflowsPerSec: number; // 5x burst factor
  peakQueueMsgsPerSec: number;
  peakStreamMbPerSec: number;
  logpushJobsTotal: number;
}

export interface CostEstimate {
  input: CalculatorInput;
  volumes: DerivedVolumes;
  lineItems: CostLineItem[];
  totalMonthlyUsd: number;
  annualizedUsd: number;
  usdPerZonePerMonth: number;
  usdPerAccountPerMonth: number;
  /** Comparison against standard dynamic-only filter with Llama 3.3 70B & no hot canary cache */
  standardBaselineMonthlyUsd: number;
  monthlySavingsVsBaselineUsd: number;
  savingsPctVsBaseline: number;
  alerts: CapacityAlert[];
}

export interface PresetScenario {
  id: string;
  name: string;
  subtitle: string;
  input: CalculatorInput;
}
