import type { CalculatorInput, PresetScenario } from "./types";

const BASE_OPTIMIZED: Omit<
  CalculatorInput,
  | "accounts"
  | "zones"
  | "rawHttpRequestsPerZonePerDay"
  | "firewallEventsPerZonePerDay"
  | "uniqueWorkflowsPerZonePerDay"
  | "monthlyRawHttpRequests"
  | "monthlyFirewallEvents"
  | "monthlyUniqueWorkflows"
> = {
  volumeInputMode: "per_zone_daily",
  avgHttpRowBytes: 550,
  avgFirewallRowBytes: 750,
  parquetCompressionRatio: 6.5,
  icebergRetentionDays: 30,
  workflowRetentionDays: 1,
  httpFilterMode: "security_first",
  customHttpKeepPct: 10,
  useLogpushSqlTransformer: false,
  enableD1PopulationRollup: true,
  enableD1HotCanaryCache: true,
  workersAiModel: "clef-inkling-2tier",
  ambiguousWorkflowPct: 10,
  dashboardSqlQueriesPerDay: 60,
  avgDashboardScanGb: 0.5,
};

export const PRESET_SCENARIOS: PresetScenario[] = [
  {
    id: "500-med",
    name: "500 Zones · Medium",
    subtitle: "5 accounts · 500k reqs/zone/day",
    input: {
      ...BASE_OPTIMIZED,
      accounts: 5,
      zones: 500,
      rawHttpRequestsPerZonePerDay: 500_000,
      firewallEventsPerZonePerDay: 5_000,
      uniqueWorkflowsPerZonePerDay: 40,
      monthlyRawHttpRequests: 500_000 * 500 * 30,
      monthlyFirewallEvents: 5_000 * 500 * 30,
      monthlyUniqueWorkflows: 40 * 500 * 30,
    },
  },
  {
    id: "500-high",
    name: "500 Zones · High (5×)",
    subtitle: "5 accounts · 2.5M reqs/zone/day",
    input: {
      ...BASE_OPTIMIZED,
      accounts: 5,
      zones: 500,
      rawHttpRequestsPerZonePerDay: 2_500_000,
      firewallEventsPerZonePerDay: 25_000,
      uniqueWorkflowsPerZonePerDay: 150,
      monthlyRawHttpRequests: 2_500_000 * 500 * 30,
      monthlyFirewallEvents: 25_000 * 500 * 30,
      monthlyUniqueWorkflows: 150 * 500 * 30,
    },
  },
  {
    id: "1500-med",
    name: "1,500 Zones · Medium",
    subtitle: "10 accounts · 500k reqs/zone/day",
    input: {
      ...BASE_OPTIMIZED,
      accounts: 10,
      zones: 1_500,
      rawHttpRequestsPerZonePerDay: 500_000,
      firewallEventsPerZonePerDay: 5_000,
      uniqueWorkflowsPerZonePerDay: 40,
      monthlyRawHttpRequests: 500_000 * 1_500 * 30,
      monthlyFirewallEvents: 5_000 * 1_500 * 30,
      monthlyUniqueWorkflows: 40 * 1_500 * 30,
    },
  },
  {
    id: "1500-high",
    name: "1,500 Zones · High (5×)",
    subtitle: "10 accounts · 2.5M reqs/zone/day",
    input: {
      ...BASE_OPTIMIZED,
      accounts: 10,
      zones: 1_500,
      rawHttpRequestsPerZonePerDay: 2_500_000,
      firewallEventsPerZonePerDay: 25_000,
      uniqueWorkflowsPerZonePerDay: 150,
      monthlyRawHttpRequests: 2_500_000 * 1_500 * 30,
      monthlyFirewallEvents: 25_000 * 1_500 * 30,
      monthlyUniqueWorkflows: 150 * 1_500 * 30,
    },
  },
  {
    id: "2000-enterprise",
    name: "2,000 Zones · 50 Accts",
    subtitle: "Full multi-account target fleet",
    input: {
      ...BASE_OPTIMIZED,
      accounts: 50,
      zones: 2_000,
      rawHttpRequestsPerZonePerDay: 1_000_000,
      firewallEventsPerZonePerDay: 10_000,
      uniqueWorkflowsPerZonePerDay: 75,
      monthlyRawHttpRequests: 1_000_000 * 2_000 * 30,
      monthlyFirewallEvents: 10_000 * 2_000 * 30,
      monthlyUniqueWorkflows: 75 * 2_000 * 30,
    },
  },
  {
    id: "single-zone-poc",
    name: "Single-Zone POC",
    subtitle: "1 account · 3 zones (demo)",
    input: {
      ...BASE_OPTIMIZED,
      accounts: 1,
      zones: 3,
      rawHttpRequestsPerZonePerDay: 100_000,
      firewallEventsPerZonePerDay: 2_000,
      uniqueWorkflowsPerZonePerDay: 25,
      monthlyRawHttpRequests: 100_000 * 3 * 30,
      monthlyFirewallEvents: 2_000 * 3 * 30,
      monthlyUniqueWorkflows: 25 * 3 * 30,
      dashboardSqlQueriesPerDay: 15,
      avgDashboardScanGb: 0.05,
    },
  },
];

export const DEFAULT_INPUT: CalculatorInput = PRESET_SCENARIOS[0].input;
