import { describe, expect, it } from "vitest";
import {
  calculateCost,
  computeOptimizationDeltas,
  exportMarkdownReport,
  formatUsd,
  generateScaleCurve,
  sanitizeInput,
} from "../src/model/engine";
import { PRESET_SCENARIOS } from "../src/model/presets";
import type { CalculatorInput } from "../src/model/types";

function getPreset(id: string): CalculatorInput {
  const found = PRESET_SCENARIOS.find((p) => p.id === id);
  if (!found) throw new Error(`Missing preset ${id}`);
  return found.input;
}

describe("WAF Analyzer Cost & Capacity Engine", () => {
  it("keeps the small Single-Zone POC near the $5 Workers Paid base fee", () => {
    const est = calculateCost(getPreset("single-zone-poc"));
    expect(est.totalMonthlyUsd).toBeGreaterThanOrEqual(5);
    expect(est.totalMonthlyUsd).toBeLessThan(10);
    expect(est.volumes.logpushJobsTotal).toBe(2);
  });

  it("produces realistic optimized vs standard totals for 500 zones (Medium & High)", () => {
    const med = calculateCost(getPreset("500-med"));
    expect(med.totalMonthlyUsd).toBeGreaterThan(40);
    expect(med.totalMonthlyUsd).toBeLessThan(110);
    expect(med.standardBaselineMonthlyUsd).toBeGreaterThan(150);
    expect(med.monthlySavingsVsBaselineUsd).toBeGreaterThan(90);

    const high = calculateCost(getPreset("500-high"));
    expect(high.totalMonthlyUsd).toBeGreaterThan(200);
    expect(high.totalMonthlyUsd).toBeLessThan(450);
    expect(high.standardBaselineMonthlyUsd).toBeGreaterThan(700);
  });

  it("scales cleanly from 500 zones to 1,500 zones across multiple accounts", () => {
    const z500 = calculateCost(getPreset("500-med"));
    const z1500 = calculateCost(getPreset("1500-med"));

    expect(z1500.volumes.logpushJobsTotal).toBe(20);
    expect(z1500.totalMonthlyUsd).toBeGreaterThan(z500.totalMonthlyUsd * 2.5);
    expect(z1500.usdPerZonePerMonth).toBeLessThan(0.25);

    const z1500High = calculateCost(getPreset("1500-high"));
    expect(z1500High.totalMonthlyUsd).toBeGreaterThan(600);
    expect(z1500High.totalMonthlyUsd).toBeLessThan(1200);
    expect(z1500High.standardBaselineMonthlyUsd).toBeGreaterThan(2500);
  });

  it("enforces Basin SQL 10 MB per-query floor and exposes naive scan cost trap", () => {
    const optimized = calculateCost(getPreset("1500-high"));
    const naive = calculateCost({
      ...getPreset("1500-high"),
      enableD1PopulationRollup: false,
    });

    const optSql = optimized.lineItems.find((i) => i.id === "basin_sql")!;
    const naiveSql = naive.lineItems.find((i) => i.id === "basin_sql")!;
    expect(naiveSql.monthlyUsd).toBeGreaterThan(optSql.monthlyUsd + 1000);
    expect(naive.alerts.some((a) => a.severity === "critical")).toBe(true);
  });

  it("charges Logpush SQL Transformers at $0.04/GB raw when toggled on", () => {
    const base = getPreset("500-med");
    const native = calculateCost({ ...base, useLogpushSqlTransformer: false });
    const sqlTrans = calculateCost({ ...base, useLogpushSqlTransformer: true });

    const nativeItem = native.lineItems.find((i) => i.id === "logpush_transformers")!;
    const sqlItem = sqlTrans.lineItems.find((i) => i.id === "logpush_transformers")!;

    expect(nativeItem.monthlyUsd).toBe(0);
    expect(sqlItem.monthlyUsd).toBeGreaterThan(100);
    expect(sqlTrans.alerts.some((a) => a.title.includes("Logpush SQL Transformer"))).toBe(true);
  });

  it("supports monthly_totals input mode equivalently to per_zone_daily", () => {
    const daily = getPreset("500-med");
    const monthly: CalculatorInput = {
      ...daily,
      volumeInputMode: "monthly_totals",
    };
    const estDaily = calculateCost(daily);
    const estMonthly = calculateCost(monthly);
    expect(estMonthly.totalMonthlyUsd).toBeCloseTo(estDaily.totalMonthlyUsd, 6);

    const curve = generateScaleCurve(monthly, [100, 500, 1500]);
    expect(curve).toHaveLength(3);
    expect(curve[2].optimizedUsd).toBeGreaterThan(curve[0].optimizedUsd);
  });

  it("sanitizes NaN, zero, and negative inputs without propagating NaN", () => {
    const broken: CalculatorInput = {
      ...getPreset("500-med"),
      accounts: Number.NaN,
      zones: -5,
      rawHttpRequestsPerZonePerDay: Number.NaN,
      firewallEventsPerZonePerDay: -100,
      uniqueWorkflowsPerZonePerDay: Number.NaN,
      parquetCompressionRatio: 0,
      icebergRetentionDays: Number.NaN,
      workflowRetentionDays: -2,
      ambiguousWorkflowPct: 250,
      customHttpKeepPct: Number.NaN,
      dashboardSqlQueriesPerDay: -10,
      avgDashboardScanGb: Number.NaN,
    };

    const clean = sanitizeInput(broken);
    expect(clean.accounts).toBe(1);
    expect(clean.zones).toBe(1);
    expect(clean.ambiguousWorkflowPct).toBe(100);

    const est = calculateCost(broken);
    expect(Number.isFinite(est.totalMonthlyUsd)).toBe(true);
    expect(Number.isFinite(est.usdPerZonePerMonth)).toBe(true);
    expect(est.totalMonthlyUsd).toBeGreaterThanOrEqual(5);
  });

  it("handles custom <5% filter and disabled Workers AI accurately in deltas and alerts", () => {
    const customTight: CalculatorInput = {
      ...getPreset("1500-med"),
      httpFilterMode: "custom",
      customHttpKeepPct: 2,
      workersAiModel: "disabled",
    };

    const est = calculateCost(customTight);
    const aiItem = est.lineItems.find((i) => i.id === "workers_ai")!;
    expect(aiItem.monthlyUsd).toBe(0);
    // Should NOT warn to switch to Security-First (5%) when custom keep % is already tighter (2%)
    expect(
      est.alerts.some((a) => a.title.includes("Basin Pipelines is")),
    ).toBe(false);

    const deltas = computeOptimizationDeltas(customTight);
    const secDelta = deltas.find((d) => d.id === "security_first")!;
    const aiDelta = deltas.find((d) => d.id === "gemma_ai")!;
    // Switching from 2% to 5% increases spend -> negative savings
    expect(secDelta.monthlySavingsUsd).toBeLessThan(0);
    // AI disabled -> lever marked not applicable
    expect(aiDelta.applicable).toBe(false);
    expect(aiDelta.monthlySavingsUsd).toBe(0);
  });

  it("flags D1 10 GB hard limit when incident volume exceeds single-DB cap", () => {
    const huge: CalculatorInput = {
      ...getPreset("1500-high"),
      uniqueWorkflowsPerZonePerDay: 300, // 13.5M/mo -> >14 GB in 7d D1 hot window
    };
    const est = calculateCost(huge);
    expect(est.volumes.d1StorageGb).toBeGreaterThan(10);
    expect(
      est.alerts.some((a) => a.severity === "critical" && a.title.includes("10 GB")),
    ).toBe(true);
  });

  it("computes positive marginal savings for all 5 optimization levers at 1,500 zones High", () => {
    const deltas = computeOptimizationDeltas(getPreset("1500-high"));
    expect(deltas).toHaveLength(5);
    for (const d of deltas) {
      expect(d.applicable).toBe(true);
      expect(d.monthlySavingsUsd).toBeGreaterThan(0);
    }
  });

  it("formats positive and negative USD values cleanly", () => {
    expect(formatUsd(0)).toBe("$0.00");
    expect(formatUsd(42.5)).toBe("$42.50");
    expect(formatUsd(1523.4)).toBe("$1,523");
    expect(formatUsd(-12.34)).toBe("-$12.34");
    expect(formatUsd(-1523.4)).toBe("-$1,523");
    expect(formatUsd(Number.NaN)).toBe("$0.00");
  });

  it("generates monotonic scale curve and valid markdown export", () => {
    const preset = getPreset("500-med");
    const curve = generateScaleCurve(preset, [100, 500, 750, 1500]);
    expect(curve).toHaveLength(4);
    expect(curve[3].optimizedUsd).toBeGreaterThan(curve[0].optimizedUsd);
    expect(curve[3].standardUsd).toBeGreaterThan(curve[3].optimizedUsd);

    const md = exportMarkdownReport(calculateCost(preset));
    expect(md).toContain("WAF Analyzer — Monthly Cost Estimate");
    expect(md).toContain("Basin Pipelines");
    expect(md).toContain("**TOTAL**");
  });
});
