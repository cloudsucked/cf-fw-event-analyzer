import { formatCompact, formatGb, formatUsd } from "../model/engine";
import type { CostEstimate } from "../model/types";

interface SummaryCardsProps {
  estimate: CostEstimate;
}

export function SummaryCards({ estimate }: SummaryCardsProps) {
  const {
    totalMonthlyUsd,
    annualizedUsd,
    usdPerZonePerMonth,
    standardBaselineMonthlyUsd,
    monthlySavingsVsBaselineUsd,
    savingsPctVsBaseline,
    volumes,
    input,
  } = estimate;

  const isSaving = monthlySavingsVsBaselineUsd >= 0;

  return (
    <section className="summary-grid" aria-label="Cost Summary">
      <div className="kpi-card primary">
        <div className="kpi-label">Estimated Monthly Cost</div>
        <div className="kpi-value">{formatUsd(totalMonthlyUsd)}</div>
        <div className="kpi-sub">
          {formatUsd(annualizedUsd)} / year · {input.accounts} accts /{" "}
          {input.zones.toLocaleString()} zones
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">Cost per Zone / Month</div>
        <div className="kpi-value">{formatUsd(usdPerZonePerMonth)}</div>
        <div className="kpi-sub">
          {volumes.logpushJobsTotal} account Logpush jobs · {formatGb(volumes.steadyStateR2Gb)} R2
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">vs. Standard Dynamic Baseline</div>
        <div className={`kpi-value ${isSaving ? "positive" : "negative"}`}>
          {isSaving ? "-" : "+"}
          {formatUsd(Math.abs(monthlySavingsVsBaselineUsd))}
        </div>
        <div className="kpi-sub">
          Baseline {formatUsd(standardBaselineMonthlyUsd)}/mo (
          {isSaving ? `${savingsPctVsBaseline.toFixed(0)}% lower` : `${Math.abs(savingsPctVsBaseline).toFixed(0)}% higher`}
          )
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-label">Monthly Ingest &amp; Triage</div>
        <div className="kpi-value">{formatGb(volumes.totalBasinSqlTransformGb)}</div>
        <div className="kpi-sub">
          {formatCompact(volumes.monthlyWorkflows)} Workflows ·{" "}
          {volumes.peakWorkflowsPerSec.toFixed(1)} peak/s
        </div>
      </div>
    </section>
  );
}
