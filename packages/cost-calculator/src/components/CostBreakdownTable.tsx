import { formatUsd } from "../model/engine";
import type { CostEstimate } from "../model/types";

interface CostBreakdownTableProps {
  estimate: CostEstimate;
}

export function CostBreakdownTable({ estimate }: CostBreakdownTableProps) {
  return (
    <section className="card">
      <div className="card-header">
        <h2>Cloudflare SKU Breakdown (Nov 2026 Verified Rates)</h2>
        <span className="muted">All monthly free tiers automatically deducted</span>
      </div>

      <div className="alerts-stack">
        {estimate.alerts.map((alert) => (
          <div
            key={`${alert.severity}:${alert.title}`}
            role={alert.severity === "info" ? "status" : "alert"}
            className={`alert-banner ${alert.severity}`}
          >
            <strong>{alert.title}</strong>
            <span>{alert.detail}</span>
          </div>
        ))}
      </div>

      <div className="table-scroll">
        <table className="sku-table">
          <thead>
            <tr>
              <th scope="col">Service</th>
              <th scope="col">Estimated Monthly Usage</th>
              <th scope="col">Included Free Tier</th>
              <th scope="col">Billable Basis</th>
              <th scope="col" className="num">Monthly USD</th>
              <th scope="col" className="num">Share</th>
            </tr>
          </thead>
          <tbody>
            {estimate.lineItems.map((item) => (
              <tr key={item.id}>
                <td>
                  <span className={`cat-dot ${item.category}`} aria-hidden="true" />
                  <strong>{item.service}</strong>
                </td>
                <td className="mono">{item.usageSummary}</td>
                <td className="muted">{item.freeTierNote}</td>
                <td className="mono">{item.billableSummary}</td>
                <td className="num mono strong">{formatUsd(item.monthlyUsd)}</td>
                <td className="num">
                  <div className="share-cell">
                    <div className="share-bar-track" aria-hidden="true">
                      <div
                        className={`share-bar-fill ${item.category}`}
                        style={{ width: `${Math.min(100, item.sharePct)}%` }}
                      />
                    </div>
                    <span className="mono">{item.sharePct.toFixed(1)}%</span>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr>
              <td colSpan={4}>
                <strong>Total Estimated Monthly Spend</strong>
              </td>
              <td className="num mono strong total-cell">
                {formatUsd(estimate.totalMonthlyUsd)}
              </td>
              <td className="num mono strong">100%</td>
            </tr>
          </tfoot>
        </table>
      </div>
    </section>
  );
}
