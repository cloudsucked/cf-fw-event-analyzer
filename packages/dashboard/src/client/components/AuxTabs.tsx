import type { CanaryRow, CveRow } from "../types";
import { formatPct, formatShortTs, severityBadgeClass } from "../utils";

export function CanariesTab({ canaries }: { canaries: CanaryRow[] }) {
  return (
    <div className="panel">
      <div className="panel-header">
        <h2>Active Canary Watchlist (6-Hour Rolling Hot Cache)</h2>
        <span className="muted" style={{ fontSize: "0.78rem" }}>
          Feeds Group 4 Canary Reputation Judge in O(1)
        </span>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Client IP</th>
              <th>Category</th>
              <th>Max Severity</th>
              <th>Hits</th>
              <th>Zones</th>
              <th>Last Canary Rule</th>
              <th>Last Seen</th>
            </tr>
          </thead>
          <tbody>
            {canaries.length === 0 && (
              <tr>
                <td colSpan={7} className="muted">
                  No active canary hits in the last 6 hours.
                </td>
              </tr>
            )}
            {canaries.map((c, i) => (
              <tr key={`${c.client_ip}-${c.canary_category}-${i}`}>
                <td className="mono">{c.client_ip}</td>
                <td>{c.canary_category}</td>
                <td>
                  <span className={severityBadgeClass(c.max_severity)}>{c.max_severity}</span>
                </td>
                <td className="mono">{c.hit_count}</td>
                <td className="mono">{c.zones_json}</td>
                <td className="mono muted">{c.last_rule_ref ?? "—"}</td>
                <td className="mono muted">{formatShortTs(c.last_seen_ts)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function CvesTab({
  cves,
  busyAction,
  onSync,
}: {
  cves: CveRow[];
  busyAction: boolean;
  onSync: () => void;
}) {
  return (
    <div className="panel">
      <div className="panel-header">
        <h2>CVE / CISA KEV Intelligence Catalog ({cves.length})</h2>
        <button className="btn btn-primary" disabled={busyAction} onClick={onSync}>
          Sync CISA KEV Now
        </button>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>CVE ID</th>
              <th>KEV</th>
              <th>EPSS</th>
              <th>CVSS</th>
              <th>Path / Signature Indicators</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {cves.map((cve) => (
              <tr key={cve.cve_id}>
                <td className="mono" style={{ fontWeight: 700 }}>
                  {cve.cve_id}
                </td>
                <td>
                  {cve.kev_flag ? (
                    <span className="badge badge-tp">CISA KEV</span>
                  ) : (
                    <span className="badge badge-neutral">CVE</span>
                  )}
                </td>
                <td className="mono">{cve.epss_score !== null ? formatPct(cve.epss_score) : "—"}</td>
                <td className="mono">{cve.cvss_score ?? "—"}</td>
                <td className="mono muted">{cve.affected_paths_json}</td>
                <td>{cve.summary ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SqlExplorerTab({
  presets,
  sqlQuery,
  sqlResult,
  sqlRunning,
  analystEmail,
  onQueryChange,
  onRun,
}: {
  presets: Array<{ label: string; sql: string }>;
  sqlQuery: string;
  sqlResult: unknown;
  sqlRunning: boolean;
  analystEmail: string;
  onQueryChange: (q: string) => void;
  onRun: () => void;
}) {
  return (
    <div className="panel">
      <div className="panel-header">
        <h2>Basin SQL Lakehouse Explorer (Read-Only · Partition-Guarded)</h2>
        <button className="btn btn-primary" disabled={sqlRunning} onClick={onRun}>
          {sqlRunning ? "Querying Iceberg..." : "Run Basin SQL"}
        </button>
      </div>
      <div className="detail-body">
        <div className="preset-row">
          {presets.map((p) => (
            <button key={p.label} className="btn" onClick={() => onQueryChange(p.sql)}>
              {p.label}
            </button>
          ))}
        </div>
        <textarea
          className="sql-editor"
          value={sqlQuery}
          onChange={(e) => onQueryChange(e.target.value)}
        />
        <div className="muted" style={{ fontSize: "0.76rem" }}>
          Guardrails enforced server-side: SELECT / WITH / EXPLAIN read-only, mandatory time predicate (
          <code>event_date</code> / <code>event_ts</code> / <code>__ingest_ts</code>), max{" "}
          <code>LIMIT 500</code>, audited under <strong>{analystEmail}</strong>.
        </div>
        {sqlResult !== null && (
          <div className="code-box" style={{ maxHeight: 420 }}>
            {JSON.stringify(sqlResult, null, 2)}
          </div>
        )}
      </div>
    </div>
  );
}
