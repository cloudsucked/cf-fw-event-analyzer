import { useState } from "react";
import type { FpTuningCandidate, ZoneOwaspAdvisor } from "../types";
import { formatPct, formatShortTs, rulesetBadgeMeta } from "../utils";
import { WafExceptionDraftCard } from "./WafExceptionDraftCard";

export function FpTuningTab({
  candidates,
  owaspZones,
  zoneFilter,
  zoneOptions,
  onZoneFilterChange,
  onCopyNotice,
}: {
  candidates: FpTuningCandidate[];
  owaspZones: ZoneOwaspAdvisor[];
  zoneFilter: string;
  zoneOptions: string[];
  onZoneFilterChange: (zone: string) => void;
  onCopyNotice: (msg: string) => void;
}) {
  const [selectedIdx, setSelectedIdx] = useState<number>(0);
  const selected = candidates[selectedIdx] ?? candidates[0] ?? null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="filters-bar">
        <select
          aria-label="Filter FP workbench by zone"
          value={zoneFilter}
          onChange={(e) => onZoneFilterChange(e.target.value)}
        >
          <option value="ALL">All Zones</option>
          {zoneOptions.map((z) => (
            <option key={z} value={z}>
              {z}
            </option>
          ))}
        </select>
        <span className="muted" style={{ fontSize: "0.8rem" }}>
          Grouped by <strong>(Zone · Rule · Path Template)</strong> across distinct client IPs &amp; ASNs to surface safe WAF Exceptions and OWASP Paranoia Level adjustments.
        </span>
      </div>

      {/* Section 1: FP Tuning Candidates + Scoped WAF Exception Drafter */}
      <div className="panel">
        <div className="panel-header">
          <h2>False Positive Tuning Candidates ({candidates.length})</h2>
          <span className="muted" style={{ fontSize: "0.78rem" }}>
            Click any row to inspect &amp; copy its auto-drafted Cloudflare WAF Exception
          </span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Safety</th>
                <th>Zone / Ruleset / Rule</th>
                <th>Path Template</th>
                <th>FP / TP Collisions</th>
                <th>Spread (IPs / ASNs)</th>
                <th>Avg P(TP)</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {candidates.length === 0 && (
                <tr>
                  <td colSpan={7} className="muted">
                    No False Positive or Needs-Review candidates found in the 7-day window.
                  </td>
                </tr>
              )}
              {candidates.map((c, idx) => {
                const rs = rulesetBadgeMeta(c.ruleset_name, c.ruleset_id);
                const isSel = selected === c;
                const safetyCls =
                  c.exceptionDraft.safetyStatus === "safe"
                    ? "badge badge-fp"
                    : c.exceptionDraft.safetyStatus === "narrow_recommended"
                      ? "badge badge-tp"
                      : "badge badge-review";
                const safetyTxt =
                  c.exceptionDraft.safetyStatus === "safe"
                    ? "SAFE"
                    : c.exceptionDraft.safetyStatus === "narrow_recommended"
                      ? "TP COLLISION"
                      : "REVIEW";
                return (
                  <tr
                    key={`${c.zone_name}|${c.rule_id}|${c.path_template}`}
                    className={`clickable ${isSel ? "selected" : ""}`}
                    onClick={() => setSelectedIdx(idx)}
                  >
                    <td>
                      <span className={safetyCls}>{safetyTxt}</span>
                      {c.has_analyst_fp_override && (
                        <div className="muted" style={{ fontSize: "0.68rem", marginTop: 2 }}>
                          analyst FP
                        </div>
                      )}
                    </td>
                    <td>
                      <div style={{ fontWeight: 600 }}>
                        {c.zone_name}{" "}
                        <span
                          className="badge"
                          style={{
                            background: rs.bg,
                            color: rs.color,
                            border: `1px solid ${rs.border}`,
                            marginLeft: 4,
                          }}
                        >
                          {rs.label}
                        </span>
                      </div>
                      <div className="muted" style={{ fontSize: "0.76rem", marginTop: 2 }}>
                        {c.rule_description ?? c.rule_id}
                      </div>
                    </td>
                    <td>
                      <div className="mono">{c.path_template}</div>
                      <div className="muted mono" style={{ fontSize: "0.7rem" }}>
                        {c.sample_method ?? "ANY"}
                        {c.matched_locations.length > 0
                          ? ` · ${c.matched_locations.slice(0, 2).join(", ")}`
                          : ""}
                      </div>
                    </td>
                    <td>
                      <div className="mono" style={{ color: "#86efac" }}>
                        FP: {c.fp_incidents} ({c.fp_events} hits)
                      </div>
                      <div
                        className="mono"
                        style={{
                          fontSize: "0.72rem",
                          color: c.tp_incidents > 0 ? "#fca5a5" : "var(--muted)",
                        }}
                      >
                        TP: {c.tp_incidents} · Rev: {c.review_incidents}
                      </div>
                    </td>
                    <td className="mono">
                      {c.distinct_ips} IPs / {c.distinct_asns} ASNs
                    </td>
                    <td className="mono">{formatPct(c.avg_tp_probability)}</td>
                    <td className="mono muted">{formatShortTs(c.last_seen_ts)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {selected && (
          <div className="detail-body" style={{ borderTop: "1px solid var(--border)" }}>
            <WafExceptionDraftCard draft={selected.exceptionDraft} onCopyNotice={onCopyNotice} />
          </div>
        )}
      </div>

      {/* Section 2: Per-Zone OWASP Paranoia Level & Threshold Simulator */}
      <div className="panel">
        <div className="panel-header">
          <h2>OWASP Core Ruleset — Paranoia Level &amp; Threshold Simulator (7d)</h2>
          <span className="muted" style={{ fontSize: "0.78rem" }}>
            Uses additive PL1–PL4 sub-rule breakdowns to simulate WAF setting changes before applying them
          </span>
        </div>

        <div className="detail-body">
          {owaspZones.length === 0 && (
            <div className="muted" style={{ fontSize: "0.84rem" }}>
              No OWASP Core Ruleset incidents with sub-rule breakdowns recorded in the 7-day window yet.
            </div>
          )}

          {owaspZones.map((z) => (
            <div
              key={z.zone_name}
              className="req-card"
              style={{ gap: 12, marginBottom: 12 }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <div>
                  <strong style={{ fontSize: "0.96rem" }}>{z.zone_name}</strong>{" "}
                  <span className="muted mono" style={{ fontSize: "0.76rem" }}>
                    ({z.totalOwaspIncidents} OWASP incidents · {z.fpIncidents} FP · {z.tpIncidents} TP ·{" "}
                    {z.reviewIncidents} Review)
                  </span>
                </div>
                {z.recommended && (
                  <span className="badge badge-fp">
                    Recommended: PL{z.recommended.paranoiaLevel} / Threshold {z.recommended.threshold}
                  </span>
                )}
              </div>

              <div style={{ fontSize: "0.82rem", color: "#d8b4fe" }}>
                {z.recommendationSummary}
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Paranoia Level</th>
                      <th>Threshold 25 (High)</th>
                      <th>Threshold 40 (Medium)</th>
                      <th>Threshold 60 (Low)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {([1, 2, 3, 4] as const).map((pl) => (
                      <tr key={pl}>
                        <td className="mono" style={{ fontWeight: 700 }}>
                          PL{pl}
                        </td>
                        {([25, 40, 60] as const).map((th) => {
                          const cell = z.matrix.find(
                            (m) => m.paranoiaLevel === pl && m.threshold === th,
                          );
                          if (!cell) return <td key={th}>—</td>;
                          const isRec =
                            z.recommended?.paranoiaLevel === pl &&
                            z.recommended?.threshold === th;
                          return (
                            <td
                              key={th}
                              style={
                                isRec
                                  ? {
                                      background: "rgba(34, 197, 94, 0.14)",
                                      borderRadius: 6,
                                    }
                                  : undefined
                              }
                            >
                              <div className="mono" style={{ color: "#86efac", fontSize: "0.78rem" }}>
                                -{cell.fpsEliminated} FP ({cell.fpEliminationPct}%)
                              </div>
                              <div
                                className="mono"
                                style={{
                                  fontSize: "0.72rem",
                                  color: cell.tpsMissed > 0 ? "#fca5a5" : "var(--muted)",
                                }}
                              >
                                {cell.tpsPreserved}/{cell.tpsPreserved + cell.tpsMissed} TP kept
                                {cell.tpsMissed > 0 ? ` (${cell.tpsMissed} missed)` : ""}
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {z.topOffendingSubrules.length > 0 && (
                <div>
                  <div className="kpi-label" style={{ marginBottom: 6 }}>
                    Top Noisy OWASP Sub-Rules on {z.zone_name}
                  </div>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Sub-Rule</th>
                          <th>PL</th>
                          <th>Score +</th>
                          <th>FP Hits</th>
                          <th>TP Hits</th>
                          <th>Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {z.topOffendingSubrules.map((sr) => (
                          <tr key={sr.rule_id}>
                            <td>
                              <div className="mono">{sr.rule_id}</div>
                              <div className="muted" style={{ fontSize: "0.74rem" }}>
                                {sr.description ?? "—"}
                              </div>
                            </td>
                            <td className="mono">PL{sr.paranoia_level ?? "?"}</td>
                            <td className="mono">+{sr.increment}</td>
                            <td className="mono" style={{ color: "#86efac" }}>
                              {sr.fpIncidents} ({sr.fpEvents})
                            </td>
                            <td
                              className="mono"
                              style={{ color: sr.tpIncidents > 0 ? "#fca5a5" : "var(--muted)" }}
                            >
                              {sr.tpIncidents} ({sr.tpEvents})
                            </td>
                            <td>
                              {sr.safeToExcept ? (
                                <span className="badge badge-fp">Safe Sub-Rule Skip</span>
                              ) : (
                                <span className="badge badge-review">Path-Scope Only</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
