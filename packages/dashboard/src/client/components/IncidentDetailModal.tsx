import type { VerdictLabel } from "@firewall-analyzer/shared";
import type { CollapsedCampaignSummary, IncidentDetailResponse } from "../types";
import {
  buildFullRequestUrl,
  formatPct,
  formatShortTs,
  getLocalTimeZoneLabel,
  parseOwaspBreakdown,
  parseStringArray,
  rulesetBadgeMeta,
  severityBadgeClass,
  verdictBadgeClass,
} from "../utils";
import { WafExceptionDraftCard } from "./WafExceptionDraftCard";

export function IncidentDetailModal({
  detail,
  detailLoading,
  activeCampaign,
  selectedId,
  currentRowIndex,
  totalRows,
  overrideReason,
  busyAction,
  onOverrideReasonChange,
  onNavigate,
  onClose,
  onSelectIncident,
  onOverride,
  onRejudge,
  onNotice,
}: {
  detail: IncidentDetailResponse | null;
  detailLoading: boolean;
  activeCampaign: CollapsedCampaignSummary | null;
  selectedId: string | null;
  currentRowIndex: number;
  totalRows: number;
  overrideReason: string;
  busyAction: boolean;
  onOverrideReasonChange: (val: string) => void;
  onNavigate: (delta: -1 | 1) => void;
  onClose: () => void;
  onSelectIncident: (id: string) => void;
  onOverride: (verdict: VerdictLabel, applyToCampaign: boolean) => void;
  onRejudge: (forceAi: boolean) => void;
  onNotice: (msg: string) => void;
}) {
  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Incident Adjudication Detail"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-dialog">
        <div className="modal-header">
          <div className="modal-header-left">
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <h2 style={{ margin: 0, fontSize: "1.02rem" }}>Incident Adjudication Detail</h2>
              {detail && (
                <span className={verdictBadgeClass(detail.incident.verdict)}>
                  {detail.incident.verdict ?? detail.incident.status.toUpperCase()}
                </span>
              )}
              {activeCampaign && activeCampaign.collapsedCount > 1 && (
                <span className="badge badge-neutral">
                  ×{activeCampaign.collapsedCount} merged ({activeCampaign.totalEvents} hits)
                </span>
              )}
              {currentRowIndex >= 0 && (
                <span className="muted mono" style={{ fontSize: "0.74rem" }}>
                  {currentRowIndex + 1} / {totalRows}
                </span>
              )}
            </div>
            {detail && (
              <div className="muted" style={{ fontSize: "0.78rem" }}>
                <span
                  className="badge badge-neutral"
                  style={{ marginRight: 6 }}
                  title={detail.incident.account_id}
                >
                  {detail.incident.account_name ?? `${detail.incident.account_id.slice(0, 12)}…`}
                </span>
                <strong>{detail.incident.zone_name}</strong> ·{" "}
                {detail.incident.sample_method ?? "HTTP"}{" "}
                <span className="mono">
                  {detail.incident.sample_path ?? detail.incident.path_template}
                </span>{" "}
                · Ruleset:{" "}
                <strong>
                  {rulesetBadgeMeta(detail.incident.ruleset_name, detail.incident.ruleset_id).label}
                </strong>{" "}
                · Rule <span className="mono">{detail.incident.rule_id}</span> · Action:{" "}
                <strong>{detail.incident.action}</strong>
              </div>
            )}
          </div>

          <div className="modal-header-actions">
            <button
              type="button"
              className="btn"
              disabled={currentRowIndex <= 0}
              onClick={() => onNavigate(-1)}
              title="Previous item (Left Arrow)"
            >
              ← Prev
            </button>
            <button
              type="button"
              className="btn"
              disabled={currentRowIndex < 0 || currentRowIndex >= totalRows - 1}
              onClick={() => onNavigate(1)}
              title="Next item (Right Arrow)"
            >
              Next →
            </button>
            <button type="button" className="btn" onClick={onClose} title="Close (Esc)">
              ✕ Close
            </button>
          </div>
        </div>

        <div className="modal-scroll">
          {detailLoading && <p className="muted">Loading incident telemetry...</p>}
          {!detailLoading && detail && (
            <>
              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  justifyContent: "space-between",
                  gap: 8,
                  alignItems: "center",
                }}
              >
                <div className="mono muted">
                  {detail.incident.incident_id} · IP {detail.incident.client_ip} (
                  {detail.incident.client_country ?? "—"}, ASN {detail.incident.client_asn ?? "—"})
                </div>
                <div className="mono muted">
                  Last seen {formatShortTs(detail.incident.last_seen_ts)} ({getLocalTimeZoneLabel()})
                </div>
              </div>

              <div className="stat-row">
                <div className="mini-stat">
                  <span>P(TP)</span>
                  <strong>{formatPct(detail.incident.tp_probability)}</strong>
                </div>
                <div className="mini-stat">
                  <span>Confidence</span>
                  <strong>{formatPct(detail.incident.confidence)}</strong>
                </div>
                <div className="mini-stat">
                  <span>Conflict κ</span>
                  <strong>{detail.incident.conflict_kappa?.toFixed(2) ?? "—"}</strong>
                </div>
                <div className="mini-stat">
                  <span>Prior L₀</span>
                  <strong>{detail.incident.prior_l0?.toFixed(2) ?? "—"}</strong>
                </div>
              </div>

              {detail.exceptionDraft && (
                <WafExceptionDraftCard draft={detail.exceptionDraft} onCopyNotice={onNotice} />
              )}

              {(() => {
                const inc = detail.incident;
                const rc = detail.rayContext;
                const fullUrl = buildFullRequestUrl(inc);
                const allMatched = parseStringArray(inc.matched_locations_json);
                const matchedLocs = allMatched.filter((x) => !x.startsWith("co_rule:"));
                const coRules = allMatched
                  .filter((x) => x.startsWith("co_rule:"))
                  .map((x) => x.replace(/^co_rule:/, ""));
                const edgeStatus =
                  (rc?.edge_response_status as number | null | undefined) ??
                  inc.edge_response_status ??
                  null;
                const originStatus =
                  (rc?.origin_response_status as number | null | undefined) ??
                  inc.origin_response_status ??
                  null;
                const rs = rulesetBadgeMeta(inc.ruleset_name, inc.ruleset_id);

                return (
                  <div className="req-card">
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 8,
                        flexWrap: "wrap",
                      }}
                    >
                      <div className="kpi-label" style={{ margin: 0 }}>
                        Request &amp; WAF Properties
                      </div>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {inc.exposure_risk && inc.exposure_risk !== "none" && (
                          <span className={severityBadgeClass(inc.exposure_risk)}>
                            Exposure: {inc.exposure_risk.toUpperCase()}
                          </span>
                        )}
                        {inc.decision_source && (
                          <span className="badge badge-neutral">Judge: {inc.decision_source}</span>
                        )}
                        <span className="badge badge-neutral">
                          {inc.event_count} hit{inc.event_count === 1 ? "" : "s"}
                        </span>
                      </div>
                    </div>

                    <div className="req-url-bar">
                      <div className="req-url-text">
                        <strong style={{ color: "var(--accent)", marginRight: 8 }}>
                          {inc.sample_method ?? "HTTP"}
                        </strong>
                        {fullUrl}
                      </div>
                      <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "3px 8px", fontSize: "0.72rem" }}
                          onClick={() => {
                            void navigator.clipboard?.writeText(fullUrl);
                            onNotice("Copied request URL to clipboard.");
                          }}
                        >
                          Copy URL
                        </button>
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "3px 8px", fontSize: "0.72rem" }}
                          onClick={() => {
                            void navigator.clipboard?.writeText(inc.sample_ray_id);
                            onNotice(`Copied Ray ID ${inc.sample_ray_id}.`);
                          }}
                        >
                          Copy RayID
                        </button>
                      </div>
                    </div>

                    <div className="prop-grid">
                      <div className="prop-item">
                        <div className="prop-label">Host / Zone</div>
                        <div className="prop-value mono">
                          {inc.sample_host ?? inc.zone_name}
                          {inc.sample_host && inc.sample_host !== inc.zone_name ? (
                            <span className="muted"> ({inc.zone_name})</span>
                          ) : null}
                        </div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">Ray ID</div>
                        <div className="prop-value mono">{inc.sample_ray_id}</div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">Edge / Origin Status</div>
                        <div className="prop-value mono">
                          Edge {edgeStatus ?? "—"} · Origin {originStatus ?? "—"}
                        </div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">Client IP / Class</div>
                        <div className="prop-value mono">
                          {inc.client_ip}
                          {inc.client_ip_class ? (
                            <span className="muted"> · {inc.client_ip_class}</span>
                          ) : null}
                        </div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">ASN / Network / Country</div>
                        <div className="prop-value">
                          <span className="mono">
                            {inc.client_asn ? `AS${inc.client_asn}` : "—"}
                          </span>
                          {inc.client_asn_description ? ` · ${inc.client_asn_description}` : ""}
                          {inc.client_country ? ` (${inc.client_country})` : ""}
                        </div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">Activity Window ({getLocalTimeZoneLabel()})</div>
                        <div className="prop-value mono">
                          {formatShortTs(inc.first_seen_ts)} → {formatShortTs(inc.last_seen_ts)}
                        </div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">Path Template</div>
                        <div className="prop-value mono">{inc.path_template}</div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">Query String</div>
                        <div className="prop-value mono">
                          {inc.sample_query ? inc.sample_query : <span className="muted">—</span>}
                        </div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">WAF Attack Scores</div>
                        <div className="prop-chips mono" style={{ fontSize: "0.72rem" }}>
                          <span className="badge badge-neutral">
                            Global:{" "}
                            {inc.waf_attack_score ?? (rc?.waf_attack_score as number | null) ?? "—"}
                          </span>
                          {inc.waf_sqli_score != null && (
                            <span className="badge badge-neutral">SQLi: {inc.waf_sqli_score}</span>
                          )}
                          {inc.waf_xss_score != null && (
                            <span className="badge badge-neutral">XSS: {inc.waf_xss_score}</span>
                          )}
                          {inc.waf_rce_score != null && (
                            <span className="badge badge-neutral">RCE: {inc.waf_rce_score}</span>
                          )}
                          {inc.ai_injection_score != null && (
                            <span className="badge badge-neutral">AI: {inc.ai_injection_score}</span>
                          )}
                          {inc.leaked_credential_result && (
                            <span className="badge badge-tp">
                              Cred: {inc.leaked_credential_result}
                            </span>
                          )}
                        </div>
                      </div>
                      <div className="prop-item" style={{ gridColumn: "span 2" }}>
                        <div className="prop-label">User-Agent</div>
                        <div className="prop-value mono">
                          {inc.user_agent ?? <span className="muted">(none)</span>}
                        </div>
                      </div>
                      <div className="prop-item">
                        <div className="prop-label">WAF Rule &amp; Action</div>
                        <div className="prop-value">
                          <span
                            className="badge"
                            style={{
                              background: rs.bg,
                              color: rs.color,
                              border: `1px solid ${rs.border}`,
                              marginRight: 6,
                            }}
                          >
                            {rs.label}
                          </span>
                          <strong className="mono">{inc.action}</strong>{" "}
                          <span className="muted">({inc.source})</span>
                          {inc.rule_description && (
                            <div className="muted" style={{ fontSize: "0.74rem", marginTop: 2 }}>
                              {inc.rule_description}
                            </div>
                          )}
                        </div>
                      </div>

                      {(matchedLocs.length > 0 ||
                        coRules.length > 0 ||
                        detail.canaries.length > 0) && (
                        <div className="prop-item" style={{ gridColumn: "1 / -1" }}>
                          <div className="prop-label">
                            Matched Locations, Co-Triggered Rules &amp; Canary Hits
                          </div>
                          <div className="prop-chips">
                            {matchedLocs.map((loc, i) => (
                              <span key={`loc-${i}`} className="badge badge-neutral mono">
                                loc:{loc}
                              </span>
                            ))}
                            {coRules.map((cr, i) => (
                              <span key={`co-${i}`} className="badge badge-review mono">
                                co-rule:{cr}
                              </span>
                            ))}
                            {detail.canaries.map((c, i) => (
                              <span
                                key={`can-${i}`}
                                className={severityBadgeClass(c.max_severity)}
                              >
                                canary:{c.canary_category} ({c.hit_count}× · {c.max_severity})
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })()}

              <div className="modal-grid">
                <div className="modal-col">
                  {(() => {
                    const owasp = parseOwaspBreakdown(detail.incident.owasp_breakdown_json);
                    if (!owasp) return null;
                    return (
                      <div
                        className="override-box"
                        style={{
                          background: "rgba(168, 85, 247, 0.08)",
                          borderColor: "rgba(168, 85, 247, 0.35)",
                        }}
                      >
                        <div className="kpi-label" style={{ color: "#d8b4fe" }}>
                          OWASP Additive Paranoia Score Breakdown — Total {owasp.total}
                          {owasp.threshold ? ` (Threshold ${owasp.threshold})` : ""}
                        </div>
                        <div className="stat-row">
                          <div className="mini-stat">
                            <span>PL1 (+{owasp.per_level.pl1})</span>
                            <strong>{owasp.cumulative.pl1}</strong>
                          </div>
                          <div className="mini-stat">
                            <span>PL2 (+{owasp.per_level.pl2})</span>
                            <strong>{owasp.cumulative.pl2}</strong>
                          </div>
                          <div className="mini-stat">
                            <span>PL3 (+{owasp.per_level.pl3})</span>
                            <strong>{owasp.cumulative.pl3}</strong>
                          </div>
                          <div className="mini-stat">
                            <span>PL4 (+{owasp.per_level.pl4})</span>
                            <strong>{owasp.cumulative.pl4}</strong>
                          </div>
                        </div>
                        {owasp.matched_rules.length > 0 && (
                          <div className="code-box" style={{ maxHeight: 150, overflowY: "auto" }}>
                            {owasp.matched_rules
                              .map(
                                (r) =>
                                  `[PL${r.paranoia_level ?? "?"} +${r.increment}] ${r.description ?? r.rule_id}`,
                              )
                              .join("\n")}
                          </div>
                        )}
                      </div>
                    );
                  })()}

                  <div>
                    <div className="kpi-label" style={{ marginBottom: 6 }}>
                      6-Group Bayesian Evidence Waterfall
                    </div>
                    <div className="llr-list">
                      {detail.evidence.length === 0 && (
                        <div className="muted" style={{ fontSize: "0.8rem" }}>
                          No judge evidence persisted yet (workflow pending).
                        </div>
                      )}
                      {detail.evidence.map((ev, idx) => {
                        const clamped = Math.max(-3.8, Math.min(3.8, ev.llr));
                        const widthPct = (Math.abs(clamped) / 3.8) * 50;
                        const isPos = clamped >= 0;
                        return (
                          <div className="llr-item" key={`${ev.judge_name}-${idx}`}>
                            <div className="llr-head">
                              <span>
                                {ev.judge_group} <span className="muted">({ev.judge_name})</span>
                              </span>
                              <span
                                className="mono"
                                style={{ color: isPos ? "#fca5a5" : "#86efac" }}
                              >
                                {isPos ? "+" : ""}
                                {ev.llr.toFixed(2)} LLR · conf {Math.round(ev.confidence * 100)}%
                              </span>
                            </div>
                            <div className="llr-bar-track">
                              <div className="llr-bar-mid" />
                              <div
                                className="llr-bar-fill"
                                style={{
                                  left: isPos ? "50%" : `${50 - widthPct}%`,
                                  width: `${widthPct}%`,
                                  background: isPos ? "var(--tp)" : "var(--fp)",
                                }}
                              />
                            </div>
                            <div className="llr-rationale">{ev.rationale}</div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>

                <div className="modal-col">
                  <div>
                    <div className="kpi-label" style={{ marginBottom: 6 }}>
                      Decrypted Matched Payload (HPKE)
                    </div>
                    <div className="code-box">
                      {detail.incident.matched_data_decrypted ??
                        "(No encrypted matched payload logged for this rule trigger)"}
                    </div>
                  </div>

                  {detail.rayContext && (() => {
                    const rc = detail.rayContext;
                    const botTags = parseStringArray(rc.bot_tags_json);
                    const detTags = parseStringArray(rc.bot_detection_tags_json);
                    const detIds = parseStringArray(rc.bot_detection_ids_json);
                    const ja4Signals =
                      typeof rc.ja4_signals_json === "string" && rc.ja4_signals_json.trim()
                        ? rc.ja4_signals_json
                        : null;
                    return (
                      <div className="req-card">
                        <div className="kpi-label" style={{ margin: 0 }}>
                          Correlated HTTP / Bot / TLS Context (hot_ray_context)
                        </div>
                        <div className="prop-grid-2">
                          <div className="prop-item">
                            <div className="prop-label">Bot Score</div>
                            <div className="prop-value mono">
                              {rc.bot_score != null ? String(rc.bot_score) : "—"}
                              {rc.bot_score_src ? (
                                <span className="muted"> ({String(rc.bot_score_src)})</span>
                              ) : null}
                            </div>
                          </div>
                          <div className="prop-item">
                            <div className="prop-label">Verified Bot / JS / mTLS</div>
                            <div className="prop-value mono">
                              {rc.verified_bot_category ? String(rc.verified_bot_category) : "none"} ·
                              JS:{rc.js_detection_passed != null ? String(rc.js_detection_passed) : "—"} ·
                              mTLS:{rc.mtls_status ? String(rc.mtls_status) : "—"}
                            </div>
                          </div>
                          <div className="prop-item">
                            <div className="prop-label">JA4 Fingerprint</div>
                            <div className="prop-value mono">{rc.ja4 ? String(rc.ja4) : "—"}</div>
                          </div>
                          <div className="prop-item">
                            <div className="prop-label">JA3 Hash</div>
                            <div className="prop-value mono">
                              {rc.ja3_hash ? String(rc.ja3_hash) : "—"}
                            </div>
                          </div>
                          {(botTags.length > 0 || detTags.length > 0 || detIds.length > 0) && (
                            <div className="prop-item" style={{ gridColumn: "1 / -1" }}>
                              <div className="prop-label">Bot &amp; Detection Tags</div>
                              <div className="prop-chips">
                                {botTags.map((t, i) => (
                                  <span key={`bt-${i}`} className="badge badge-neutral mono">
                                    {t}
                                  </span>
                                ))}
                                {detTags.map((t, i) => (
                                  <span key={`dt-${i}`} className="badge badge-review mono">
                                    {t}
                                  </span>
                                ))}
                                {detIds.map((id, i) => (
                                  <span key={`id-${i}`} className="badge badge-neutral mono">
                                    id:{id}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                        {ja4Signals && (
                          <details>
                            <summary
                              className="muted"
                              style={{ cursor: "pointer", fontSize: "0.74rem" }}
                            >
                              JA4 Signals JSON
                            </summary>
                            <div className="code-box" style={{ marginTop: 6, maxHeight: 150 }}>
                              {ja4Signals}
                            </div>
                          </details>
                        )}
                      </div>
                    );
                  })()}

                  {activeCampaign && activeCampaign.collapsedCount > 1 && (
                    <div className="override-box" style={{ background: "rgba(59, 130, 246, 0.06)" }}>
                      <div className="kpi-label">
                        Merged Verdicts in This Campaign ({activeCampaign.collapsedCount} clusters ·{" "}
                        {activeCampaign.totalEvents} total hits)
                      </div>
                      <div
                        style={{
                          display: "flex",
                          flexDirection: "column",
                          gap: 6,
                          maxHeight: 180,
                          overflowY: "auto",
                        }}
                      >
                        {activeCampaign.members.map((m) => (
                          <button
                            key={m.incident_id}
                            type="button"
                            className={`btn ${selectedId === m.incident_id ? "btn-primary" : ""}`}
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              textAlign: "left",
                              fontSize: "0.76rem",
                              padding: "6px 10px",
                            }}
                            onClick={() => onSelectIncident(m.incident_id)}
                          >
                            <span
                              className="mono"
                              style={{ overflow: "hidden", textOverflow: "ellipsis" }}
                            >
                              {m.path_template} · {m.rule_description ?? m.rule_id.slice(0, 10)}
                              {Boolean(m.has_payload) ? " [HPKE]" : ""}
                            </span>
                            <span
                              className="mono muted"
                              style={{ marginLeft: 8, whiteSpace: "nowrap" }}
                            >
                              {m.event_count}× · {formatShortTs(m.last_seen_ts).slice(11)}
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="override-box">
                    <div className="kpi-label">
                      Analyst Override &amp; Re-Adjudication
                      {activeCampaign && activeCampaign.collapsedCount > 1
                        ? ` (applies to all ${activeCampaign.collapsedCount} merged verdicts)`
                        : ""}
                    </div>
                    <input
                      type="text"
                      placeholder="Override rationale (recorded in D1 audit log + waf.verdicts)..."
                      value={overrideReason}
                      onChange={(e) => onOverrideReasonChange(e.target.value)}
                    />
                    <div className="override-actions">
                      <button
                        className="btn btn-tp"
                        disabled={busyAction}
                        onClick={() =>
                          onOverride(
                            "TRUE_POSITIVE",
                            Boolean(activeCampaign && activeCampaign.collapsedCount > 1),
                          )
                        }
                      >
                        {activeCampaign && activeCampaign.collapsedCount > 1
                          ? `Confirm All ${activeCampaign.collapsedCount} TP`
                          : "Confirm TP"}
                      </button>
                      <button
                        className="btn btn-fp"
                        disabled={busyAction}
                        onClick={() =>
                          onOverride(
                            "FALSE_POSITIVE",
                            Boolean(activeCampaign && activeCampaign.collapsedCount > 1),
                          )
                        }
                      >
                        {activeCampaign && activeCampaign.collapsedCount > 1
                          ? `Mark All ${activeCampaign.collapsedCount} FP`
                          : "Mark FP"}
                      </button>
                      <button
                        className="btn"
                        disabled={busyAction}
                        onClick={() =>
                          onOverride(
                            "NEEDS_REVIEW",
                            Boolean(activeCampaign && activeCampaign.collapsedCount > 1),
                          )
                        }
                      >
                        Needs Review
                      </button>
                      <button
                        className="btn"
                        disabled={busyAction}
                        onClick={() => onRejudge(true)}
                      >
                        Re-Judge (Clef + Inkling AI)
                      </button>
                    </div>
                  </div>

                  {detail.audit.length > 0 && (
                    <div className="req-card">
                      <div className="kpi-label" style={{ margin: 0 }}>
                        Analyst Override History ({detail.audit.length})
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        {detail.audit.map((a, i) => (
                          <div
                            key={i}
                            style={{
                              fontSize: "0.74rem",
                              borderBottom:
                                i < detail.audit.length - 1 ? "1px solid var(--border)" : "none",
                              paddingBottom: i < detail.audit.length - 1 ? 6 : 0,
                            }}
                          >
                            <span className="mono">{formatShortTs(a.created_at)}</span> ·{" "}
                            <strong>{a.analyst_email}</strong> ·{" "}
                            <span className="mono">{a.action}</span>
                            {a.details_json && (
                              <div className="mono muted" style={{ marginTop: 2 }}>
                                {a.details_json}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
