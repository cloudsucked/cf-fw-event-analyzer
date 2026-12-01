import { useCallback, useEffect, useMemo, useState } from "react";
import type { OwaspParanoiaBreakdown, VerdictLabel } from "@firewall-analyzer/shared";
import type {
  CanaryRow,
  CollapsedCampaignSummary,
  CveRow,
  IncidentDetailResponse,
  IncidentSummary,
  OverviewResponse,
} from "./types";

type TabId = "incidents" | "canaries" | "cves" | "sql";

const TODAY = new Date().toISOString().slice(0, 10);

const SQL_PRESETS: Array<{ label: string; sql: string }> = [
  {
    label: "Recent Firewall Events",
    sql: `SELECT event_ts, zone_name, action, source, rule_id, client_ip, path, waf_attack_score, has_matched_payload\nFROM waf.firewall_events\nWHERE event_date = '${TODAY}'\nLIMIT 50`,
  },
  {
    label: "Recent Canary Hits",
    sql: `SELECT event_ts, zone_name, client_ip, canary_category, canary_severity, ref, path\nFROM waf.canary_events\nWHERE event_date = '${TODAY}'\nLIMIT 50`,
  },
  {
    label: "Recent Verdicts",
    sql: `SELECT decided_at, zone_name, rule_id, client_ip, verdict, tp_probability, confidence, decision_source, exposure_risk\nFROM waf.verdicts\nWHERE event_date = '${TODAY}'\nLIMIT 50`,
  },
  {
    label: "Security-Filtered HTTP Requests",
    sql: `SELECT event_ts, zone_name, ray_id, client_ip, bot_score, ja4, waf_attack_score, edge_response_status, security_action\nFROM waf.http_requests\nWHERE event_date = '${TODAY}'\nLIMIT 50`,
  },
];

function verdictBadgeClass(verdict: string | null): string {
  if (!verdict) return "badge badge-review";
  if (verdict === "TRUE_POSITIVE" || verdict === "LIKELY_TP") return "badge badge-tp";
  if (verdict === "FALSE_POSITIVE" || verdict === "LIKELY_FP") return "badge badge-fp";
  return "badge badge-review";
}

function severityBadgeClass(sev: string): string {
  const s = sev.toLowerCase();
  if (s === "critical" || s === "crit" || s === "high") return "badge badge-tp";
  if (s === "medium" || s === "med") return "badge badge-review";
  return "badge badge-neutral";
}

function formatPct(val: number | null | undefined): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return "—";
  return `${(val * 100).toFixed(1)}%`;
}

function getLocalTimeZoneLabel(): string {
  try {
    const parts = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" }).formatToParts(
      new Date(),
    );
    const tzPart = parts.find((p) => p.type === "timeZoneName")?.value;
    const iana = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return tzPart ? `${tzPart}${iana ? ` (${iana})` : ""}` : iana || "Local";
  } catch {
    return "Local";
  }
}

function parseOwaspBreakdown(raw: string | null | undefined): OwaspParanoiaBreakdown | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as OwaspParanoiaBreakdown;
  } catch {
    return null;
  }
}

function parseStringArray(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.map((v) => String(v)).filter(Boolean);
  if (typeof raw === "string" && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parsed.map((v) => String(v)).filter(Boolean);
    } catch {
      return [raw];
    }
  }
  return [];
}

function buildFullRequestUrl(inc: {
  sample_host: string | null;
  zone_name: string;
  sample_path: string | null;
  path_template: string;
  sample_query?: string | null;
}): string {
  const host = inc.sample_host || inc.zone_name;
  const path = inc.sample_path || inc.path_template || "/";
  const query = inc.sample_query
    ? inc.sample_query.startsWith("?")
      ? inc.sample_query
      : `?${inc.sample_query}`
    : "";
  return `https://${host}${path}${query}`;
}

function rulesetBadgeMeta(
  rulesetName: string | null | undefined,
  rulesetId: string | null | undefined,
): { label: string; bg: string; color: string; border: string } {
  const name = (rulesetName ?? "").toLowerCase();
  if (name.includes("owasp") || rulesetId === "4814384a9e5d4991b9815dcfc25d2f1f") {
    return {
      label: "OWASP Core",
      bg: "rgba(168, 85, 247, 0.16)",
      color: "#d8b4fe",
      border: "rgba(168, 85, 247, 0.45)",
    };
  }
  if (name.includes("exposed") || rulesetId === "c2e184081120413c86c3ab7e14069605") {
    return {
      label: "Exposed Creds",
      bg: "rgba(245, 158, 11, 0.16)",
      color: "#fcd34d",
      border: "rgba(245, 158, 11, 0.45)",
    };
  }
  if (name.includes("free") || rulesetId === "77454fe2d30c4220b5701f6fdfb893ba") {
    return {
      label: "Cloudflare Free Managed",
      bg: "rgba(56, 189, 248, 0.14)",
      color: "#7dd3fc",
      border: "rgba(56, 189, 248, 0.4)",
    };
  }
  if (name.includes("cloudflare managed") || rulesetId === "efb7b8c949ac4650a09736fc376e9aee") {
    return {
      label: "Cloudflare Managed",
      bg: "rgba(59, 130, 246, 0.16)",
      color: "#93c5fd",
      border: "rgba(59, 130, 246, 0.45)",
    };
  }
  if (rulesetName) {
    return {
      label: rulesetName,
      bg: "rgba(59, 130, 246, 0.16)",
      color: "#93c5fd",
      border: "rgba(59, 130, 246, 0.45)",
    };
  }
  return {
    label: "Unknown Ruleset",
    bg: "rgba(148, 163, 184, 0.14)",
    color: "#cbd5e1",
    border: "rgba(148, 163, 184, 0.35)",
  };
}

function formatShortTs(iso: string | null | undefined): string {
  if (!iso) return "—";
  // Ensure bare SQLite timestamps ("YYYY-MM-DD HH:MM:SS") are parsed as UTC before converting to local time.
  const normalized =
    iso.includes("T") || iso.endsWith("Z") || /[+-]\d{2}:\d{2}$/.test(iso)
      ? iso
      : `${iso.replace(" ", "T")}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export default function App() {
  const [analystEmail, setAnalystEmail] = useState<string>("Loading...");
  const [tab, setTab] = useState<TabId>("incidents");
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [campaigns, setCampaigns] = useState<CollapsedCampaignSummary[]>([]);
  const [collapseView, setCollapseView] = useState<boolean>(true);
  const [selectedCampaignKey, setSelectedCampaignKey] = useState<string | null>(null);
  const [canaries, setCanaries] = useState<CanaryRow[]>([]);
  const [cves, setCves] = useState<CveRow[]>([]);

  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [zoneFilter, setZoneFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [overrideReason, setOverrideReason] = useState<string>("");
  const [busyAction, setBusyAction] = useState<boolean>(false);

  const [sqlQuery, setSqlQuery] = useState<string>(SQL_PRESETS[0].sql);
  const [sqlResult, setSqlResult] = useState<unknown>(null);
  const [sqlRunning, setSqlRunning] = useState<boolean>(false);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setErrorMsg(null);
    try {
      const params = new URLSearchParams();
      if (verdictFilter !== "ALL") params.set("verdict", verdictFilter);
      if (zoneFilter !== "ALL") params.set("zone", zoneFilter);
      if (searchQuery.trim()) params.set("search", searchQuery.trim());

      const [meRes, ovRes, incRes, canRes, cveRes] = await Promise.all([
        fetch("/api/me"),
        fetch("/api/overview"),
        fetch(`/api/incidents?${params.toString()}`),
        fetch("/api/canaries"),
        fetch("/api/cves"),
      ]);

      if (!meRes.ok) {
        const err = (await meRes.json().catch(() => ({}))) as { error?: string };
        throw new Error(err.error ?? `Authentication required (HTTP ${meRes.status})`);
      }

      const meData = (await meRes.json()) as {
        analyst: { email: string };
      };
      setAnalystEmail(meData.analyst.email);

      if (ovRes.ok) setOverview((await ovRes.json()) as OverviewResponse);
      if (incRes.ok) {
        const data = (await incRes.json()) as {
          incidents: IncidentSummary[];
          campaigns?: CollapsedCampaignSummary[];
        };
        setIncidents(data.incidents);
        setCampaigns(data.campaigns ?? []);
      }
      if (canRes.ok) {
        const data = (await canRes.json()) as { canaries: CanaryRow[] };
        setCanaries(data.canaries);
      }
      if (cveRes.ok) {
        const data = (await cveRes.json()) as { cves: CveRow[] };
        setCves(data.cves);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }, [verdictFilter, zoneFilter, searchQuery]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const loadDetail = useCallback(async (incidentId: string) => {
    setSelectedId(incidentId);
    setDetailLoading(true);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}`);
      if (!res.ok) throw new Error(`Failed loading incident (${res.status})`);
      const data = (await res.json()) as IncidentDetailResponse;
      setDetail(data);
      setOverrideReason(data.incident.override_reason ?? "");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const activeCampaign = useMemo(
    () => (selectedCampaignKey ? campaigns.find((c) => c.collapseKey === selectedCampaignKey) ?? null : null),
    [campaigns, selectedCampaignKey],
  );

  const isModalOpen = Boolean(selectedId);

  const closeModal = useCallback(() => {
    setSelectedId(null);
    setSelectedCampaignKey(null);
    setDetail(null);
  }, []);

  const currentRowIndex = useMemo(() => {
    if (!selectedId) return -1;
    if (collapseView) {
      return campaigns.findIndex(
        (c) => c.collapseKey === selectedCampaignKey || c.incidentIds.includes(selectedId),
      );
    }
    return incidents.findIndex((i) => i.incident_id === selectedId);
  }, [collapseView, campaigns, incidents, selectedCampaignKey, selectedId]);

  const totalRows = collapseView ? campaigns.length : incidents.length;

  const navigateModal = useCallback(
    (delta: -1 | 1) => {
      if (currentRowIndex < 0) return;
      const nextIdx = currentRowIndex + delta;
      if (nextIdx < 0 || nextIdx >= totalRows) return;
      if (collapseView) {
        const nextCamp = campaigns[nextIdx];
        if (!nextCamp) return;
        setSelectedCampaignKey(nextCamp.collapseKey);
        void loadDetail(nextCamp.representative.incident_id);
      } else {
        const nextInc = incidents[nextIdx];
        if (!nextInc) return;
        setSelectedCampaignKey(null);
        void loadDetail(nextInc.incident_id);
      }
    },
    [collapseView, campaigns, incidents, currentRowIndex, totalRows, loadDetail],
  );

  useEffect(() => {
    if (!isModalOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        closeModal();
        return;
      }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        navigateModal(-1);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        navigateModal(1);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [isModalOpen, closeModal, navigateModal]);

  const handleOverride = async (verdict: VerdictLabel, applyToCampaign = false) => {
    if (!selectedId) return;
    setBusyAction(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      if (applyToCampaign && activeCampaign && activeCampaign.incidentIds.length > 1) {
        const res = await fetch("/api/incidents/bulk-override", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            incidentIds: activeCampaign.incidentIds,
            verdict,
            reason: overrideReason,
          }),
        });
        const data = (await res.json()) as {
          ok?: boolean;
          overriddenCount?: number;
          error?: string;
        };
        if (!res.ok || !data.ok) throw new Error(data.error ?? "Bulk override failed");
        setNoticeMsg(
          `Recorded ${verdict} override across ${data.overriddenCount ?? activeCampaign.incidentIds.length} collapsed verdict(s) (streamed to waf.verdicts).`,
        );
      } else {
        const res = await fetch(`/api/incidents/${encodeURIComponent(selectedId)}/override`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ verdict, reason: overrideReason }),
        });
        const data = (await res.json()) as { ok?: boolean; error?: string };
        if (!res.ok || !data.ok) throw new Error(data.error ?? "Override failed");
        setNoticeMsg(`Recorded ${verdict} override for ${selectedId} (streamed to waf.verdicts).`);
      }
      await Promise.all([loadAll(), loadDetail(selectedId)]);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(false);
    }
  };

  const handleRejudge = async (forceAi: boolean) => {
    if (!selectedId) return;
    setBusyAction(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await fetch(`/api/incidents/${encodeURIComponent(selectedId)}/rejudge`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ forceAi }),
      });
      const data = (await res.json()) as { ok?: boolean; workflowId?: string; error?: string };
      if (!res.ok || !data.ok) throw new Error(data.error ?? "Rejudge trigger failed");
      setNoticeMsg(
        `Triggered Workflow ${data.workflowId}${forceAi ? " (Two-Tier Clef + Inkling 2 Small)" : ""}. Refresh in a few seconds.`,
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(false);
    }
  };

  const handleCveSync = async () => {
    setBusyAction(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await fetch("/api/cves/sync", { method: "POST" });
      const data = (await res.json()) as { ok?: boolean; workflowId?: string; error?: string };
      if (!res.ok || !data.ok) throw new Error(data.error ?? "CVE sync trigger failed");
      setNoticeMsg(`Triggered CVEFeedSyncWorkflow (${data.workflowId}).`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(false);
    }
  };

  const handleReconcile = async () => {
    setBusyAction(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await fetch("/api/reconcile", { method: "POST" });
      const data = (await res.json()) as { ok?: boolean; spawned?: number; error?: string };
      if (!res.ok || !data.ok) throw new Error(data.error ?? "Reconcile failed");
      setNoticeMsg(`Reconciler spawned ${data.spawned ?? 0} pending incident workflow(s).`);
      setTimeout(() => void loadAll(), 3000);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(false);
    }
  };

  const handleRunSql = async () => {
    setSqlRunning(true);
    setErrorMsg(null);
    setSqlResult(null);
    try {
      const res = await fetch("/api/sql", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: sqlQuery }),
      });
      const data = (await res.json()) as { ok?: boolean; error?: string; result?: unknown; details?: unknown };
      if (!res.ok || !data.ok) {
        throw new Error(data.error ?? `Basin SQL failed (${res.status})`);
      }
      setSqlResult(data.result);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSqlRunning(false);
    }
  };

  const zoneOptions = useMemo(() => {
    const set = new Set<string>();
    for (const z of overview?.zones ?? []) set.add(z.zone_name);
    for (const i of incidents) set.add(i.zone_name);
    return Array.from(set).sort();
  }, [overview, incidents]);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>Cloudflare WAF Analyzer</h1>
          <p>Bayesian Multi-Judge Adjudication · Basin Iceberg Lakehouse · Zero Trust Protected</p>
        </div>
        <div className="topbar-right">
          <span className="analyst-pill">Access: {analystEmail}</span>
          <button className="btn" onClick={() => void handleReconcile()} disabled={busyAction}>
            Reconcile Pending
          </button>
          <button className="btn btn-primary" onClick={() => void loadAll()}>
            Refresh
          </button>
        </div>
      </header>

      {errorMsg && <div className="banner-error">{errorMsg}</div>}
      {noticeMsg && <div className="banner-ok">{noticeMsg}</div>}

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Incident Clusters (7d)</div>
          <div className="kpi-value">{overview?.kpis.totalIncidents ?? "—"}</div>
          <div className="kpi-sub">{overview?.kpis.totalEvents ?? 0} clustered WAF events</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">True / Likely TP</div>
          <div className="kpi-value" style={{ color: "#fca5a5" }}>
            {overview?.kpis.truePositives ?? "—"}
          </div>
          <div className="kpi-sub">High-confidence attacks</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Needs Review / Pending</div>
          <div className="kpi-value" style={{ color: "#fde047" }}>
            {overview?.kpis.needsReview ?? "—"}
          </div>
          <div className="kpi-sub">Ambiguous or conflicted signals</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">False / Likely FP</div>
          <div className="kpi-value" style={{ color: "#86efac" }}>
            {overview?.kpis.falsePositives ?? "—"}
          </div>
          <div className="kpi-sub">Rule tuning candidates</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Canary IPs (6h)</div>
          <div className="kpi-value">{overview?.kpis.activeCanaryIps ?? "—"}</div>
          <div className="kpi-sub">{overview?.kpis.canaryHits6h ?? 0} behavioral hits</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">KEV / CVE Intel</div>
          <div className="kpi-value">{overview?.kpis.cveCatalogCount ?? "—"}</div>
          <div className="kpi-sub">{overview?.kpis.highExposure ?? 0} high-exposure alerts</div>
        </div>
      </section>

      <nav className="tabs" role="tablist">
        <button
          className={`tab ${tab === "incidents" ? "active" : ""}`}
          onClick={() => setTab("incidents")}
        >
          Triage Queue ({incidents.length})
        </button>
        <button
          className={`tab ${tab === "canaries" ? "active" : ""}`}
          onClick={() => setTab("canaries")}
        >
          Canary Watchlist ({canaries.length})
        </button>
        <button
          className={`tab ${tab === "cves" ? "active" : ""}`}
          onClick={() => setTab("cves")}
        >
          CVE / KEV Intel ({cves.length})
        </button>
        <button
          className={`tab ${tab === "sql" ? "active" : ""}`}
          onClick={() => setTab("sql")}
        >
          Basin SQL Explorer
        </button>
      </nav>

      {tab === "incidents" && (
        <>
          <div className="filters-bar">
            <select
              aria-label="Filter by verdict"
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value)}
            >
              <option value="ALL">All Verdicts</option>
              <option value="TRUE_POSITIVE">TRUE_POSITIVE</option>
              <option value="LIKELY_TP">LIKELY_TP</option>
              <option value="NEEDS_REVIEW">NEEDS_REVIEW</option>
              <option value="PENDING">PENDING</option>
              <option value="LIKELY_FP">LIKELY_FP</option>
              <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
            </select>

            <select
              aria-label="Filter by zone"
              value={zoneFilter}
              onChange={(e) => setZoneFilter(e.target.value)}
            >
              <option value="ALL">All Zones</option>
              {zoneOptions.map((z) => (
                <option key={z} value={z}>
                  {z}
                </option>
              ))}
            </select>

            <input
              type="search"
              placeholder="Search IP, path template, rule ID, or description..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />

            <button
              className={`btn ${collapseView ? "btn-primary" : ""}`}
              onClick={() => {
                setCollapseView((prev) => !prev);
                setSelectedCampaignKey(null);
              }}
              title="Toggle collapsing identical verdicts from the same IP and attack family"
            >
              {collapseView
                ? `Collapsed (${campaigns.length} / ${incidents.length})`
                : `All Verdicts (${incidents.length})`}
            </button>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2>{collapseView ? "Collapsed Attack Campaigns" : "All Incident Clusters"}</h2>
              <span className="muted" style={{ fontSize: "0.78rem" }}>
                Times in {getLocalTimeZoneLabel()} · Click any row to open Incident Adjudication Detail
              </span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Verdict</th>
                    <th>Ruleset / OWASP</th>
                    <th>Zone / Attack / Path</th>
                    <th>Action / Source</th>
                    <th>Client IP</th>
                    <th>P(TP)</th>
                    <th>Hits</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {collapseView ? (
                    <>
                      {campaigns.length === 0 && (
                        <tr>
                          <td colSpan={8} className="muted">
                            No campaigns match the current filters.
                          </td>
                        </tr>
                      )}
                      {campaigns.map((camp) => {
                        const rep = camp.representative;
                        const rs = rulesetBadgeMeta(camp.ruleset_name, camp.ruleset_id);
                        const isSelected =
                          selectedCampaignKey === camp.collapseKey ||
                          camp.incidentIds.includes(selectedId ?? "");
                        return (
                          <tr
                            key={camp.collapseKey}
                            className={`clickable ${isSelected ? "selected" : ""}`}
                            onClick={() => {
                              setSelectedCampaignKey(camp.collapseKey);
                              void loadDetail(rep.incident_id);
                            }}
                          >
                            <td>
                              <span className={verdictBadgeClass(camp.verdict)}>
                                {camp.verdict}
                              </span>
                              {camp.collapsedCount > 1 && (
                                <div style={{ marginTop: 4 }}>
                                  <span className="badge badge-neutral">
                                    ×{camp.collapsedCount} merged
                                  </span>
                                </div>
                              )}
                            </td>
                            <td>
                              <span
                                className="badge"
                                style={{
                                  background: rs.bg,
                                  color: rs.color,
                                  border: `1px solid ${rs.border}`,
                                }}
                              >
                                {rs.label}
                              </span>
                              {camp.owasp_breakdown ? (
                                <div className="mono" style={{ fontSize: "0.7rem", marginTop: 4, color: "#e9d5ff" }}>
                                  <div>
                                    Score <strong>{camp.owasp_breakdown.total}</strong>
                                    {camp.owasp_breakdown.threshold ? `/${camp.owasp_breakdown.threshold}` : ""}
                                  </div>
                                  <div className="muted" style={{ fontSize: "0.66rem" }}>
                                    PL1:{camp.owasp_breakdown.cumulative.pl1} · PL2:{camp.owasp_breakdown.cumulative.pl2} · PL3:{camp.owasp_breakdown.cumulative.pl3} · PL4:{camp.owasp_breakdown.cumulative.pl4}
                                  </div>
                                </div>
                              ) : camp.owasp_score_total != null ? (
                                <div className="mono muted" style={{ fontSize: "0.7rem", marginTop: 4 }}>
                                  Score {camp.owasp_score_total}
                                </div>
                              ) : null}
                            </td>
                            <td>
                              <div style={{ fontWeight: 600 }}>
                                {camp.zone_name}{" "}
                                <span className="muted" style={{ fontWeight: 400, fontSize: "0.78rem" }}>
                                  · {camp.attackLabel}
                                </span>
                              </div>
                              <div className="mono muted">
                                {rep.path_template}
                                {camp.distinctPaths.length > 1 && (
                                  <span style={{ marginLeft: 6, color: "#93c5fd" }}>
                                    +{camp.distinctPaths.length - 1} paths
                                  </span>
                                )}
                                {camp.hasPayload && (
                                  <span style={{ marginLeft: 6, color: "#fbbf24" }}>
                                    [HPKE]
                                  </span>
                                )}
                              </div>
                            </td>
                            <td>
                              <div className="mono">{rep.action}</div>
                              <div className="muted" style={{ fontSize: "0.72rem" }}>
                                {rep.decision_source ?? "pending"}
                              </div>
                            </td>
                            <td>
                              <div className="mono">{camp.client_ip}</div>
                              <div className="muted" style={{ fontSize: "0.72rem" }}>
                                {rep.client_country ?? "—"} · WAF {rep.waf_attack_score ?? "—"}
                              </div>
                            </td>
                            <td className="mono">{formatPct(camp.maxTpProbability)}</td>
                            <td className="mono">{camp.totalEvents}</td>
                            <td className="mono muted" title={`UTC: ${camp.lastSeenTs}`}>
                              {formatShortTs(camp.lastSeenTs)}
                            </td>
                          </tr>
                        );
                      })}
                    </>
                  ) : (
                    <>
                      {incidents.length === 0 && (
                        <tr>
                          <td colSpan={8} className="muted">
                            No incidents match the current filters.
                          </td>
                        </tr>
                      )}
                      {incidents.map((inc) => {
                        const rs = rulesetBadgeMeta(inc.ruleset_name, inc.ruleset_id);
                        const owasp = parseOwaspBreakdown(inc.owasp_breakdown_json);
                        return (
                          <tr
                            key={inc.incident_id}
                            className={`clickable ${selectedId === inc.incident_id ? "selected" : ""}`}
                            onClick={() => {
                              setSelectedCampaignKey(null);
                              void loadDetail(inc.incident_id);
                            }}
                          >
                            <td>
                              <span className={verdictBadgeClass(inc.verdict)}>
                                {inc.verdict ?? inc.status.toUpperCase()}
                              </span>
                              {inc.decision_source === "analyst_override" && (
                                <div className="muted" style={{ fontSize: "0.68rem", marginTop: 2 }}>
                                  override
                                </div>
                              )}
                            </td>
                            <td>
                              <span
                                className="badge"
                                style={{
                                  background: rs.bg,
                                  color: rs.color,
                                  border: `1px solid ${rs.border}`,
                                }}
                              >
                                {rs.label}
                              </span>
                              {owasp ? (
                                <div className="mono" style={{ fontSize: "0.7rem", marginTop: 4, color: "#e9d5ff" }}>
                                  <div>
                                    Score <strong>{owasp.total}</strong>
                                    {owasp.threshold ? `/${owasp.threshold}` : ""}
                                  </div>
                                  <div className="muted" style={{ fontSize: "0.66rem" }}>
                                    PL1:{owasp.cumulative.pl1} · PL2:{owasp.cumulative.pl2} · PL3:{owasp.cumulative.pl3} · PL4:{owasp.cumulative.pl4}
                                  </div>
                                </div>
                              ) : inc.owasp_score_total != null ? (
                                <div className="mono muted" style={{ fontSize: "0.7rem", marginTop: 4 }}>
                                  Score {inc.owasp_score_total}
                                </div>
                              ) : null}
                            </td>
                            <td>
                              <div style={{ fontWeight: 600 }}>
                                {inc.zone_name}
                                {inc.rule_description && (
                                  <span className="muted" style={{ fontWeight: 400, fontSize: "0.78rem" }}>
                                    {" "}
                                    · {inc.rule_description}
                                  </span>
                                )}
                              </div>
                              <div className="mono muted">
                                {inc.path_template}
                                {Boolean(inc.has_payload) && (
                                  <span style={{ marginLeft: 6, color: "#fbbf24" }}>[HPKE]</span>
                                )}
                              </div>
                            </td>
                            <td>
                              <div className="mono">{inc.action}</div>
                              <div className="muted" style={{ fontSize: "0.72rem" }}>
                                {inc.decision_source ?? "pending"}
                              </div>
                            </td>
                            <td>
                              <div className="mono">{inc.client_ip}</div>
                              <div className="muted" style={{ fontSize: "0.72rem" }}>
                                {inc.client_country ?? "—"} · WAF {inc.waf_attack_score ?? "—"}
                              </div>
                            </td>
                            <td className="mono">{formatPct(inc.tp_probability)}</td>
                            <td className="mono">{inc.event_count}</td>
                            <td className="mono muted" title={`UTC: ${inc.last_seen_ts}`}>
                              {formatShortTs(inc.last_seen_ts)}
                            </td>
                          </tr>
                        );
                      })}
                    </>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {isModalOpen && (
            <div
              className="modal-backdrop"
              role="dialog"
              aria-modal="true"
              aria-label="Incident Adjudication Detail"
              onClick={(e) => {
                if (e.target === e.currentTarget) closeModal();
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
                      onClick={() => navigateModal(-1)}
                      title="Previous item (Left Arrow)"
                    >
                      ← Prev
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={currentRowIndex < 0 || currentRowIndex >= totalRows - 1}
                      onClick={() => navigateModal(1)}
                      title="Next item (Right Arrow)"
                    >
                      Next →
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={closeModal}
                      title="Close (Esc)"
                    >
                      ✕ Close
                    </button>
                  </div>
                </div>

                <div className="modal-scroll">
                  {detailLoading && <p className="muted">Loading incident telemetry...</p>}
                  {!detailLoading && detail && (
                    <>
                      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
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

                      {/* Structured Request, Client, & WAF Properties Card */}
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
                                  <span className="badge badge-neutral">
                                    Judge: {inc.decision_source}
                                  </span>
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
                                    setNoticeMsg("Copied request URL to clipboard.");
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
                                    setNoticeMsg(`Copied Ray ID ${inc.sample_ray_id}.`);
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
                                    Global: {inc.waf_attack_score ?? (rc?.waf_attack_score as number | null) ?? "—"}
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

                              {(matchedLocs.length > 0 || coRules.length > 0 || detail.canaries.length > 0) && (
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
                        {/* Left Column: Bayesian Waterfall + OWASP Additive Breakdown */}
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

                        {/* Right Column: HPKE Payload, HTTP/Bot Context, Campaign Members, Analyst Override */}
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
                                    <div className="prop-value mono">
                                      {rc.ja4 ? String(rc.ja4) : "—"}
                                    </div>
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
                                    <summary className="muted" style={{ cursor: "pointer", fontSize: "0.74rem" }}>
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
                              <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 180, overflowY: "auto" }}>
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
                                    onClick={() => void loadDetail(m.incident_id)}
                                  >
                                    <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                                      {m.path_template} · {m.rule_description ?? m.rule_id.slice(0, 10)}
                                      {Boolean(m.has_payload) ? " [HPKE]" : ""}
                                    </span>
                                    <span className="mono muted" style={{ marginLeft: 8, whiteSpace: "nowrap" }}>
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
                              onChange={(e) => setOverrideReason(e.target.value)}
                            />
                            <div className="override-actions">
                              <button
                                className="btn btn-tp"
                                disabled={busyAction}
                                onClick={() =>
                                  void handleOverride(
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
                                  void handleOverride(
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
                                  void handleOverride(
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
                                onClick={() => void handleRejudge(true)}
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
                                      borderBottom: i < detail.audit.length - 1 ? "1px solid var(--border)" : "none",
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
          )}
        </>
      )}

      {tab === "canaries" && (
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
      )}

      {tab === "cves" && (
        <div className="panel">
          <div className="panel-header">
            <h2>CVE / CISA KEV Intelligence Catalog ({cves.length})</h2>
            <button className="btn btn-primary" disabled={busyAction} onClick={() => void handleCveSync()}>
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
      )}

      {tab === "sql" && (
        <div className="panel">
          <div className="panel-header">
            <h2>Basin SQL Lakehouse Explorer (Read-Only · Partition-Guarded)</h2>
            <button
              className="btn btn-primary"
              disabled={sqlRunning}
              onClick={() => void handleRunSql()}
            >
              {sqlRunning ? "Querying Iceberg..." : "Run Basin SQL"}
            </button>
          </div>
          <div className="detail-body">
            <div className="preset-row">
              {SQL_PRESETS.map((p) => (
                <button key={p.label} className="btn" onClick={() => setSqlQuery(p.sql)}>
                  {p.label}
                </button>
              ))}
            </div>
            <textarea
              className="sql-editor"
              value={sqlQuery}
              onChange={(e) => setSqlQuery(e.target.value)}
            />
            <div className="muted" style={{ fontSize: "0.76rem" }}>
              Guardrails enforced server-side: SELECT-only, mandatory time predicate (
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
      )}
    </div>
  );
}
