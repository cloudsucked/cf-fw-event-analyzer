import { useCallback, useEffect, useMemo, useState } from "react";
import type { VerdictLabel } from "@firewall-analyzer/shared";
import { CanariesTab, CvesTab, SqlExplorerTab } from "./components/AuxTabs";
import { FpTuningTab } from "./components/FpTuningTab";
import { IncidentDetailModal } from "./components/IncidentDetailModal";
import type {
  CanaryRow,
  CollapsedCampaignSummary,
  CveRow,
  FpTuningCandidate,
  IncidentDetailResponse,
  IncidentSummary,
  OverviewResponse,
  ZoneOwaspAdvisor,
} from "./types";
import {
  formatPct,
  formatShortTs,
  getLocalTimeZoneLabel,
  parseOwaspBreakdown,
  rulesetBadgeMeta,
  verdictBadgeClass,
} from "./utils";

type TabId = "incidents" | "fp_tuning" | "canaries" | "cves" | "sql";
type CampaignSortKey =
  | "verdict"
  | "account"
  | "ruleset"
  | "zone"
  | "action"
  | "client_ip"
  | "tp_probability"
  | "hits"
  | "last_seen";

function buildSqlPresets(utcDate = new Date().toISOString().slice(0, 10)): Array<{ label: string; sql: string }> {
  return [
    {
      label: "Recent Firewall Events",
      sql: `SELECT event_ts, zone_name, action, source, rule_id, client_ip, path, waf_attack_score, has_matched_payload\nFROM waf.firewall_events\nWHERE event_date = '${utcDate}'\nLIMIT 50`,
    },
    {
      label: "Recent Canary Hits",
      sql: `SELECT event_ts, zone_name, client_ip, canary_category, canary_severity, ref, path\nFROM waf.canary_events\nWHERE event_date = '${utcDate}'\nLIMIT 50`,
    },
    {
      label: "Recent Verdicts",
      sql: `SELECT decided_at, zone_name, rule_id, client_ip, verdict, tp_probability, confidence, decision_source, exposure_risk\nFROM waf.verdicts\nWHERE event_date = '${utcDate}'\nLIMIT 50`,
    },
    {
      label: "Security-Filtered HTTP Requests",
      sql: `SELECT event_ts, zone_name, ray_id, client_ip, bot_score, ja4, waf_attack_score, edge_response_status, security_action\nFROM waf.http_requests\nWHERE event_date = '${utcDate}'\nLIMIT 50`,
    },
  ];
}

export default function App() {
  const [analystEmail, setAnalystEmail] = useState<string>("Loading...");
  const [tab, setTab] = useState<TabId>("incidents");
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [totalMatchingIncidents, setTotalMatchingIncidents] = useState<number>(0);
  const [incidentsTruncated, setIncidentsTruncated] = useState<boolean>(false);
  const [campaigns, setCampaigns] = useState<CollapsedCampaignSummary[]>([]);
  const [fpCandidates, setFpCandidates] = useState<FpTuningCandidate[]>([]);
  const [owaspZones, setOwaspZones] = useState<ZoneOwaspAdvisor[]>([]);
  const [collapseView, setCollapseView] = useState<boolean>(true);
  const [selectedCampaignKey, setSelectedCampaignKey] = useState<string | null>(null);
  const [canaries, setCanaries] = useState<CanaryRow[]>([]);
  const [cves, setCves] = useState<CveRow[]>([]);

  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [accountFilter, setAccountFilter] = useState<string>("ALL");
  const [zoneFilter, setZoneFilter] = useState<string>("ALL");
  const [rulesetFilter, setRulesetFilter] = useState<string>("ALL");
  const [actionFilter, setActionFilter] = useState<string>("ALL");
  const [sourceFilter, setSourceFilter] = useState<string>("ALL");
  const [payloadFilter, setPayloadFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [debouncedSearch, setDebouncedSearch] = useState<string>("");
  const [sortKey, setSortKey] = useState<CampaignSortKey>("last_seen");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchQuery.trim());
    }, 300);
    return () => clearTimeout(timer);
  }, [searchQuery]);

  const toggleSort = useCallback((key: CampaignSortKey) => {
    setSortKey((prev) => {
      if (prev === key) {
        setSortDir((d) => (d === "asc" ? "desc" : "asc"));
        return prev;
      }
      setSortDir(
        key === "last_seen" || key === "hits" || key === "tp_probability" ? "desc" : "asc",
      );
      return key;
    });
  }, []);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [overrideReason, setOverrideReason] = useState<string>("");
  const [busyAction, setBusyAction] = useState<boolean>(false);

  const sqlPresets = useMemo(() => buildSqlPresets(), [tab]);
  const [sqlQuery, setSqlQuery] = useState<string>(() => buildSqlPresets()[0].sql);
  const [sqlResult, setSqlResult] = useState<unknown>(null);
  const [sqlRunning, setSqlRunning] = useState<boolean>(false);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const loadStaticData = useCallback(async () => {
    const [meRes, ovRes, canRes, cveRes] = await Promise.all([
      fetch("/api/me"),
      fetch("/api/overview"),
      fetch("/api/canaries"),
      fetch("/api/cves"),
    ]);

    if (!meRes.ok) {
      const err = (await meRes.json().catch(() => ({}))) as { error?: string };
      throw new Error(err.error ?? `Authentication required (HTTP ${meRes.status})`);
    }

    const meData = (await meRes.json()) as { analyst: { email: string } };
    setAnalystEmail(meData.analyst.email);

    if (ovRes.ok) setOverview((await ovRes.json()) as OverviewResponse);
    if (canRes.ok) {
      const data = (await canRes.json()) as { canaries: CanaryRow[] };
      setCanaries(data.canaries);
    }
    if (cveRes.ok) {
      const data = (await cveRes.json()) as { cves: CveRow[] };
      setCves(data.cves);
    }
  }, []);

  const loadZoneTuning = useCallback(async () => {
    const zoneParam = zoneFilter !== "ALL" ? `?zone=${encodeURIComponent(zoneFilter)}` : "";
    const [fpRes, owaspRes] = await Promise.all([
      fetch(`/api/fp-candidates${zoneParam}`),
      fetch(`/api/owasp-advisor${zoneParam}`),
    ]);
    if (fpRes.ok) {
      const data = (await fpRes.json()) as { candidates: FpTuningCandidate[] };
      setFpCandidates(data.candidates ?? []);
    }
    if (owaspRes.ok) {
      const data = (await owaspRes.json()) as { zones: ZoneOwaspAdvisor[] };
      setOwaspZones(data.zones ?? []);
    }
  }, [zoneFilter]);

  const loadIncidents = useCallback(async () => {
    const params = new URLSearchParams();
    if (verdictFilter !== "ALL") params.set("verdict", verdictFilter);
    if (zoneFilter !== "ALL") params.set("zone", zoneFilter);
    if (debouncedSearch) params.set("search", debouncedSearch);

    const incRes = await fetch(`/api/incidents?${params.toString()}`);
    if (incRes.ok) {
      const data = (await incRes.json()) as {
        incidents: IncidentSummary[];
        campaigns?: CollapsedCampaignSummary[];
        totalMatching?: number;
        truncated?: boolean;
      };
      setIncidents(data.incidents);
      setCampaigns(data.campaigns ?? []);
      setTotalMatchingIncidents(data.totalMatching ?? data.incidents.length);
      setIncidentsTruncated(Boolean(data.truncated));
    }
  }, [verdictFilter, zoneFilter, debouncedSearch]);

  const loadAll = useCallback(async () => {
    setErrorMsg(null);
    try {
      await Promise.all([loadStaticData(), loadZoneTuning(), loadIncidents()]);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }, [loadStaticData, loadZoneTuning, loadIncidents]);

  useEffect(() => {
    setErrorMsg(null);
    void loadStaticData().catch((err) => {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    });
  }, [loadStaticData]);

  useEffect(() => {
    void loadZoneTuning().catch((err) => {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    });
  }, [loadZoneTuning]);

  useEffect(() => {
    void loadIncidents().catch((err) => {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    });
  }, [loadIncidents]);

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
    () =>
      selectedCampaignKey
        ? campaigns.find((c) => c.collapseKey === selectedCampaignKey) ?? null
        : null,
    [campaigns, selectedCampaignKey],
  );

  const isModalOpen = Boolean(selectedId);

  const closeModal = useCallback(() => {
    setSelectedId(null);
    setSelectedCampaignKey(null);
    setDetail(null);
  }, []);

  const accountOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of campaigns) {
      if (c.account_id) map.set(c.account_id, c.account_name ?? `${c.account_id.slice(0, 12)}…`);
    }
    for (const i of incidents) {
      if (i.account_id) map.set(i.account_id, i.account_name ?? `${i.account_id.slice(0, 12)}…`);
    }
    return Array.from(map.entries()).sort((a, b) => a[1].localeCompare(b[1]));
  }, [campaigns, incidents]);

  const rulesetOptions = useMemo(() => {
    const set = new Set<string>();
    for (const c of campaigns) set.add(rulesetBadgeMeta(c.ruleset_name, c.ruleset_id).label);
    for (const i of incidents) set.add(rulesetBadgeMeta(i.ruleset_name, i.ruleset_id).label);
    return Array.from(set).sort();
  }, [campaigns, incidents]);

  const actionOptions = useMemo(() => {
    const set = new Set<string>();
    for (const i of incidents) if (i.action) set.add(i.action);
    return Array.from(set).sort();
  }, [incidents]);

  const sourceOptions = useMemo(() => {
    const set = new Set<string>();
    for (const i of incidents) set.add(i.decision_source ?? "pending");
    return Array.from(set).sort();
  }, [incidents]);

  const filteredSortedCampaigns = useMemo(() => {
    const list = campaigns.filter((c) => {
      if (accountFilter !== "ALL" && c.account_id !== accountFilter) return false;
      const rsLabel = rulesetBadgeMeta(c.ruleset_name, c.ruleset_id).label;
      if (rulesetFilter !== "ALL" && rsLabel !== rulesetFilter) return false;
      if (actionFilter !== "ALL" && c.representative.action !== actionFilter) return false;
      if (sourceFilter !== "ALL" && (c.representative.decision_source ?? "pending") !== sourceFilter) {
        return false;
      }
      if (payloadFilter === "WITH_PAYLOAD" && !c.hasPayload) return false;
      if (payloadFilter === "NO_PAYLOAD" && c.hasPayload) return false;
      return true;
    });

    const dir = sortDir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      let cmp = 0;
      switch (sortKey) {
        case "verdict":
          cmp = String(a.verdict ?? "").localeCompare(String(b.verdict ?? ""));
          break;
        case "account":
          cmp = (a.account_name ?? a.account_id).localeCompare(b.account_name ?? b.account_id);
          break;
        case "ruleset":
          cmp =
            rulesetBadgeMeta(a.ruleset_name, a.ruleset_id).label.localeCompare(
              rulesetBadgeMeta(b.ruleset_name, b.ruleset_id).label,
            ) || (a.owasp_score_total ?? -1) - (b.owasp_score_total ?? -1);
          break;
        case "zone":
          cmp =
            a.zone_name.localeCompare(b.zone_name) ||
            a.attackLabel.localeCompare(b.attackLabel) ||
            a.representative.path_template.localeCompare(b.representative.path_template);
          break;
        case "action":
          cmp =
            a.representative.action.localeCompare(b.representative.action) ||
            (a.representative.decision_source ?? "").localeCompare(
              b.representative.decision_source ?? "",
            );
          break;
        case "client_ip":
          cmp = a.client_ip.localeCompare(b.client_ip);
          break;
        case "tp_probability":
          cmp = (a.maxTpProbability ?? -1) - (b.maxTpProbability ?? -1);
          break;
        case "hits":
          cmp = a.totalEvents - b.totalEvents || a.collapsedCount - b.collapsedCount;
          break;
        case "last_seen":
          cmp = a.lastSeenTs.localeCompare(b.lastSeenTs);
          break;
      }
      if (cmp !== 0) return cmp * dir;
      return b.lastSeenTs.localeCompare(a.lastSeenTs);
    });
  }, [
    campaigns,
    accountFilter,
    rulesetFilter,
    actionFilter,
    sourceFilter,
    payloadFilter,
    sortKey,
    sortDir,
  ]);

  const filteredSortedIncidents = useMemo(() => {
    const list = incidents.filter((inc) => {
      if (accountFilter !== "ALL" && inc.account_id !== accountFilter) return false;
      const rsLabel = rulesetBadgeMeta(inc.ruleset_name, inc.ruleset_id).label;
      if (rulesetFilter !== "ALL" && rsLabel !== rulesetFilter) return false;
      if (actionFilter !== "ALL" && inc.action !== actionFilter) return false;
      if (sourceFilter !== "ALL" && (inc.decision_source ?? "pending") !== sourceFilter) {
        return false;
      }
      if (payloadFilter === "WITH_PAYLOAD" && !inc.has_payload) return false;
      if (payloadFilter === "NO_PAYLOAD" && Boolean(inc.has_payload)) return false;
      return true;
    });

    const dir = sortDir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      let cmp = 0;
      switch (sortKey) {
        case "verdict":
          cmp = String(a.verdict ?? a.status).localeCompare(String(b.verdict ?? b.status));
          break;
        case "account":
          cmp = (a.account_name ?? a.account_id).localeCompare(b.account_name ?? b.account_id);
          break;
        case "ruleset":
          cmp =
            rulesetBadgeMeta(a.ruleset_name, a.ruleset_id).label.localeCompare(
              rulesetBadgeMeta(b.ruleset_name, b.ruleset_id).label,
            ) || (a.owasp_score_total ?? -1) - (b.owasp_score_total ?? -1);
          break;
        case "zone":
          cmp =
            a.zone_name.localeCompare(b.zone_name) ||
            a.path_template.localeCompare(b.path_template);
          break;
        case "action":
          cmp =
            a.action.localeCompare(b.action) ||
            (a.decision_source ?? "").localeCompare(b.decision_source ?? "");
          break;
        case "client_ip":
          cmp = a.client_ip.localeCompare(b.client_ip);
          break;
        case "tp_probability":
          cmp = (a.tp_probability ?? -1) - (b.tp_probability ?? -1);
          break;
        case "hits":
          cmp = a.event_count - b.event_count;
          break;
        case "last_seen":
          cmp = a.last_seen_ts.localeCompare(b.last_seen_ts);
          break;
      }
      if (cmp !== 0) return cmp * dir;
      return b.last_seen_ts.localeCompare(a.last_seen_ts);
    });
  }, [
    incidents,
    accountFilter,
    rulesetFilter,
    actionFilter,
    sourceFilter,
    payloadFilter,
    sortKey,
    sortDir,
  ]);

  const currentRowIndex = useMemo(() => {
    if (!selectedId) return -1;
    if (collapseView) {
      return filteredSortedCampaigns.findIndex(
        (c) => c.collapseKey === selectedCampaignKey || c.incidentIds.includes(selectedId),
      );
    }
    return filteredSortedIncidents.findIndex((i) => i.incident_id === selectedId);
  }, [
    collapseView,
    filteredSortedCampaigns,
    filteredSortedIncidents,
    selectedCampaignKey,
    selectedId,
  ]);

  const totalRows = collapseView ? filteredSortedCampaigns.length : filteredSortedIncidents.length;

  const navigateModal = useCallback(
    (delta: -1 | 1) => {
      if (currentRowIndex < 0) return;
      const nextIdx = currentRowIndex + delta;
      if (nextIdx < 0 || nextIdx >= totalRows) return;
      if (collapseView) {
        const nextCamp = filteredSortedCampaigns[nextIdx];
        if (!nextCamp) return;
        setSelectedCampaignKey(nextCamp.collapseKey);
        void loadDetail(nextCamp.representative.incident_id);
      } else {
        const nextInc = filteredSortedIncidents[nextIdx];
        if (!nextInc) return;
        setSelectedCampaignKey(null);
        void loadDetail(nextInc.incident_id);
      }
    },
    [
      collapseView,
      filteredSortedCampaigns,
      filteredSortedIncidents,
      currentRowIndex,
      totalRows,
      loadDetail,
    ],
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
          `Recorded ${verdict} override across ${data.overriddenCount ?? activeCampaign.incidentIds.length} collapsed verdict(s) (persisted to rule_override_stats + waf.verdicts).`,
        );
      } else {
        const res = await fetch(`/api/incidents/${encodeURIComponent(selectedId)}/override`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ verdict, reason: overrideReason }),
        });
        const data = (await res.json()) as { ok?: boolean; error?: string };
        if (!res.ok || !data.ok) throw new Error(data.error ?? "Override failed");
        setNoticeMsg(
          `Recorded ${verdict} override for ${selectedId} (persisted to rule_override_stats + waf.verdicts).`,
        );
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
      const data = (await res.json()) as { ok?: boolean; error?: string; result?: unknown };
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
          <p>Bayesian Multi-Judge Adjudication · FP Exception Workbench · Basin Iceberg Lakehouse</p>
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
          <div className="kpi-sub">{fpCandidates.length} rule+path tuning candidate(s)</div>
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
          className={`tab ${tab === "fp_tuning" ? "active" : ""}`}
          onClick={() => setTab("fp_tuning")}
        >
          FP Tuning &amp; WAF Exceptions ({fpCandidates.length})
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
              aria-label="Filter by account"
              value={accountFilter}
              onChange={(e) => setAccountFilter(e.target.value)}
            >
              <option value="ALL">All Accounts</option>
              {accountOptions.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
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

            <select
              aria-label="Filter by ruleset"
              value={rulesetFilter}
              onChange={(e) => setRulesetFilter(e.target.value)}
            >
              <option value="ALL">All Rulesets</option>
              {rulesetOptions.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by action"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
            >
              <option value="ALL">All Actions</option>
              {actionOptions.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by judge source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
            >
              <option value="ALL">All Sources</option>
              {sourceOptions.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by HPKE payload"
              value={payloadFilter}
              onChange={(e) => setPayloadFilter(e.target.value)}
            >
              <option value="ALL">All Payloads</option>
              <option value="WITH_PAYLOAD">Has HPKE Payload</option>
              <option value="NO_PAYLOAD">No Payload</option>
            </select>

            <input
              type="search"
              placeholder="Search account, IP, path template, rule ID, or description..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />

            {(verdictFilter !== "ALL" ||
              accountFilter !== "ALL" ||
              zoneFilter !== "ALL" ||
              rulesetFilter !== "ALL" ||
              actionFilter !== "ALL" ||
              sourceFilter !== "ALL" ||
              payloadFilter !== "ALL" ||
              searchQuery.trim() !== "") && (
              <button
                className="btn"
                onClick={() => {
                  setVerdictFilter("ALL");
                  setAccountFilter("ALL");
                  setZoneFilter("ALL");
                  setRulesetFilter("ALL");
                  setActionFilter("ALL");
                  setSourceFilter("ALL");
                  setPayloadFilter("ALL");
                  setSearchQuery("");
                }}
              >
                Clear
              </button>
            )}

            <button
              className={`btn ${collapseView ? "btn-primary" : ""}`}
              onClick={() => {
                setCollapseView((prev) => !prev);
                setSelectedCampaignKey(null);
              }}
              title="Toggle collapsing identical verdicts from the same IP and attack family"
            >
              {collapseView
                ? `Collapsed (${filteredSortedCampaigns.length} / ${filteredSortedIncidents.length})`
                : `All Verdicts (${filteredSortedIncidents.length})`}
            </button>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2>{collapseView ? "Collapsed Attack Campaigns" : "All Incident Clusters"}</h2>
              <span className="muted" style={{ fontSize: "0.78rem" }}>
                Times in {getLocalTimeZoneLabel()} · Click column headers to sort · Click any row
                for Adjudication Detail
              </span>
            </div>
            {incidentsTruncated && (
              <div
                style={{
                  padding: "8px 14px",
                  background: "rgba(250, 204, 21, 0.12)",
                  borderBottom: "1px solid rgba(250, 204, 21, 0.3)",
                  color: "#fde68a",
                  fontSize: "0.82rem",
                }}
              >
                Showing the most recent <strong>{incidents.length.toLocaleString()}</strong> of{" "}
                <strong>{totalMatchingIncidents.toLocaleString()}</strong> matching incidents.
                Narrow by zone, verdict, or search query for complete campaign collapsing.
              </div>
            )}
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    {(
                      [
                        ["verdict", "Verdict"],
                        ["account", "Account"],
                        ["ruleset", "Ruleset / OWASP"],
                        ["zone", "Zone / Attack / Path"],
                        ["action", "Action / Source"],
                        ["client_ip", "Client IP"],
                        ["tp_probability", "P(TP)"],
                        ["hits", "Hits"],
                        ["last_seen", "Last Seen"],
                      ] as Array<[CampaignSortKey, string]>
                    ).map(([key, label]) => {
                      const active = sortKey === key;
                      return (
                        <th
                          key={key}
                          onClick={() => toggleSort(key)}
                          style={{ cursor: "pointer", userSelect: "none", whiteSpace: "nowrap" }}
                          title={`Sort by ${label}`}
                        >
                          {label}{" "}
                          <span style={{ opacity: active ? 1 : 0.35, fontSize: "0.7rem" }}>
                            {active ? (sortDir === "asc" ? "▲" : "▼") : "⇅"}
                          </span>
                        </th>
                      );
                    })}
                  </tr>
                </thead>
                <tbody>
                  {collapseView ? (
                    <>
                      {filteredSortedCampaigns.length === 0 && (
                        <tr>
                          <td colSpan={9} className="muted">
                            No campaigns match the current filters.
                          </td>
                        </tr>
                      )}
                      {filteredSortedCampaigns.map((camp) => {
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
                                className="badge badge-neutral"
                                title={camp.account_id}
                                style={{ whiteSpace: "nowrap" }}
                              >
                                {camp.account_name ?? `${camp.account_id.slice(0, 12)}…`}
                              </span>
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
                                <div
                                  className="mono"
                                  style={{ fontSize: "0.7rem", marginTop: 4, color: "#e9d5ff" }}
                                >
                                  <div>
                                    Score <strong>{camp.owasp_breakdown.total}</strong>
                                    {camp.owasp_breakdown.threshold
                                      ? `/${camp.owasp_breakdown.threshold}`
                                      : ""}
                                  </div>
                                  <div className="muted" style={{ fontSize: "0.66rem" }}>
                                    PL1:{camp.owasp_breakdown.cumulative.pl1} · PL2:
                                    {camp.owasp_breakdown.cumulative.pl2} · PL3:
                                    {camp.owasp_breakdown.cumulative.pl3} · PL4:
                                    {camp.owasp_breakdown.cumulative.pl4}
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
                                  <span style={{ marginLeft: 6, color: "#fbbf24" }}>[HPKE]</span>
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
                      {filteredSortedIncidents.length === 0 && (
                        <tr>
                          <td colSpan={9} className="muted">
                            No incidents match the current filters.
                          </td>
                        </tr>
                      )}
                      {filteredSortedIncidents.map((inc) => {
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
                                className="badge badge-neutral"
                                title={inc.account_id}
                                style={{ whiteSpace: "nowrap" }}
                              >
                                {inc.account_name ?? `${inc.account_id.slice(0, 12)}…`}
                              </span>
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
                                <div
                                  className="mono"
                                  style={{ fontSize: "0.7rem", marginTop: 4, color: "#e9d5ff" }}
                                >
                                  <div>
                                    Score <strong>{owasp.total}</strong>
                                    {owasp.threshold ? `/${owasp.threshold}` : ""}
                                  </div>
                                  <div className="muted" style={{ fontSize: "0.66rem" }}>
                                    PL1:{owasp.cumulative.pl1} · PL2:{owasp.cumulative.pl2} · PL3:
                                    {owasp.cumulative.pl3} · PL4:{owasp.cumulative.pl4}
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
            <IncidentDetailModal
              detail={detail}
              detailLoading={detailLoading}
              activeCampaign={activeCampaign}
              selectedId={selectedId}
              currentRowIndex={currentRowIndex}
              totalRows={totalRows}
              overrideReason={overrideReason}
              busyAction={busyAction}
              onOverrideReasonChange={setOverrideReason}
              onNavigate={navigateModal}
              onClose={closeModal}
              onSelectIncident={(id) => void loadDetail(id)}
              onOverride={(v, applyAll) => void handleOverride(v, applyAll)}
              onRejudge={(forceAi) => void handleRejudge(forceAi)}
              onNotice={setNoticeMsg}
            />
          )}
        </>
      )}

      {tab === "fp_tuning" && (
        <FpTuningTab
          candidates={fpCandidates}
          owaspZones={owaspZones}
          zoneFilter={zoneFilter}
          zoneOptions={zoneOptions}
          onZoneFilterChange={setZoneFilter}
          onCopyNotice={setNoticeMsg}
        />
      )}

      {tab === "canaries" && <CanariesTab canaries={canaries} />}

      {tab === "cves" && (
        <CvesTab cves={cves} busyAction={busyAction} onSync={() => void handleCveSync()} />
      )}

      {tab === "sql" && (
        <SqlExplorerTab
          presets={sqlPresets}
          sqlQuery={sqlQuery}
          sqlResult={sqlResult}
          sqlRunning={sqlRunning}
          analystEmail={analystEmail}
          onQueryChange={setSqlQuery}
          onRun={() => void handleRunSql()}
        />
      )}
    </div>
  );
}
