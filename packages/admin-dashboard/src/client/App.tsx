import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import type { AdminHealthPayload, IngestTimeBucket, TelemetryWindow } from "../worker/telemetry";

type AccountSortKey =
  | "account"
  | "zone"
  | "fw"
  | "http"
  | "volume"
  | "hpke"
  | "canaries"
  | "incidents"
  | "lastSeen";

function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = bytes / 1024;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u++;
  }
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[u]}`;
}

function formatNum(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  return n.toLocaleString();
}

function formatLocalTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatAuditDetails(raw: string | null | undefined): string {
  if (!raw) return "—";
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const pairs = Object.entries(parsed)
        .filter(([, v]) => v !== null && v !== undefined && v !== "")
        .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`);
      return pairs.length > 0 ? pairs.join(" · ") : "—";
    }
  } catch {
    // Fall back to raw string
  }
  return raw;
}

function formatRelative(iso: string | null | undefined): string {
  if (!iso) return "never";
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms)) return "—";
  const sec = Math.max(0, Math.round(ms / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.round(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.round(min / 60);
  if (hr < 48) return `${hr}h ago`;
  return `${Math.round(hr / 24)}d ago`;
}

function formatShortClock(ms: number, includeDate = false): string {
  const d = new Date(ms);
  return d.toLocaleTimeString(undefined, {
    ...(includeDate ? { month: "short", day: "numeric" } : {}),
    hour: "2-digit",
    minute: "2-digit",
  });
}

function IngestSparkChart({
  series,
  windowVal,
  generatedAt,
}: {
  series: IngestTimeBucket[];
  windowVal: TelemetryWindow;
  generatedAt: string;
}) {
  if (series.length === 0) {
    return (
      <div className="chart-box" style={{ textAlign: "center", color: "var(--muted)", fontSize: 12 }}>
        No ingest batches recorded in this time window yet. New Logpush batches appear within ~60s.
      </div>
    );
  }

  const endMs = Math.floor(new Date(generatedAt).getTime() / 60_000) * 60_000;
  const stepMin = windowVal === "7d" ? 120 : windowVal === "24h" ? 15 : 1;
  const totalMin =
    windowVal === "5m" ? 5 : windowVal === "24h" ? 1440 : windowVal === "7d" ? 7 * 1440 : 60;
  const slotCount = Math.floor(totalMin / stepMin);
  const startMs = endMs - (slotCount - 1) * stepMin * 60_000;

  const slots: Array<{
    tsMs: number;
    firewallRecords: number;
    httpRecords: number;
    bytesRaw: number;
  }> = Array.from({ length: slotCount }, (_, idx) => ({
    tsMs: startMs + idx * stepMin * 60_000,
    firewallRecords: 0,
    httpRecords: 0,
    bytesRaw: 0,
  }));

  for (const b of series) {
    const ms = new Date(`${b.bucketMinute}:00Z`).getTime();
    if (!Number.isFinite(ms)) continue;
    const idx = Math.floor((ms - startMs) / (stepMin * 60_000));
    if (idx >= 0 && idx < slots.length) {
      slots[idx].firewallRecords += b.firewallRecords;
      slots[idx].httpRecords += b.httpRecords;
      slots[idx].bytesRaw += b.bytesRaw;
    }
  }

  const maxVal = Math.max(
    1,
    ...slots.map((s) => s.firewallRecords + s.httpRecords),
  );
  const vbWidth = 1000;
  const vbHeight = 120;
  const topPad = 8;
  const bottomPad = 6;
  const plotH = vbHeight - topPad - bottomPad;
  const slotW = vbWidth / slotCount;
  const gap = Math.min(4, slotW * 0.22);
  const barW = Math.max(2, slotW - gap);
  const unitLabel =
    stepMin === 1 ? "events/min" : stepMin >= 60 ? `events/${stepMin / 60}h` : `events/${stepMin}m`;
  const bucketTitle =
    stepMin === 1 ? "Per-minute" : stepMin >= 60 ? `${stepMin / 60}-hour` : `${stepMin}-minute`;

  const xTicks = [0, 0.25, 0.5, 0.75, 1].map((f) =>
    formatShortClock(startMs + f * (endMs - startMs), windowVal === "24h" || windowVal === "7d"),
  );

  return (
    <div className="chart-box">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          fontSize: 11,
          color: "var(--muted)",
          marginBottom: 8,
        }}
      >
        <span>
          {bucketTitle} Ingest Throughput (
          <span style={{ color: "#f6821f", fontWeight: 700 }}>Firewall Events</span> +{" "}
          <span style={{ color: "#38bdf8", fontWeight: 700 }}>HTTP Requests</span>)
        </span>
        <span className="mono">
          peak {formatNum(maxVal)} {unitLabel}
        </span>
      </div>

      <svg
        viewBox={`0 0 ${vbWidth} ${vbHeight}`}
        preserveAspectRatio="none"
        style={{ display: "block", width: "100%", height: 124 }}
      >
        {/* Subtle horizontal reference gridlines */}
        {[0, 0.5, 1].map((frac) => {
          const y = topPad + plotH * frac;
          return (
            <line
              key={frac}
              x1={0}
              y1={y}
              x2={vbWidth}
              y2={y}
              stroke="rgba(148, 163, 184, 0.14)"
              strokeWidth={1}
              vectorEffect="non-scaling-stroke"
            />
          );
        })}

        {slots.map((s, i) => {
          const x = i * slotW + gap / 2;
          const total = s.firewallRecords + s.httpRecords;
          const label = `${formatLocalTime(new Date(s.tsMs).toISOString())} — FW: ${s.firewallRecords}, HTTP: ${s.httpRecords}, ${formatBytes(s.bytesRaw)}`;
          if (total === 0) {
            return (
              <g key={s.tsMs}>
                <title>{label}</title>
                <rect
                  x={x}
                  y={topPad + plotH - 2}
                  width={barW}
                  height={2}
                  fill="rgba(148, 163, 184, 0.16)"
                />
              </g>
            );
          }
          const totalH = Math.max(3, (total / maxVal) * plotH);
          const fwH = s.firewallRecords > 0 ? Math.max(2, (s.firewallRecords / total) * totalH) : 0;
          const httpH = Math.max(0, totalH - fwH);
          const yTop = topPad + plotH - totalH;
          const yFw = topPad + plotH - fwH;
          return (
            <g key={s.tsMs}>
              <title>{label}</title>
              {httpH > 0 && (
                <rect
                  x={x}
                  y={yTop}
                  width={barW}
                  height={httpH}
                  rx={1.5}
                  fill="#38bdf8"
                  opacity={0.85}
                />
              )}
              {fwH > 0 && (
                <rect
                  x={x}
                  y={yFw}
                  width={barW}
                  height={fwH}
                  rx={1.5}
                  fill="#f6821f"
                />
              )}
            </g>
          );
        })}
      </svg>

      <div
        className="mono"
        style={{
          display: "flex",
          justifyContent: "space-between",
          fontSize: 10.5,
          color: "var(--muted)",
          marginTop: 6,
        }}
      >
        {xTicks.map((t, i) => (
          <span key={i}>{t}</span>
        ))}
      </div>
    </div>
  );
}

export function App() {
  const [windowVal, setWindowVal] = useState<TelemetryWindow>("60m");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [email, setEmail] = useState<string>("");
  const [data, setData] = useState<AdminHealthPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [includeSecret, setIncludeSecret] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [opsBusy, setOpsBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [workerErrorFilter, setWorkerErrorFilter] = useState<string>("ALL");
  const [expandedErrorId, setExpandedErrorId] = useState<string | null>(null);
  const [showOnboardingModal, setShowOnboardingModal] = useState<boolean>(false);
  const [acctFilterAccount, setAcctFilterAccount] = useState<string>("ALL");
  const [acctFilterHpke, setAcctFilterHpke] = useState<string>("ALL");
  const [acctFilterSearch, setAcctFilterSearch] = useState<string>("");
  const [acctSortKey, setAcctSortKey] = useState<AccountSortKey>("fw");
  const [acctSortDir, setAcctSortDir] = useState<"asc" | "desc">("desc");

  const toggleAcctSort = useCallback((key: AccountSortKey) => {
    setAcctSortKey((prev) => {
      if (prev === key) {
        setAcctSortDir((d) => (d === "asc" ? "desc" : "asc"));
        return prev;
      }
      setAcctSortDir(key === "account" || key === "zone" ? "asc" : "desc");
      return key;
    });
  }, []);

  const acctOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of data?.accounts ?? []) {
      const label = r.accountName ?? `${r.accountId.slice(0, 12)}…`;
      map.set(r.accountId, label);
    }
    return Array.from(map.entries()).sort((a, b) => a[1].localeCompare(b[1]));
  }, [data?.accounts]);

  const filteredSortedAccounts = useMemo(() => {
    const list = (data?.accounts ?? []).filter((row) => {
      if (acctFilterAccount !== "ALL" && row.accountId !== acctFilterAccount) return false;
      if (acctFilterHpke !== "ALL" && row.hpkeHealth !== acctFilterHpke) return false;
      if (acctFilterSearch.trim()) {
        const q = acctFilterSearch.trim().toLowerCase();
        const hay = `${row.accountName ?? ""} ${row.accountId} ${row.zoneName}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const dir = acctSortDir === "asc" ? 1 : -1;
    const hpkeRank = (h: string) => (h === "mismatch" ? 3 : h === "healthy" ? 2 : 1);

    return [...list].sort((a, b) => {
      let cmp = 0;
      switch (acctSortKey) {
        case "account":
          cmp = (a.accountName ?? a.accountId).localeCompare(b.accountName ?? b.accountId);
          break;
        case "zone":
          cmp = a.zoneName.localeCompare(b.zoneName);
          break;
        case "fw":
          cmp = a.firewallRecords - b.firewallRecords;
          break;
        case "http":
          cmp = a.httpRecords - b.httpRecords;
          break;
        case "volume":
          cmp = a.bytesRaw - b.bytesRaw;
          break;
        case "hpke":
          cmp =
            hpkeRank(a.hpkeHealth) - hpkeRank(b.hpkeHealth) ||
            a.decryptedFail - b.decryptedFail ||
            a.decryptedOk - b.decryptedOk;
          break;
        case "canaries":
          cmp = a.canaryHits - b.canaryHits;
          break;
        case "incidents":
          cmp = a.incidentsTotal - b.incidentsTotal || a.incidentsWindow - b.incidentsWindow;
          break;
        case "lastSeen":
          cmp = (a.lastSeenTs ?? "").localeCompare(b.lastSeenTs ?? "");
          break;
      }
      if (cmp !== 0) return cmp * dir;
      return a.zoneName.localeCompare(b.zoneName);
    });
  }, [data?.accounts, acctFilterAccount, acctFilterHpke, acctFilterSearch, acctSortKey, acctSortDir]);

  const loadHealth = useCallback(async (win: TelemetryWindow) => {
    try {
      setError(null);
      const res = await fetch(`/api/health?window=${win}`, { cache: "no-store" });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error((body as { error?: string }).error || `HTTP ${res.status}`);
      }
      const json = (await res.json()) as { ok: boolean; data: AdminHealthPayload };
      setData(json.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetch("/api/me", { cache: "no-store" })
      .then((r) => r.json())
      .then((j) => {
        const me = j as { email?: string };
        if (me.email) setEmail(me.email);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    setLoading(true);
    loadHealth(windowVal);
  }, [windowVal, loadHealth]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(() => {
      loadHealth(windowVal);
    }, 30_000);
    return () => clearInterval(id);
  }, [autoRefresh, windowVal, loadHealth]);

  useEffect(() => {
    if (!showOnboardingModal) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setShowOnboardingModal(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showOnboardingModal]);

  async function handleDownloadZip() {
    setDownloading(true);
    setToast(null);
    try {
      const res = await fetch("/api/onboarding/download", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ includeSecret }),
      });
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error((errBody as { error?: string }).error || `HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const disp = res.headers.get("content-disposition") || "";
      const match = /filename="([^"]+)"/.exec(disp);
      const filename = match?.[1] || "waf-analyzer-onboarding.zip";
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setToast(
        includeSecret
          ? `Downloaded ${filename} with pre-filled onboard.env (audited in D1).`
          : `Downloaded ${filename} (template only, no secret included).`,
      );
      loadHealth(windowVal);
    } catch (err) {
      setToast(`Download failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDownloading(false);
    }
  }

  async function runOpsAction(endpoint: string, label: string) {
    setOpsBusy(label);
    setToast(null);
    try {
      const res = await fetch(endpoint, { method: "POST" });
      const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(json.error ?? `HTTP ${res.status}`));
      setToast(`${label}: ${JSON.stringify(json)}`);
      await loadHealth(windowVal);
    } catch (err) {
      setToast(`${label} failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setOpsBusy(null);
    }
  }

  function copyText(label: string, value: string) {
    navigator.clipboard
      ?.writeText(value)
      .then(() => setToast(`Copied ${label} to clipboard.`))
      .catch(() => setToast(`Unable to copy ${label}.`));
  }

  const totalIngestEvents =
    (data?.ingest.totals.firewallRecords ?? 0) + (data?.ingest.totals.httpRecords ?? 0);
  const totalDecryptAttempts =
    (data?.ingest.totals.decryptedOk ?? 0) + (data?.ingest.totals.decryptedFail ?? 0);
  const decryptPct =
    totalDecryptAttempts > 0
      ? ((data!.ingest.totals.decryptedOk / totalDecryptAttempts) * 100).toFixed(1)
      : "—";
  const totalAiInvocations = (data?.ai.tiers ?? []).reduce((a, t) => a + t.invocations, 0);
  const servicesHealthyCount = (data?.services ?? []).filter((s) => s.ok).length;
  const basinOkCount = (data?.basin.tables ?? []).filter((t) => t.ok).length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">CF</div>
          <div>
            <h1>WAF Analyzer — System Health &amp; Ops Admin</h1>
            <div className="brand-sub">
              Control Plane Telemetry · Local Timezone ({Intl.DateTimeFormat().resolvedOptions().timeZone})
              {data?.generatedAt ? ` · Updated ${formatLocalTime(data.generatedAt)}` : ""}
            </div>
          </div>
          {data && (
            <span className={`pill pill-${data.overallStatus}`}>
              <span
                className={`dot ${
                  data.overallStatus === "healthy"
                    ? "dot-green"
                    : data.overallStatus === "degraded"
                      ? "dot-amber"
                      : "dot-red"
                }`}
              />
              {data.overallStatus}
            </span>
          )}
        </div>

        <div className="topbar-controls">
          <div className="segmented" role="group" aria-label="Telemetry window">
            {(["5m", "60m", "24h", "7d"] as TelemetryWindow[]).map((w) => (
              <button
                key={w}
                type="button"
                className={windowVal === w ? "active" : ""}
                onClick={() => setWindowVal(w)}
              >
                {w}
              </button>
            ))}
          </div>

          <button
            type="button"
            className="btn"
            onClick={() => setAutoRefresh((v) => !v)}
            title="Toggle 30-second auto-refresh"
          >
            Auto: {autoRefresh ? "30s ON" : "OFF"}
          </button>

          <button
            type="button"
            className="btn"
            disabled={loading}
            onClick={() => loadHealth(windowVal)}
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>

          <button
            type="button"
            className="btn btn-primary"
            disabled={!data}
            onClick={() => setShowOnboardingModal(true)}
            title="Download standalone Customer Onboarding Package (.zip) & copy gateway credentials"
          >
            Onboarding Kit (.zip)
          </button>

          {data?.platform.analystUrl && (
            <a
              className="btn"
              href={data.platform.analystUrl}
              target="_blank"
              rel="noreferrer"
            >
              Analyst Console ↗
            </a>
          )}

          {email && <span className="pill pill-neutral">{email}</span>}
        </div>
      </header>

      {error && (
        <div className="alerts-stack">
          <div className="alert-banner alert-critical">
            <span>
              <strong>Telemetry Fetch Error:</strong> {error}
            </span>
          </div>
        </div>
      )}

      {toast && <div className="toast">{toast}</div>}

      {data && (
        <>
          {/* SLO Alert Strip */}
          <div className="alerts-stack">
            {data.alerts.length === 0 ? (
              <div className="alert-banner alert-nominal">
                <span>
                  <strong>All Systems Nominal</strong> — Ingest Gateway, Judge Engine, Basin Lakehouse,
                  and D1 Guardrails are healthy across window <strong>{data.window}</strong>.
                </span>
                <span className="mono">{formatRelative(data.ingest.totals.lastSeenTs)}</span>
              </div>
            ) : (
              data.alerts.map((a, idx) => (
                <div key={idx} className={`alert-banner alert-${a.severity}`}>
                  <span>
                    <strong>{a.title}:</strong> {a.detail}
                  </span>
                  <span className={`pill pill-${a.severity === "warning" ? "degraded" : a.severity}`}>
                    {a.severity}
                  </span>
                </div>
              ))
            )}
            {data.warnings.length > 0 && (
              <div className="alert-banner alert-info">
                <span>
                  <strong>Partial Telemetry Notice:</strong> {data.warnings.join(" · ")}
                </span>
              </div>
            )}
          </div>

          {/* Hero KPI Strip */}
          <section className="kpi-grid">
            <div className="card">
              <div className="kpi-label">Ingested ({data.window})</div>
              <div className="kpi-value">{formatNum(totalIngestEvents)}</div>
              <div className="kpi-sub">
                {formatNum(data.ingest.totals.firewallRecords)} FW ·{" "}
                {formatNum(data.ingest.totals.httpRecords)} HTTP ·{" "}
                {formatBytes(data.ingest.totals.bytesRaw)} gz
                {data.ingest.totals.malformedLines > 0 ? (
                  <span style={{ color: "var(--amber)", fontWeight: 700 }}>
                    {" "}
                    · {formatNum(data.ingest.totals.malformedLines)} malformed
                  </span>
                ) : null}
              </div>
            </div>

            <div className="card">
              <div className="kpi-label">HPKE Payload Decryption</div>
              <div className="kpi-value">
                {totalDecryptAttempts > 0 ? `${decryptPct}%` : "Idle"}
              </div>
              <div className="kpi-sub">
                {formatNum(data.ingest.totals.decryptedOk)} ok ·{" "}
                <span
                  style={{
                    color: data.ingest.totals.decryptedFail > 0 ? "var(--red)" : "var(--muted)",
                    fontWeight: data.ingest.totals.decryptedFail > 0 ? 700 : 400,
                  }}
                >
                  {formatNum(data.ingest.totals.decryptedFail)} failed
                </span>
              </div>
            </div>

            <div className="card">
              <div className="kpi-label">Service Health (/healthz)</div>
              <div className="kpi-value">
                {servicesHealthyCount}/{data.services.length}
              </div>
              <div className="kpi-sub">
                {data.services
                  .map((s) => `${s.name.replace("waf-analyzer-", "")}: ${s.ok ? `${s.latencyMs}ms` : "DOWN"}`)
                  .join(" · ")}
              </div>
            </div>

            <div className="card">
              <div className="kpi-label">Basin Lakehouse (R2)</div>
              <div className="kpi-value">{formatBytes(data.basin.payloadBytes)}</div>
              <div className="kpi-sub">
                {formatNum(data.basin.objectCount)} objects · {basinOkCount}/{data.basin.tables.length}{" "}
                Iceberg tables online
              </div>
            </div>

            <div className="card">
              <div className="kpi-label">Two-Tier AI Calls ({data.window})</div>
              <div className="kpi-value">{formatNum(totalAiInvocations)}</div>
              <div className="kpi-sub">
                {formatNum(data.ai.totalIncidents)} total verdicts · {data.ai.pendingIncidents} pending
              </div>
            </div>

            <div className="card">
              <div className="kpi-label">D1 Guardrail (10 GB Cap)</div>
              <div className="kpi-value">{formatBytes(data.d1.sizeBytes)}</div>
              <div className="kpi-sub">
                {data.d1.utilizationPct !== null ? `${data.d1.utilizationPct}% of 10 GB` : "Metadata unavailable"}
              </div>
              <div className="progress-track">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min(100, Math.max(2, data.d1.utilizationPct ?? 0))}%`,
                    background:
                      (data.d1.utilizationPct ?? 0) >= 85
                        ? "var(--red)"
                        : (data.d1.utilizationPct ?? 0) >= 65
                          ? "var(--amber)"
                          : "var(--green)",
                  }}
                />
              </div>
            </div>
          </section>

          {/* Ingest Volume + Onboarded Accounts Matrix */}
          <section className="section-grid">
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Ingest Volume &amp; Logpush Job Status</h2>
                  <div className="card-subtitle">
                    Real-time batches received by <span className="mono">waf-analyzer-ingest</span>{" "}
                    ({formatNum(data.ingest.totals.batches)} batches ·{" "}
                    {formatBytes(data.ingest.totals.bytesUncompressed)} uncompressed ·{" "}
                    {formatNum(data.ingest.totals.triageQueued)} Managed WAF events queued ·{" "}
                    {formatNum(data.ingest.totals.canaryHits)} canary hits)
                  </div>
                </div>
                {data.ingest.controlPlaneZones.length > 0 && (
                  <span className="pill pill-neutral">
                    Isolated Control Plane (No Logpush): {data.ingest.controlPlaneZones.join(", ")}
                  </span>
                )}
              </div>

              <IngestSparkChart
                series={data.ingest.series}
                windowVal={data.window}
                generatedAt={data.generatedAt}
              />

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Zone</th>
                      <th>Dataset</th>
                      <th>Job ID</th>
                      <th>Status</th>
                      <th>Last Complete (Local)</th>
                      <th>Last Error</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ingest.logpushJobs.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ color: "var(--muted)" }}>
                          No Logpush jobs discovered in platform account.
                        </td>
                      </tr>
                    ) : (
                      data.ingest.logpushJobs.map((job) => (
                        <tr key={`${job.zoneId}-${job.jobId}`}>
                          <td className="mono">{job.zoneName}</td>
                          <td className="mono">{job.dataset}</td>
                          <td className="mono">{job.jobId}</td>
                          <td>
                            <span
                              className={`pill ${
                                !job.enabled
                                  ? "pill-neutral"
                                  : job.errorMessage
                                    ? "pill-degraded"
                                    : "pill-healthy"
                              }`}
                            >
                              {!job.enabled ? "disabled" : job.errorMessage ? "error" : "enabled"}
                            </span>
                          </td>
                          <td>{formatLocalTime(job.lastComplete)}</td>
                          <td style={{ color: job.errorMessage ? "var(--amber)" : "var(--muted)" }}>
                            {job.errorMessage
                              ? `${formatLocalTime(job.lastError)} — ${job.errorMessage}`
                              : "None"}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          {/* Basin Lakehouse + Workers/Queues/Workflows */}
          <section className="two-col">
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Basin Lakehouse &amp; Pipelines</h2>
                  <div className="card-subtitle">
                    Bucket <span className="mono">{data.basin.bucketName}</span> ·{" "}
                    {formatNum(data.basin.objectCount)} objects ·{" "}
                    {formatBytes(data.basin.payloadBytes)} payload ·{" "}
                    {formatBytes(data.basin.metadataBytes)} metadata
                  </div>
                </div>
              </div>

              <div className="table-wrap" style={{ marginBottom: 14 }}>
                <table>
                  <thead>
                    <tr>
                      <th>Iceberg Table</th>
                      <th>Status</th>
                      <th>Rows</th>
                      <th>Freshest Record (Local)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.basin.tables.map((t) => (
                      <tr key={t.table}>
                        <td className="mono">{t.table}</td>
                        <td>
                          <span className={`pill ${t.ok ? "pill-healthy" : "pill-degraded"}`}>
                            {t.ok ? "online" : "degraded"}
                          </span>
                        </td>
                        <td className="mono">{formatNum(t.rowCount)}</td>
                        <td>
                          {t.ok ? (
                            formatLocalTime(t.latestEventTs)
                          ) : (
                            <span style={{ color: "var(--amber)" }}>{t.error}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="kpi-label" style={{ marginBottom: 8 }}>
                Cloudflare Pipelines v1 Streams &amp; Sinks ({data.basin.pipelines.length})
              </div>
              <div className="chips-row">
                {data.basin.pipelines.length === 0 ? (
                  <span style={{ fontSize: 12, color: "var(--muted)" }}>
                    Pipelines metadata unavailable.
                  </span>
                ) : (
                  data.basin.pipelines.map((p) => (
                    <div key={`${p.type}-${p.id}`} className="chip">
                      <span className="dot dot-green" />
                      <span className="mono">{p.name}</span>
                      <span style={{ color: "var(--muted)", fontSize: 11 }}>{p.type}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Workers, Queues &amp; Workflows ({data.window})</h2>
                  <div className="card-subtitle">
                    Live GraphQL <span className="mono">workersInvocationsAdaptive</span> + Queues &amp;
                    Workflows REST API
                  </div>
                </div>
              </div>

              <div className="table-wrap" style={{ marginBottom: 14 }}>
                <table>
                  <thead>
                    <tr>
                      <th>Worker Script</th>
                      <th>Reqs</th>
                      <th>Errs ({data.window})</th>
                      <th>Last Error</th>
                      <th>CPU p50 / p99</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.compute.workers.map((w) => (
                      <tr key={w.scriptName}>
                        <td className="mono">{w.scriptName}</td>
                        <td className="mono">{formatNum(w.requests)}</td>
                        <td
                          className="mono"
                          style={{
                            color:
                              w.errors15m > 0
                                ? "var(--red)"
                                : w.errors > 0
                                  ? "var(--amber)"
                                  : "var(--text)",
                          }}
                        >
                          {formatNum(w.errors)}
                          {w.errors > 0 ? ` (${w.errorRatePct}%)` : ""}
                        </td>
                        <td style={{ fontSize: 11.5, whiteSpace: "nowrap" }}>
                          {w.lastErrorAt ? (
                            <span
                              style={{
                                color: w.errors15m > 0 ? "var(--red)" : "var(--muted)",
                              }}
                              title={formatLocalTime(w.lastErrorAt)}
                            >
                              {formatRelative(w.lastErrorAt)} · {w.errors15m} in 15m
                            </span>
                          ) : (
                            <span style={{ color: "var(--muted)" }}>None</span>
                          )}
                        </td>
                        <td className="mono">
                          {w.cpuP50Ms}ms / {w.cpuP99Ms}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="kpi-label" style={{ marginBottom: 8 }}>
                Queues &amp; Workflows
              </div>
              <div className="chips-row">
                {data.compute.queues.map((q) => (
                  <div key={q.queueId} className="chip">
                    <span
                      className={`dot ${
                        q.role === "dlq" && (q.backlogMessages ?? 0) > 0 ? "dot-red" : "dot-green"
                      }`}
                    />
                    <span className="mono">{q.queueName}</span>
                    <span style={{ color: "var(--muted)", fontSize: 11 }}>
                      backlog: {q.backlogMessages ?? 0} · c:{q.consumers}
                    </span>
                  </div>
                ))}
                {data.compute.workflows.map((wf) => (
                  <div key={wf.name} className="chip">
                    <span
                      className={`dot ${
                        wf.errored > 0
                          ? "dot-amber"
                          : wf.latestStatus === "unavailable"
                            ? "dot-amber"
                            : "dot-green"
                      }`}
                    />
                    <span className="mono">{wf.name}</span>
                    <span style={{ color: "var(--muted)", fontSize: 11 }}>
                      ok:{wf.complete} run:{wf.running} err:{wf.errored}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Worker Errors & Exceptions Inspector */}
          <section className="section-grid">
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Worker Errors &amp; Exceptions ({data.window})</h2>
                  <div className="card-subtitle">
                    Live health SLO is evaluated on a fixed <strong>15m burn window</strong> (never
                    degraded by resolved historical blips). Captures structured D1{" "}
                    <span className="mono">worker_errors</span> + Workers Observability exceptions.
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <div className="segmented" role="group" aria-label="Filter worker errors by script">
                    {["ALL", ...data.compute.workers.map((w) => w.scriptName)].map((name) => (
                      <button
                        key={name}
                        type="button"
                        className={workerErrorFilter === name ? "active" : ""}
                        onClick={() => setWorkerErrorFilter(name)}
                      >
                        {name === "ALL" ? "All" : name.replace("waf-analyzer-", "")}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {(() => {
                const outcomes = (data.compute.workerErrorOutcomes ?? []).filter(
                  (o) => workerErrorFilter === "ALL" || o.scriptName === workerErrorFilter,
                );
                const logs = (data.compute.workerErrorLogs ?? []).filter(
                  (l) => workerErrorFilter === "ALL" || l.service === workerErrorFilter,
                );
                return (
                  <>
                    <div className="kpi-label" style={{ marginBottom: 8 }}>
                      Non-OK Invocation Outcomes ({outcomes.reduce((a, o) => a + o.errors, 0)} errors)
                    </div>
                    <div className="chips-row" style={{ marginBottom: 14 }}>
                      {outcomes.length === 0 ? (
                        <span className="pill pill-healthy">
                          0 non-OK Worker invocations in {data.window}
                        </span>
                      ) : (
                        outcomes.map((o) => {
                          const isBenignClientAbort = o.status === "clientDisconnected" && o.errors === 0;
                          const workerRow = data.compute.workers.find(
                            (w) => w.scriptName === o.scriptName,
                          );
                          const isActive15m = (workerRow?.errors15m ?? 0) > 0 && !isBenignClientAbort;
                          return (
                            <div
                              key={`${o.scriptName}-${o.status}`}
                              className="chip"
                              style={{
                                borderColor: isActive15m
                                  ? "rgba(239, 68, 68, 0.5)"
                                  : isBenignClientAbort
                                    ? "var(--border)"
                                    : "rgba(245, 158, 11, 0.4)",
                              }}
                            >
                              <span
                                className={`dot ${
                                  isActive15m
                                    ? "dot-red"
                                    : isBenignClientAbort
                                      ? "dot-green"
                                      : "dot-amber"
                                }`}
                              />
                              <span className="mono">{o.scriptName}</span>
                              <span
                                className={`pill ${
                                  isActive15m
                                    ? "pill-critical"
                                    : isBenignClientAbort
                                      ? "pill-neutral"
                                      : "pill-degraded"
                                }`}
                                style={{ padding: "2px 7px" }}
                              >
                                {o.status}
                              </span>
                              <strong className="mono">{formatNum(o.errors || o.requests)}</strong>
                              {!isBenignClientAbort && workerRow?.lastErrorAt && (
                                <span style={{ color: "var(--muted)", fontSize: 11 }}>
                                  {isActive15m
                                    ? `active (${workerRow.errors15m} in 15m)`
                                    : `last ${formatRelative(workerRow.lastErrorAt)} · 0 in 15m`}
                                </span>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>

                    <div className="kpi-label" style={{ marginBottom: 8 }}>
                      Captured Exception &amp; Error Log Events ({logs.length})
                    </div>
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Time (Local)</th>
                            <th>Worker</th>
                            <th>Outcome / Level</th>
                            <th>Trigger / Path</th>
                            <th>Error / Exception Message</th>
                          </tr>
                        </thead>
                        <tbody>
                          {logs.length === 0 ? (
                            <tr>
                              <td colSpan={5} style={{ color: "var(--muted)" }}>
                                No Workers Observability error logs captured in the {data.window}{" "}
                                window. (Switch to 24h or inspect outcomes above if an exception
                                occurred before Observability logs were enabled.)
                              </td>
                            </tr>
                          ) : (
                            logs.map((ev) => {
                              const isExpanded = expandedErrorId === ev.id;
                              return (
                                <Fragment key={ev.id}>
                                  <tr
                                    style={{ cursor: "pointer" }}
                                    onClick={() =>
                                      setExpandedErrorId(isExpanded ? null : ev.id)
                                    }
                                    title="Click to toggle full Observability JSON"
                                  >
                                    <td style={{ whiteSpace: "nowrap" }}>
                                      <div>{formatLocalTime(ev.timestamp)}</div>
                                      <div style={{ fontSize: 11, color: "var(--muted)" }}>
                                        {formatRelative(ev.timestamp)}
                                      </div>
                                    </td>
                                    <td className="mono">{ev.service}</td>
                                    <td>
                                      <span
                                        className={`pill ${
                                          ev.recovered
                                            ? "pill-healthy"
                                            : ev.outcome !== "ok" || ev.level === "error"
                                              ? "pill-critical"
                                              : "pill-degraded"
                                        }`}
                                      >
                                        {ev.recovered
                                          ? "retried ok"
                                          : ev.outcome !== "unknown"
                                            ? ev.outcome
                                            : ev.level}
                                      </span>
                                      <span
                                        className="pill pill-neutral"
                                        style={{ marginLeft: 5, padding: "2px 6px", fontSize: 10 }}
                                      >
                                        {ev.source}
                                      </span>
                                      {ev.httpStatus ? (
                                        <span
                                          className="mono"
                                          style={{ marginLeft: 6, color: "var(--muted)" }}
                                        >
                                          HTTP {ev.httpStatus}
                                        </span>
                                      ) : null}
                                    </td>
                                    <td className="mono" style={{ maxWidth: 240, overflowWrap: "anywhere" }}>
                                      {ev.method ? `${ev.method} ` : ""}
                                      {ev.url ?? ev.eventType}
                                    </td>
                                    <td
                                      className="mono"
                                      style={{
                                        color: "#fca5a5",
                                        maxWidth: 460,
                                        overflowWrap: "anywhere",
                                      }}
                                    >
                                      {ev.message}
                                      <span
                                        style={{
                                          marginLeft: 8,
                                          color: "var(--muted)",
                                          fontSize: 11,
                                        }}
                                      >
                                        {isExpanded ? "▲ hide" : "▼ json"}
                                      </span>
                                    </td>
                                  </tr>
                                  {isExpanded && (
                                    <tr key={`${ev.id}-raw`}>
                                      <td colSpan={5} style={{ background: "#070b14" }}>
                                        <pre
                                          className="mono"
                                          style={{
                                            margin: 0,
                                            whiteSpace: "pre-wrap",
                                            wordBreak: "break-word",
                                            maxHeight: 280,
                                            overflow: "auto",
                                            fontSize: 11.5,
                                            color: "#cbd5e1",
                                          }}
                                        >
                                          {ev.rawJson}
                                        </pre>
                                      </td>
                                    </tr>
                                  )}
                                </Fragment>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </div>
                  </>
                );
              })()}
            </div>
          </section>

          {/* Two-Tier AI Judge Telemetry + D1 Guardrails & Ops */}
          <section className="two-col">
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Two-Tier AI Judge Telemetry ({data.window})</h2>
                  <div className="card-subtitle">
                    Tier 1 <span className="mono">@cf/cloudflare/clef</span> → Conditional Tier 2{" "}
                    <span className="mono">@cf/thinkingmachines/inkling-2-small</span>
                  </div>
                </div>
              </div>

              <div className="table-wrap" style={{ marginBottom: 14 }}>
                <table>
                  <thead>
                    <tr>
                      <th>Tier / Model</th>
                      <th>Calls</th>
                      <th>Errors</th>
                      <th>Avg Latency</th>
                      <th>Tokens (In / Out)</th>
                      <th>TP / FP / Unc</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ai.tiers.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ color: "var(--muted)" }}>
                          No AI judge invocations recorded in the {data.window} window.
                        </td>
                      </tr>
                    ) : (
                      data.ai.tiers.map((t) => (
                        <tr key={`${t.tier}-${t.model}`}>
                          <td>
                            <div style={{ fontWeight: 600 }}>
                              {t.tier === "tier1_clef" ? "Tier 1 Clef" : "Tier 2 Inkling"}
                            </div>
                            <div className="mono" style={{ color: "var(--muted)", fontSize: 11 }}>
                              {t.model}
                            </div>
                          </td>
                          <td className="mono">{formatNum(t.invocations)}</td>
                          <td
                            className="mono"
                            style={{ color: t.errors > 0 ? "var(--red)" : "var(--text)" }}
                          >
                            {formatNum(t.errors)}
                          </td>
                          <td className="mono">{formatNum(t.avgLatencyMs)} ms</td>
                          <td className="mono">
                            {formatNum(t.inputTokens)} / {formatNum(t.outputTokens)}
                          </td>
                          <td className="mono">
                            {t.tpVotes} / {t.fpVotes} / {t.uncertainVotes}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              <div className="kpi-label" style={{ marginBottom: 8 }}>
                D1 Verdict &amp; Decision Source Breakdown (All Active Incidents)
              </div>
              <div className="chips-row" style={{ marginBottom: 10 }}>
                {data.ai.verdictBreakdown.map((v) => (
                  <div key={v.verdict} className="chip">
                    <span className="mono">{v.verdict}</span>
                    <strong>{v.count}</strong>
                  </div>
                ))}
              </div>
              <div className="chips-row" style={{ marginBottom: 10 }}>
                {data.ai.decisionSourceBreakdown.map((s) => (
                  <div key={s.source} className="chip">
                    <span style={{ color: "var(--muted)" }}>{s.source}</span>
                    <strong className="mono">{s.count}</strong>
                  </div>
                ))}
              </div>

              <div className="kpi-label" style={{ marginBottom: 8 }}>
                Enrichment Join Rate &amp; Analyst Calibration
              </div>
              <div className="chips-row">
                <div className="chip">
                  <span style={{ color: "var(--muted)" }}>hot_ray_context Join</span>
                  <strong className="mono">
                    {data.ai.enrichment.hitRatePct !== null
                      ? `${data.ai.enrichment.hitRatePct}% (${data.ai.enrichment.hitCount}/${data.ai.enrichment.hitCount + data.ai.enrichment.missCount})`
                      : "Pending new runs"}
                  </strong>
                </div>
                <div className="chip">
                  <span style={{ color: "var(--muted)" }}>Analyst Overrides</span>
                  <strong className="mono">{data.ai.calibration.totalOverrides}</strong>
                </div>
                <div className="chip">
                  <span style={{ color: "var(--muted)" }}>Auto-TP → FP Flips</span>
                  <strong className="mono" style={{ color: data.ai.calibration.autoTpToFp > 0 ? "var(--amber)" : undefined }}>
                    {data.ai.calibration.autoTpToFp}
                  </strong>
                </div>
                <div className="chip">
                  <span style={{ color: "var(--muted)" }}>Auto-FP → TP Flips</span>
                  <strong className="mono" style={{ color: data.ai.calibration.autoFpToTp > 0 ? "var(--red)" : undefined }}>
                    {data.ai.calibration.autoFpToTp}
                  </strong>
                </div>
                <div className="chip">
                  <span style={{ color: "var(--muted)" }}>Persistent Prior Scopes</span>
                  <strong className="mono">{data.ai.calibration.persistentRuleScopes}</strong>
                </div>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">D1 Guardrails &amp; Ops Actions</h2>
                  <div className="card-subtitle">
                    Database <span className="mono">{data.d1.databaseId.slice(0, 12)}…</span> ·{" "}
                    {formatBytes(data.d1.sizeBytes)} / 10 GB
                  </div>
                </div>
              </div>

              <div className="ops-bar">
                <button
                  type="button"
                  className="btn"
                  disabled={opsBusy !== null}
                  onClick={() => runOpsAction("/api/ops/cve-sync", "CVE Feed Sync")}
                >
                  {opsBusy === "CVE Feed Sync" ? "Triggering..." : "Sync CVE Feeds Now"}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={opsBusy !== null}
                  onClick={() => runOpsAction("/api/ops/rejudge-pending", "Re-Judge Pending")}
                >
                  {opsBusy === "Re-Judge Pending"
                    ? "Running..."
                    : `Re-Judge Pending (${data.ai.pendingIncidents})`}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={opsBusy !== null}
                  onClick={() => runOpsAction("/api/ops/prune-d1", "Prune Expired D1")}
                >
                  {opsBusy === "Prune Expired D1" ? "Pruning..." : "Prune Expired D1 Rows"}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={opsBusy !== null}
                  onClick={() => runOpsAction("/api/ops/dlq-inspect", "Inspect DLQ")}
                >
                  {opsBusy === "Inspect DLQ" ? "Inspecting..." : "Inspect DLQ"}
                </button>
              </div>

              <div className="d1-table-grid" style={{ marginBottom: 0 }}>
                {data.d1.tables.map((t) => (
                  <div key={t.name} className="d1-mini">
                    <span className="mono" style={{ color: "var(--muted)" }}>
                      {t.name}
                    </span>
                    <strong className="mono">{formatNum(t.rows)}</strong>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Full-width Recent Ops & Analyst Audit Trail */}
          <section className="section-grid">
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Recent Ops &amp; Analyst Audit Trail</h2>
                  <div className="card-subtitle">
                    Latest {data.d1.recentAudit.length} recorded overrides, onboarding package downloads,
                    and operational actions in D1 <span className="mono">analyst_audit_log</span>
                  </div>
                </div>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th style={{ width: 175 }}>Time (Local)</th>
                      <th style={{ width: 220 }}>Actor</th>
                      <th style={{ width: 250 }}>Action</th>
                      <th style={{ width: 190 }}>Target</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.d1.recentAudit.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ color: "var(--muted)" }}>
                          No audit entries recorded yet.
                        </td>
                      </tr>
                    ) : (
                      data.d1.recentAudit.map((a) => (
                        <tr key={a.id}>
                          <td style={{ whiteSpace: "nowrap" }}>
                            <div>{formatLocalTime(a.created_at)}</div>
                            <div style={{ fontSize: 11, color: "var(--muted)" }}>
                              {formatRelative(a.created_at)}
                            </div>
                          </td>
                          <td className="mono" style={{ whiteSpace: "nowrap" }}>
                            {a.analyst_email}
                          </td>
                          <td>
                            <span className="pill pill-neutral" style={{ textTransform: "none" }}>
                              {a.action}
                            </span>
                          </td>
                          <td className="mono" style={{ color: "var(--muted)", whiteSpace: "nowrap" }}>
                            {a.target_id ?? "—"}
                          </td>
                          <td
                            className="mono"
                            style={{
                              color: "var(--muted)",
                              overflowWrap: "anywhere",
                              lineHeight: 1.5,
                            }}
                          >
                            {formatAuditDetails(a.details_json)}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          {/* Onboarded Accounts & Zones Matrix */}
          <section className="section-grid">
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Onboarded Accounts &amp; Zones Matrix</h2>
                  <div className="card-subtitle">
                    Unified visibility across onboarded accounts pushing via{" "}
                    <span className="mono">x-source-account-id</span> · Click any column header to
                    sort, or click an Account pill to rename
                  </div>
                </div>
                <span className="pill pill-info">
                  {filteredSortedAccounts.length} / {data.accounts.length} Zone(s)
                </span>
              </div>

              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  gap: 8,
                  marginBottom: 12,
                  alignItems: "center",
                }}
              >
                <select
                  aria-label="Filter by account"
                  value={acctFilterAccount}
                  onChange={(e) => setAcctFilterAccount(e.target.value)}
                  style={{
                    background: "var(--surface-2, #0f172a)",
                    color: "var(--text)",
                    border: "1px solid var(--border)",
                    borderRadius: 6,
                    padding: "6px 10px",
                    fontSize: 12,
                  }}
                >
                  <option value="ALL">All Accounts ({acctOptions.length})</option>
                  {acctOptions.map(([id, label]) => (
                    <option key={id} value={id}>
                      {label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Filter by HPKE health"
                  value={acctFilterHpke}
                  onChange={(e) => setAcctFilterHpke(e.target.value)}
                  style={{
                    background: "var(--surface-2, #0f172a)",
                    color: "var(--text)",
                    border: "1px solid var(--border)",
                    borderRadius: 6,
                    padding: "6px 10px",
                    fontSize: 12,
                  }}
                >
                  <option value="ALL">All HPKE Status</option>
                  <option value="healthy">HPKE OK</option>
                  <option value="mismatch">HPKE FAIL</option>
                  <option value="none">No Payloads</option>
                </select>

                <input
                  type="search"
                  placeholder="Filter account name, ID, or zone..."
                  value={acctFilterSearch}
                  onChange={(e) => setAcctFilterSearch(e.target.value)}
                  style={{
                    flex: "1 1 220px",
                    background: "var(--surface-2, #0f172a)",
                    color: "var(--text)",
                    border: "1px solid var(--border)",
                    borderRadius: 6,
                    padding: "6px 10px",
                    fontSize: 12,
                  }}
                />

                {(acctFilterAccount !== "ALL" ||
                  acctFilterHpke !== "ALL" ||
                  acctFilterSearch.trim() !== "") && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setAcctFilterAccount("ALL");
                      setAcctFilterHpke("ALL");
                      setAcctFilterSearch("");
                    }}
                  >
                    Clear Filters
                  </button>
                )}
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      {(
                        [
                          ["account", "Account"],
                          ["zone", "Zone"],
                          ["fw", `FW Events (${data.window})`],
                          ["http", `HTTP Events (${data.window})`],
                          ["volume", `Volume (${data.window})`],
                          ["hpke", "HPKE Decryption"],
                          ["canaries", "Canaries"],
                          ["incidents", "Incidents (Total)"],
                          ["lastSeen", "Last Seen (Local)"],
                        ] as Array<[AccountSortKey, string]>
                      ).map(([key, label]) => {
                        const active = acctSortKey === key;
                        return (
                          <th
                            key={key}
                            onClick={() => toggleAcctSort(key)}
                            style={{ cursor: "pointer", userSelect: "none", whiteSpace: "nowrap" }}
                            title={`Sort by ${label}`}
                          >
                            {label}{" "}
                            <span style={{ opacity: active ? 1 : 0.35, fontSize: 10 }}>
                              {active ? (acctSortDir === "asc" ? "▲" : "▼") : "⇅"}
                            </span>
                          </th>
                        );
                      })}
                    </tr>
                  </thead>
                  <tbody>
                    {filteredSortedAccounts.length === 0 ? (
                      <tr>
                        <td colSpan={9} style={{ color: "var(--muted)" }}>
                          {data.accounts.length === 0
                            ? "No zones observed yet."
                            : "No accounts or zones match the active filters."}
                        </td>
                      </tr>
                    ) : (
                      filteredSortedAccounts.map((row) => (
                        <tr key={`${row.accountId}-${row.zoneName}`}>
                          <td>
                            <button
                              type="button"
                              className={`pill ${row.isPlatformAccount ? "pill-neutral" : "pill-info"}`}
                              style={{ cursor: "pointer", border: "none" }}
                              title={
                                row.accountNameSource === "cloudflare_api"
                                  ? `${row.accountId} — Live-synced from Cloudflare API (rename in Cloudflare Dashboard)`
                                  : `${row.accountId} — Click to edit friendly Account Name`
                              }
                              onClick={async () => {
                                if (row.accountNameSource === "cloudflare_api") {
                                  setToast(
                                    `"${row.accountName}" is live-synced from Cloudflare API — rename it in the Cloudflare Dashboard and refresh.`,
                                  );
                                  return;
                                }
                                const current = row.accountName ?? "";
                                const next = window.prompt(
                                  `Set friendly Account Name for ${row.accountId}:`,
                                  current,
                                );
                                if (!next || !next.trim() || next.trim() === current) return;
                                try {
                                  const res = await fetch("/api/ops/account-name", {
                                    method: "POST",
                                    headers: { "Content-Type": "application/json" },
                                    body: JSON.stringify({
                                      accountId: row.accountId,
                                      accountName: next.trim(),
                                    }),
                                  });
                                  const json = (await res.json()) as { ok?: boolean; error?: string };
                                  if (!res.ok || !json.ok) {
                                    throw new Error(json.error ?? `HTTP ${res.status}`);
                                  }
                                  setToast(`Updated account name to "${next.trim()}"`);
                                  await loadHealth(windowVal);
                                } catch (err) {
                                  setToast(
                                    `Rename failed: ${err instanceof Error ? err.message : String(err)}`,
                                  );
                                }
                              }}
                            >
                              {row.accountName ??
                                (row.isPlatformAccount ? "Platform" : `${row.accountId.slice(0, 12)}…`)}
                            </button>
                          </td>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            {row.zoneName}
                          </td>
                          <td className="mono">{formatNum(row.firewallRecords)}</td>
                          <td className="mono">{formatNum(row.httpRecords)}</td>
                          <td className="mono">{formatBytes(row.bytesRaw)}</td>
                          <td>
                            <span
                              className={`pill ${
                                row.hpkeHealth === "mismatch"
                                  ? "pill-critical"
                                  : row.hpkeHealth === "healthy"
                                    ? "pill-healthy"
                                    : "pill-neutral"
                              }`}
                            >
                              {row.hpkeHealth === "mismatch"
                                ? `FAIL (${row.decryptedFail})`
                                : row.hpkeHealth === "healthy"
                                  ? `OK (${row.decryptedOk})`
                                  : "No Payloads"}
                            </span>
                          </td>
                          <td className="mono">{formatNum(row.canaryHits)}</td>
                          <td className="mono">
                            {formatNum(row.incidentsTotal)}{" "}
                            {row.incidentsWindow > 0 && (
                              <span style={{ color: "var(--accent)" }}>
                                (+{row.incidentsWindow})
                              </span>
                            )}
                          </td>
                          <td>
                            <div>{formatLocalTime(row.lastSeenTs)}</div>
                            <div style={{ fontSize: 11, color: "var(--muted)" }}>
                              {formatRelative(row.lastSeenTs)}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        </>
      )}

      {showOnboardingModal && data && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Customer Onboarding Package (.zip)"
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowOnboardingModal(false);
          }}
        >
          <div className="modal-dialog card onboarding-card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Customer Onboarding Package (.zip)</h2>
                <div className="card-subtitle">
                  Standalone shell scripts (+x), Logpush manifests, Canary rulesets, and Terraform
                  module to connect any external Cloudflare account to this analyzer.
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span className="pill pill-info">Zero Platform Credentials Shared</span>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setShowOnboardingModal(false)}
                  title="Close (Esc)"
                >
                  ✕ Close
                </button>
              </div>
            </div>

            <div className="onboarding-grid">
              <div>
                <div className="kv-row">
                  <span>
                    <strong style={{ color: "var(--muted)" }}>Ingest Gateway:</strong>{" "}
                    <span className="mono">{data.platform.ingestUrl}</span>
                  </span>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => copyText("Ingest URL", data.platform.ingestUrl)}
                  >
                    Copy
                  </button>
                </div>
                <div className="kv-row">
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                    <strong style={{ color: "var(--muted)" }}>HPKE X25519 Public Key:</strong>{" "}
                    <span className="mono">{data.platform.hpkePublicKey}</span>
                  </span>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => copyText("HPKE Public Key", data.platform.hpkePublicKey)}
                  >
                    Copy
                  </button>
                </div>
                <div className="card-subtitle">
                  Bundle includes: <span className="mono">onboard.sh</span>,{" "}
                  <span className="mono">verify.sh</span>, <span className="mono">offboard.sh</span>,{" "}
                  <span className="mono">logpush/*.json</span>,{" "}
                  <span className="mono">rulesets/*.json</span>,{" "}
                  <span className="mono">terraform/*</span>, and <span className="mono">README.md</span>.
                </div>
              </div>

              <div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={includeSecret}
                    onChange={(e) => setIncludeSecret(e.target.checked)}
                  />
                  <span>
                    <strong>Pre-fill onboard.env with live INGEST_SECRET</strong>
                    <br />
                    <span style={{ color: "var(--muted)", fontSize: 11.5 }}>
                      Checked by default for turnkey onboarding. Uncheck to download a secret-free
                      template. Every download is audited in D1.
                    </span>
                  </span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ width: "100%", justifyContent: "center", padding: "10px 14px" }}
                  disabled={downloading}
                  onClick={handleDownloadZip}
                >
                  {downloading
                    ? "Building ZIP Archive..."
                    : includeSecret
                      ? "Download Onboarding Package (.zip — Ready to Run)"
                      : "Download Onboarding Package (.zip — Template Only)"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
