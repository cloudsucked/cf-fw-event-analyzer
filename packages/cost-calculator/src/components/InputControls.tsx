import { DAYS_PER_MONTH, HTTP_FILTER_MODES, WORKERS_AI_MODELS } from "../model/rates";
import type { HttpFilterMode, WorkersAiModelKey } from "../model/rates";
import type { CalculatorInput, DerivedVolumes } from "../model/types";
import { formatCompact, formatGb } from "../model/engine";

interface InputControlsProps {
  input: CalculatorInput;
  volumes: DerivedVolumes;
  onChange: (patch: Partial<CalculatorInput>) => void;
}

function parseNonNegative(e: React.ChangeEvent<HTMLInputElement>, min = 0): number | null {
  if (e.target.value.trim() === "") return null;
  const parsed = Number(e.target.value);
  if (!Number.isFinite(parsed)) return null;
  return Math.max(min, parsed);
}

export function InputControls({ input, volumes, onChange }: InputControlsProps) {
  const switchMode = (mode: "per_zone_daily" | "monthly_totals") => {
    if (mode === input.volumeInputMode) return;
    if (mode === "monthly_totals") {
      onChange({
        volumeInputMode: mode,
        monthlyRawHttpRequests: Math.round(volumes.monthlyRawHttpRequests),
        monthlyFirewallEvents: Math.round(volumes.monthlyFirewallEvents),
        monthlyUniqueWorkflows: Math.round(volumes.monthlyWorkflows),
      });
    } else {
      const denom = Math.max(1, input.zones) * DAYS_PER_MONTH;
      onChange({
        volumeInputMode: mode,
        rawHttpRequestsPerZonePerDay: Math.round(volumes.monthlyRawHttpRequests / denom),
        firewallEventsPerZonePerDay: Math.round(volumes.monthlyFirewallEvents / denom),
        uniqueWorkflowsPerZonePerDay: Math.round(volumes.monthlyWorkflows / denom),
      });
    }
  };

  return (
    <section className="card controls-card">
      <div className="card-header">
        <h2>Fleet &amp; Traffic Parameters</h2>
        <div className="segmented" role="group" aria-label="Traffic Input Mode">
          <button
            type="button"
            aria-pressed={input.volumeInputMode === "per_zone_daily"}
            className={input.volumeInputMode === "per_zone_daily" ? "active" : ""}
            onClick={() => switchMode("per_zone_daily")}
          >
            Per-Zone Daily
          </button>
          <button
            type="button"
            aria-pressed={input.volumeInputMode === "monthly_totals"}
            className={input.volumeInputMode === "monthly_totals" ? "active" : ""}
            onClick={() => switchMode("monthly_totals")}
          >
            Paste Monthly Totals
          </button>
        </div>
      </div>

      <div className="control-grid">
        <div className="field">
          <div className="field-top">
            <label htmlFor="input-accounts">Source Accounts</label>
            <strong>{input.accounts}</strong>
          </div>
          <input
            type="range"
            aria-label="Source Accounts slider"
            min={1}
            max={50}
            value={Math.min(50, input.accounts)}
            onChange={(e) => {
              const v = parseNonNegative(e, 1);
              if (v !== null) onChange({ accounts: Math.round(v) });
            }}
          />
          <input
            id="input-accounts"
            type="number"
            min={1}
            max={500}
            value={input.accounts}
            onChange={(e) => {
              const v = parseNonNegative(e, 1);
              if (v !== null) onChange({ accounts: Math.round(v) });
            }}
          />
        </div>

        <div className="field">
          <div className="field-top">
            <label htmlFor="input-zones">Total Zones</label>
            <strong>{input.zones.toLocaleString()}</strong>
          </div>
          <input
            type="range"
            aria-label="Total Zones slider"
            min={1}
            max={2500}
            step={1}
            value={Math.min(2500, input.zones)}
            onChange={(e) => {
              const v = parseNonNegative(e, 1);
              if (v !== null) onChange({ zones: Math.round(v) });
            }}
          />
          <input
            id="input-zones"
            type="number"
            min={1}
            max={50000}
            value={input.zones}
            onChange={(e) => {
              const v = parseNonNegative(e, 1);
              if (v !== null) onChange({ zones: Math.round(v) });
            }}
          />
        </div>

        {input.volumeInputMode === "per_zone_daily" ? (
          <>
            <div className="field">
              <div className="field-top">
                <label htmlFor="input-http-daily">Raw HTTP Reqs / Zone / Day</label>
                <strong>{formatCompact(input.rawHttpRequestsPerZonePerDay)}</strong>
              </div>
              <input
                type="range"
                aria-label="Raw HTTP requests per zone per day slider"
                min={10_000}
                max={5_000_000}
                step={10_000}
                value={Math.min(5_000_000, input.rawHttpRequestsPerZonePerDay)}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ rawHttpRequestsPerZonePerDay: v });
                }}
              />
              <input
                id="input-http-daily"
                type="number"
                min={0}
                step={50_000}
                value={input.rawHttpRequestsPerZonePerDay}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ rawHttpRequestsPerZonePerDay: v });
                }}
              />
            </div>

            <div className="field">
              <div className="field-top">
                <label htmlFor="input-fw-daily">Firewall Events / Zone / Day</label>
                <strong>{formatCompact(input.firewallEventsPerZonePerDay)}</strong>
              </div>
              <input
                type="range"
                aria-label="Firewall events per zone per day slider"
                min={100}
                max={100_000}
                step={100}
                value={Math.min(100_000, input.firewallEventsPerZonePerDay)}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ firewallEventsPerZonePerDay: v });
                }}
              />
              <input
                id="input-fw-daily"
                type="number"
                min={0}
                step={500}
                value={input.firewallEventsPerZonePerDay}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ firewallEventsPerZonePerDay: v });
                }}
              />
            </div>

            <div className="field">
              <div className="field-top">
                <label htmlFor="input-wf-daily">Coalesced Workflows / Zone / Day</label>
                <strong>{input.uniqueWorkflowsPerZonePerDay}</strong>
              </div>
              <input
                type="range"
                aria-label="Coalesced workflows per zone per day slider"
                min={1}
                max={500}
                step={1}
                value={Math.min(500, input.uniqueWorkflowsPerZonePerDay)}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ uniqueWorkflowsPerZonePerDay: v });
                }}
              />
              <input
                id="input-wf-daily"
                type="number"
                min={0}
                step={5}
                value={input.uniqueWorkflowsPerZonePerDay}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ uniqueWorkflowsPerZonePerDay: v });
                }}
              />
            </div>
          </>
        ) : (
          <>
            <div className="field">
              <div className="field-top">
                <label htmlFor="input-http-monthly">Monthly Raw HTTP Requests (GraphQL)</label>
                <strong>{formatCompact(input.monthlyRawHttpRequests)}</strong>
              </div>
              <input
                id="input-http-monthly"
                type="number"
                min={0}
                step={100_000_000}
                value={input.monthlyRawHttpRequests}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ monthlyRawHttpRequests: v });
                }}
              />
            </div>

            <div className="field">
              <div className="field-top">
                <label htmlFor="input-fw-monthly">Monthly Firewall Events (GraphQL)</label>
                <strong>{formatCompact(input.monthlyFirewallEvents)}</strong>
              </div>
              <input
                id="input-fw-monthly"
                type="number"
                min={0}
                step={1_000_000}
                value={input.monthlyFirewallEvents}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ monthlyFirewallEvents: v });
                }}
              />
            </div>

            <div className="field">
              <div className="field-top">
                <label htmlFor="input-wf-monthly">Monthly Unique Coalesced Workflows</label>
                <strong>{formatCompact(input.monthlyUniqueWorkflows)}</strong>
              </div>
              <input
                id="input-wf-monthly"
                type="number"
                min={0}
                step={50_000}
                value={input.monthlyUniqueWorkflows}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ monthlyUniqueWorkflows: v });
                }}
              />
            </div>
          </>
        )}

        <div className="field">
          <div className="field-top">
            <label htmlFor="select-http-filter">http_requests Logpush Filter</label>
            <strong>{formatGb(volumes.monthlyFilteredHttpGb)}/mo</strong>
          </div>
          <select
            id="select-http-filter"
            value={input.httpFilterMode}
            onChange={(e) => onChange({ httpFilterMode: e.target.value as HttpFilterMode })}
          >
            {(Object.keys(HTTP_FILTER_MODES) as HttpFilterMode[]).map((k) => (
              <option key={k} value={k}>
                {HTTP_FILTER_MODES[k].label}
              </option>
            ))}
          </select>
          {input.httpFilterMode === "custom" && (
            <div className="inline-row">
              <label htmlFor="input-custom-keep">Keep %:</label>
              <input
                id="input-custom-keep"
                type="number"
                min={0}
                max={100}
                step={1}
                value={input.customHttpKeepPct}
                onChange={(e) => {
                  const v = parseNonNegative(e, 0);
                  if (v !== null) onChange({ customHttpKeepPct: Math.min(100, v) });
                }}
              />
            </div>
          )}
        </div>

        <div className="field">
          <div className="field-top">
            <label htmlFor="select-ai-model">Workers AI Judge Model</label>
            <strong>
              {input.workersAiModel === "disabled" ? "Off" : `${input.ambiguousWorkflowPct}% escalated`}
            </strong>
          </div>
          <select
            id="select-ai-model"
            value={input.workersAiModel}
            onChange={(e) => onChange({ workersAiModel: e.target.value as WorkersAiModelKey })}
          >
            {(Object.keys(WORKERS_AI_MODELS) as WorkersAiModelKey[]).map((k) => (
              <option key={k} value={k}>
                {WORKERS_AI_MODELS[k].label}
              </option>
            ))}
          </select>
          {input.workersAiModel !== "disabled" && (
            <input
              type="range"
              aria-label="Percentage of workflows escalated to Workers AI"
              min={0}
              max={50}
              step={1}
              value={input.ambiguousWorkflowPct}
              onChange={(e) => {
                const v = parseNonNegative(e, 0);
                if (v !== null) onChange({ ambiguousWorkflowPct: Math.min(100, v) });
              }}
            />
          )}
        </div>

        <div className="field">
          <div className="field-top">
            <label htmlFor="input-iceberg-ret">Iceberg Retention (R2)</label>
            <strong>{input.icebergRetentionDays} days</strong>
          </div>
          <input
            id="input-iceberg-ret"
            type="range"
            min={7}
            max={90}
            step={1}
            value={input.icebergRetentionDays}
            onChange={(e) => {
              const v = parseNonNegative(e, 7);
              if (v !== null) onChange({ icebergRetentionDays: Math.round(v) });
            }}
          />
        </div>

        <div className="field">
          <div className="field-top">
            <label htmlFor="input-wf-ret">Workflow State Retention</label>
            <strong>{input.workflowRetentionDays}d</strong>
          </div>
          <input
            id="input-wf-ret"
            type="range"
            min={1}
            max={30}
            step={1}
            value={input.workflowRetentionDays}
            onChange={(e) => {
              const v = parseNonNegative(e, 1);
              if (v !== null) onChange({ workflowRetentionDays: Math.round(v) });
            }}
          />
        </div>

        <div className="field">
          <div className="field-top">
            <span>Dashboard &amp; CVE Hunt SQL / Day</span>
            <strong>
              {input.dashboardSqlQueriesPerDay} × {input.avgDashboardScanGb} GB
            </strong>
          </div>
          <div className="inline-row">
            <input
              type="number"
              aria-label="Dashboard SQL queries per day"
              min={0}
              max={10000}
              value={input.dashboardSqlQueriesPerDay}
              onChange={(e) => {
                const v = parseNonNegative(e, 0);
                if (v !== null) onChange({ dashboardSqlQueriesPerDay: v });
              }}
              title="Queries per day"
            />
            <input
              type="number"
              aria-label="Average compressed GB scanned per dashboard SQL query"
              min={0.01}
              max={500}
              step={0.1}
              value={input.avgDashboardScanGb}
              onChange={(e) => {
                const v = parseNonNegative(e, 0.01);
                if (v !== null) onChange({ avgDashboardScanGb: v });
              }}
              title="Average compressed GB scanned per query"
            />
          </div>
        </div>
      </div>
    </section>
  );
}
