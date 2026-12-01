import { formatUsd } from "../model/engine";
import type { CalculatorInput, OptimizationDelta } from "../model/types";

interface OptimizationTogglesProps {
  input: CalculatorInput;
  deltas: OptimizationDelta[];
  onChange: (patch: Partial<CalculatorInput>) => void;
}

export function OptimizationToggles({ input, deltas, onChange }: OptimizationTogglesProps) {
  const byId = Object.fromEntries(deltas.map((d) => [d.id, d]));

  const toggleItems = [
    {
      id: "security_first",
      title: "Security-First Logpush Filter (~5% HTTP)",
      desc: "Filters clean 200 OK traffic at Logpush before Basin Pipelines ($0.10/GB uncomp.).",
      checked: input.httpFilterMode === "security_first",
      disabled: false,
      onToggle: (checked: boolean) =>
        onChange({ httpFilterMode: checked ? "security_first" : "dynamic_only" }),
    },
    {
      id: "d1_rollup",
      title: "D1 15-Min Population Rollup & Hot RayID Cache",
      desc: "Replaces millions of per-Workflow 24h Basin SQL scans with 2,880 incremental rollups/mo.",
      checked: input.enableD1PopulationRollup,
      disabled: false,
      onToggle: (checked: boolean) => onChange({ enableD1PopulationRollup: checked }),
    },
    {
      id: "d1_canary",
      title: "D1 6h Hot Canary IP Summary Cache",
      desc: "Avoids Basin SQL 10 MB query floor + Basin Catalog $9/M ops on every Workflow.",
      checked: input.enableD1HotCanaryCache,
      disabled: false,
      onToggle: (checked: boolean) => onChange({ enableD1HotCanaryCache: checked }),
    },
    {
      id: "native_filter",
      title: "Free Native Logpush Filter (vs SQL Transformer)",
      desc: "Native JSON filter is $0 on Enterprise; Logpush SQL Transformers charge $0.04/GB raw.",
      checked: !input.useLogpushSqlTransformer,
      disabled: false,
      onToggle: (checked: boolean) => onChange({ useLogpushSqlTransformer: !checked }),
    },
    {
      id: "gemma_ai",
      title: "Two-Tier Clef + Inkling / Gemma 4 (vs Llama 3.3 70B)",
      desc: "Uses $0-output Clef 27B calibrated scoring + selective Inkling 2 Small escalation instead of Llama 3.3 70B.",
      checked:
        input.workersAiModel === "clef-inkling-2tier" ||
        input.workersAiModel === "clef-only" ||
        input.workersAiModel === "gemma-4-26b" ||
        input.workersAiModel === "qwen3-30b",
      disabled: input.workersAiModel === "disabled",
      onToggle: (checked: boolean) =>
        onChange({ workersAiModel: checked ? "clef-inkling-2tier" : "llama-3.3-70b" }),
    },
  ];

  return (
    <section className="card">
      <div className="card-header">
        <h2>Architecture Cost-Optimization Levers</h2>
        <span className="muted">Toggle to inspect live cost traps &amp; marginal savings</span>
      </div>
      <div className="toggle-list">
        {toggleItems.map((item) => {
          const delta = byId[item.id];
          const savings = delta?.monthlySavingsUsd ?? 0;
          const notApplicable = delta && !delta.applicable;

          let pillText: string;
          let pillClass: string;
          if (notApplicable) {
            pillText = delta.note ?? "N/A";
            pillClass = "neutral";
          } else if (item.checked) {
            pillText =
              savings >= 0
                ? `Saving ${formatUsd(savings)}/mo`
                : `+${formatUsd(Math.abs(savings))}/mo`;
            pillClass = savings >= 0 ? "saved" : "missed";
          } else {
            pillText =
              savings > 0
                ? `Could save ${formatUsd(savings)}/mo`
                : savings < 0
                  ? `Adds +${formatUsd(Math.abs(savings))}/mo`
                  : "$0.00/mo impact";
            pillClass = savings > 0 ? "missed" : "neutral";
          }

          return (
            <label
              key={item.id}
              className={`toggle-row ${item.checked ? "on" : "off"} ${item.disabled ? "disabled" : ""}`}
            >
              <input
                type="checkbox"
                checked={item.checked}
                disabled={item.disabled}
                onChange={(e) => item.onToggle(e.target.checked)}
              />
              <div className="toggle-body">
                <div className="toggle-title">{item.title}</div>
                <div className="toggle-desc">{item.desc}</div>
              </div>
              <div className={`savings-pill ${pillClass}`}>{pillText}</div>
            </label>
          );
        })}
      </div>
    </section>
  );
}
