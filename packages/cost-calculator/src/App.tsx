import { useMemo, useState } from "react";
import { calculateCost, computeOptimizationDeltas } from "./model/engine";
import { DEFAULT_INPUT } from "./model/presets";
import type { CalculatorInput } from "./model/types";
import { PresetBar } from "./components/PresetBar";
import { SummaryCards } from "./components/SummaryCards";
import { InputControls } from "./components/InputControls";
import { OptimizationToggles } from "./components/OptimizationToggles";
import { ScaleCurveChart } from "./components/ScaleCurveChart";
import { CostBreakdownTable } from "./components/CostBreakdownTable";
import { ExportPanel } from "./components/ExportPanel";

export function App() {
  const [activePresetId, setActivePresetId] = useState<string | null>("500-med");
  const [input, setInput] = useState<CalculatorInput>(DEFAULT_INPUT);

  const estimate = useMemo(() => calculateCost(input), [input]);
  const deltas = useMemo(() => computeOptimizationDeltas(input), [input]);

  const handlePatch = (patch: Partial<CalculatorInput>) => {
    setActivePresetId(null);
    setInput((prev) => ({ ...prev, ...patch }));
  };

  const handleSelectPreset = (id: string, nextInput: CalculatorInput) => {
    setActivePresetId(id);
    setInput(nextInput);
  };

  return (
    <div className="page">
      <header className="top-bar">
        <div>
          <div className="badge">Cloudflare WAF Analyzer · Capacity &amp; FinOps Model</div>
          <h1>Cost &amp; Scale Calculator</h1>
          <p className="subtitle">
            Verified Nov 2026 pricing across Basin Pipelines, Basin Catalog, Basin SQL, R2,
            Workflows, Queues, Durable Objects, D1, and Workers AI.
          </p>
        </div>
        <ExportPanel estimate={estimate} />
      </header>

      <PresetBar activePresetId={activePresetId} onSelectPreset={handleSelectPreset} />
      <SummaryCards estimate={estimate} />

      <div className="two-col">
        <InputControls input={input} volumes={estimate.volumes} onChange={handlePatch} />
        <div className="right-stack">
          <OptimizationToggles input={input} deltas={deltas} onChange={handlePatch} />
          <ScaleCurveChart input={input} />
        </div>
      </div>

      <CostBreakdownTable estimate={estimate} />

      <footer className="footer">
        <span>
          Plug-in rule of thumb (optimized):{" "}
          <code>$5 + ($105 × TB_ingested_uncomp) + ($50 × M_workflows) + ($2.50 × TB_dashboard_sql)</code>
        </span>
      </footer>
    </div>
  );
}
