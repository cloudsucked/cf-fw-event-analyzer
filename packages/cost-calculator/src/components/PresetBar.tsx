import { PRESET_SCENARIOS } from "../model/presets";
import type { CalculatorInput } from "../model/types";

interface PresetBarProps {
  activePresetId: string | null;
  onSelectPreset: (id: string, input: CalculatorInput) => void;
}

export function PresetBar({ activePresetId, onSelectPreset }: PresetBarProps) {
  return (
    <section className="preset-bar" aria-label="Scenario Presets">
      <div className="section-label">Quick Presets</div>
      <div className="preset-grid">
        {PRESET_SCENARIOS.map((preset) => {
          const isActive = activePresetId === preset.id;
          return (
            <button
              key={preset.id}
              type="button"
              aria-pressed={isActive}
              className={`preset-btn ${isActive ? "active" : ""}`}
              onClick={() => onSelectPreset(preset.id, { ...preset.input })}
            >
              <span className="preset-name">{preset.name}</span>
              <span className="preset-sub">{preset.subtitle}</span>
            </button>
          );
        })}
      </div>
    </section>
  );
}
