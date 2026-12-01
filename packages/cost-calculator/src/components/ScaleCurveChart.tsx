import { useMemo } from "react";
import { formatUsd, generateScaleCurve } from "../model/engine";
import type { CalculatorInput } from "../model/types";

interface ScaleCurveChartProps {
  input: CalculatorInput;
}

const DEFAULT_ZONE_POINTS = [100, 250, 500, 750, 1000, 1500, 2000];

export function ScaleCurveChart({ input }: ScaleCurveChartProps) {
  const safeZones = Math.max(1, Math.round(Number.isFinite(input.zones) ? input.zones : 1));
  const maxZone = Math.max(2000, safeZones);

  const zonePoints = useMemo(() => {
    const raw =
      maxZone > 2000
        ? [
            Math.max(1, Math.round(maxZone * 0.05)),
            Math.round(maxZone * 0.25),
            Math.round(maxZone * 0.5),
            Math.round(maxZone * 0.75),
            safeZones,
            Math.round(maxZone * 1.15),
          ]
        : [...DEFAULT_ZONE_POINTS, safeZones];
    return Array.from(new Set(raw.filter((z) => z >= 1))).sort((a, b) => a - b);
  }, [maxZone, safeZones]);

  const series = useMemo(() => generateScaleCurve(input, zonePoints), [input, zonePoints]);

  const width = 680;
  const height = 250;
  const pad = { top: 22, right: 24, bottom: 34, left: 66 };
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;

  const minX = zonePoints[0];
  const maxX = zonePoints[zonePoints.length - 1];
  const maxY =
    Math.max(50, ...series.flatMap((p) => [p.standardUsd, p.optimizedUsd, p.currentUsd])) * 1.1;

  const xPos = (z: number) =>
    pad.left + ((z - minX) / Math.max(1, maxX - minX)) * innerW;
  const yPos = (usd: number) => pad.top + innerH - (usd / maxY) * innerH;

  const toPath = (key: "standardUsd" | "optimizedUsd" | "currentUsd") =>
    series
      .map(
        (pt, idx) =>
          `${idx === 0 ? "M" : "L"}${xPos(pt.zones).toFixed(1)},${yPos(pt[key]).toFixed(1)}`,
      )
      .join(" ");

  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => maxY * f);
  const currentPoint = series.find((p) => p.zones === safeZones);
  const overlapsOptimized = series.every(
    (pt) => Math.abs(pt.currentUsd - pt.optimizedUsd) < 0.05,
  );

  // Build non-overlapping X ticks (minimum 54px spacing)
  const xTickCandidates =
    maxZone > 2000
      ? [minX, Math.round(maxX * 0.25), Math.round(maxX * 0.5), Math.round(maxX * 0.75), maxX]
      : [100, 500, 1000, 1500, 2000];
  const xTicks: number[] = [];
  for (const z of xTickCandidates) {
    if (z < minX || z > maxX) continue;
    const prev = xTicks[xTicks.length - 1];
    if (prev === undefined || xPos(z) - xPos(prev) >= 54) {
      xTicks.push(z);
    }
  }

  // Only render 500z / 1500z markers when they have comfortable horizontal separation
  const markers = [500, 1500].filter((m) => m >= minX && m <= maxX);
  const visibleMarkers: number[] = [];
  for (const m of markers) {
    const prev = visibleMarkers[visibleMarkers.length - 1];
    if (prev === undefined || xPos(m) - xPos(prev) >= 48) {
      visibleMarkers.push(m);
    }
  }

  return (
    <section className="card">
      <div className="card-header">
        <h2>Scaling Curve (Zones → Monthly Cost)</h2>
        <div className="legend">
          <span className="legend-item">
            <i className="swatch standard" aria-hidden="true" /> Standard Dynamic (25%)
          </span>
          <span className="legend-item">
            <i className="swatch optimized" aria-hidden="true" /> Recommended Optimized
          </span>
          <span className="legend-item">
            <i className="swatch current" aria-hidden="true" /> Current Config
          </span>
        </div>
      </div>

      <div className="chart-wrap">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="scale-svg"
          role="img"
          aria-label="Monthly Cost Scale Curve"
        >
          {yTicks.map((val, i) => {
            const y = yPos(val);
            return (
              <g key={i}>
                <line x1={pad.left} y1={y} x2={width - pad.right} y2={y} className="grid-line" />
                <text x={pad.left - 8} y={y + 4} textAnchor="end" className="axis-text">
                  {formatUsd(val)}
                </text>
              </g>
            );
          })}

          {visibleMarkers.map((marker) => {
            const x = xPos(marker);
            return (
              <g key={marker}>
                <line x1={x} y1={pad.top} x2={x} y2={height - pad.bottom} className="marker-line" />
                <text x={x} y={pad.top - 6} textAnchor="middle" className="marker-text">
                  {marker.toLocaleString()}z
                </text>
              </g>
            );
          })}

          <path d={toPath("standardUsd")} className="line-standard" />
          <path d={toPath("optimizedUsd")} className="line-optimized" />
          <path
            d={toPath("currentUsd")}
            className={`line-current ${overlapsOptimized ? "dashed" : ""}`}
          />

          {currentPoint && (
            <circle
              cx={xPos(currentPoint.zones)}
              cy={yPos(currentPoint.currentUsd)}
              r={5.5}
              className="dot-current"
            />
          )}

          {xTicks.map((z) => (
            <text
              key={z}
              x={xPos(z)}
              y={height - 10}
              textAnchor="middle"
              className="axis-text"
            >
              {z.toLocaleString()}
            </text>
          ))}
        </svg>
      </div>
    </section>
  );
}
