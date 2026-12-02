import { useState } from "react";
import type { WafExceptionDraft } from "../types";

export function WafExceptionDraftCard({
  draft,
  onCopyNotice,
}: {
  draft: WafExceptionDraft;
  onCopyNotice: (msg: string) => void;
}) {
  const [format, setFormat] = useState<"wirefilter" | "api" | "terraform">("wirefilter");

  const safetyBadge =
    draft.safetyStatus === "safe"
      ? { cls: "badge badge-fp", label: "SAFE TO EXCEPT" }
      : draft.safetyStatus === "narrow_recommended"
        ? { cls: "badge badge-tp", label: "TP COLLISION · NARROWED" }
        : { cls: "badge badge-review", label: "VERIFY SAMPLE FIRST" };

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text);
    onCopyNotice(`Copied ${label} to clipboard.`);
  };

  return (
    <div
      className="override-box"
      style={{
        background: "rgba(34, 197, 94, 0.06)",
        borderColor:
          draft.safetyStatus === "narrow_recommended"
            ? "rgba(239, 68, 68, 0.45)"
            : "rgba(34, 197, 94, 0.35)",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 8,
          flexWrap: "wrap",
        }}
      >
        <div className="kpi-label" style={{ margin: 0, color: "#86efac" }}>
          Auto-Drafted Scoped WAF Exception (
          {draft.scopeType === "owasp_subrule" ? "OWASP Sub-Rule Skip" : "Managed Rule Skip"})
        </div>
        <span className={safetyBadge.cls}>{safetyBadge.label}</span>
      </div>

      <div style={{ fontSize: "0.78rem", color: "var(--text)" }}>{draft.safetyNote}</div>

      <div className="prop-chips" style={{ fontSize: "0.72rem" }}>
        <span className="badge badge-neutral">Ruleset: {draft.targetRulesetName}</span>
        {draft.targetRuleIds.map((id) => (
          <span key={id} className="badge badge-neutral mono">
            skip:{id.slice(0, 12)}
          </span>
        ))}
        {draft.matchedLocations.map((loc) => (
          <span key={loc} className="badge badge-review mono">
            loc:{loc}
          </span>
        ))}
      </div>

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <button
          type="button"
          className={`btn ${format === "wirefilter" ? "btn-primary" : ""}`}
          style={{ padding: "4px 10px", fontSize: "0.74rem" }}
          onClick={() => setFormat("wirefilter")}
        >
          Wirefilter + Steps
        </button>
        <button
          type="button"
          className={`btn ${format === "api" ? "btn-primary" : ""}`}
          style={{ padding: "4px 10px", fontSize: "0.74rem" }}
          onClick={() => setFormat("api")}
        >
          Rulesets API JSON
        </button>
        <button
          type="button"
          className={`btn ${format === "terraform" ? "btn-primary" : ""}`}
          style={{ padding: "4px 10px", fontSize: "0.74rem" }}
          onClick={() => setFormat("terraform")}
        >
          Terraform
        </button>
        <button
          type="button"
          className="btn"
          style={{ padding: "4px 10px", fontSize: "0.74rem", marginLeft: "auto" }}
          onClick={() =>
            copyText(
              format === "wirefilter"
                ? draft.wirefilterExpression
                : format === "api"
                  ? draft.apiPayloadJson
                  : draft.terraformSnippet,
              format === "wirefilter"
                ? "Wirefilter expression"
                : format === "api"
                  ? "Rulesets API JSON"
                  : "Terraform snippet",
            )
          }
        >
          Copy
        </button>
      </div>

      {format === "wirefilter" && (
        <>
          <div className="code-box">{draft.wirefilterExpression}</div>
          <ol style={{ margin: "4px 0 0 18px", padding: 0, fontSize: "0.75rem", color: "var(--muted)" }}>
            {draft.dashboardSteps.map((s, idx) => (
              <li key={idx} style={{ marginBottom: 3 }}>
                {s}
              </li>
            ))}
          </ol>
        </>
      )}

      {format === "api" && (
        <div className="code-box" style={{ maxHeight: 240 }}>
          {draft.apiPayloadJson}
        </div>
      )}

      {format === "terraform" && (
        <div className="code-box" style={{ maxHeight: 260 }}>
          {draft.terraformSnippet}
        </div>
      )}
    </div>
  );
}
