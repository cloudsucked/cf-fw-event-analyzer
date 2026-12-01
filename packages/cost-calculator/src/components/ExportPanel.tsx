import { useEffect, useRef, useState } from "react";
import { exportMarkdownReport } from "../model/engine";
import type { CostEstimate } from "../model/types";

interface ExportPanelProps {
  estimate: CostEstimate;
}

type ExportStatus = "md" | "md_error" | "json" | null;

async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to textarea copy below
  }

  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export function ExportPanel({ estimate }: ExportPanelProps) {
  const [status, setStatus] = useState<ExportStatus>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const flashStatus = (next: ExportStatus) => {
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    setStatus(next);
    timerRef.current = window.setTimeout(() => setStatus(null), 2000);
  };

  const copyMarkdown = async () => {
    const ok = await copyTextSafe(exportMarkdownReport(estimate));
    flashStatus(ok ? "md" : "md_error");
  };

  const downloadJson = () => {
    const blob = new Blob([JSON.stringify(estimate, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `waf-analyzer-cost-${estimate.input.zones}zones.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    flashStatus("json");
  };

  const mdLabel =
    status === "md"
      ? "Copied Markdown!"
      : status === "md_error"
        ? "Copy Failed"
        : "Copy Markdown Table";

  return (
    <div className="export-actions">
      <button type="button" className="btn-secondary" onClick={copyMarkdown}>
        {mdLabel}
      </button>
      <button type="button" className="btn-primary" onClick={downloadJson}>
        {status === "json" ? "Downloaded JSON!" : "Export JSON Scenario"}
      </button>
    </div>
  );
}
