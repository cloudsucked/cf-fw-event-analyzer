import type { OwaspParanoiaBreakdown } from "@firewall-analyzer/shared";

export function verdictBadgeClass(verdict: string | null): string {
  if (!verdict) return "badge badge-review";
  if (verdict === "TRUE_POSITIVE" || verdict === "LIKELY_TP") return "badge badge-tp";
  if (verdict === "FALSE_POSITIVE" || verdict === "LIKELY_FP") return "badge badge-fp";
  return "badge badge-review";
}

export function severityBadgeClass(sev: string): string {
  const s = sev.toLowerCase();
  if (s === "critical" || s === "crit" || s === "high") return "badge badge-tp";
  if (s === "medium" || s === "med") return "badge badge-review";
  return "badge badge-neutral";
}

export function formatPct(val: number | null | undefined): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return "—";
  return `${(val * 100).toFixed(1)}%`;
}

export function getLocalTimeZoneLabel(): string {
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

export function parseOwaspBreakdown(raw: string | null | undefined): OwaspParanoiaBreakdown | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as OwaspParanoiaBreakdown;
  } catch {
    return null;
  }
}

export function parseStringArray(raw: unknown): string[] {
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

export function buildFullRequestUrl(inc: {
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

export function rulesetBadgeMeta(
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

export function formatShortTs(iso: string | null | undefined): string {
  if (!iso) return "—";
  const normalized =
    iso.includes("T") || iso.endsWith("Z") || /[+-]\d{2}:\d{2}$/.test(iso)
      ? iso
      : `${iso.replace(" ", "T")}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
