/**
 * Normalization, canary parsing, constant-time auth comparison, and Basin chunking helpers.
 */

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const LONG_HEX_RE = /\/[0-9a-f]{16,}(?=\/|$)/gi;
const NUMERIC_SEG_RE = /\/\d+(?=\/|$)/g;
const BASE64_TOKEN_RE = /\/[A-Za-z0-9_-]{24,}(?=\/|$)/g;

/**
 * Collapses high-cardinality path parameters (UUIDs, numeric IDs, long hex/tokens)
 * into stable path templates for incident clustering and D1 population baselines.
 */
export function normalizePathTemplate(path?: string | null): string {
  if (!path || typeof path !== "string") return "/";
  const clean = path.split("?")[0].trim() || "/";
  const normalized = clean
    .replace(UUID_RE, ":uuid")
    .replace(NUMERIC_SEG_RE, "/:id")
    .replace(LONG_HEX_RE, "/:hex")
    .replace(BASE64_TOKEN_RE, "/:token");
  return normalized.length > 256 ? normalized.slice(0, 256) : normalized;
}

export interface ParsedCanaryRef {
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  slug: string;
}

const SEVERITY_ALIASES: Record<string, ParsedCanaryRef["severity"]> = {
  low: "low",
  med: "medium",
  medium: "medium",
  high: "high",
  crit: "critical",
  critical: "critical",
};

/**
 * Parses canary rule refs in either colon-delimited (`canary:<cat>:<slug>:<sev>`,
 * `canary:<cat>:<sev>:<slug>`) or Cloudflare ruleset ref underscore format
 * (`canary_<cat>_<slug>_<sev>`), as well as descriptions prefixed with `canary:... |`.
 */
export function parseCanaryRef(ref?: string | null): ParsedCanaryRef | null {
  if (!ref) return null;
  const trimmed = ref.split("|")[0].trim();

  if (trimmed.startsWith("canary:")) {
    const parts = trimmed.split(":");
    if (parts.length < 4) return null;
    const category = parts[1]?.toLowerCase();
    if (!category) return null;

    const tailSev = SEVERITY_ALIASES[parts[parts.length - 1].toLowerCase()];
    if (tailSev) {
      return {
        category,
        severity: tailSev,
        slug: parts.slice(2, -1).join(":"),
      };
    }

    const midSev = SEVERITY_ALIASES[parts[2].toLowerCase()];
    if (midSev) {
      return {
        category,
        severity: midSev,
        slug: parts.slice(3).join(":"),
      };
    }
    return null;
  }

  if (trimmed.startsWith("canary_")) {
    const parts = trimmed.split("_");
    if (parts.length < 4) return null;
    const category = parts[1]?.toLowerCase();
    const tailSev = SEVERITY_ALIASES[parts[parts.length - 1].toLowerCase()];
    if (category && tailSev) {
      return {
        category,
        severity: tailSev,
        slug: parts.slice(2, -1).join("_"),
      };
    }
  }

  return null;
}

const SEVERITY_RANK: Record<string, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function higherSeverity(a: string, b: string): string {
  return (SEVERITY_RANK[a] ?? 0) >= (SEVERITY_RANK[b] ?? 0) ? a : b;
}

/**
 * Normalizes Cloudflare Logpush timestamps (RFC3339 string, Unix seconds, ms, or ns)
 * into RFC3339 millisecond ISO strings accepted by Basin Pipelines timestamp columns.
 */
export function toIsoTimestamp(value?: string | number | null, fallbackNow = new Date()): string {
  if (typeof value === "string" && value.trim() !== "") {
    const asNum = Number(value);
    if (!Number.isNaN(asNum) && /^\d+(\.\d+)?$/.test(value.trim())) {
      return numericEpochToIso(asNum, fallbackNow);
    }
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) return parsed.toISOString();
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return numericEpochToIso(value, fallbackNow);
  }
  return fallbackNow.toISOString();
}

function numericEpochToIso(n: number, fallbackNow: Date): string {
  let ms = n;
  if (n > 1e16) {
    // Nanoseconds (Cloudflare EdgeStartTimestamp default)
    ms = Math.floor(n / 1e6);
  } else if (n > 1e13) {
    // Microseconds
    ms = Math.floor(n / 1e3);
  } else if (n < 1e11) {
    // Seconds
    ms = Math.floor(n * 1e3);
  }
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? fallbackNow.toISOString() : d.toISOString();
}

export function toEventDate(isoTs: string): string {
  return isoTs.slice(0, 10);
}

/**
 * Splits an array of JSON-serializable records into chunks whose JSON array byte length
 * stays strictly below `maxBytes` (default 4.2 MB, safely under Basin's 5 MB hard send() limit).
 */
export function chunkByJsonBytes<T>(items: T[], maxBytes = 4_200_000): T[][] {
  if (items.length === 0) return [];
  const encoder = new TextEncoder();
  const chunks: T[][] = [];
  let current: T[] = [];
  let currentBytes = 2; // "[]"

  for (const item of items) {
    const itemBytes = encoder.encode(JSON.stringify(item)).byteLength + 1; // + ","
    if (current.length > 0 && currentBytes + itemBytes > maxBytes) {
      chunks.push(current);
      current = [item];
      currentBytes = 2 + itemBytes;
    } else {
      current.push(item);
      currentBytes += itemBytes;
    }
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

/**
 * Constant-time string equality check using Web Crypto SHA-256 digests so
 * length differences never leak timing side-channels.
 */
export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}
