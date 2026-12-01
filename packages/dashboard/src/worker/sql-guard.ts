/**
 * Read-only Basin SQL guardrails preventing accidental full-table scans or non-SELECT statements.
 */

const FORBIDDEN_KEYWORDS =
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|GRANT|REVOKE|COPY|ATTACH|DETACH|EXEC|EXECUTE|PRAGMA)\b/i;

const TIME_PARTITION_PREDICATE = /\b(event_date|__ingest_ts|event_ts|decided_at)\b/i;
const LIMIT_RE = /\bLIMIT\s+(\d+)\b/i;
const MAX_QUERY_LEN = 4000;
const MAX_LIMIT = 500;
const DEFAULT_LIMIT = 200;

export function validateAndNormalizeBasinSql(
  rawQuery: string,
): { ok: true; sql: string } | { ok: false; error: string } {
  const trimmed = rawQuery.trim().replace(/;+\s*$/, "");
  if (!trimmed) {
    return { ok: false, error: "SQL query cannot be empty." };
  }
  if (trimmed.length > MAX_QUERY_LEN) {
    return { ok: false, error: `SQL query exceeds maximum length (${MAX_QUERY_LEN} chars).` };
  }
  if (trimmed.includes(";")) {
    return { ok: false, error: "Multi-statement queries are not permitted." };
  }
  if (/--|\*\/|\/\*/.test(trimmed)) {
    return { ok: false, error: "SQL comments are not permitted in ad-hoc queries." };
  }
  if (!/^(SELECT|SHOW|DESCRIBE)\b/i.test(trimmed)) {
    return { ok: false, error: "Only read-only SELECT / SHOW / DESCRIBE queries are permitted." };
  }
  if (FORBIDDEN_KEYWORDS.test(trimmed)) {
    return { ok: false, error: "Query contains forbidden non-read-only keyword." };
  }

  const isSelect = /^SELECT\b/i.test(trimmed);
  if (isSelect && !TIME_PARTITION_PREDICATE.test(trimmed)) {
    return {
      ok: false,
      error: "SELECT queries must include a time filter on event_date, event_ts, decided_at, or __ingest_ts to bound Basin SQL scan cost.",
    };
  }

  let normalized = trimmed;
  if (isSelect) {
    const limitMatch = LIMIT_RE.exec(normalized);
    if (!limitMatch) {
      normalized = `${normalized} LIMIT ${DEFAULT_LIMIT}`;
    } else {
      const requested = Number(limitMatch[1]);
      if (!Number.isFinite(requested) || requested <= 0 || requested > MAX_LIMIT) {
        normalized = normalized.replace(LIMIT_RE, `LIMIT ${MAX_LIMIT}`);
      }
    }
  }

  return { ok: true, sql: normalized };
}
