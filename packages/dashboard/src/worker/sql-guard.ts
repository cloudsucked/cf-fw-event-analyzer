/**
 * Read-only Basin SQL guardrails preventing accidental full-table scans or non-read-only statements.
 * Aligned with Basin SQL syntax: SELECT, WITH (CTEs), EXPLAIN [FORMAT JSON], SHOW, DESCRIBE.
 */

const FORBIDDEN_KEYWORDS =
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|GRANT|REVOKE|COPY|ATTACH|DETACH|EXEC|EXECUTE|PRAGMA)\b/i;

// Matches a time-partition column used in a comparison / range predicate after a WHERE clause.
// Supports both `event_date >= '2026-12-01'` and `'2026-12-01' <= event_date` as well as BETWEEN/IN.
const TIME_COL = "(?:[a-zA-Z_][a-zA-Z0-9_]*\\.)?(?:event_date|__ingest_ts|event_ts|decided_at)";
const TIME_WHERE_PREDICATE_RE = new RegExp(
  `\\bWHERE\\b[\\s\\S]*?(?:\\b${TIME_COL}\\b\\s*(?:=|!=|<>|>=|<=|>|<|\\bBETWEEN\\b|\\bIN\\b)|(?:=|!=|<>|>=|<=|>|<)\\s*\\b${TIME_COL}\\b)`,
  "i",
);

const TRAILING_LIMIT_RE = /\bLIMIT\s+(\d+)(\s+OFFSET\s+\d+)?\s*$/i;
const MAX_QUERY_LEN = 4000;
const MAX_LIMIT = 500;
const DEFAULT_LIMIT = 200;

/**
 * Replaces single- and double-quoted SQL string literals with empty placeholders (`''`)
 * so keyword / semicolon / comment checks do not false-positive on path values such as
 * `WHERE path LIKE '%/update%'` or `WHERE path LIKE '%..;/%'`.
 */
export function stripSqlStringLiterals(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += quote;
      i++;
      while (i < sql.length) {
        if (sql[i] === quote) {
          // Handle SQL doubled quote escaping (`''` or `""`)
          if (sql[i + 1] === quote) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        if (sql[i] === "\\" && i + 1 < sql.length) {
          i += 2;
          continue;
        }
        i++;
      }
      out += quote;
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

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

  const stripped = stripSqlStringLiterals(trimmed);

  if (stripped.includes(";")) {
    return { ok: false, error: "Multi-statement queries are not permitted." };
  }
  if (/--|\*\/|\/\*/.test(stripped)) {
    return { ok: false, error: "SQL comments are not permitted in ad-hoc queries." };
  }
  if (!/^(SELECT|WITH|EXPLAIN|SHOW|DESCRIBE)\b/i.test(stripped)) {
    return { ok: false, error: "Only read-only SELECT / WITH / EXPLAIN / SHOW / DESCRIBE queries are permitted." };
  }
  if (FORBIDDEN_KEYWORDS.test(stripped)) {
    return { ok: false, error: "Query contains forbidden non-read-only keyword." };
  }

  const isSelectOrCte = /^(SELECT|WITH)\b/i.test(stripped);
  if (/^WITH\b/i.test(stripped) && !/\bSELECT\b/i.test(stripped)) {
    return { ok: false, error: "WITH (CTE) queries must contain a SELECT statement." };
  }

  if (isSelectOrCte && !TIME_WHERE_PREDICATE_RE.test(stripped)) {
    return {
      ok: false,
      error:
        "SELECT / WITH queries must include a WHERE predicate on event_date, event_ts, decided_at, or __ingest_ts (e.g. WHERE event_date >= 'YYYY-MM-DD') to bound Basin SQL scan cost.",
    };
  }

  let normalized = trimmed;
  if (isSelectOrCte) {
    const limitMatch = TRAILING_LIMIT_RE.exec(normalized);
    if (!limitMatch) {
      normalized = `${normalized} LIMIT ${DEFAULT_LIMIT}`;
    } else {
      const requested = Number(limitMatch[1]);
      const offsetPart = limitMatch[2] ?? "";
      if (!Number.isFinite(requested) || requested <= 0 || requested > MAX_LIMIT) {
        normalized = normalized.replace(TRAILING_LIMIT_RE, `LIMIT ${MAX_LIMIT}${offsetPart}`);
      }
    }
  }

  return { ok: true, sql: normalized };
}
