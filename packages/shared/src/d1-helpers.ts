/**
 * D1 Read Replication (Sessions API), Level-2 Hot-Cache DB routing,
 * chunked retention pruning, and optional Analytics Engine helpers.
 * Uses structural D1 types so `@firewall-analyzer/shared` stays runtime-agnostic.
 */

export interface D1LikeRunResult {
  meta?: { changes?: number };
}

export interface D1LikePreparedStatement {
  bind(...values: unknown[]): D1LikePreparedStatement;
  run(): Promise<D1LikeRunResult>;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[] }>;
}

export interface D1LikeQueryable {
  prepare(query: string): D1LikePreparedStatement;
  batch<T = unknown>(statements: unknown[]): Promise<Array<{ results?: T[]; meta?: { changes?: number } }>>;
}

/**
 * Returns a read-replica-eligible D1 session via `db.withSession("first-unconstrained")`
 * when supported by the runtime (Cloudflare D1 Global Read Replication), falling back
 * cleanly to the base database in local mocks or legacy bindings.
 *
 * Per Cloudflare D1 docs, `withSession()` works safely even when read replication is
 * disabled on the database, and routes reads to regional replica Durable Objects when enabled.
 */
export function d1ReadSession<T extends { prepare: (...args: any[]) => any; batch: (...args: any[]) => any }>(
  db: T,
  constraint: "first-unconstrained" | "first-primary" | string = "first-unconstrained",
): T {
  const maybeWithSession = (db as unknown as { withSession?: (c?: string) => T }).withSession;
  if (typeof maybeWithSession === "function") {
    return maybeWithSession.call(db, constraint);
  }
  return db;
}

/**
 * Resolves the hot-cache D1 database (`hot_ray_context`, `hot_canary_ips`).
 * In Level-2 multi-account deployments, `HOT_CACHE_DB` is a dedicated D1 database
 * separated from `OPS_DB` to eliminate write contention; in single-DB PoC deployments,
 * it transparently falls back to `OPS_DB`.
 */
export function resolveHotCacheDb<T>(env: {
  OPS_DB: T;
  HOT_CACHE_DB?: T;
}): T {
  return env.HOT_CACHE_DB ?? env.OPS_DB;
}

/**
 * Executes a bounded `DELETE` statement in chunks so large retention sweeps never hit
 * D1's 30-second query duration or single-statement row modification limits.
 *
 * `sqlWithLimit` MUST include a `LIMIT` clause (e.g.
 * `DELETE FROM hot_ray_context WHERE rowid IN (SELECT rowid FROM hot_ray_context WHERE expires_at < ?1 LIMIT 2000)`).
 */
export async function chunkedDelete(
  db: { prepare(query: string): { bind(...values: unknown[]): { run(): Promise<{ meta?: { changes?: number } }> } } },
  sqlWithLimit: string,
  bindings: unknown[],
  chunkSize = 2000,
  maxChunks = 25,
): Promise<number> {
  let totalDeleted = 0;
  const stmt = db.prepare(sqlWithLimit);
  for (let i = 0; i < maxChunks; i++) {
    const res = await stmt.bind(...bindings).run();
    const deleted = Number(res.meta?.changes ?? 0);
    totalDeleted += deleted;
    if (deleted < chunkSize) break;
  }
  return totalDeleted;
}

export interface AnalyticsEngineLike {
  writeDataPoint(event?: {
    blobs?: Array<string | ArrayBuffer | null>;
    doubles?: number[];
    indexes?: Array<string | ArrayBuffer | null>;
  }): void;
}

/**
 * Safely writes a telemetry data point to Cloudflare Workers Analytics Engine when bound.
 * Never throws or blocks request execution.
 */
export function writeAnalyticsPoint(
  ae: AnalyticsEngineLike | undefined,
  point: {
    blobs?: Array<string | null>;
    doubles?: number[];
    indexes?: Array<string | null>;
  },
): void {
  if (!ae) return;
  try {
    ae.writeDataPoint(point);
  } catch (err) {
    console.warn("Analytics Engine writeDataPoint skipped (non-fatal):", err);
  }
}
