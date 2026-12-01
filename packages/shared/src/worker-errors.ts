export interface WorkerErrorRecordInput {
  worker: string;
  stage: string;
  route?: string | null;
  httpStatus?: number | null;
  rayId?: string | null;
  error: unknown;
  recovered?: boolean;
  metadata?: Record<string, unknown>;
}

const WORKER_ERROR_TTL_SECONDS = 7 * 86400; // 7 days

interface MinimalD1Database {
  prepare(query: string): {
    bind(...values: unknown[]): {
      run?: () => Promise<unknown>;
    };
  };
}

export function extractErrorInfo(err: unknown): { name: string; message: string } {
  if (err instanceof Error) {
    return {
      name: (err.name || "Error").slice(0, 80),
      message: (err.message || String(err)).slice(0, 600),
    };
  }
  return {
    name: "UnknownError",
    message: String(err).slice(0, 600),
  };
}

/**
 * Fail-open structured error capture into D1 `worker_errors` (7-day TTL).
 * Always safe to call inside `catch` blocks and in unit test environments.
 */
export async function recordWorkerError(
  db: MinimalD1Database | undefined | null,
  input: WorkerErrorRecordInput,
): Promise<void> {
  if (!db) return;
  const { name, message } = extractErrorInfo(input.error);
  const nowIso = new Date().toISOString();
  const expiresAt = Math.floor(Date.now() / 1000) + WORKER_ERROR_TTL_SECONDS;
  const metaJson = input.metadata ? JSON.stringify(input.metadata).slice(0, 1500) : null;

  try {
    const bound = db
      .prepare(
        `INSERT INTO worker_errors (
           created_at, worker, stage, route, http_status, ray_id,
           error_name, error_message, recovered, metadata_json, expires_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
      )
      .bind(
        nowIso,
        input.worker,
        input.stage,
        input.route ?? null,
        input.httpStatus ?? null,
        input.rayId ?? null,
        name,
        message,
        input.recovered ? 1 : 0,
        metaJson,
        expiresAt,
      );
    if (typeof bound?.run === "function") {
      await bound.run();
    }
  } catch (writeErr) {
    console.error("recordWorkerError failed (non-fatal):", writeErr);
  }
}

/**
 * Retries a transient downstream I/O call (Pipelines, Queues, etc.) once after a short backoff.
 */
export async function retryOnceOnTransient<T>(
  fn: () => Promise<T>,
  delayMs = 200,
): Promise<{ result: T; retried: boolean; firstError?: unknown }> {
  try {
    return { result: await fn(), retried: false };
  } catch (firstError) {
    if (delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
    const result = await fn();
    return { result, retried: true, firstError };
  }
}
