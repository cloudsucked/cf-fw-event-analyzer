import type { AnalyticsEngineLike, TriageQueueMessage } from "@firewall-analyzer/shared";

export interface PipelineStreamBinding<T = Record<string, unknown>> {
  send(records: T[]): Promise<void>;
}

export interface SecretStoreBinding {
  get(): Promise<string>;
}

export interface IngestEnv {
  FIREWALL_STREAM: PipelineStreamBinding;
  HTTP_STREAM: PipelineStreamBinding;
  OPS_DB: D1Database;
  /** Optional Level-2 dedicated hot-cache D1 database (`hot_ray_context`, `hot_canary_ips`). Falls back to `OPS_DB`. */
  HOT_CACHE_DB?: D1Database;
  /** Optional Workers Analytics Engine dataset for high-throughput ingest telemetry. */
  TELEMETRY_AE?: AnalyticsEngineLike;
  TRIAGE_QUEUE: Queue<TriageQueueMessage>;
  LOGPUSH_INGEST_SECRET: SecretStoreBinding;
  HPKE_KEYRING: SecretStoreBinding;
  DEFAULT_ACCOUNT_ID: string;
}
