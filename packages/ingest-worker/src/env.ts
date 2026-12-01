import type { TriageQueueMessage } from "@firewall-analyzer/shared";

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
  TRIAGE_QUEUE: Queue<TriageQueueMessage>;
  LOGPUSH_INGEST_SECRET: SecretStoreBinding;
  HPKE_KEYRING: SecretStoreBinding;
  DEFAULT_ACCOUNT_ID: string;
}
