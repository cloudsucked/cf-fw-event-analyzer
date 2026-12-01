export interface PipelineStreamBinding<T = Record<string, unknown>> {
  send(records: T[]): Promise<void>;
}

export interface SecretStoreBinding {
  get(): Promise<string>;
}

export interface JudgeEngineRpc {
  rejudgeIncident(incidentId: string, forceAi?: boolean): Promise<{ workflowId: string }>;
  triggerCveSync(reason?: string): Promise<{ workflowId: string }>;
  reconcilePendingIncidents(limit?: number): Promise<{ spawned: number }>;
}

export interface DashboardEnv {
  OPS_DB: D1Database;
  VERDICTS_STREAM: PipelineStreamBinding;
  JUDGE_ENGINE: JudgeEngineRpc;
  BASIN_SQL_TOKEN: SecretStoreBinding;
  ACCESS_TEAM_DOMAIN: string;
  ACCESS_AUD: string;
  ALLOWED_EMAIL_DOMAIN?: string;
  ACCOUNT_ID: string;
  BASIN_BUCKET: string;
  ASSETS?: Fetcher;
}
