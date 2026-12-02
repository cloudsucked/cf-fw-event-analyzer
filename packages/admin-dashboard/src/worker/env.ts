export interface SecretsStoreSecret {
  get(): Promise<string>;
}

export interface JudgeEngineRpc {
  ping(): Promise<{ ok: true; service: string }>;
  reconcilePendingIncidents(limit?: number): Promise<{ spawned: number }>;
  rejudgeIncident(incidentId: string, forceAi?: boolean): Promise<{ workflowId: string }>;
  triggerCveSync(reason?: string): Promise<{ workflowId: string }>;
}

export interface AdminEnv {
  ASSETS?: Fetcher;
  OPS_DB: D1Database;
  JUDGE_ENGINE: JudgeEngineRpc;
  INGEST_WORKER: Fetcher;
  ADMIN_API_TOKEN: SecretsStoreSecret;
  BASIN_SQL_TOKEN: SecretsStoreSecret;
  LOGPUSH_INGEST_SECRET: SecretsStoreSecret;
  ACCESS_TEAM_DOMAIN: string;
  ACCESS_AUD: string;
  ACCOUNT_ID: string;
  D1_DATABASE_ID: string;
  BASIN_BUCKET: string;
  HPKE_PUBLIC_KEY: string;
  INGEST_URL: string;
  ANALYST_URL: string;
  CALCULATOR_URL: string;
  /** Optional Slack/Teams/PagerDuty webhook URL for scheduled proactive SLO alerts. */
  ALERT_WEBHOOK_URL?: string;
}
