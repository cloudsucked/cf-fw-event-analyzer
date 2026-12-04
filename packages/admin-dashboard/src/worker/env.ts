import type { AnalyticsEngineLike } from "@firewall-analyzer/shared";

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
  /** Optional Level-2 dedicated hot-cache D1 database (`hot_ray_context`, `hot_canary_ips`). Falls back to `OPS_DB`. */
  HOT_CACHE_DB?: D1Database;
  /** Optional KV namespace for cross-POP 60s caching of `/api/health` payloads. */
  ADMIN_CACHE?: KVNamespace;
  /** Optional Workers Analytics Engine dataset. */
  TELEMETRY_AE?: AnalyticsEngineLike;
  JUDGE_ENGINE: JudgeEngineRpc;
  INGEST_WORKER: Fetcher;
  ADMIN_API_TOKEN: SecretsStoreSecret;
  BASIN_SQL_TOKEN: SecretsStoreSecret;
  LOGPUSH_INGEST_SECRET: SecretsStoreSecret;
  ACCESS_TEAM_DOMAIN: string;
  ACCESS_AUD: string;
  ALLOWED_EMAIL_DOMAIN?: string;
  ACCOUNT_ID: string;
  D1_DATABASE_ID: string;
  BASIN_BUCKET: string;
  HPKE_PUBLIC_KEY: string;
  INGEST_URL: string;
  ANALYST_URL: string;
  ADMIN_URL?: string;
  CALCULATOR_URL: string;
  INCIDENT_WORKFLOW_NAME?: string;
  CVE_WORKFLOW_NAME?: string;
  /** Optional Slack/Teams/PagerDuty webhook URL for scheduled proactive SLO alerts. */
  ALERT_WEBHOOK_URL?: string;
}
