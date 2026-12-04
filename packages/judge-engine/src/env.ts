import type { AnalyticsEngineLike } from "@firewall-analyzer/shared";

export interface PipelineStreamBinding<T = Record<string, unknown>> {
  send(records: T[]): Promise<void>;
}

export interface IncidentWorkflowParams {
  incidentId: string;
  forceAi?: boolean;
}

export interface CveSyncWorkflowParams {
  reason?: string;
}

export interface JudgeEnv {
  OPS_DB: D1Database;
  /** Optional Level-2 dedicated hot-cache D1 database (`hot_ray_context`, `hot_canary_ips`). Falls back to `OPS_DB`. */
  HOT_CACHE_DB?: D1Database;
  /** Optional Workers Analytics Engine dataset for high-throughput AI/judge telemetry. */
  TELEMETRY_AE?: AnalyticsEngineLike;
  VERDICTS_STREAM: PipelineStreamBinding;
  AI: Ai;
  INCIDENT_JUDGEMENT: Workflow<IncidentWorkflowParams>;
  CVE_FEED_SYNC: Workflow<CveSyncWorkflowParams>;
  /** Configured triage queue name for telemetry/logging */
  TRIAGE_QUEUE_NAME?: string;
  /** Burst governor: max new workflows created per queue batch invocation (default: 100) */
  MAX_WORKFLOWS_PER_BATCH?: string;
  /** Tier 1 calibrated decision model (default: @cf/cloudflare/clef) */
  AI_TIER1_MODEL?: string;
  /** Tier 2 deep reasoning model for escalations (default: @cf/thinkingmachines/inkling-2-small) */
  AI_TIER2_MODEL?: string;
  /** Legacy fallback model name */
  WORKERS_AI_MODEL?: string;
}
