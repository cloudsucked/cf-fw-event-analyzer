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
  VERDICTS_STREAM: PipelineStreamBinding;
  AI: Ai;
  INCIDENT_JUDGEMENT: Workflow<IncidentWorkflowParams>;
  CVE_FEED_SYNC: Workflow<CveSyncWorkflowParams>;
  /** Tier 1 calibrated decision model (default: @cf/cloudflare/clef) */
  AI_TIER1_MODEL?: string;
  /** Tier 2 deep reasoning model for escalations (default: @cf/thinkingmachines/inkling-2-small) */
  AI_TIER2_MODEL?: string;
  /** Legacy fallback model name */
  WORKERS_AI_MODEL?: string;
}
