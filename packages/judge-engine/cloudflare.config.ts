import { bindings, defineConfig, exports as cfExports, triggers } from "cf/config";
import { loadDeploymentManifest } from "../../deployments/load-manifest.mjs";

const m = loadDeploymentManifest();

export default defineConfig({
  accountId: m.accountId,
  worker: {
    name: "waf-analyzer-judge",
    entrypoint: "./src/index.ts",
    compatibilityDate: "2026-11-26",
    workersDev: false,
    limits: {
      cpuMs: m.workerCpuMs,
    },
    observability: {
      enabled: true,
      headSamplingRate: 1,
      logs: {
        enabled: true,
        headSamplingRate: 1,
        invocationLogs: true,
      },
    },
    triggers: [
      triggers.queue({
        name: m.triageQueueName,
        deadLetterQueue: m.triageDlqName,
        maxBatchSize: 25,
        maxBatchTimeout: 5,
        maxRetries: 3,
        maxConcurrency: m.queueMaxConcurrency,
      }),
      triggers.scheduled({ schedule: "*/5 * * * *" }),
    ],
    exports: {
      IncidentJudgementWorkflow: cfExports.workflow({
        name: m.incidentWorkflowName,
        concurrency: {
          limit: m.workflowConcurrencyLimit,
        },
        defaultRetention: {
          successRetention: "24 hours",
          errorRetention: "3 days",
        },
      }),
      CVEFeedSyncWorkflow: cfExports.workflow({
        name: m.cveWorkflowName,
        schedules: m.cveSyncCron,
        defaultRetention: {
          successRetention: "48 hours",
          errorRetention: "7 days",
        },
      }),
    },
    env: {
      OPS_DB: bindings.d1({
        id: m.d1DatabaseId,
        name: m.d1DatabaseName,
      }),
      ...(m.hotCacheD1DatabaseId
        ? {
            HOT_CACHE_DB: bindings.d1({
              id: m.hotCacheD1DatabaseId,
              name: m.hotCacheD1DatabaseName ?? `${m.d1DatabaseName}-hot-cache`,
            }),
          }
        : {}),
      ...(m.analyticsEngineDataset
        ? {
            TELEMETRY_AE: bindings.analyticsEngineDataset({
              name: m.analyticsEngineDataset,
            }),
          }
        : {}),
      VERDICTS_STREAM: bindings.pipeline({
        streamId: m.verdictsStreamId,
      }),
      AI: bindings.ai(),
      INCIDENT_JUDGEMENT: bindings.workflow({
        name: m.incidentWorkflowName,
        worker: "waf-analyzer-judge",
        exportName: "IncidentJudgementWorkflow",
      }),
      CVE_FEED_SYNC: bindings.workflow({
        name: m.cveWorkflowName,
        worker: "waf-analyzer-judge",
        exportName: "CVEFeedSyncWorkflow",
      }),
      TRIAGE_QUEUE_NAME: bindings.text(m.triageQueueName),
      MAX_WORKFLOWS_PER_BATCH: bindings.text(String(m.maxWorkflowsPerBatch)),
      AI_TIER1_MODEL: bindings.text("@cf/cloudflare/clef"),
      AI_TIER2_MODEL: bindings.text("@cf/thinkingmachines/inkling-2-small"),
    },
  },
});
