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
      }),
      triggers.scheduled({ schedule: "*/5 * * * *" }),
    ],
    exports: {
      IncidentJudgementWorkflow: cfExports.workflow({
        name: m.incidentWorkflowName,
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
      AI_TIER1_MODEL: bindings.text("@cf/cloudflare/clef"),
      AI_TIER2_MODEL: bindings.text("@cf/thinkingmachines/inkling-2-small"),
    },
  },
});
