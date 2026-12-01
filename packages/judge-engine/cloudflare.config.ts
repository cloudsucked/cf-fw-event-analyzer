import { bindings, defineConfig, exports as cfExports, triggers } from "cf/config";

export default defineConfig({
  accountId: "<YOUR_CLOUDFLARE_ACCOUNT_ID>",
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
        name: "waf-triage-queue",
        deadLetterQueue: "waf-triage-dlq",
        maxBatchSize: 25,
        maxBatchTimeout: 5,
        maxRetries: 3,
      }),
      triggers.scheduled({ schedule: "*/5 * * * *" }),
    ],
    exports: {
      IncidentJudgementWorkflow: cfExports.workflow({
        name: "waf-incident-judgement",
        defaultRetention: {
          successRetention: "24 hours",
          errorRetention: "3 days",
        },
      }),
      CVEFeedSyncWorkflow: cfExports.workflow({
        name: "waf-cve-feed-sync",
        schedules: "0 */4 * * *",
        defaultRetention: {
          successRetention: "48 hours",
          errorRetention: "7 days",
        },
      }),
    },
    env: {
      OPS_DB: bindings.d1({
        id: "<YOUR_D1_DATABASE_ID>",
        name: "waf-analyzer-ops",
      }),
      VERDICTS_STREAM: bindings.pipeline({
        streamId: "<YOUR_VERDICTS_STREAM_ID>",
      }),
      AI: bindings.ai(),
      INCIDENT_JUDGEMENT: bindings.workflow({
        name: "waf-incident-judgement",
        worker: "waf-analyzer-judge",
        exportName: "IncidentJudgementWorkflow",
      }),
      CVE_FEED_SYNC: bindings.workflow({
        name: "waf-cve-feed-sync",
        worker: "waf-analyzer-judge",
        exportName: "CVEFeedSyncWorkflow",
      }),
      AI_TIER1_MODEL: bindings.text("@cf/cloudflare/clef"),
      AI_TIER2_MODEL: bindings.text("@cf/thinkingmachines/inkling-2-small"),
    },
  },
});
