import { bindings, defineConfig, triggers } from "cf/config";
import { loadDeploymentManifest } from "../../deployments/load-manifest.mjs";

const m = loadDeploymentManifest();

export default defineConfig({
  accountId: m.accountId,
  worker: {
    name: "waf-analyzer-ingest",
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
    domains: [m.ingestHost],
    triggers: [triggers.scheduled({ schedule: "*/30 * * * *" })],
    env: {
      FIREWALL_STREAM: bindings.pipeline({
        streamId: m.firewallStreamId,
      }),
      HTTP_STREAM: bindings.pipeline({
        streamId: m.httpStreamId,
      }),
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
      TRIAGE_QUEUE: bindings.queue({
        name: m.triageQueueName,
      }),
      LOGPUSH_INGEST_SECRET: bindings.secretsStoreSecret({
        storeId: m.secretsStoreId,
        secretName: "waf_logpush_ingest_secret",
      }),
      HPKE_KEYRING: bindings.secretsStoreSecret({
        storeId: m.secretsStoreId,
        secretName: "waf_payload_hpke_keyring",
      }),
      DEFAULT_ACCOUNT_ID: bindings.text(m.accountId),
    },
  },
});
