import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  accountId: "<YOUR_CLOUDFLARE_ACCOUNT_ID>",
  worker: {
    name: "waf-analyzer-ingest",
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
    domains: ["logpush.example.com"],
    triggers: [
      triggers.scheduled({ schedule: "*/30 * * * *" }),
    ],
    env: {
      FIREWALL_STREAM: bindings.pipeline({
        streamId: "<YOUR_FIREWALL_STREAM_ID>",
      }),
      HTTP_STREAM: bindings.pipeline({
        streamId: "<YOUR_HTTP_STREAM_ID>",
      }),
      OPS_DB: bindings.d1({
        id: "<YOUR_D1_DATABASE_ID>",
        name: "waf-analyzer-ops",
      }),
      TRIAGE_QUEUE: bindings.queue({
        name: "waf-triage-queue",
      }),
      LOGPUSH_INGEST_SECRET: bindings.secretsStoreSecret({
        storeId: "<YOUR_SECRETS_STORE_ID>",
        secretName: "waf_logpush_ingest_secret",
      }),
      HPKE_KEYRING: bindings.secretsStoreSecret({
        storeId: "<YOUR_SECRETS_STORE_ID>",
        secretName: "waf_payload_hpke_keyring",
      }),
      DEFAULT_ACCOUNT_ID: bindings.text("<YOUR_CLOUDFLARE_ACCOUNT_ID>"),
    },
  },
});
