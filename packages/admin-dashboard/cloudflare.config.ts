import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  accountId: "<YOUR_CLOUDFLARE_ACCOUNT_ID>",
  worker: {
    name: "waf-analyzer-admin",
    entrypoint: "./src/worker/index.ts",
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
    domains: ["admin.example.com"],
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: ["/api/*", "/healthz"],
    },
    env: {
      OPS_DB: bindings.d1({
        id: "<YOUR_D1_DATABASE_ID>",
        name: "waf-analyzer-ops",
      }),
      JUDGE_ENGINE: bindings.worker({
        worker: "waf-analyzer-judge",
      }),
      INGEST_WORKER: bindings.worker({
        worker: "waf-analyzer-ingest",
      }),
      ADMIN_API_TOKEN: bindings.secretsStoreSecret({
        storeId: "<YOUR_SECRETS_STORE_ID>",
        secretName: "waf_admin_telemetry_token",
      }),
      BASIN_SQL_TOKEN: bindings.secretsStoreSecret({
        storeId: "<YOUR_SECRETS_STORE_ID>",
        secretName: "waf_basin_sql_token",
      }),
      LOGPUSH_INGEST_SECRET: bindings.secretsStoreSecret({
        storeId: "<YOUR_SECRETS_STORE_ID>",
        secretName: "waf_logpush_ingest_secret",
      }),
      ACCESS_TEAM_DOMAIN: bindings.text("https://<YOUR_TEAM_NAME>.cloudflareaccess.com"),
      ACCESS_AUD: bindings.text("<YOUR_ADMIN_ACCESS_AUD>"),
      ACCOUNT_ID: bindings.text("<YOUR_CLOUDFLARE_ACCOUNT_ID>"),
      D1_DATABASE_ID: bindings.text("<YOUR_D1_DATABASE_ID>"),
      BASIN_BUCKET: bindings.text("waf-analyzer-lakehouse"),
      HPKE_PUBLIC_KEY: bindings.text("<YOUR_HPKE_PUBLIC_KEY_BASE64>"),
      INGEST_URL: bindings.text("https://logpush.example.com"),
      ANALYST_URL: bindings.text("https://analyzer.example.com"),
      CALCULATOR_URL: bindings.text("https://calculator.example.com"),
    },
  },
});
