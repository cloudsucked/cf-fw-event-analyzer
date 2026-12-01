import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  accountId: "<YOUR_CLOUDFLARE_ACCOUNT_ID>",
  worker: {
    name: "waf-analyzer-dashboard",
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
    domains: ["analyzer.example.com"],
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: ["/api/*"],
    },
    env: {
      OPS_DB: bindings.d1({
        id: "<YOUR_D1_DATABASE_ID>",
        name: "waf-analyzer-ops",
      }),
      VERDICTS_STREAM: bindings.pipeline({
        streamId: "<YOUR_VERDICTS_STREAM_ID>",
      }),
      JUDGE_ENGINE: bindings.worker({
        worker: "waf-analyzer-judge",
      }),
      BASIN_SQL_TOKEN: bindings.secretsStoreSecret({
        storeId: "<YOUR_SECRETS_STORE_ID>",
        secretName: "waf_basin_sql_token",
      }),
      ACCESS_TEAM_DOMAIN: bindings.text("https://<YOUR_TEAM_NAME>.cloudflareaccess.com"),
      ACCESS_AUD: bindings.text("<YOUR_ANALYST_ACCESS_AUD>"),
      ACCOUNT_ID: bindings.text("<YOUR_CLOUDFLARE_ACCOUNT_ID>"),
      BASIN_BUCKET: bindings.text("waf-analyzer-lakehouse"),
    },
  },
});
