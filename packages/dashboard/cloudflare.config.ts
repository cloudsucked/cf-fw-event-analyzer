import { bindings, defineConfig } from "cf/config";
import { loadDeploymentManifest } from "../../deployments/load-manifest.mjs";

const m = loadDeploymentManifest();

export default defineConfig({
  accountId: m.accountId,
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
    domains: [m.dashboardHost],
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: ["/api/*"],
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
      VERDICTS_STREAM: bindings.pipeline({
        streamId: m.verdictsStreamId,
      }),
      JUDGE_ENGINE: bindings.worker({
        worker: "waf-analyzer-judge",
      }),
      BASIN_SQL_TOKEN: bindings.secretsStoreSecret({
        storeId: m.secretsStoreId,
        secretName: "waf_basin_sql_token",
      }),
      ACCESS_TEAM_DOMAIN: bindings.text(m.accessTeamDomain),
      ACCESS_AUD: bindings.text(m.dashboardAccessAud),
      ...(m.allowedEmailDomain
        ? {
            ALLOWED_EMAIL_DOMAIN: bindings.text(m.allowedEmailDomain),
          }
        : {}),
      ACCOUNT_ID: bindings.text(m.accountId),
      BASIN_BUCKET: bindings.text(m.r2Bucket),
    },
  },
});
