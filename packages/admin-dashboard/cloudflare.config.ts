import { bindings, defineConfig, triggers } from "cf/config";
import { loadDeploymentManifest } from "../../deployments/load-manifest.mjs";

const m = loadDeploymentManifest();

export default defineConfig({
  accountId: m.accountId,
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
    domains: [m.adminHost],
    triggers: [triggers.scheduled({ schedule: "*/15 * * * *" })],
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: ["/api/*", "/healthz"],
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
      ...(m.adminCacheKvId
        ? {
            ADMIN_CACHE: bindings.kv({
              id: m.adminCacheKvId,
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
      JUDGE_ENGINE: bindings.worker({
        worker: "waf-analyzer-judge",
      }),
      INGEST_WORKER: bindings.worker({
        worker: "waf-analyzer-ingest",
      }),
      ADMIN_API_TOKEN: bindings.secretsStoreSecret({
        storeId: m.secretsStoreId,
        secretName: "waf_admin_telemetry_token",
      }),
      BASIN_SQL_TOKEN: bindings.secretsStoreSecret({
        storeId: m.secretsStoreId,
        secretName: "waf_basin_sql_token",
      }),
      LOGPUSH_INGEST_SECRET: bindings.secretsStoreSecret({
        storeId: m.secretsStoreId,
        secretName: "waf_logpush_ingest_secret",
      }),
      ACCESS_TEAM_DOMAIN: bindings.text(m.accessTeamDomain),
      ACCESS_AUD: bindings.text(m.adminAccessAud),
      ...(m.allowedEmailDomain
        ? {
            ALLOWED_EMAIL_DOMAIN: bindings.text(m.allowedEmailDomain),
          }
        : {}),
      ACCOUNT_ID: bindings.text(m.accountId),
      D1_DATABASE_ID: bindings.text(m.d1DatabaseId),
      BASIN_BUCKET: bindings.text(m.r2Bucket),
      HPKE_PUBLIC_KEY: bindings.text(m.hpkePublicKey),
      INGEST_URL: bindings.text(`https://${m.ingestHost}`),
      ANALYST_URL: bindings.text(`https://${m.dashboardHost}`),
      ADMIN_URL: bindings.text(`https://${m.adminHost}`),
      CALCULATOR_URL: bindings.text(`https://${m.calculatorHost}`),
      INCIDENT_WORKFLOW_NAME: bindings.text(m.incidentWorkflowName),
      CVE_WORKFLOW_NAME: bindings.text(m.cveWorkflowName),
    },
  },
});
