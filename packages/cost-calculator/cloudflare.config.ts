import { defineConfig } from "cf/config";
import { loadDeploymentManifest } from "../../deployments/load-manifest.mjs";

const m = loadDeploymentManifest();

export default defineConfig({
  accountId: m.accountId,
  worker: {
    name: "waf-analyzer-cost-calculator",
    compatibilityDate: "2026-11-26",
    workersDev: false,
    domains: [m.calculatorHost],
    assets: {
      notFoundHandling: "single-page-application",
    },
  },
});
