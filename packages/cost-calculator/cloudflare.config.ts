import { defineConfig } from "cf/config";

export default defineConfig({
  accountId: "<YOUR_CLOUDFLARE_ACCOUNT_ID>",
  worker: {
    name: "waf-analyzer-cost-calculator",
    compatibilityDate: "2026-11-26",
    workersDev: false,
    domains: ["calculator.example.com"],
    assets: {
      notFoundHandling: "single-page-application",
    },
  },
});
