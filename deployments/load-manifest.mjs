import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));

function parseSimpleYamlSection(content, sectionName) {
  const out = {};
  const lines = content.split(/\r?\n/);
  let inSection = false;

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, "");
    if (!line.trim()) continue;

    if (!/^\s/.test(line)) {
      const topMatch = /^([a-zA-Z0-9_-]+):\s*(.*)$/.exec(line.trim());
      if (topMatch) {
        if (topMatch[1] === sectionName) {
          inSection = true;
        } else {
          inSection = false;
          if (sectionName === "__root__" && topMatch[2]) {
            out[topMatch[1]] = topMatch[2].trim().replace(/^["']|["']$/g, "");
          }
        }
      }
      continue;
    }

    if (inSection) {
      const m = /^\s{2}([a-zA-Z0-9_-]+):\s*(.+)$/.exec(line);
      if (m) {
        out[m[1]] = m[2].trim().replace(/^["']|["']$/g, "");
      }
    }
  }
  return out;
}

/**
 * Loads deployment identifiers from `deployments/<WAF_ENV>.yaml` (default: `poc.example.yaml`).
 * Set `WAF_ENV=organization.prod` (or an absolute/relative path via `WAF_MANIFEST`) to deploy to
 * staging/production without editing any `cloudflare.config.ts` files.
 */
export function loadDeploymentManifest() {
  const explicitPath = process.env.WAF_MANIFEST;
  const envName = process.env.WAF_ENV ?? "poc.example";
  const filePath = explicitPath
    ? path.resolve(explicitPath)
    : path.join(THIS_DIR, envName.endsWith(".yaml") ? envName : `${envName}.yaml`);

  const raw = fs.readFileSync(filePath, "utf8");
  const root = parseSimpleYamlSection(raw, "__root__");
  const central = parseSimpleYamlSection(raw, "central_account");
  const features = parseSimpleYamlSection(raw, "features");

  const req = (map, key) => {
    const val = map[key];
    if (!val) {
      throw new Error(`Missing required manifest key '${key}' in ${filePath}`);
    }
    return val;
  };

  return {
    env: root.env ?? envName,
    accountId: req(central, "account_id"),
    zoneId: req(central, "zone_id"),
    baseDomain: req(central, "base_domain"),
    ingestHost: req(central, "ingest_host"),
    dashboardHost: req(central, "dashboard_host"),
    adminHost: req(central, "admin_host"),
    calculatorHost: req(central, "calculator_host"),
    r2Bucket: req(central, "r2_bucket"),
    basinNamespace: central.basin_namespace ?? "waf",
    d1DatabaseId: req(central, "d1_database_id"),
    d1DatabaseName: req(central, "d1_database_name"),
    triageQueueName: req(central, "triage_queue_name"),
    triageDlqName: req(central, "triage_dlq_name"),
    secretsStoreId: req(central, "secrets_store_id"),
    firewallStreamId: req(central, "firewall_stream_id"),
    httpStreamId: req(central, "http_stream_id"),
    verdictsStreamId: req(central, "verdicts_stream_id"),
    incidentWorkflowName: req(central, "incident_workflow_name"),
    cveWorkflowName: req(central, "cve_workflow_name"),
    accessTeamDomain: req(central, "access_team_domain"),
    dashboardAccessAud: req(central, "dashboard_access_aud"),
    adminAccessAud: req(central, "admin_access_aud"),
    hpkePublicKey: req(central, "hpke_public_key"),
    cveSyncCron: features.cve_sync_cron ?? "0 */4 * * *",
  };
}
