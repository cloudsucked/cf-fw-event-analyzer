import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const PLACEHOLDER_RE = /^<[A-Z0-9_ -]+>$|^https?:\/\/<[A-Z0-9_ -]+>/;

/**
 * Strips trailing YAML `#` comments while preserving `#` characters inside single-
 * or double-quoted scalar values.
 */
export function stripYamlComment(rawLine) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < rawLine.length; i++) {
    const ch = rawLine[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && rawLine[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(rawLine[i - 1])) {
        return rawLine.slice(0, i).trimEnd();
      }
    }
  }
  return rawLine;
}

function unquoteYamlScalar(raw) {
  const trimmed = raw.trim();
  if (trimmed.length >= 2) {
    if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
      return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    }
    if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
      return trimmed.slice(1, -1).replace(/''/g, "'");
    }
  }
  return trimmed;
}

export function parseSimpleYamlSection(content, sectionName) {
  const out = {};
  const lines = content.split(/\r?\n/);
  let inSection = false;

  for (const rawLine of lines) {
    const line = stripYamlComment(rawLine);
    if (!line.trim()) continue;

    if (!/^\s/.test(line)) {
      const topMatch = /^([a-zA-Z0-9_-]+):\s*(.*)$/.exec(line.trim());
      if (topMatch) {
        if (topMatch[1] === sectionName) {
          inSection = true;
        } else {
          inSection = false;
          if (sectionName === "__root__" && topMatch[2]) {
            out[topMatch[1]] = unquoteYamlScalar(topMatch[2]);
          }
        }
      }
      continue;
    }

    if (inSection) {
      const m = /^\s{2}([a-zA-Z0-9_-]+):\s*(.+)$/.exec(line);
      if (m) {
        out[m[1]] = unquoteYamlScalar(m[2]);
      }
    }
  }
  return out;
}

function parsePositiveInt(raw, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function optionalNonPlaceholder(raw) {
  if (!raw) return undefined;
  const trimmed = String(raw).trim();
  if (!trimmed || PLACEHOLDER_RE.test(trimmed)) return undefined;
  return trimmed;
}

/**
 * Loads deployment identifiers from `deployments/<WAF_ENV>.yaml` (default: `poc.example.yaml`).
 * Set `WAF_ENV=organization.prod` (or an absolute/relative path via `WAF_MANIFEST`) to deploy to
 * staging/production without editing any `cloudflare.config.ts` files.
 */
export function loadDeploymentManifest(options = {}) {
  const explicitPath = options.manifestPath ?? process.env.WAF_MANIFEST;
  const envName = options.envName ?? process.env.WAF_ENV ?? "poc.example";
  const filePath = explicitPath
    ? path.resolve(explicitPath)
    : path.join(THIS_DIR, envName.endsWith(".yaml") ? envName : `${envName}.yaml`);

  const raw = fs.readFileSync(filePath, "utf8");
  const root = parseSimpleYamlSection(raw, "__root__");
  const central = parseSimpleYamlSection(raw, "central_account");
  const features = parseSimpleYamlSection(raw, "features");
  const scaling = parseSimpleYamlSection(raw, "scaling");

  const isExampleFile = path.basename(filePath).includes(".example.");
  const strict =
    options.strict ??
    (process.env.WAF_STRICT_MANIFEST === "1" || (!isExampleFile && Boolean(process.env.WAF_ENV || process.env.WAF_MANIFEST)));

  const req = (map, key) => {
    const val = map[key];
    if (!val) {
      throw new Error(`Missing required manifest key '${key}' in ${filePath}`);
    }
    if (strict && PLACEHOLDER_RE.test(val)) {
      throw new Error(
        `Manifest key '${key}' in ${filePath} still contains an unreplaced placeholder ('${val}')`,
      );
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
    // Optional Level-2 scale bindings (fall back gracefully to OPS_DB / Cache API when omitted)
    hotCacheD1DatabaseId: optionalNonPlaceholder(central.hot_cache_d1_database_id),
    hotCacheD1DatabaseName: optionalNonPlaceholder(central.hot_cache_d1_database_name),
    adminCacheKvId: optionalNonPlaceholder(central.admin_cache_kv_id),
    analyticsEngineDataset: optionalNonPlaceholder(central.analytics_engine_dataset),
    allowedEmailDomain: optionalNonPlaceholder(central.allowed_email_domain),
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
    // Native Cloudflare backpressure & CPU headroom controls
    workflowConcurrencyLimit: parsePositiveInt(scaling.workflow_concurrency_limit, 25, 1, 50_000),
    queueMaxConcurrency: parsePositiveInt(scaling.queue_max_concurrency, 10, 1, 250),
    workerCpuMs: parsePositiveInt(scaling.worker_cpu_ms, 120_000, 10_000, 300_000),
    maxWorkflowsPerBatch: parsePositiveInt(scaling.max_workflows_per_batch, 100, 10, 500),
  };
}
