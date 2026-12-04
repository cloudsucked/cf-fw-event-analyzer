export interface DeploymentManifest {
  env: string;
  accountId: string;
  zoneId: string;
  baseDomain: string;
  ingestHost: string;
  dashboardHost: string;
  adminHost: string;
  calculatorHost: string;
  r2Bucket: string;
  basinNamespace: string;
  d1DatabaseId: string;
  d1DatabaseName: string;
  hotCacheD1DatabaseId?: string;
  hotCacheD1DatabaseName?: string;
  adminCacheKvId?: string;
  analyticsEngineDataset?: string;
  allowedEmailDomain?: string;
  triageQueueName: string;
  triageDlqName: string;
  secretsStoreId: string;
  firewallStreamId: string;
  httpStreamId: string;
  verdictsStreamId: string;
  incidentWorkflowName: string;
  cveWorkflowName: string;
  accessTeamDomain: string;
  dashboardAccessAud: string;
  adminAccessAud: string;
  hpkePublicKey: string;
  cveSyncCron: string;
  workflowConcurrencyLimit: number;
  queueMaxConcurrency: number;
  workerCpuMs: number;
  maxWorkflowsPerBatch: number;
}

export interface LoadManifestOptions {
  manifestPath?: string;
  envName?: string;
  strict?: boolean;
}

export function stripYamlComment(rawLine: string): string;
export function parseSimpleYamlSection(content: string, sectionName: string): Record<string, string>;
export function loadDeploymentManifest(options?: LoadManifestOptions): DeploymentManifest;
