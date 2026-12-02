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
}

export function loadDeploymentManifest(): DeploymentManifest;
