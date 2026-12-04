import { WorkerEntrypoint } from "cloudflare:workers";
import {
  type TriageEventItem,
  type TriageQueueMessage,
  d1ReadSession,
  recordWorkerError,
} from "@firewall-analyzer/shared";
import { clusterTriageEvents, upsertClustersAndBaseline } from "./cluster";
import type { JudgeEnv } from "./env";

export { IncidentJudgementWorkflow } from "./workflows/incident-judgement";
export { CVEFeedSyncWorkflow } from "./workflows/cve-feed-sync";

const DEFAULT_MAX_WORKFLOWS_PER_BATCH = 100;
const DEFAULT_RECONCILE_LIMIT = 250;

export default class JudgeEngineWorker extends WorkerEntrypoint<JudgeEnv> {
  private getQueueRouteLabel(): string {
    return `queue:${this.env.TRIAGE_QUEUE_NAME ?? "waf-triage-queue"}`;
  }

  private getMaxWorkflowsPerBatch(): number {
    const parsed = Number(this.env.MAX_WORKFLOWS_PER_BATCH);
    if (Number.isFinite(parsed) && parsed >= 10) {
      return Math.min(500, Math.round(parsed));
    }
    return DEFAULT_MAX_WORKFLOWS_PER_BATCH;
  }

  private async spawnJudgementWorkflows(
    incidentIds: string[],
    routeLabel = this.getQueueRouteLabel(),
  ): Promise<number> {
    if (incidentIds.length === 0) return 0;
    const spawned: string[] = [];

    for (let i = 0; i < incidentIds.length; i += 25) {
      const slice = incidentIds.slice(i, i + 25);
      try {
        await this.env.INCIDENT_JUDGEMENT.createBatch(
          slice.map((incidentId) => ({
            id: incidentId,
            params: { incidentId },
          })),
        );
        spawned.push(...slice);
      } catch (batchErr) {
        const batchMsg = String(batchErr);
        // If we hit Cloudflare Workflows' 100/sec creation rate limit (HTTP 429), stop spawning
        // in this invocation and let the */5 reconciler drain remaining pending rows cleanly.
        if (batchMsg.includes("429") || batchMsg.toLowerCase().includes("rate limit")) {
          console.warn("Workflow creation rate-limited (429); deferring remainder to reconciler:", batchErr);
          break;
        }
        console.warn("createBatch failed; falling back to per-instance create:", batchErr);
        for (const incidentId of slice) {
          try {
            await this.env.INCIDENT_JUDGEMENT.create({
              id: incidentId,
              params: { incidentId },
            });
            spawned.push(incidentId);
          } catch (singleErr) {
            const msg = String(singleErr);
            if (msg.includes("already exists") || msg.includes("409")) {
              spawned.push(incidentId);
            } else if (msg.includes("429") || msg.toLowerCase().includes("rate limit")) {
              console.warn("Workflow single create rate-limited (429); deferring remainder.");
              break;
            } else {
              console.error("Failed spawning workflow for", incidentId, singleErr);
              await recordWorkerError(this.env.OPS_DB, {
                worker: "waf-analyzer-judge",
                stage: "spawn_judgement_workflow",
                route: routeLabel,
                error: singleErr,
                recovered: false,
                metadata: { incidentId },
              });
            }
          }
        }
      }
    }

    if (spawned.length > 0) {
      const markStmt = this.env.OPS_DB.prepare(
        "UPDATE incidents SET workflow_instance_id = ?1 WHERE incident_id = ?1 AND workflow_instance_id IS NULL",
      );
      for (let i = 0; i < spawned.length; i += 50) {
        await this.env.OPS_DB.batch(spawned.slice(i, i + 50).map((id) => markStmt.bind(id)));
      }
    }
    return spawned.length;
  }

  /**
   * Queue consumer for the configured triage queue.
   * Clusters incoming Managed WAF events into 60-minute buckets, updates D1 incidents,
   * and spawns IncidentJudgementWorkflow for pending clusters under a burst governor.
   */
  async queue(batch: MessageBatch<TriageQueueMessage>): Promise<void> {
    const allEvents: TriageEventItem[] = [];
    for (const msg of batch.messages) {
      if (msg.body && Array.isArray(msg.body.events)) {
        allEvents.push(...msg.body.events);
      }
    }

    if (allEvents.length === 0) {
      batch.ackAll();
      return;
    }

    const clusters = await clusterTriageEvents(allEvents);
    const pendingIncidentIds = await upsertClustersAndBaseline(this.env.OPS_DB, clusters);

    // Burst governor: cap inline workflow creation per batch so mass-scan storms stay safely
    // below Cloudflare Workflows' 100/sec creation rate limit; excess stays pending for reconciler.
    const cap = this.getMaxWorkflowsPerBatch();
    const toSpawn = pendingIncidentIds.slice(0, cap);
    if (pendingIncidentIds.length > cap) {
      console.warn(
        `waf-analyzer-judge burst governor capped batch spawn at ${cap}/${pendingIncidentIds.length}; remainder deferred to reconciler`,
      );
    }

    await this.spawnJudgementWorkflows(toSpawn, this.getQueueRouteLabel());
    batch.ackAll();
  }

  /**
   * Periodic reconciler (every 5m) ensuring any pending incident without a Workflow instance
   * (e.g. deferred by the burst governor or after a transient createBatch error) is adjudicated.
   */
  async scheduled(_controller: ScheduledController): Promise<void> {
    await this.reconcilePendingIncidents(DEFAULT_RECONCILE_LIMIT);
  }

  async reconcilePendingIncidents(limit = DEFAULT_RECONCILE_LIMIT): Promise<{ spawned: number }> {
    const safeLimit = Math.max(1, Math.min(500, Math.round(limit)));
    const reader = d1ReadSession(this.env.OPS_DB);
    const res = await reader
      .prepare(
        `SELECT incident_id FROM incidents
         WHERE status = 'pending' AND workflow_instance_id IS NULL
         ORDER BY last_seen_ts DESC LIMIT ?1`,
      )
      .bind(safeLimit)
      .all<{ incident_id: string }>();
    const ids = (res.results ?? []).map((r) => r.incident_id);
    const spawned = await this.spawnJudgementWorkflows(ids, "cron:reconcile-pending");
    return { spawned };
  }

  /**
   * Workers RPC entrypoint for Dashboard to force re-evaluation of an incident.
   */
  async rejudgeIncident(incidentId: string, forceAi = false): Promise<{ workflowId: string }> {
    const workflowId = `${incidentId}_re_${Date.now()}`;
    await this.env.INCIDENT_JUDGEMENT.create({
      id: workflowId,
      params: { incidentId, forceAi },
    });
    return { workflowId };
  }

  /**
   * Lightweight Workers RPC health ping for Admin Console.
   */
  async ping(): Promise<{ ok: true; service: string }> {
    return { ok: true, service: "waf-analyzer-judge" };
  }

  /**
   * Workers RPC entrypoint for triggering an immediate CISA KEV / CVE feed sync.
   */
  async triggerCveSync(reason = "manual"): Promise<{ workflowId: string }> {
    const workflowId = `cve_sync_${Date.now()}`;
    await this.env.CVE_FEED_SYNC.create({
      id: workflowId,
      params: { reason },
    });
    return { workflowId };
  }
}
