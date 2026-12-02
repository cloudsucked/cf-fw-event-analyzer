import { WorkerEntrypoint } from "cloudflare:workers";
import { type TriageEventItem, type TriageQueueMessage, recordWorkerError } from "@firewall-analyzer/shared";
import { clusterTriageEvents, upsertClustersAndBaseline } from "./cluster";
import type { JudgeEnv } from "./env";

export { IncidentJudgementWorkflow } from "./workflows/incident-judgement";
export { CVEFeedSyncWorkflow } from "./workflows/cve-feed-sync";

export default class JudgeEngineWorker extends WorkerEntrypoint<JudgeEnv> {
  private async spawnJudgementWorkflows(incidentIds: string[]): Promise<number> {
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
            } else {
              console.error("Failed spawning workflow for", incidentId, singleErr);
              await recordWorkerError(this.env.OPS_DB, {
                worker: "waf-analyzer-judge",
                stage: "spawn_judgement_workflow",
                route: "queue:waf-triage-queue-demo",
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
   * Queue consumer for `waf-triage-queue-demo`.
   * Clusters incoming Managed WAF events into 60-minute buckets, updates D1 incidents
   * and population baselines, and spawns IncidentJudgementWorkflow for pending clusters.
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
    await this.spawnJudgementWorkflows(pendingIncidentIds);
    batch.ackAll();
  }

  /**
   * Periodic reconciler (every 5m) ensuring any pending incident without a Workflow instance
   * (e.g. after transient createBatch error) is guaranteed to be adjudicated.
   */
  async scheduled(_controller: ScheduledController): Promise<void> {
    await this.reconcilePendingIncidents();
  }

  async reconcilePendingIncidents(limit = 50): Promise<{ spawned: number }> {
    const res = await this.env.OPS_DB.prepare(
      `SELECT incident_id FROM incidents
       WHERE status = 'pending' AND workflow_instance_id IS NULL
       ORDER BY last_seen_ts DESC LIMIT ?1`,
    )
      .bind(limit)
      .all<{ incident_id: string }>();
    const ids = (res.results ?? []).map((r) => r.incident_id);
    const spawned = await this.spawnJudgementWorkflows(ids);
    return { spawned };
  }

  /**
   * Workers RPC entrypoint for Phase 3 Dashboard to force re-evaluation of an incident.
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
