import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import {
  type AnalyticsEngineLike,
  type BasinVerdictRow,
  d1ReadSession,
  recordWorkerError,
  resolveHotCacheDb,
  writeAnalyticsPoint,
} from "@firewall-analyzer/shared";
import {
  type EnsembleResult,
  type JudgeSignal,
  type OverrideHistory,
  combineSignals,
  computeEmpiricalBayesPrior,
  shouldEscalateToTier2Inkling,
  shouldInvokeTier1Clef,
} from "../bayesian";
import type { IncidentWorkflowParams, JudgeEnv } from "../env";
import { runClefDecisionJudge, runInklingReasoningJudge } from "../judges/ai-judge";
import {
  type CanaryIpRecord,
  type CveIntelRecord,
  type IncidentRecord,
  type PopulationBaselineRecord,
  type RayContextRecord,
  runAttackScoreJudge,
  runBotFingerprintJudge,
  runCanaryReputationJudge,
  runCveIntelJudge,
  runPayloadHeuristicJudge,
  runPopulationBaselineJudge,
} from "../judges/deterministic";

interface LoadedIncidentContext {
  incident: IncidentRecord & { status?: string | null; decision_source?: string | null };
  isAnalystOverridden: boolean;
  rayCtx: RayContextRecord | null;
  canaries: CanaryIpRecord[];
  baseline: PopulationBaselineRecord | null;
  cveRows: CveIntelRecord[];
  overrides: OverrideHistory;
}

const AI_METRICS_TTL_SECONDS = 7 * 86400; // 7 days
const CVE_CACHE_TTL_MS = 5 * 60 * 1000; // 5-minute isolate cache (CVE feed syncs every 2-4h)

let cachedCveRows: { fetchedAt: number; rows: CveIntelRecord[] } | null = null;

export function clearCveIntelCache(): void {
  cachedCveRows = null;
}

async function loadCachedCveIntel(db: D1Database): Promise<CveIntelRecord[]> {
  if (cachedCveRows && Date.now() - cachedCveRows.fetchedAt < CVE_CACHE_TTL_MS) {
    return cachedCveRows.rows;
  }
  const reader = d1ReadSession(db);
  const cveRes = await reader
    .prepare(
      `SELECT cve_id, kev_flag, epss_score, cvss_score, waf_rule_ids_json, affected_paths_json, summary
       FROM cve_intel
       ORDER BY kev_flag DESC, COALESCE(epss_score, 0) DESC
       LIMIT 250`,
    )
    .all<CveIntelRecord>();
  const rows = cveRes.results ?? [];
  cachedCveRows = { fetchedAt: Date.now(), rows };
  return rows;
}

async function recordAiMetric(
  db: D1Database,
  ae: AnalyticsEngineLike | undefined,
  tier: "tier1_clef" | "tier2_inkling",
  model: string,
  latencyMs: number,
  signal: JudgeSignal | null,
): Promise<void> {
  const nowIso = new Date().toISOString();
  const bucketMinute = nowIso.slice(0, 16);
  const expiresAt = Math.floor(Date.now() / 1000) + AI_METRICS_TTL_SECONDS;
  const ok = signal ? 1 : 0;
  const err = signal ? 0 : 1;
  const inputTokens = Number(signal?.evidence?.input_tokens ?? 0) || 0;
  const outputTokens = Number(signal?.evidence?.output_tokens ?? 0) || 0;
  const tpVote = signal && signal.llr >= 0.4 ? 1 : 0;
  const fpVote = signal && signal.llr <= -0.4 ? 1 : 0;
  const uncVote = signal && signal.llr > -0.4 && signal.llr < 0.4 ? 1 : 0;
  const safeLatencyMs = Math.max(0, Math.round(latencyMs));

  writeAnalyticsPoint(ae, {
    indexes: [tier],
    blobs: ["ai_judge", tier, model],
    doubles: [ok, err, safeLatencyMs, inputTokens, outputTokens, tpVote, fpVote, uncVote],
  });

  try {
    await db
      .prepare(`
        INSERT INTO ai_metrics_1m (
          bucket_minute, tier, model, invocations, successes, errors,
          total_latency_ms, input_tokens, output_tokens,
          tp_votes, fp_votes, uncertain_votes, last_seen_ts, expires_at
        ) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        ON CONFLICT(bucket_minute, tier, model) DO UPDATE SET
          invocations = invocations + 1,
          successes = successes + excluded.successes,
          errors = errors + excluded.errors,
          total_latency_ms = total_latency_ms + excluded.total_latency_ms,
          input_tokens = input_tokens + excluded.input_tokens,
          output_tokens = output_tokens + excluded.output_tokens,
          tp_votes = tp_votes + excluded.tp_votes,
          fp_votes = fp_votes + excluded.fp_votes,
          uncertain_votes = uncertain_votes + excluded.uncertain_votes,
          last_seen_ts = excluded.last_seen_ts,
          expires_at = excluded.expires_at
      `)
      .bind(
        bucketMinute,
        tier,
        model,
        ok,
        err,
        safeLatencyMs,
        inputTokens,
        outputTokens,
        tpVote,
        fpVote,
        uncVote,
        nowIso,
        expiresAt,
      )
      .run();
  } catch (metricErr) {
    console.error("ai_metrics_1m upsert failed (non-fatal):", metricErr);
  }
}

export class IncidentJudgementWorkflow extends WorkflowEntrypoint<JudgeEnv, IncidentWorkflowParams> {
  async run(event: WorkflowEvent<IncidentWorkflowParams>, step: WorkflowStep): Promise<EnsembleResult | null> {
    const { incidentId, forceAi = false } = event.payload;

    // Step 0: Wait briefly on fresh incidents so async http_requests Logpush (30s interval)
    // lands in D1 `hot_ray_context` before judging. Consumes 0 Workflow concurrency slots.
    if (!forceAi) {
      await step.sleep("wait-for-http-enrichment", "45 seconds");
    }

    // Step 1: Load incident (including status/decision_source) + hot D1 enrichment caches
    const context = await step.do("load-d1-context", async (): Promise<LoadedIncidentContext | null> => {
      const opsRead = d1ReadSession(this.env.OPS_DB);
      const hotRead = d1ReadSession(resolveHotCacheDb(this.env));

      const incident = await opsRead
        .prepare(
          `SELECT incident_id, account_id, zone_name, rule_id, ruleset_id, rule_description,
                  action, source, path_template, sample_path, sample_query, sample_method, sample_host,
                  sample_ray_id, client_ip, client_asn, client_asn_description, client_country,
                  client_ip_class, user_agent, waf_attack_score, waf_sqli_score, waf_xss_score,
                  waf_rce_score, ai_injection_score, leaked_credential_result,
                  edge_response_status, origin_response_status, owasp_score_total, owasp_breakdown_json,
                  matched_data_decrypted, matched_locations_json, event_count, status, decision_source
           FROM incidents WHERE incident_id = ?1`,
        )
        .bind(incidentId)
        .first<IncidentRecord & { status?: string | null; decision_source?: string | null }>();

      if (!incident) return null;

      // Never overwrite an analyst override (neither D1 judge_evidence nor Basin waf.verdicts)
      if (incident.decision_source === "analyst_override" || incident.status === "overridden") {
        return {
          incident,
          isAnalystOverridden: true,
          rayCtx: null,
          canaries: [],
          baseline: null,
          cveRows: [],
          overrides: { globalTp: 0, globalFp: 0, zoneTp: 0, zoneFp: 0, pathTp: 0, pathFp: 0 },
        };
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const sevenDaysAgoIso = new Date(Date.now() - 7 * 86400 * 1000).toISOString();
      const dedupKey = `${incident.account_id}|${incident.zone_name}|${incident.rule_id}|${incident.client_ip}`;
      const globalScopeKey = `global|${incident.rule_id}`;
      const zoneScopeKey = `zone|${incident.zone_name}|${incident.rule_id}`;
      const pathScopeKey = `path|${incident.zone_name}|${incident.rule_id}|${incident.path_template}`;

      const [rayByRayId, rayByDedup, canaryRes, baselineRow, cveRows, persistentOverridesRes, fallbackGlobal, fallbackZone] =
        await Promise.all([
          hotRead
            .prepare(
              `SELECT bot_score, bot_score_src, bot_detection_ids_json, bot_detection_tags_json,
                      bot_tags_json, verified_bot_category, ja4, js_detection_passed, mtls_status,
                      waf_attack_score, edge_response_status, origin_response_status
               FROM hot_ray_context WHERE ray_id = ?1 LIMIT 1`,
            )
            .bind(incident.sample_ray_id)
            .first<RayContextRecord>(),
          hotRead
            .prepare(
              `SELECT bot_score, bot_score_src, bot_detection_ids_json, bot_detection_tags_json,
                      bot_tags_json, verified_bot_category, ja4, js_detection_passed, mtls_status,
                      waf_attack_score, edge_response_status, origin_response_status
               FROM hot_ray_context WHERE dedup_key = ?1 ORDER BY event_ts DESC LIMIT 1`,
            )
            .bind(dedupKey)
            .first<RayContextRecord>(),
          hotRead
            .prepare(
              `SELECT canary_category, max_severity, hit_count, zones_json, last_rule_ref
               FROM hot_canary_ips WHERE client_ip = ?1 AND expires_at >= ?2`,
            )
            .bind(incident.client_ip, nowSec)
            .all<CanaryIpRecord>(),
          // Account-scoped 7-day distinct IP & distinct ASN counts backed by idx_incidents_pop_acct_lookup
          opsRead
            .prepare(
              `SELECT COALESCE(SUM(event_count), 0) AS total_events_7d,
                      COUNT(DISTINCT client_ip) AS distinct_ips_7d,
                      COUNT(DISTINCT client_asn) AS distinct_asns_7d,
                      COUNT(DISTINCT substr(first_seen_ts, 1, 10)) AS days_seen
               FROM incidents
               WHERE account_id = ?1
                 AND zone_name = ?2
                 AND rule_id = ?3
                 AND path_template = ?4
                 AND first_seen_ts >= ?5`,
            )
            .bind(
              incident.account_id,
              incident.zone_name,
              incident.rule_id,
              incident.path_template,
              sevenDaysAgoIso,
            )
            .first<PopulationBaselineRecord>(),
          loadCachedCveIntel(this.env.OPS_DB),
          opsRead
            .prepare(
              `SELECT scope_key, tp_count, fp_count
               FROM rule_override_stats
               WHERE scope_key IN (?1, ?2, ?3)`,
            )
            .bind(globalScopeKey, zoneScopeKey, pathScopeKey)
            .all<{ scope_key: string; tp_count: number; fp_count: number }>()
            .catch(() => ({ results: [] as Array<{ scope_key: string; tp_count: number; fp_count: number }> })),
          // Covered by partial index idx_incidents_analyst_override (Migration 0009)
          opsRead
            .prepare(
              `SELECT
                 SUM(CASE WHEN verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN 1 ELSE 0 END) AS tp,
                 SUM(CASE WHEN verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN 1 ELSE 0 END) AS fp
               FROM incidents
               WHERE rule_id = ?1 AND decision_source = 'analyst_override'`,
            )
            .bind(incident.rule_id)
            .first<{ tp: number | null; fp: number | null }>(),
          opsRead
            .prepare(
              `SELECT
                 SUM(CASE WHEN verdict IN ('TRUE_POSITIVE', 'LIKELY_TP') THEN 1 ELSE 0 END) AS tp,
                 SUM(CASE WHEN verdict IN ('FALSE_POSITIVE', 'LIKELY_FP') THEN 1 ELSE 0 END) AS fp
               FROM incidents
               WHERE rule_id = ?1 AND zone_name = ?2 AND decision_source = 'analyst_override'`,
            )
            .bind(incident.rule_id, incident.zone_name)
            .first<{ tp: number | null; fp: number | null }>(),
        ]);

      const statsByKey = new Map<string, { tp_count: number; fp_count: number }>();
      for (const row of persistentOverridesRes.results ?? []) {
        statsByKey.set(row.scope_key, row);
      }
      const gStat = statsByKey.get(globalScopeKey);
      const zStat = statsByKey.get(zoneScopeKey);
      const pStat = statsByKey.get(pathScopeKey);

      return {
        incident,
        isAnalystOverridden: false,
        rayCtx: rayByRayId ?? rayByDedup ?? null,
        canaries: canaryRes.results ?? [],
        baseline: baselineRow ?? null,
        cveRows,
        overrides: {
          globalTp: Math.max(gStat?.tp_count ?? 0, fallbackGlobal?.tp ?? 0),
          globalFp: Math.max(gStat?.fp_count ?? 0, fallbackGlobal?.fp ?? 0),
          zoneTp: Math.max(zStat?.tp_count ?? 0, fallbackZone?.tp ?? 0),
          zoneFp: Math.max(zStat?.fp_count ?? 0, fallbackZone?.fp ?? 0),
          pathTp: pStat?.tp_count ?? 0,
          pathFp: pStat?.fp_count ?? 0,
        },
      };
    });

    if (!context || context.isAnalystOverridden) return null;

    // Step 2: Run all 6 deterministic judges + preliminary Bayesian posterior
    const detResult = (await step.do("run-deterministic-ensemble", async () => {
      const { priorL0 } = computeEmpiricalBayesPrior(
        context.incident.ruleset_id,
        context.incident.rule_description,
        context.overrides,
        context.incident.owasp_breakdown_json,
      );

      const s1 = runAttackScoreJudge(context.incident, context.rayCtx);
      const s2 = runPayloadHeuristicJudge(context.incident);
      const s3 = runBotFingerprintJudge(context.incident, context.rayCtx);
      const s4 = runCanaryReputationJudge(context.canaries);
      const { signal: s5, exposureRisk } = runCveIntelJudge(
        context.incident,
        context.rayCtx,
        context.cveRows,
      );
      const s6 = runPopulationBaselineJudge(
        context.baseline,
        context.rayCtx,
        context.canaries.length,
        context.incident,
      );

      return combineSignals(priorL0, [s1, s2, s3, s4, s5, s6], exposureRisk);
    })) as EnsembleResult;

    // Step 3 (Two-Tier Conditional AI):
    //   Tier 1: @cf/cloudflare/clef (calibrated decision probabilities, $0 output tokens, prompt-injection proof)
    //   Tier 2: @cf/thinkingmachines/inkling-2-small (escalated deep reasoning + WAF tuning hint)
    const hasDecryptedPayload = Boolean(context.incident.matched_data_decrypted);
    const tier1Model = this.env.AI_TIER1_MODEL ?? "@cf/cloudflare/clef";
    const tier2Model =
      this.env.AI_TIER2_MODEL ?? this.env.WORKERS_AI_MODEL ?? "@cf/thinkingmachines/inkling-2-small";

    const aiSignals: JudgeSignal[] = [];
    let finalResult: EnsembleResult = detResult;

    if (forceAi || shouldInvokeTier1Clef(hasDecryptedPayload, detResult)) {
      const clefSignal = (await step.do(
        "run-tier1-clef-decision",
        {
          retries: { limit: 2, delay: "2 seconds", backoff: "exponential" },
          timeout: "25 seconds",
        },
        async () => {
          const startedAt = Date.now();
          const sig = await runClefDecisionJudge(
            this.env.AI,
            tier1Model,
            context.incident,
            context.rayCtx,
            context.canaries,
          );
          await recordAiMetric(
            this.env.OPS_DB,
            this.env.TELEMETRY_AE,
            "tier1_clef",
            tier1Model,
            Date.now() - startedAt,
            sig,
          );
          if (!sig) {
            await recordWorkerError(this.env.OPS_DB, {
              worker: "waf-analyzer-judge",
              stage: "tier1_clef_decision",
              route: `workflow:${event.instanceId}`,
              error: new Error(`Tier-1 Clef (${tier1Model}) returned null signal`),
              recovered: true,
              metadata: { incidentId, model: tier1Model },
            });
          }
          return sig;
        },
      )) as JudgeSignal | null;

      if (clefSignal) {
        aiSignals.push(clefSignal);
        finalResult = combineSignals(
          detResult.priorL0,
          detResult.signals,
          detResult.exposureRisk,
          aiSignals,
        );
      }

      if (forceAi || shouldEscalateToTier2Inkling(finalResult)) {
        const inklingSignal = (await step.do(
          "run-tier2-inkling-reasoning",
          {
            retries: { limit: 2, delay: "3 seconds", backoff: "exponential" },
            timeout: "45 seconds",
          },
          async () => {
            const startedAt = Date.now();
            const sig = await runInklingReasoningJudge(
              this.env.AI,
              tier2Model,
              context.incident,
              context.rayCtx,
              context.canaries,
              clefSignal,
            );
            await recordAiMetric(
              this.env.OPS_DB,
              this.env.TELEMETRY_AE,
              "tier2_inkling",
              tier2Model,
              Date.now() - startedAt,
              sig,
            );
            if (!sig) {
              await recordWorkerError(this.env.OPS_DB, {
                worker: "waf-analyzer-judge",
                stage: "tier2_inkling_reasoning",
                route: `workflow:${event.instanceId}`,
                error: new Error(`Tier-2 Inkling (${tier2Model}) returned null signal`),
                recovered: true,
                metadata: { incidentId, model: tier2Model },
              });
            }
            return sig;
          },
        )) as JudgeSignal | null;

        if (inklingSignal) {
          aiSignals.push(inklingSignal);
          finalResult = combineSignals(
            detResult.priorL0,
            detResult.signals,
            detResult.exposureRisk,
            aiSignals,
          );
        }
      }
    }

    const decidedAt = new Date().toISOString();

    // Step 4: Persist final verdict + ray_ctx_hit + per-judge evidence rows to D1
    // First attempt the guarded UPDATE; only replace judge_evidence and emit to Basin if
    // the incident was NOT overridden by an analyst in the meantime.
    const persisted = await step.do("persist-d1-verdict", async (): Promise<boolean> => {
      const rayCtxHit = context.rayCtx ? 1 : 0;

      const updateRes = await this.env.OPS_DB.prepare(`
        UPDATE incidents SET
          status = 'decided',
          verdict = ?1,
          decision_source = ?2,
          tp_probability = ?3,
          confidence = ?4,
          conflict_kappa = ?5,
          prior_l0 = ?6,
          exposure_risk = ?7,
          workflow_instance_id = ?8,
          decided_at = ?9,
          ray_ctx_hit = ?10
        WHERE incident_id = ?11 AND COALESCE(decision_source, '') != 'analyst_override'
      `)
        .bind(
          finalResult.verdict,
          finalResult.decisionSource,
          finalResult.tpProbability,
          finalResult.confidence,
          finalResult.conflictKappa,
          finalResult.priorL0,
          finalResult.exposureRisk,
          event.instanceId,
          decidedAt,
          rayCtxHit,
          incidentId,
        )
        .run();

      const updatedRows = Number(updateRes.meta?.changes ?? 0);
      if (updatedRows === 0) {
        return false;
      }

      const clearEvidence = this.env.OPS_DB.prepare(
        "DELETE FROM judge_evidence WHERE incident_id = ?1",
      ).bind(incidentId);

      const insertEv = this.env.OPS_DB.prepare(`
        INSERT INTO judge_evidence (
          incident_id, judge_group, judge_name, llr, confidence, rationale, evidence_json, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
      `);

      const stmts = [
        clearEvidence,
        ...finalResult.signals.map((s) =>
          insertEv.bind(
            incidentId,
            s.group,
            s.judgeName,
            s.llr,
            s.confidence,
            s.rationale,
            s.evidence ? JSON.stringify(s.evidence) : null,
            decidedAt,
          ),
        ),
      ];

      await this.env.OPS_DB.batch(stmts);
      return true;
    });

    if (!persisted) {
      return null;
    }

    // Step 5: Emit immutable verdict record to Basin `verdicts_stream` -> `waf.verdicts` Iceberg table
    await step.do("emit-basin-verdict", async () => {
      const row: BasinVerdictRow = {
        event_date: decidedAt.slice(0, 10),
        decided_at: decidedAt,
        incident_id: incidentId,
        account_id: context.incident.account_id,
        zone_name: context.incident.zone_name,
        rule_id: context.incident.rule_id,
        path_template: context.incident.path_template,
        sample_ray_id: context.incident.sample_ray_id,
        client_ip: context.incident.client_ip,
        event_count: context.incident.event_count,
        decision_source: finalResult.decisionSource,
        verdict: finalResult.verdict,
        tp_probability: finalResult.tpProbability,
        confidence: finalResult.confidence,
        conflict_kappa: finalResult.conflictKappa,
        prior_l0: finalResult.priorL0,
        llr_attack_score: finalResult.groupLlrs.attack_score,
        llr_payload: finalResult.groupLlrs.payload_semantics,
        llr_bot_fp: finalResult.groupLlrs.client_authenticity,
        llr_canary: finalResult.groupLlrs.canary_reputation,
        llr_cve_intel: finalResult.groupLlrs.cve_intel,
        llr_population: finalResult.groupLlrs.population_consensus,
        llr_org_domain: null,
        exposure_risk: finalResult.exposureRisk,
        analyst_email: null,
        override_reason: null,
        extra_json: JSON.stringify({ workflow_instance_id: event.instanceId }),
      };

      await this.env.VERDICTS_STREAM.send([row as unknown as Record<string, unknown>]);
    });

    return finalResult;
  }
}
