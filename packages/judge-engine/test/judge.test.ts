import { describe, expect, it, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({
  WorkflowEntrypoint: class WorkflowEntrypoint {},
  WorkerEntrypoint: class WorkerEntrypoint {},
}));
import {
  combineSignals,
  computeEmpiricalBayesPrior,
  resolveVerdict,
  shouldEscalateToTier2Inkling,
  shouldInvokeTier1Clef,
  shouldInvokeWorkersAi,
} from "../src/bayesian";
import {
  clusterTriageEvents,
  deduplicateSameRayEvents,
  normalizeClusterPath,
  upsertClustersAndBaseline,
} from "../src/cluster";
import { runClefDecisionJudge, runInklingReasoningJudge, runWorkersAiJudge } from "../src/judges/ai-judge";
import {
  type IncidentRecord,
  runAttackScoreJudge,
  runBotFingerprintJudge,
  runCanaryReputationJudge,
  runCveIntelJudge,
  runPayloadHeuristicJudge,
  runPopulationBaselineJudge,
} from "../src/judges/deterministic";

function baseIncident(overrides: Partial<IncidentRecord> = {}): IncidentRecord {
  return {
    incident_id: "inc_test_1",
    account_id: "11111111111111111111111111111111",
    zone_name: "app.example.com",
    rule_id: "rule-123",
    ruleset_id: "efb7b8c949ac4650a09736fc376e9aee",
    rule_description: "SQL Injection generic",
    action: "block",
    source: "firewallManaged",
    path_template: "/api/items/:id",
    sample_path: "/api/items/42",
    sample_method: "POST",
    sample_host: "app.example.com",
    sample_ray_id: "ray-1",
    client_ip: "198.51.100.7",
    client_asn: 14061,
    client_country: "US",
    user_agent: "Mozilla/5.0",
    waf_attack_score: 14,
    matched_data_decrypted: null,
    matched_locations_json: null,
    event_count: 1,
    ...overrides,
  };
}

describe("Bayesian Empirical Priors & Ordered Verdict Precedence", () => {
  it("computes hierarchical priors for CF Managed CVE, OWASP PL3/4, and analyst override shrinkage", () => {
    const cve = computeEmpiricalBayesPrior(
      "efb7b8c949ac4650a09736fc376e9aee",
      "CVE-2025-29927 Next.js Bypass",
    );
    expect(cve.pBase).toBe(0.85);
    expect(cve.priorL0).toBeGreaterThan(1.5);

    const owaspPl3 = computeEmpiricalBayesPrior(
      "4814384a9e5d4991b9815dcfc25d2f1f",
      "OWASP Paranoia Level 3 anomaly",
    );
    expect(owaspPl3.pBase).toBe(0.15);
    expect(owaspPl3.priorL0).toBeLessThan(-1.5);

    // 10 human FP overrides shrink a high-prior rule cleanly downward
    const shrunk = computeEmpiricalBayesPrior(
      "efb7b8c949ac4650a09736fc376e9aee",
      "Generic SQLi",
      { globalTp: 0, globalFp: 10, zoneTp: 0, zoneFp: 5 },
    );
    expect(shrunk.pPrior).toBeLessThan(0.25);
  });

  it("enforces exact 7-step verdict precedence (conflict override, CVE conflict guard, confidence floors)", () => {
    // 1. Conflict kappa >= 0.55 always forces NEEDS_REVIEW even if p=0.95
    expect(resolveVerdict(0.95, 0.9, 0.55, 0)).toBe("NEEDS_REVIEW");
    // 2. High p + sufficient confidence -> TRUE_POSITIVE
    expect(resolveVerdict(0.90, 0.60, 0.10, 0)).toBe("TRUE_POSITIVE");
    // 3. High p with low confidence -> downgraded to LIKELY_TP
    expect(resolveVerdict(0.90, 0.40, 0.10, 0)).toBe("LIKELY_TP");
    // 4. Low p with active CVE intel -> NEEDS_REVIEW conflict guard
    expect(resolveVerdict(0.10, 0.85, 0.10, 1.5)).toBe("NEEDS_REVIEW");
    // 5. Low p + high confidence + zero CVE -> FALSE_POSITIVE
    expect(resolveVerdict(0.10, 0.75, 0.10, 0)).toBe("FALSE_POSITIVE");
    // 6. Low p + low confidence -> LIKELY_FP
    expect(resolveVerdict(0.10, 0.50, 0.10, 0)).toBe("LIKELY_FP");
    // 7. Middle band -> NEEDS_REVIEW
    expect(resolveVerdict(0.50, 0.80, 0.10, 0)).toBe("NEEDS_REVIEW");
  });
});

describe("6-Group Deterministic Judges & Workers AI Gating", () => {
  it("adjudicates a clear SQLi + canary attacker as TRUE_POSITIVE without calling Workers AI", () => {
    const inc = baseIncident({
      waf_attack_score: 8,
      matched_data_decrypted: `{"http.request.body.raw":{"content":"' UNION SELECT username,password FROM users--"}}`,
      user_agent: "sqlmap/1.8",
    });
    const rayCtx = {
      bot_score: 2,
      bot_score_src: "Heuristics",
      bot_detection_ids_json: null,
      bot_detection_tags_json: null,
      bot_tags_json: null,
      verified_bot_category: null,
      ja4: "t13d0000_aaa_bbb",
      js_detection_passed: "false",
      mtls_status: null,
      waf_attack_score: 8,
      edge_response_status: 403,
      origin_response_status: null,
    };
    const canaries = [
      {
        canary_category: "recon",
        max_severity: "critical",
        hit_count: 5,
        zones_json: '["app.example.com","staging.example.com"]',
        last_rule_ref: "canary_recon_sensitive_dot_and_vcs_crit",
      },
    ];

    const { priorL0 } = computeEmpiricalBayesPrior(inc.ruleset_id, inc.rule_description);
    const s1 = runAttackScoreJudge(inc, rayCtx);
    const s2 = runPayloadHeuristicJudge(inc);
    const s3 = runBotFingerprintJudge(inc, rayCtx);
    const s4 = runCanaryReputationJudge(canaries);
    const { signal: s5, exposureRisk } = runCveIntelJudge(inc, rayCtx, []);
    const s6 = runPopulationBaselineJudge({ total_events_7d: 1, distinct_ips_7d: 1, days_seen: 1 }, rayCtx, 1);

    const res = combineSignals(priorL0, [s1, s2, s3, s4, s5, s6], exposureRisk);
    expect(res.verdict).toBe("TRUE_POSITIVE");
    expect(res.tpProbability).toBeGreaterThan(0.95);
    expect(shouldInvokeWorkersAi(true, res)).toBe(false);
  });

  it("adjudicates a high-population clean mTLS/human prose trigger as FALSE_POSITIVE", () => {
    const inc = baseIncident({
      ruleset_id: "4814384a9e5d4991b9815dcfc25d2f1f",
      rule_description: "OWASP Paranoia Level 2 SQLi",
      waf_attack_score: 94,
      matched_data_decrypted: "Please select a plan for O'Brien",
    });
    const rayCtx = {
      bot_score: 96,
      bot_score_src: "Machine Learning",
      bot_detection_ids_json: null,
      bot_detection_tags_json: null,
      bot_tags_json: null,
      verified_bot_category: null,
      ja4: "t13d1516h2_browser",
      js_detection_passed: "true",
      mtls_status: "OK",
      waf_attack_score: 94,
      edge_response_status: 403,
      origin_response_status: null,
    };

    const { priorL0 } = computeEmpiricalBayesPrior(inc.ruleset_id, inc.rule_description);
    const s1 = runAttackScoreJudge(inc, rayCtx);
    const s2 = runPayloadHeuristicJudge(inc);
    const s3 = runBotFingerprintJudge(inc, rayCtx);
    const s4 = runCanaryReputationJudge([]); // zero canary floor -0.15
    const { signal: s5, exposureRisk } = runCveIntelJudge(inc, rayCtx, []);
    const s6 = runPopulationBaselineJudge(
      { total_events_7d: 210, distinct_ips_7d: 42, days_seen: 5 },
      rayCtx,
      0,
    );

    const res = combineSignals(priorL0, [s1, s2, s3, s4, s5, s6], exposureRisk);
    expect(s4.llr).toBe(-0.15);
    expect(res.verdict).toBe("FALSE_POSITIVE");
    expect(res.tpProbability).toBeLessThan(0.05);
  });

  it("flags critical exposure risk when a non-blocked KEV CVE probe receives origin 200 OK", () => {
    const inc = baseIncident({
      action: "log",
      sample_path: "/ssl-vpn/hipreport.esp",
    });
    const rayCtx = {
      bot_score: 10,
      bot_score_src: null,
      bot_detection_ids_json: null,
      bot_detection_tags_json: null,
      bot_tags_json: null,
      verified_bot_category: null,
      ja4: null,
      js_detection_passed: null,
      mtls_status: null,
      waf_attack_score: 25,
      edge_response_status: 200,
      origin_response_status: 200,
    };
    const cveRows = [
      {
        cve_id: "CVE-2024-3400",
        kev_flag: 1,
        epss_score: 0.97,
        cvss_score: 10.0,
        waf_rule_ids_json: "[]",
        affected_paths_json: '["/ssl-vpn/hipreport.esp"]',
        summary: "PAN-OS Command Injection",
      },
    ];

    const { signal, exposureRisk } = runCveIntelJudge(inc, rayCtx, cveRows);
    expect(signal.llr).toBeGreaterThan(3.0);
    expect(exposureRisk).toBe("critical");
  });

  it("triggers Workers AI gate on ambiguous decrypted payload and interpolates 0.35 / 0.65", async () => {
    const inc = baseIncident({
      ruleset_id: "unknown",
      rule_description: "Generic anomaly",
      waf_attack_score: 48,
      matched_data_decrypted: `{"http.request.body.raw":{"content":"custom_filter=(a|b)+c"}}`,
    });

    const { priorL0 } = computeEmpiricalBayesPrior(inc.ruleset_id, inc.rule_description);
    const s1 = runAttackScoreJudge(inc, null);
    const s2 = runPayloadHeuristicJudge(inc);
    const det = combineSignals(priorL0, [s1, s2], "none");
    expect(shouldInvokeWorkersAi(true, det)).toBe(true);

    const mockAi = {
      run: vi.fn(async () => ({
        response: JSON.stringify({
          classification: "FALSE_POSITIVE",
          llr: -2.0,
          confidence: 0.85,
          rationale: "Benign application filter syntax, not an injection attack.",
        }),
      })),
    } as unknown as Ai;

    const aiSignal = await runWorkersAiJudge(mockAi, "@cf/google/gemma-4-26b-a4b-it", inc);
    expect(aiSignal).not.toBeNull();
    expect(aiSignal!.judgeName).toBe("workers_ai");

    const combined = combineSignals(priorL0, det.signals, "none", aiSignal);
    expect(combined.decisionSource).toBe("ensemble_with_ai");
    // 0.35 * 0.15 + 0.65 * (-2.0) = -1.2475
    expect(combined.groupLlrs.payload_semantics).toBeCloseTo(-1.2475, 3);
  });

  it("clusters repeated Managed WAF events within the same 60-minute bucket", async () => {
    const clusters = await clusterTriageEvents([
      {
        account_id: "acct-1",
        zone_name: "app.example.com",
        ray_id: "r1",
        event_ts: "2026-11-26T10:02:00.000Z",
        action: "block",
        source: "firewallManaged",
        rule_id: "rule-1",
        client_ip: "198.51.100.1",
        path_template: "/login",
      },
      {
        account_id: "acct-1",
        zone_name: "app.example.com",
        ray_id: "r2",
        event_ts: "2026-11-26T10:11:00.000Z",
        action: "block",
        source: "firewallManaged",
        rule_id: "rule-1",
        client_ip: "198.51.100.1",
        path_template: "/login",
        matched_data_decrypted: "admin' OR 1=1--",
      },
    ]);

    expect(clusters).toHaveLength(1);
    expect(clusters[0].eventCount).toBe(2);
    expect(clusters[0].sample.matched_data_decrypted).toBe("admin' OR 1=1--");
  });

  it("runs two-tier Clef + Inkling AI ensemble with calibrated probabilities and escalation", async () => {
    const inc = baseIncident({
      ruleset_id: "unknown",
      rule_description: "Generic anomaly",
      waf_attack_score: 48,
      matched_data_decrypted: `{"http.request.body.raw":{"content":"expr=window['ev'+'al'](atob('YWxlcnQoMSk='))"}}`,
    });

    const { priorL0 } = computeEmpiricalBayesPrior(inc.ruleset_id, inc.rule_description);
    const s1 = runAttackScoreJudge(inc, null);
    const s2 = runPayloadHeuristicJudge(inc);
    const det = combineSignals(priorL0, [s1, s2], "none");
    expect(shouldInvokeTier1Clef(true, det)).toBe(true);

    const mockClefAi = {
      run: vi.fn(async () => ({
        model: "clef",
        answers: {
          is_malicious_attack: { type: "noul", noul: 0.62 },
          attack_class: { type: "choice", choice: "xss", probabilities: { xss: 0.72 }, confidence: 0.72 },
          exploit_severity: { type: "score", score: 2.1, probabilities: {}, confidence: 0.65 },
        },
        usage: { input_tokens: 180, output_tokens: 0 },
      })),
    } as unknown as Ai;

    const clefSignal = await runClefDecisionJudge(mockClefAi, "@cf/cloudflare/clef", inc);
    expect(clefSignal).not.toBeNull();
    expect(clefSignal!.judgeName).toBe("clef_decision");
    expect(clefSignal!.llr).toBeGreaterThan(0);

    const afterTier1 = combineSignals(priorL0, det.signals, "none", [clefSignal!]);
    expect(shouldEscalateToTier2Inkling(afterTier1)).toBe(true);

    const mockInklingAi = {
      run: vi.fn(async () => ({
        choices: [
          {
            message: {
              content: JSON.stringify({
                classification: "TRUE_POSITIVE",
                llr: 2.8,
                confidence: 0.92,
                rationale: "SVG onload event handler exfiltrating via fetch() is active XSS.",
                recommended_action: "block",
                waf_rule_hint: "",
              }),
            },
          },
        ],
      })),
    } as unknown as Ai;

    const inklingSignal = await runInklingReasoningJudge(
      mockInklingAi,
      "@cf/thinkingmachines/inkling-2-small",
      inc,
      null,
      [],
      clefSignal,
    );
    expect(inklingSignal).not.toBeNull();
    expect(inklingSignal!.judgeName).toBe("inkling_reasoning");

    const finalRes = combineSignals(priorL0, det.signals, "none", [clefSignal!, inklingSignal!]);
    expect(finalRes.decisionSource).toBe("ensemble_with_ai");
    expect(finalRes.verdict).toBe("LIKELY_TP");
    expect(finalRes.signals.some((s) => s.judgeName === "clef_decision")).toBe(true);
    expect(finalRes.signals.some((s) => s.judgeName === "inkling_reasoning")).toBe(true);
  });

  it("deduplicates co-triggered rules on the same ray_id and collapses sibling .env probes", async () => {
    const sameRay = deduplicateSameRayEvents([
      {
        account_id: "acct-1",
        zone_name: "app.example.com",
        ray_id: "ray-xss-1",
        event_ts: "2026-11-27T00:28:18.000Z",
        action: "log",
        source: "firewallCustom",
        rule_id: "rule-score-log",
        description: "Log WAF Attack Score < 20",
        client_ip: "104.28.24.189",
        path_template: "/test/%3Csvg%20onload=alert(1)%3E",
      },
      {
        account_id: "acct-1",
        zone_name: "app.example.com",
        ray_id: "ray-xss-1",
        event_ts: "2026-11-27T00:28:18.000Z",
        action: "block",
        source: "firewallManaged",
        rule_id: "5339087a",
        description: "XSS - JavaScript Events",
        client_ip: "104.28.24.189",
        path_template: "/test/%3Csvg%20onload=alert(1)%3E",
        matched_data_decrypted: "<svg onload=alert(1)>",
      },
    ]);

    expect(sameRay).toHaveLength(1);
    expect(sameRay[0].rule_id).toBe("5339087a");
    expect(sameRay[0].matched_locations?.some((l) => l.includes("co_rule:rule-score-log"))).toBe(true);

    expect(normalizeClusterPath("/api/.env")).toBe("/:any/.env");
    expect(normalizeClusterPath("/config/.env")).toBe("/:any/.env");
    expect(normalizeClusterPath("/.env.bak")).toBe("/:any/.env");
    expect(normalizeClusterPath("/test/%3Csvg%20onload=alert(1)%3E")).toBe("/:exploit_payload");

    const envClusters = await clusterTriageEvents([
      {
        account_id: "acct-1",
        zone_name: "app.example.com",
        ray_id: "r1",
        event_ts: "2026-11-27T00:10:00.000Z",
        action: "block",
        source: "firewallManaged",
        rule_id: "23548ee2",
        client_ip: "176.65.144.34",
        path_template: "/api/.env",
      },
      {
        account_id: "acct-1",
        zone_name: "app.example.com",
        ray_id: "r2",
        event_ts: "2026-11-27T00:42:00.000Z",
        action: "block",
        source: "firewallManaged",
        rule_id: "23548ee2",
        client_ip: "176.65.144.34",
        path_template: "/config/.env",
      },
    ]);
    expect(envClusters).toHaveLength(1);
    expect(envClusters[0].eventCount).toBe(2);
  });

  it("upserts incidents with canonical path_template and skips legacy population_baseline writes", async () => {
    const preparedSql: string[] = [];
    const boundStmts: Array<{ sql: string; args: unknown[] }> = [];
    const batchOrder: string[][] = [];

    const mockDb = {
      prepare: vi.fn((sql: string) => {
        preparedSql.push(sql);
        const tag = sql.includes("INSERT INTO incidents")
          ? "incidents"
          : sql.includes("INSERT INTO population_baseline")
            ? "population_baseline"
            : "query";
        return {
          bind: vi.fn((...args: unknown[]) => {
            boundStmts.push({ sql, args });
            return {
              tag,
              all: vi.fn(async () => ({ results: [] })),
            };
          }),
        };
      }),
      batch: vi.fn(async (stmts: Array<{ tag: string }>) => {
        batchOrder.push(stmts.map((s) => s.tag));
        return [];
      }),
    } as unknown as D1Database;

    const clusters = await clusterTriageEvents([
      {
        account_id: "acct-1",
        zone_name: "app.example.com",
        ray_id: "r-pop-1",
        event_ts: "2026-11-27T01:00:00.000Z",
        action: "block",
        source: "firewallManaged",
        rule_id: "rule-sqli",
        client_ip: "198.51.100.5",
        path_template: "/config/.env.bak",
      },
    ]);

    await upsertClustersAndBaseline(mockDb, clusters);

    // No dead population_baseline writes
    expect(preparedSql.some((s) => s.includes("INSERT INTO population_baseline"))).toBe(false);
    expect(batchOrder).toEqual([["incidents"]]);
    // Normalized canonical path_template is persisted to D1
    const incidentInsert = boundStmts.find((s) => s.sql.includes("INSERT INTO incidents"));
    expect(incidentInsert?.args).toContain("/:any/.env");
  });

  it("IncidentJudgementWorkflow short-circuits analyst_override incidents without overwriting D1 or emitting to Basin", async () => {
    const { IncidentJudgementWorkflow } = await import("../src/workflows/incident-judgement");
    const verdictsSent: unknown[] = [];
    const d1Writes: string[] = [];

    const mockEnv = {
      OPS_DB: {
        prepare: vi.fn((sql: string) => ({
          bind: vi.fn(() => ({
            first: vi.fn(async () => {
              if (sql.includes("FROM incidents WHERE incident_id")) {
                return {
                  incident_id: "inc-override-1",
                  account_id: "acct-1",
                  zone_name: "app.example.com",
                  rule_id: "rule-1",
                  decision_source: "analyst_override",
                  verdict: "FALSE_POSITIVE",
                };
              }
              return null;
            }),
            all: vi.fn(async () => ({ results: [] })),
            run: vi.fn(async () => {
              d1Writes.push(sql);
              return { meta: { changes: 0 } };
            }),
          })),
        })),
        batch: vi.fn(async () => {
          d1Writes.push("batch");
          return [];
        }),
      },
      VERDICTS_STREAM: {
        send: vi.fn(async (rows: unknown[]) => {
          verdictsSent.push(...rows);
        }),
      },
      AI: { run: vi.fn() },
      ACCOUNT_ID: "acct-1",
    };

    const wf = Object.create(IncidentJudgementWorkflow.prototype) as InstanceType<
      typeof IncidentJudgementWorkflow
    >;
    (wf as unknown as { env: typeof mockEnv }).env = mockEnv;

    const mockStep = {
      sleep: vi.fn(async () => undefined),
      do: vi.fn(async (_name: string, _optsOrFn: unknown, maybeFn?: () => Promise<unknown>) => {
        const fn = typeof _optsOrFn === "function" ? (_optsOrFn as () => Promise<unknown>) : maybeFn!;
        return fn();
      }),
    };

    const result = await wf.run(
      { payload: { incidentId: "inc-override-1", forceAi: true } } as never,
      mockStep as never,
    );

    expect(result).toBeNull();
    expect(verdictsSent).toHaveLength(0);
    expect(d1Writes).toHaveLength(0);
    expect(mockEnv.AI.run).not.toHaveBeenCalled();
  });

  it("derives OWASP 949110 prior from owasp_breakdown_json PL3/PL4 contributions and shrinks on path overrides", () => {
    const pl3Breakdown = JSON.stringify({
      total: 45,
      threshold: 40,
      per_level: { pl1: 10, pl2: 10, pl3: 25, pl4: 0, unknown: 0 },
      cumulative: { pl1: 10, pl2: 20, pl3: 45, pl4: 45 },
      matched_rules: [],
    });
    // Terminal 949110 description never says "PL3", so breakdown must supply pBase=0.15
    const prior = computeEmpiricalBayesPrior(
      "4814384a9e5d4991b9815dcfc25d2f1f",
      "949110: Inbound Anomaly Score Exceeded",
      { globalTp: 0, globalFp: 0, zoneTp: 0, zoneFp: 0 },
      pl3Breakdown,
    );
    expect(prior.pBase).toBe(0.15);
    expect(prior.priorL0).toBeLessThan(-1.5);

    // Path-scoped FP overrides shrink a generic CF Managed rule even faster on that specific path
    const pathShrunk = computeEmpiricalBayesPrior(
      "efb7b8c949ac4650a09736fc376e9aee",
      "Generic SQLi",
      { globalTp: 0, globalFp: 0, zoneTp: 0, zoneFp: 0, pathTp: 0, pathFp: 6 },
    );
    expect(pathShrunk.pPrior).toBeLessThan(0.25);
  });

  it("evaluates sample_query, vector-aligned WAF sub-scores, expanded benign FP patterns, and ASN diversity", () => {
    const queryAttack = baseIncident({
      rule_description: "SQL Injection - Generic",
      waf_attack_score: 65,
      waf_sqli_score: 9,
      sample_query: "id=1 UNION SELECT password FROM users",
    });
    expect(runAttackScoreJudge(queryAttack, null).llr).toBe(2.4);
    expect(runPayloadHeuristicJudge(queryAttack).llr).toBeGreaterThanOrEqual(2.5);

    const benignOauth = baseIncident({
      sample_query: "redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&state=abc123",
    });
    expect(runPayloadHeuristicJudge(benignOauth).llr).toBeLessThan(0);

    // 20 IPs all from 1 ASN should NOT trigger strong FP consensus
    const singleAsn = runPopulationBaselineJudge(
      { total_events_7d: 40, distinct_ips_7d: 20, distinct_asns_7d: 1, days_seen: 3 },
      null,
      0,
    );
    expect(singleAsn.llr).toBe(0);

    // 20 clean IPs across 8 ASNs SHOULD trigger strong FP consensus
    const multiAsn = runPopulationBaselineJudge(
      { total_events_7d: 40, distinct_ips_7d: 20, distinct_asns_7d: 8, days_seen: 3 },
      null,
      0,
    );
    expect(multiAsn.llr).toBe(-2.8);
  });
});
