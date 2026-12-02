import { describe, expect, it } from "vitest";
import { OWASP_CRS_RULESET_ID, OWASP_INBOUND_ANOMALY_RULE_ID } from "@firewall-analyzer/shared";
import {
  draftWafException,
  simulateOwaspZoneSettings,
  type FpCandidateInput,
} from "../src/worker/fp-tuning";

function baseCandidate(overrides: Partial<FpCandidateInput> = {}): FpCandidateInput {
  return {
    zone_name: "app.example.com",
    ruleset_id: "efb7b8c949ac4650a09736fc376e9aee",
    ruleset_name: "Cloudflare Managed Ruleset",
    rule_id: "rule-sql-001",
    rule_description: "SQLi - Generic",
    path_template: "/api/cms/articles/:id",
    sample_host: "app.example.com",
    sample_path: "/api/cms/articles/42",
    sample_method: "POST",
    fp_incidents: 12,
    fp_events: 85,
    tp_incidents: 0,
    tp_events: 0,
    review_incidents: 0,
    distinct_ips: 10,
    distinct_asns: 5,
    avg_tp_probability: 0.08,
    has_analyst_fp_override: false,
    matched_locations: ["http.request.body.raw"],
    owasp_breakdown: null,
    last_seen_ts: "2026-12-01T12:00:00Z",
    ...overrides,
  };
}

describe("draftWafException", () => {
  it("drafts a safe narrow rule-scoped exception with starts_with for trailing :id", () => {
    const draft = draftWafException(baseCandidate());
    expect(draft.safetyStatus).toBe("safe");
    expect(draft.scopeType).toBe("managed_rule");
    expect(draft.targetRuleIds).toEqual(["rule-sql-001"]);
    expect(draft.wirefilterExpression).toContain('http.host eq "app.example.com"');
    expect(draft.wirefilterExpression).toContain('http.request.method eq "POST"');
    expect(draft.wirefilterExpression).toContain('starts_with(http.request.uri.path, "/api/cms/articles/")');
    expect(draft.wirefilterExpression).not.toContain("cf.bot_management.score");

    const parsed = JSON.parse(draft.apiPayloadJson);
    expect(parsed.action).toBe("skip");
    expect(parsed.action_parameters.rules["efb7b8c949ac4650a09736fc376e9aee"]).toEqual(["rule-sql-001"]);
    expect(draft.terraformSnippet).toContain('phase   = "http_request_firewall_managed"');
  });

  it("adds Bot Score guard when TP collisions exist on the same rule+path", () => {
    const draft = draftWafException(baseCandidate({ tp_incidents: 2, tp_events: 7 }));
    expect(draft.safetyStatus).toBe("narrow_recommended");
    expect(draft.wirefilterExpression).toContain("cf.bot_management.score ge 50");
    expect(draft.safetyNote).toContain("2 TP/Likely-TP");
  });

  it("targets specific OWASP sub-rules instead of skipping terminal 949110 globally", () => {
    const draft = draftWafException(
      baseCandidate({
        ruleset_id: OWASP_CRS_RULESET_ID,
        ruleset_name: "Cloudflare OWASP Core Ruleset",
        rule_id: OWASP_INBOUND_ANOMALY_RULE_ID,
        rule_description: "949110: Inbound Anomaly Score Exceeded",
        path_template: "/api/users/:uuid/bio",
        owasp_breakdown: {
          total: 45,
          threshold: 40,
          per_level: { pl1: 10, pl2: 10, pl3: 25, pl4: 0, unknown: 0 },
          cumulative: { pl1: 10, pl2: 20, pl3: 45, pl4: 45 },
          matched_rules: [
            { rule_id: "owasp-sub-942430", description: "942430: Restricted SQL Character Anomaly", paranoia_level: 3, increment: 25 },
            { rule_id: "owasp-sub-941100", description: "941100: XSS Attack Detected", paranoia_level: 1, increment: 10 },
          ],
        },
      }),
    );
    expect(draft.scopeType).toBe("owasp_subrule");
    expect(draft.targetRuleIds).toEqual(["owasp-sub-942430", "owasp-sub-941100"]);
    expect(draft.wirefilterExpression).toContain("http.request.uri.path matches");
  });
});

describe("simulateOwaspZoneSettings", () => {
  it("recommends the strictest PL/threshold maximizing FP elimination with 0 missed TPs", () => {
    const fp1 = JSON.stringify({
      total: 45,
      threshold: 40,
      per_level: { pl1: 5, pl2: 10, pl3: 30, pl4: 0, unknown: 0 },
      cumulative: { pl1: 5, pl2: 15, pl3: 45, pl4: 45 },
      matched_rules: [{ rule_id: "942430", description: "SQL Char PL3", paranoia_level: 3, increment: 30 }],
    });
    const tp1 = JSON.stringify({
      total: 50,
      threshold: 40,
      per_level: { pl1: 45, pl2: 5, pl3: 0, pl4: 0, unknown: 0 },
      cumulative: { pl1: 45, pl2: 50, pl3: 50, pl4: 50 },
      matched_rules: [{ rule_id: "942100", description: "SQLi PL1", paranoia_level: 1, increment: 45 }],
    });

    const zones = simulateOwaspZoneSettings([
      { zone_name: "app.example.com", verdict: "FALSE_POSITIVE", event_count: 15, owasp_breakdown_json: fp1 },
      { zone_name: "app.example.com", verdict: "TRUE_POSITIVE", event_count: 4, owasp_breakdown_json: tp1 },
    ]);

    expect(zones).toHaveLength(1);
    const z = zones[0];
    expect(z.recommended?.paranoiaLevel).toBe(2);
    expect(z.recommended?.threshold).toBe(25);
    expect(z.recommended?.fpsEliminated).toBe(1);
    expect(z.recommended?.tpsMissed).toBe(0);
    expect(z.topOffendingSubrules[0].rule_id).toBe("942430");
    expect(z.topOffendingSubrules[0].safeToExcept).toBe(true);
  });
});
