import { describe, expect, it, vi } from "vitest";
import { verifyAccessJwt } from "../src/worker/access-auth";
import {
  classifyAttackFamily,
  collapseIncidentRows,
  type CollapsibleIncidentRow,
} from "../src/worker/collapse";
import { validateAndNormalizeBasinSql } from "../src/worker/sql-guard";
import worker, { recordPersistentOverrideStats } from "../src/worker/index";
import type { DashboardEnv } from "../src/worker/env";

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function signTestJwt(
  privateKey: CryptoKey,
  kid: string,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT", kid })));
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const input = new TextEncoder().encode(`${header}.${payload}`);
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, input),
  );
  return `${header}.${payload}.${toBase64Url(sig)}`;
}

describe("Cloudflare Access RS256 JWT Verification", () => {
  it("verifies valid RS256 Access JWT and rejects tampered, wrong-aud, expired, and non-cloudflare emails", async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );

    const overrideKeys = new Map<string, CryptoKey>([["kid-test-1", keyPair.publicKey]]);
    const now = Math.floor(Date.now() / 1000);
    const opts = {
      teamDomain: "https://my-team.cloudflareaccess.com",
      expectedAud: "aud-analyzer-123",
      allowedEmailDomain: "cloudflare.com",
      nowSeconds: now,
      overrideKeys,
    };

    // Valid token
    const validJwt = await signTestJwt(keyPair.privateKey, "kid-test-1", {
      iss: "https://my-team.cloudflareaccess.com",
      aud: ["aud-analyzer-123"],
      email: "nico@cloudflare.com",
      sub: "user-1",
      iat: now - 10,
      exp: now + 3600,
    });
    const okRes = await verifyAccessJwt(validJwt, opts);
    expect(okRes).toEqual({
      ok: true,
      identity: { email: "nico@cloudflare.com", sub: "user-1", iat: now - 10, exp: now + 3600 },
    });

    // Tampered payload fails signature verification
    const parts = validJwt.split(".");
    const tamperedPayload = toBase64Url(
      new TextEncoder().encode(
        JSON.stringify({
          iss: "https://my-team.cloudflareaccess.com",
          aud: ["aud-analyzer-123"],
          email: "admin@cloudflare.com",
          sub: "user-1",
          exp: now + 3600,
        }),
      ),
    );
    const tampered = await verifyAccessJwt(`${parts[0]}.${tamperedPayload}.${parts[2]}`, opts);
    expect(tampered.ok).toBe(false);

    // Wrong audience rejected
    const wrongAud = await signTestJwt(keyPair.privateKey, "kid-test-1", {
      iss: "https://my-team.cloudflareaccess.com",
      aud: ["aud-other-app"],
      email: "nico@cloudflare.com",
      exp: now + 3600,
    });
    expect((await verifyAccessJwt(wrongAud, opts)).ok).toBe(false);

    // Non-@cloudflare.com email passes when Access policy controls allowed list (no domain lock)
    const externalListEmail = await signTestJwt(keyPair.privateKey, "kid-test-1", {
      iss: "https://my-team.cloudflareaccess.com",
      aud: ["aud-analyzer-123"],
      email: "partner@customer.example",
      sub: "user-2",
      exp: now + 3600,
    });
    expect(
      (await verifyAccessJwt(externalListEmail, { ...opts, allowedEmailDomain: undefined })).ok,
    ).toBe(true);
    // Still rejected if optional allowedEmailDomain is explicitly configured
    expect((await verifyAccessJwt(externalListEmail, opts)).ok).toBe(false);

    // Expired token rejected
    const expired = await signTestJwt(keyPair.privateKey, "kid-test-1", {
      iss: "https://my-team.cloudflareaccess.com",
      aud: ["aud-analyzer-123"],
      email: "nico@cloudflare.com",
      exp: now - 600,
    });
    expect((await verifyAccessJwt(expired, opts)).ok).toBe(false);
  });
});

describe("Basin SQL Guardrails", () => {
  it("accepts time-bounded SELECT and auto-appends LIMIT 200", () => {
    const res = validateAndNormalizeBasinSql(
      "SELECT ray_id, zone_name FROM waf.firewall_events WHERE event_date = '2026-11-26'",
    );
    expect(res).toEqual({
      ok: true,
      sql: "SELECT ray_id, zone_name FROM waf.firewall_events WHERE event_date = '2026-11-26' LIMIT 200",
    });
  });

  it("caps excessive LIMIT to 500 and blocks unbounded or mutating queries", () => {
    const capped = validateAndNormalizeBasinSql(
      "SELECT * FROM waf.verdicts WHERE event_date >= '2026-11-20' LIMIT 999999",
    );
    expect(capped.ok && capped.sql.endsWith("LIMIT 500")).toBe(true);

    expect(validateAndNormalizeBasinSql("SELECT * FROM waf.firewall_events").ok).toBe(false);
    expect(validateAndNormalizeBasinSql("DELETE FROM waf.firewall_events WHERE event_date = '2026-11-26'").ok).toBe(false);
    expect(validateAndNormalizeBasinSql("SELECT * FROM waf.verdicts WHERE event_date = '2026-11-26'; DROP TABLE x").ok).toBe(false);
  });

  it("supports WITH CTEs with outer LIMIT enforcement (without touching inner CTE LIMITs) and EXPLAIN", () => {
    const cteNoOuterLimit = validateAndNormalizeBasinSql(
      "WITH top_ips AS (SELECT client_ip, COUNT(*) AS hits FROM waf.firewall_events WHERE event_date = '2026-11-26' GROUP BY client_ip ORDER BY hits DESC LIMIT 50) SELECT * FROM top_ips",
    );
    expect(cteNoOuterLimit.ok).toBe(true);
    if (cteNoOuterLimit.ok) {
      expect(cteNoOuterLimit.sql).toContain("LIMIT 50)");
      expect(cteNoOuterLimit.sql.endsWith("SELECT * FROM top_ips LIMIT 200")).toBe(true);
    }

    const cteExcessiveOuterLimit = validateAndNormalizeBasinSql(
      "WITH top_ips AS (SELECT client_ip FROM waf.firewall_events WHERE event_date = '2026-11-26' LIMIT 50) SELECT * FROM top_ips LIMIT 9999 OFFSET 25",
    );
    expect(cteExcessiveOuterLimit.ok).toBe(true);
    if (cteExcessiveOuterLimit.ok) {
      expect(cteExcessiveOuterLimit.sql).toContain("LIMIT 50)");
      expect(cteExcessiveOuterLimit.sql.endsWith("LIMIT 500 OFFSET 25")).toBe(true);
    }

    // CTE missing time-partition predicate must still be rejected
    expect(
      validateAndNormalizeBasinSql("WITH all_rows AS (SELECT * FROM waf.firewall_events) SELECT * FROM all_rows").ok,
    ).toBe(false);

    // EXPLAIN and schema discovery commands pass without mutating
    const explainRes = validateAndNormalizeBasinSql(
      "EXPLAIN FORMAT JSON SELECT ray_id FROM waf.firewall_events WHERE event_date = '2026-11-26' LIMIT 10",
    );
    expect(explainRes).toEqual({
      ok: true,
      sql: "EXPLAIN FORMAT JSON SELECT ray_id FROM waf.firewall_events WHERE event_date = '2026-11-26' LIMIT 10",
    });
    expect(validateAndNormalizeBasinSql("EXPLAIN DELETE FROM waf.firewall_events").ok).toBe(false);
    expect(validateAndNormalizeBasinSql("SHOW TABLES IN waf").ok).toBe(true);
    expect(validateAndNormalizeBasinSql("DESCRIBE waf.firewall_events").ok).toBe(true);
  });

  it("blocks string-literal and SELECT-list bypasses of the required WHERE time predicate", () => {
    // Spoofed inside a single-quoted string literal
    expect(
      validateAndNormalizeBasinSql(
        "SELECT 'WHERE event_date = 2026-11-26' AS fake FROM waf.firewall_events",
      ).ok,
    ).toBe(false);

    // Mentioned in SELECT list without a WHERE clause
    expect(
      validateAndNormalizeBasinSql("SELECT event_date, ray_id FROM waf.firewall_events").ok,
    ).toBe(false);

    // Valid WHERE predicate after a string literal containing quotes still passes
    const valid = validateAndNormalizeBasinSql(
      "SELECT 'it''s ok' AS note, ray_id FROM waf.firewall_events WHERE zone_name = 'app.example.com' AND event_date >= '2026-11-26'",
    );
    expect(valid.ok).toBe(true);
  });
});

describe("Idempotent rule_override_stats calibration", () => {
  it("skips duplicate deltas on repeated overrides and swaps tp/fp cleanly on verdict flip", async () => {
    const batches: Array<Array<{ sql: string; args: unknown[] }>> = [];
    const mockDb = {
      prepare: vi.fn((sql: string) => ({
        bind: vi.fn((...args: unknown[]) => ({ sql, args })),
      })),
      batch: vi.fn(async (stmts: Array<{ sql: string; args: unknown[] }>) => {
        batches.push(stmts);
        return [];
      }),
    } as unknown as D1Database;

    const baseRow = {
      rule_id: "rule-xss",
      zone_name: "app.example.com",
      path_template: "/comments",
    };

    // 1. Repeated identical override (TRUE_POSITIVE -> TRUE_POSITIVE) => 0 statements written
    await recordPersistentOverrideStats(
      mockDb,
      [{ ...baseRow, decision_source: "analyst_override", verdict: "TRUE_POSITIVE" }],
      "TRUE_POSITIVE",
      "2026-12-04T00:00:00Z",
    );
    expect(batches).toHaveLength(0);

    // 2. Flipping an existing analyst override (TRUE_POSITIVE -> FALSE_POSITIVE) => tpDelta=-1, fpDelta=+1 across 3 scopes
    await recordPersistentOverrideStats(
      mockDb,
      [{ ...baseRow, decision_source: "analyst_override", verdict: "TRUE_POSITIVE" }],
      "FALSE_POSITIVE",
      "2026-12-04T00:01:00Z",
    );
    expect(batches).toHaveLength(1);
    expect(batches[0]).toHaveLength(3);
    for (const stmt of batches[0]) {
      expect(stmt.sql).toContain("MAX(0, rule_override_stats.tp_count + ?6)");
      expect(stmt.sql).toContain("MAX(0, rule_override_stats.fp_count + ?7)");
      expect(stmt.args[5]).toBe(-1); // tpDelta
      expect(stmt.args[6]).toBe(1); // fpDelta
    }
  });
});

describe("Dashboard API Worker fail-closed auth", () => {
  it("returns 401 when /api/* is called without Cf-Access-Jwt-Assertion", async () => {
    const mockEnv = {
      OPS_DB: {} as D1Database,
      VERDICTS_STREAM: { send: vi.fn() },
      JUDGE_ENGINE: {
        rejudgeIncident: vi.fn(),
        triggerCveSync: vi.fn(),
        reconcilePendingIncidents: vi.fn(),
      },
      BASIN_SQL_TOKEN: { get: vi.fn() },
      ACCESS_TEAM_DOMAIN: "https://my-team.cloudflareaccess.com",
      ACCESS_AUD: "aud-123",
      ALLOWED_EMAIL_DOMAIN: "cloudflare.com",
      ACCOUNT_ID: "11111111111111111111111111111111",
      BASIN_BUCKET: "waf-analyzer-lakehouse-demo",
    } satisfies DashboardEnv;

    const res = await worker.fetch(new Request("https://analyzer.example.com/api/overview"), mockEnv);
    expect(res.status).toBe(401);
  });
});

function mkRow(overrides: Partial<CollapsibleIncidentRow>): CollapsibleIncidentRow {
  return {
    incident_id: "inc_1",
    account_id: "acct-1",
    zone_name: "app.example.com",
    rule_id: "rule-1",
    ruleset_id: null,
    rule_description: "XSS - JavaScript Events",
    action: "block",
    source: "firewallManaged",
    path_template: "/test/%3Csvg%20onload=alert(1)%3E",
    sample_path: null,
    sample_method: "GET",
    sample_ray_id: "ray-1",
    client_ip: "104.28.24.189",
    client_asn: 13335,
    client_country: "AU",
    user_agent: "curl/8.0",
    waf_attack_score: 8,
    has_payload: 0,
    event_count: 1,
    status: "decided",
    verdict: "TRUE_POSITIVE",
    decision_source: "deterministic",
    tp_probability: 0.96,
    confidence: 0.85,
    conflict_kappa: 0.05,
    prior_l0: 0.85,
    exposure_risk: "none",
    analyst_email: null,
    override_reason: null,
    first_seen_ts: "2026-11-27T00:28:07.000Z",
    last_seen_ts: "2026-11-27T00:28:18.000Z",
    decided_at: "2026-11-27T00:28:25.000Z",
    ...overrides,
  };
}

describe("Campaign / Verdict Collapsing", () => {
  it("collapses co-triggered XSS rules & sibling .env probes from the same IP and prefers HPKE Managed rep", () => {
    const rows: CollapsibleIncidentRow[] = [
      mkRow({
        incident_id: "inc_xss_zone",
        rule_id: "ee715442",
        rule_description: "app.example.com",
        source: "firewallCustom",
        has_payload: 0,
        event_count: 1,
      }),
      mkRow({
        incident_id: "inc_xss_score",
        rule_id: "43fda336",
        rule_description: "Log WAF Attack Score < 20",
        source: "firewallCustom",
        has_payload: 1,
        event_count: 1,
      }),
      mkRow({
        incident_id: "inc_xss_managed",
        rule_id: "5339087a",
        rule_description: "XSS - JavaScript Events",
        source: "firewallManaged",
        has_payload: 1,
        event_count: 2,
        path_template: "//user/%3Csvg%20onload=alert(1)%3E",
      }),
      mkRow({
        incident_id: "inc_env_1",
        zone_name: "example.com",
        client_ip: "176.65.144.34",
        rule_id: "23548ee2",
        rule_description: "Version Control - Information Disclosure",
        path_template: "/api/.env",
        verdict: "LIKELY_TP",
        event_count: 8,
      }),
      mkRow({
        incident_id: "inc_env_2",
        zone_name: "example.com",
        client_ip: "176.65.144.34",
        rule_id: "c04705c7",
        rule_description: "Information Disclosure - File Extension",
        path_template: "/.env.bak",
        verdict: "LIKELY_TP",
        event_count: 9,
      }),
    ];

    expect(classifyAttackFamily(rows[0])).toBe("xss");
    expect(classifyAttackFamily(rows[3])).toBe("secret_vcs_probe");

    const campaigns = collapseIncidentRows(rows);
    expect(campaigns).toHaveLength(2);

    const xssCamp = campaigns.find((c) => c.attackFamily === "xss")!;
    expect(xssCamp.collapsedCount).toBe(3);
    expect(xssCamp.totalEvents).toBe(4);
    expect(xssCamp.representative.incident_id).toBe("inc_xss_managed");
    expect(xssCamp.distinctRules).toHaveLength(3);
    expect(xssCamp.distinctPaths).toHaveLength(2);

    const envCamp = campaigns.find((c) => c.attackFamily === "secret_vcs_probe")!;
    expect(envCamp.collapsedCount).toBe(2);
    expect(envCamp.totalEvents).toBe(17);
  });
});
