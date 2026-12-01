import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import type { IngestEnv } from "../src/env";

const OFFICIAL_PRIV_KEY = "uBS5eBttHrqkdY41kbZPdvYnNz8Vj0TvKIUpjB1y/GA=";
const OFFICIAL_ENCRYPTED =
  "AzTY6FHajXYXuDMUte82wrd+1n5CEHPoydYiyd3FMg5IEQAAAAAAAAA0lOhGXBclw8pWU5jbbYuepSIJN5JohTtZekLliJBlVWk=";

function createMockEnv() {
  const firewallSent: Record<string, unknown>[] = [];
  const httpSent: Record<string, unknown>[] = [];
  const d1Batches: unknown[][] = [];
  const queueBatches: unknown[][] = [];

  const mockStmt = {
    bind: vi.fn((...args: unknown[]) => ({ args })),
  };

  const env: IngestEnv = {
    FIREWALL_STREAM: {
      send: vi.fn(async (rows) => {
        firewallSent.push(...rows);
      }),
    },
    HTTP_STREAM: {
      send: vi.fn(async (rows) => {
        httpSent.push(...rows);
      }),
    },
    OPS_DB: {
      prepare: vi.fn(() => mockStmt),
      batch: vi.fn(async (stmts: unknown[]) => {
        d1Batches.push(stmts);
        return [];
      }),
    } as unknown as D1Database,
    TRIAGE_QUEUE: {
      sendBatch: vi.fn(async (msgs: unknown[]) => {
        queueBatches.push(msgs);
      }),
    } as unknown as IngestEnv["TRIAGE_QUEUE"],
    LOGPUSH_INGEST_SECRET: {
      get: vi.fn(async () => "top-secret-ingest-token"),
    },
    HPKE_KEYRING: {
      get: vi.fn(async () =>
        JSON.stringify({
          activeKeyId: "k1",
          keys: { k1: OFFICIAL_PRIV_KEY },
        }),
      ),
    },
    DEFAULT_ACCOUNT_ID: "00000000000000000000000000000001",
  };

  return { env, firewallSent, httpSent, d1Batches, queueBatches };
}

describe("waf-analyzer-ingest worker", () => {
  it("serves /healthz and rejects unauthorized POST requests", async () => {
    const { env } = createMockEnv();

    const health = await worker.fetch(new Request("https://logpush.example.com/healthz"), env);
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true, service: "waf-analyzer-ingest" });

    const unauth = await worker.fetch(
      new Request("https://logpush.example.com/v1/firewall-events", {
        method: "POST",
        body: "{}",
      }),
      env,
    );
    expect(unauth.status).toBe(401);
  });

  it("accepts Cloudflare Logpush ownership test probes cleanly", async () => {
    const { env, firewallSent } = createMockEnv();
    const res = await worker.fetch(
      new Request("https://logpush.example.com/v1/firewall-events", {
        method: "POST",
        headers: {
          Authorization: "Bearer top-secret-ingest-token",
          "Content-Encoding": "gzip",
        },
        body: JSON.stringify({ content: "test" }),
      }),
      env,
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ok: true, testProbe: true });
    expect(firewallSent).toHaveLength(0);
  });

  it("ingests gzipped firewall_events, decrypts HPKE payloads, aggregates canaries, and queues Managed WAF events", async () => {
    const { env, firewallSent, d1Batches, queueBatches } = createMockEnv();

    const ndjson = [
      // 1. Managed WAF event with encrypted matched payload
      JSON.stringify({
        Datetime: "2026-11-26T10:15:00Z",
        ZoneName: "example.com",
        RayID: "ray-waf-1",
        Action: "managed_challenge",
        Source: "firewallManaged",
        RuleID: "rule-sqli-1",
        ClientIP: "198.51.100.42",
        ClientRequestPath: "/api/users/42/profile",
        WAFAttackScore: 12,
        Metadata: {
          encrypted_matched_data: OFFICIAL_ENCRYPTED,
          ruleset_version: "88",
        },
      }),
      // 2. Two canary hits from the same IP -> should collapse to 1 D1 upsert with hit_count=2
      JSON.stringify({
        Datetime: "2026-11-26T10:15:01Z",
        ZoneName: "example.com",
        RayID: "ray-can-1",
        Action: "log",
        Source: "firewallCustom",
        RuleID: "rule-can-1",
        Ref: "canary:recon:high:env_secrets_probe",
        ClientIP: "198.51.100.42",
        ClientRequestPath: "/.env",
      }),
      JSON.stringify({
        Datetime: "2026-11-26T10:15:02Z",
        ZoneName: "example.com",
        RayID: "ray-can-2",
        Action: "log",
        Source: "firewallCustom",
        RuleID: "rule-can-2",
        Ref: "canary:recon:critical:git_config_probe",
        ClientIP: "198.51.100.42",
        ClientRequestPath: "/.git/config",
      }),
      // 3. Custom block rule even with low WAFAttackScore & payload -> streams to Basin, NEVER queued for triage
      JSON.stringify({
        Datetime: "2026-11-26T10:15:03Z",
        ZoneName: "app.example.com",
        RayID: "ray-custom-1",
        Action: "block",
        Source: "firewallCustom",
        RuleID: "rule-custom-block",
        Description: "Custom zone block rule",
        ClientIP: "198.51.100.42",
        ClientRequestPath: "/admin",
        WAFAttackScore: 8,
        Metadata: {
          encrypted_matched_data: OFFICIAL_ENCRYPTED,
        },
      }),
    ].join("\n");

    const gz = gzipSync(Buffer.from(ndjson, "utf8"));
    const res = await worker.fetch(
      new Request("https://logpush.example.com/v1/firewall-events", {
        method: "POST",
        headers: {
          Authorization: "Bearer top-secret-ingest-token",
          "Content-Encoding": "gzip",
        },
        body: gz,
      }),
      env,
    );

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      received: 4,
      streamed: 4,
      decryptedPayloads: 2,
      canaryRollups: 1,
      triageQueuedEvents: 1,
      triageQueueMessages: 1,
    });

    // Verify decrypted payload landed in Basin row and ciphertext was NOT leaked into extra_json
    const wafRow = firewallSent.find((r) => r.ray_id === "ray-waf-1")!;
    expect(wafRow.matched_data_decrypted).toBe("test matched data");
    expect(wafRow.has_matched_payload).toBe(true);
    expect(wafRow.path_template).toBe("/api/users/:id/profile");
    expect(String(wafRow.extra_json)).not.toContain("encrypted_matched_data");

    // Verify D1 received 1 canary batch (1 collapsed row) + 1 ingest_metrics_1m batch (2 zones)
    expect(d1Batches).toHaveLength(2);
    expect(d1Batches[0]).toHaveLength(1);
    expect(d1Batches[1]).toHaveLength(2);

    // Verify Queue received only the Managed WAF event (not pure canary probes)
    expect(queueBatches).toHaveLength(1);
    expect(queueBatches[0]).toHaveLength(1);
  });

  it("ingests http_requests, deduplicates security-tagged RayIDs (including log-only SecurityRuleIDs) into D1", async () => {
    const { env, httpSent, d1Batches } = createMockEnv();

    const ndjson = [
      // Duplicate (zone, rule, ip) pair -> deduplicated to 1 D1 row while both go to Basin
      JSON.stringify({
        EdgeStartTimestamp: 1795687200000000000,
        ZoneName: "example.com",
        RayID: "ray-http-1",
        ClientIP: "198.51.100.42",
        ClientRequestPath: "/login",
        BotScore: 5,
        BotDetectionTags: ["automated"],
        JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
        SecurityRuleIDs: ["rule-log-only-1"],
      }),
      JSON.stringify({
        EdgeStartTimestamp: 1795687205000000000,
        ZoneName: "example.com",
        RayID: "ray-http-2",
        ClientIP: "198.51.100.42",
        ClientRequestPath: "/login",
        BotScore: 4,
        SecurityRuleIDs: ["rule-log-only-1"],
      }),
      // Non-security 404 noise -> goes to Basin, NOT cached in D1 hot_ray_context
      JSON.stringify({
        EdgeStartTimestamp: 1795687206000000000,
        ZoneName: "example.com",
        RayID: "ray-http-3",
        ClientIP: "203.0.113.9",
        ClientRequestPath: "/favicon.ico",
        EdgeResponseStatus: 404,
      }),
    ].join("\n");

    const res = await worker.fetch(
      new Request("https://logpush.example.com/v1/http-requests", {
        method: "POST",
        headers: { Authorization: "Bearer top-secret-ingest-token" },
        body: ndjson,
      }),
      env,
    );

    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({
      ok: true,
      received: 3,
      streamed: 3,
      hotRayContextsCached: 1,
    });
    expect(httpSent).toHaveLength(3);
    // 1 hot_ray_context batch (1 deduped row) + 1 ingest_metrics_1m batch (1 zone)
    expect(d1Batches).toHaveLength(2);
    expect(d1Batches[0]).toHaveLength(1);
    expect(d1Batches[1]).toHaveLength(1);
  });

  it("folds per-RayID OWASP score sub-rules onto terminal 949110 triage event", async () => {
    const { env, queueBatches } = createMockEnv();
    const ndjson = [
      JSON.stringify({
        Datetime: "2026-11-27T01:00:00Z",
        ZoneName: "app.example.com",
        RayID: "ray-owasp-1",
        Action: "score",
        Source: "firewallManaged",
        RuleID: "8ac8bc2a661e475d940980f9317f28e1",
        Description: "911100: Method is not allowed by policy",
        ClientIP: "198.51.100.77",
        ClientRequestPath: "/search",
        Metadata: {
          ruleset_id: "4814384a9e5d4991b9815dcfc25d2f1f",
          score_increment: 5,
          categories: ["paranoia-level-1"],
        },
      }),
      JSON.stringify({
        Datetime: "2026-11-27T01:00:00Z",
        ZoneName: "app.example.com",
        RayID: "ray-owasp-1",
        Action: "managed_challenge",
        Source: "firewallManaged",
        RuleID: "6179ae15870a4bb7b2d480d4843b323c",
        Description: "949110: Inbound Anomaly Score Exceeded",
        ClientIP: "198.51.100.77",
        ClientRequestPath: "/search",
        Metadata: {
          ruleset_id: "4814384a9e5d4991b9815dcfc25d2f1f",
          score: 45,
          score_threshold: 40,
        },
      }),
    ].join("\n");

    const res = await worker.fetch(
      new Request("https://logpush.example.com/v1/firewall-events", {
        method: "POST",
        headers: { Authorization: "Bearer top-secret-ingest-token" },
        body: ndjson,
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    // Only 1 triage event (949110), with sub-rule folded inside owasp_subrules!
    expect(body.triageQueuedEvents).toBe(1);
    const queued = (queueBatches[0] as Array<{ body: { events: Array<Record<string, unknown>> } }>)[0].body.events[0];
    expect(queued.rule_id).toBe("6179ae15870a4bb7b2d480d4843b323c");
    expect(queued.ruleset_name).toBe("OWASP Core");
    expect(queued.owasp_score).toBe(45);
    expect(queued.owasp_threshold).toBe(40);
    expect(Array.isArray(queued.owasp_subrules)).toBe(true);
    expect((queued.owasp_subrules as unknown[]).length).toBe(1);
  });

  it("extracts Cloudflare real OWASP score_total and score_rules array directly from terminal 949110 Metadata", async () => {
    const { env, queueBatches } = createMockEnv();
    const ndjson = JSON.stringify({
      Datetime: "2026-11-27T06:49:58Z",
      ZoneName: "shop.example.org",
      RayID: "9900aabbccddeeff",
      Action: "log",
      Source: "firewallManaged",
      RuleID: "6179ae15870a4bb7b2d480d4843b323c",
      Description: "949110: Inbound Anomaly Score Exceeded",
      ClientIP: "198.51.100.88",
      ClientRequestPath: "/",
      Metadata: {
        ruleset_id: "4814384a9e5d4991b9815dcfc25d2f1f",
        score_total: "47",
        score_rules: JSON.stringify([
          "a6be45d4905042b9964ff81dc12e41d2",
          "405028a67bf44e56b896558f6e8a82b0",
        ]),
      },
    });

    const res = await worker.fetch(
      new Request("https://logpush.example.com/v1/firewall-events", {
        method: "POST",
        headers: { Authorization: "Bearer top-secret-ingest-token" },
        body: ndjson,
      }),
      env,
    );
    expect(res.status).toBe(200);
    const queued = (queueBatches[0] as Array<{ body: { events: Array<Record<string, unknown>> } }>)[0].body.events[0];
    expect(queued.owasp_score).toBe(47);
    expect(queued.owasp_subrules).toHaveLength(2);
  });

  it("archives non-WAF firewallManaged events (AI Crawl Control / Bot Preference Sync) without queueing triage", async () => {
    const { env, firewallSent, queueBatches } = createMockEnv();
    const ndjson = JSON.stringify({
      Datetime: "2026-11-28T23:33:21Z",
      ZoneName: "shop.example.org",
      RayID: "9900aabbccddeef0",
      Action: "block",
      Source: "firewallManaged",
      RuleID: "6f906b86376f49cea265be5acc45b807",
      Description: "Block AI training crawlers for Bot Preference Sync disallow",
      ClientIP: "198.51.100.12",
      ClientRequestPath: "/",
    });

    const res = await worker.fetch(
      new Request("https://logpush.example.com/v1/firewall-events", {
        method: "POST",
        headers: { Authorization: "Bearer top-secret-ingest-token" },
        body: ndjson,
      }),
      env,
    );
    expect(res.status).toBe(200);
    expect(firewallSent).toHaveLength(1);
    expect(queueBatches).toHaveLength(0);
  });

  it("prunes expired D1 rows on scheduled trigger", async () => {
    const { env, d1Batches } = createMockEnv();
    await worker.scheduled({} as ScheduledController, env);
    expect(d1Batches).toHaveLength(1);
    expect(d1Batches[0]).toHaveLength(7);
  });
});
