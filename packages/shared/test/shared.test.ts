import crypto from "node:crypto";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CF_MANAGED_RULESET_ID,
  HpkeDecryptor,
  OWASP_CRS_RULESET_ID,
  OWASP_INBOUND_ANOMALY_RULE_ID,
  chunkByJsonBytes,
  chunkedDelete,
  computeOwaspBreakdown,
  d1ReadSession,
  encryptMatchedDataV3,
  extractMatchedLocations,
  normalizePathTemplate,
  parseCanaryRef,
  parseHpkeKeyring,
  resolveHotCacheDb,
  resolveManagedRulesetName,
  timingSafeEqualStr,
  toEventDate,
  toIsoTimestamp,
} from "../src/index";
import { loadDeploymentManifest, stripYamlComment } from "../../../deployments/load-manifest.mjs";

describe("@firewall-analyzer/shared HPKE matched-payload decryption", () => {
  it("decrypts Cloudflare's official matched-data-cli v3 test vector verbatim", async () => {
    // Official vector from https://developers.cloudflare.com/waf/payload-logging/command-line/decrypt-payload/
    const privateKeyBase64 = "uBS5eBttHrqkdY41kbZPdvYnNz8Vj0TvKIUpjB1y/GA=";
    const encryptedBase64 =
      "AzTY6FHajXYXuDMUte82wrd+1n5CEHPoydYiyd3FMg5IEQAAAAAAAAA0lOhGXBclw8pWU5jbbYuepSIJN5JohTtZekLliJBlVWk=";

    const decryptor = new HpkeDecryptor(parseHpkeKeyring(privateKeyBase64));
    const plaintext = await decryptor.decrypt(encryptedBase64);
    expect(plaintext).toBe("test matched data");
  });

  it("supports keyring rotation (active key + previous key fallback) and extracts matched locations", async () => {
    const kp1 = crypto.generateKeyPairSync("x25519");
    const kp2 = crypto.generateKeyPairSync("x25519");

    const pub1 = Buffer.from(kp1.publicKey.export({ format: "jwk" }).x!, "base64url").toString("base64");
    const priv1 = Buffer.from(kp1.privateKey.export({ format: "jwk" }).d!, "base64url").toString("base64");
    const pub2 = Buffer.from(kp2.publicKey.export({ format: "jwk" }).x!, "base64url").toString("base64");
    const priv2 = Buffer.from(kp2.privateKey.export({ format: "jwk" }).d!, "base64url").toString("base64");

    const keyring = parseHpkeKeyring(
      JSON.stringify({ activeKeyId: "k2", keys: { k1: priv1, k2: priv2 } }),
    );
    const decryptor = new HpkeDecryptor(keyring);

    const samplePayload = JSON.stringify({
      "http.request.uri": { before: "/admin", content: "/.git/", after: "config" },
      "http.request.body.raw": { content: "' OR 1=1--" },
    });

    // Encrypted with older key k1 -> still decrypts cleanly via fallback
    const ctOld = await encryptMatchedDataV3(samplePayload, pub1);
    const ptOld = await decryptor.decrypt(ctOld);
    expect(ptOld).toBe(samplePayload);
    expect(extractMatchedLocations(ptOld)).toEqual(["http.request.uri", "http.request.body.raw"]);

    // Encrypted with active key k2
    const ctNew = await encryptMatchedDataV3(samplePayload, pub2);
    expect(await decryptor.decrypt(ctNew)).toBe(samplePayload);

    // Malformed payload returns null safely without throwing
    expect(await decryptor.decrypt("not-valid-base64!!!")).toBeNull();
  });
});

describe("@firewall-analyzer/shared normalization & chunking", () => {
  it("normalizes UUIDs, numeric IDs, and long hex hashes into path templates", () => {
    expect(
      normalizePathTemplate("/api/v2/users/123456/orders/550e8400-e29b-41d4-a716-446655440000/blob/deadbeef0123456789abcdef?foo=bar"),
    ).toBe("/api/v2/users/:id/orders/:uuid/blob/:hex");
    expect(normalizePathTemplate("")).toBe("/");
  });

  it("parses canary rule refs in both slug-first and severity-first formats", () => {
    expect(parseCanaryRef("canary:recon:sensitive_dot_and_vcs:crit")).toEqual({
      category: "recon",
      severity: "critical",
      slug: "sensitive_dot_and_vcs",
    });
    expect(parseCanaryRef("canary:scanner:protocol_and_header_anomalies:med")).toEqual({
      category: "scanner",
      severity: "medium",
      slug: "protocol_and_header_anomalies",
    });
    expect(parseCanaryRef("canary:recon:high:env_secrets_probe")).toEqual({
      category: "recon",
      severity: "high",
      slug: "env_secrets_probe",
    });
    expect(parseCanaryRef("canary_recon_sensitive_dot_and_vcs_crit")).toEqual({
      category: "recon",
      severity: "critical",
      slug: "sensitive_dot_and_vcs",
    });
    expect(parseCanaryRef("canary:recon:sensitive_dot_and_vcs:crit | VCS probes")).toEqual({
      category: "recon",
      severity: "critical",
      slug: "sensitive_dot_and_vcs",
    });
    expect(parseCanaryRef("normal-rule-ref")).toBeNull();
  });

  it("normalizes RFC3339, Unix seconds, ms, and nanosecond timestamps", () => {
    expect(toIsoTimestamp("2026-11-26T10:00:00Z")).toBe("2026-11-26T10:00:00.000Z");
    expect(toIsoTimestamp(1795687200000000000)).toBe("2026-11-26T10:00:00.000Z");
    expect(toIsoTimestamp(1795687200)).toBe("2026-11-26T10:00:00.000Z");
    expect(toEventDate("2026-11-26T10:00:00.000Z")).toBe("2026-11-26");
  });

  it("chunks records below max byte size and compares secrets in constant time", async () => {
    const items = Array.from({ length: 10 }, (_, i) => ({ id: i, pad: "x".repeat(40) }));
    const chunks = chunkByJsonBytes(items, 150);
    expect(chunks.length).toBeGreaterThan(2);
    expect(chunks.flat()).toHaveLength(10);

    expect(await timingSafeEqualStr("secret-abc", "secret-abc")).toBe(true);
    expect(await timingSafeEqualStr("secret-abc", "secret-abd")).toBe(false);
    expect(await timingSafeEqualStr("short", "much-longer-string")).toBe(false);
  });

  it("resolves Managed Ruleset names and computes additive OWASP PL1-PL4 breakdown", () => {
    expect(resolveManagedRulesetName(CF_MANAGED_RULESET_ID)).toEqual({
      rulesetId: CF_MANAGED_RULESET_ID,
      rulesetName: "Cloudflare Managed",
    });
    expect(resolveManagedRulesetName(null, OWASP_INBOUND_ANOMALY_RULE_ID)).toEqual({
      rulesetId: OWASP_CRS_RULESET_ID,
      rulesetName: "OWASP Core",
    });
    expect(resolveManagedRulesetName(null, "abc", "942100: SQL Injection via libinjection")).toEqual({
      rulesetId: OWASP_CRS_RULESET_ID,
      rulesetName: "OWASP Core",
    });

    const bd = computeOwaspBreakdown(
      [
        { rule_id: "r-pl1-a", description: "942100: SQLi", paranoia_level: 1, increment: 5 },
        { rule_id: "r-pl1-b", description: "941100: XSS", paranoia_level: 1, increment: 5 },
        { rule_id: "r-pl2-a", description: "942200: SQLi PL2", paranoia_level: 2, increment: 5 },
        { rule_id: "r-pl2-b", description: "920230: Encoding PL2", paranoia_level: 2, increment: 3 },
        { rule_id: "r-pl3-a", description: "942330: SQLi PL3", paranoia_level: 3, increment: 5 },
        { rule_id: "r-pl4-a", description: "942430: SQLi PL4", paranoia_level: 4, increment: 3 },
      ],
      26,
      25,
    );
    expect(bd.total).toBe(26);
    expect(bd.threshold).toBe(25);
    expect(bd.per_level).toEqual({ pl1: 10, pl2: 8, pl3: 5, pl4: 3, unknown: 0 });
    // Additive cumulative paranoia levels: PL1=10, PL2=18, PL3=23, PL4=26
    expect(bd.cumulative).toEqual({ pl1: 10, pl2: 18, pl3: 23, pl4: 26 });
    expect(bd.matched_rules).toHaveLength(6);
  });
});

describe("@firewall-analyzer/shared D1 helpers & deployment manifest loader", () => {
  it("uses withSession('first-unconstrained') when available and falls back otherwise", () => {
    const replicaSession = { prepare: () => null, batch: async () => [] };
    let receivedConstraint: string | undefined;
    const dbWithReplica = {
      prepare: () => null,
      batch: async () => [],
      withSession(c?: string) {
        receivedConstraint = c;
        return replicaSession;
      },
    };
    expect(d1ReadSession(dbWithReplica)).toBe(replicaSession);
    expect(receivedConstraint).toBe("first-unconstrained");

    const plainDb = { prepare: () => null, batch: async () => [] };
    expect(d1ReadSession(plainDb)).toBe(plainDb);
  });

  it("resolves HOT_CACHE_DB when bound and falls back to OPS_DB", () => {
    const ops = { id: "ops" };
    const hot = { id: "hot" };
    expect(resolveHotCacheDb({ OPS_DB: ops })).toBe(ops);
    expect(resolveHotCacheDb({ OPS_DB: ops, HOT_CACHE_DB: hot })).toBe(hot);
  });

  it("chunkedDelete loops until changes < chunkSize or maxChunks reached", async () => {
    const deletedSeq = [2000, 2000, 350];
    let calls = 0;
    const mockDb = {
      prepare: () => ({
        bind: () => ({
          run: async () => ({ meta: { changes: deletedSeq[calls++] ?? 0 } }),
        }),
      }),
    };
    const total = await chunkedDelete(mockDb, "DELETE FROM t WHERE rowid IN (SELECT rowid FROM t LIMIT 2000)", [1], 2000, 10);
    expect(total).toBe(4350);
    expect(calls).toBe(3);
  });

  it("strips YAML comments only outside quotes and validates deployment manifests", () => {
    expect(stripYamlComment('  key: "value # not a comment" # trailing comment')).toBe(
      '  key: "value # not a comment"',
    );
    expect(stripYamlComment("  key: 'single # kept' # strip me")).toBe("  key: 'single # kept'");
    expect(stripYamlComment("  plain: abc # comment")).toBe("  plain: abc");

    // Example manifest parses cleanly in non-strict mode with scaling defaults
    const orgManifestPath = path.resolve(__dirname, "../../../deployments/organization.example.yaml");
    const org = loadDeploymentManifest({
      manifestPath: orgManifestPath,
      strict: false,
    });
    expect(org.env).toBe("org-prod");
    expect(org.workflowConcurrencyLimit).toBeGreaterThan(0);
    expect(org.queueMaxConcurrency).toBeGreaterThan(0);
    expect(org.workerCpuMs).toBeGreaterThanOrEqual(30000);
    expect(org.maxWorkflowsPerBatch).toBeGreaterThan(0);

    // Strict mode rejects unreplaced placeholders in example manifests
    expect(() =>
      loadDeploymentManifest({
        manifestPath: orgManifestPath,
        strict: true,
      }),
    ).toThrow(/unreplaced placeholder/i);
  });
});
