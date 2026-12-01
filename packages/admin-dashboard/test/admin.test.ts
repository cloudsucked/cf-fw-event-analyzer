import { describe, expect, it } from "vitest";
import { verifyAccessJwt } from "../src/worker/access-auth";
import { buildOnboardingZip, buildPrefilledEnvFile } from "../src/worker/onboarding-bundle";
import { parseTelemetryWindow, windowToMinutes } from "../src/worker/telemetry";
import { buildZipArchive, crc32 } from "../src/worker/zip";

function toBase64Url(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function signJwt(
  privateKey: CryptoKey,
  kid: string,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = toBase64Url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
  const payload = toBase64Url(JSON.stringify(claims));
  const data = new TextEncoder().encode(`${header}.${payload}`);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, data);
  return `${header}.${payload}.${toBase64Url(new Uint8Array(sig))}`;
}

describe("admin-dashboard PKZIP archive & onboarding bundle", () => {
  it("computes IEEE CRC-32 accurately", () => {
    const check = crc32(new TextEncoder().encode("123456789"));
    expect(check).toBe(0xcbf43926);
  });

  it("produces a valid PKZIP archive preserving Unix +x permissions on scripts", () => {
    const bytes = buildZipArchive([
      { name: "dir/run.sh", content: "#!/usr/bin/env bash\necho ok\n", executable: true },
      { name: "dir/README.md", content: "# Hello\n" },
    ]);

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    // Local header signature PK\x03\x04
    expect(view.getUint32(0, true)).toBe(0x04034b50);
    // EOCD signature at end - 22
    const eocdOffset = bytes.length - 22;
    expect(view.getUint32(eocdOffset, true)).toBe(0x06054b50);
    expect(view.getUint16(eocdOffset + 8, true)).toBe(2); // 2 entries

    // Verify Unix executable mode 0o100755 in central directory entry 0
    const cdOffset = view.getUint32(eocdOffset + 16, true);
    expect(view.getUint32(cdOffset, true)).toBe(0x02014b50);
    const extAttrs = view.getUint32(cdOffset + 38, true);
    expect((extAttrs >>> 16) & 0o777).toBe(0o755);
  });

  it("includes pre-filled onboard.env when includeSecret=true and omits secret when includeSecret=false", () => {
    const withSecret = buildOnboardingZip({
      includeSecret: true,
      ingestEndpoint: "https://logpush.example.com",
      hpkePublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      ingestSecret: "super-live-ingest-secret-123",
    });
    expect(withSecret.filename).toBe("waf-analyzer-onboarding-ready.zip");
    expect(withSecret.fileCount).toBe(13);
    const decodedReady = new TextDecoder().decode(withSecret.bytes);
    expect(decodedReady).toContain("waf-analyzer-onboarding/onboard.env");
    expect(decodedReady).toContain('INGEST_SECRET="super-live-ingest-secret-123"');
    expect(decodedReady).toContain("waf-analyzer-onboarding/onboard.sh");
    expect(decodedReady).toContain("waf-analyzer-onboarding/terraform/main.tf");

    const templateOnly = buildOnboardingZip({
      includeSecret: false,
      ingestEndpoint: "https://logpush.example.com",
      hpkePublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      ingestSecret: "super-live-ingest-secret-123",
    });
    expect(templateOnly.filename).toBe("waf-analyzer-onboarding-template.zip");
    expect(templateOnly.fileCount).toBe(12);
    const decodedTemplate = new TextDecoder().decode(templateOnly.bytes);
    expect(decodedTemplate).not.toContain("super-live-ingest-secret-123");

    const envText = buildPrefilledEnvFile({
      includeSecret: true,
      ingestEndpoint: "https://logpush.example.com",
      hpkePublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      ingestSecret: "abc",
    });
    expect(envText).toContain('INGEST_ENDPOINT="https://logpush.example.com"');
    expect(envText).toContain('HPKE_PUBLIC_KEY="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="');
  });
});

describe("admin-dashboard Access RS256 JWT verification & telemetry helpers", () => {
  it("verifies valid RS256 Access JWTs and rejects wrong audience or tampered signatures", async () => {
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
    const overrideKeys = new Map<string, CryptoKey>([["kid-admin-1", keyPair.publicKey]]);
    const now = 1_800_000_000;

    const validJwt = await signJwt(keyPair.privateKey, "kid-admin-1", {
      iss: "https://acme-sec.cloudflareaccess.com",
      aud: ["2222222222222222222222222222222222222222222222222222222222222222"],
      email: "admin@example.com",
      sub: "user-123",
      iat: now - 10,
      exp: now + 3600,
    });

    const ok = await verifyAccessJwt(validJwt, {
      teamDomain: "https://acme-sec.cloudflareaccess.com",
      expectedAud: "2222222222222222222222222222222222222222222222222222222222222222",
      nowSeconds: now,
      overrideKeys,
    });
    expect(ok).toEqual({
      ok: true,
      identity: {
        email: "admin@example.com",
        sub: "user-123",
        iat: now - 10,
        exp: now + 3600,
      },
    });

    const wrongAud = await verifyAccessJwt(validJwt, {
      teamDomain: "https://acme-sec.cloudflareaccess.com",
      expectedAud: "different-aud",
      nowSeconds: now,
      overrideKeys,
    });
    expect(wrongAud.ok).toBe(false);

    const tampered = `${validJwt.slice(0, -4)}AAAA`;
    const badSig = await verifyAccessJwt(tampered, {
      teamDomain: "https://acme-sec.cloudflareaccess.com",
      expectedAud: "2222222222222222222222222222222222222222222222222222222222222222",
      nowSeconds: now,
      overrideKeys,
    });
    expect(badSig.ok).toBe(false);
  });

  it("parses telemetry windows cleanly", () => {
    expect(parseTelemetryWindow("5m")).toBe("5m");
    expect(parseTelemetryWindow("60m")).toBe("60m");
    expect(parseTelemetryWindow("24h")).toBe("24h");
    expect(parseTelemetryWindow("7d")).toBe("7d");
    expect(parseTelemetryWindow("invalid")).toBe("60m");
    expect(windowToMinutes("5m")).toBe(5);
    expect(windowToMinutes("60m")).toBe(60);
    expect(windowToMinutes("24h")).toBe(1440);
    expect(windowToMinutes("7d")).toBe(10080);
  });
});
