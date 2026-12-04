/**
 * Defense-in-depth Cloudflare Access RS256 JWT verification using Web Crypto.
 * Validates `Cf-Access-Jwt-Assertion` (or `CF_Authorization` cookie) against
 * `<ACCESS_TEAM_DOMAIN>/cdn-cgi/access/certs`, enforcing `aud`, `iss`, `exp`, `nbf`,
 * non-empty email claim, and optional allowed email domain.
 */

export interface VerifiedAccessIdentity {
  email: string;
  sub: string;
  iat: number;
  exp: number;
}

interface JwksPayload {
  keys?: Array<JsonWebKey & { kid?: string; alg?: string; kty?: string }>;
}

interface JwtHeader {
  alg?: string;
  kid?: string;
  typ?: string;
}

interface JwtClaims {
  aud?: string[] | string;
  iss?: string;
  email?: string;
  sub?: string;
  exp?: number;
  nbf?: number;
  iat?: number;
}

const JWKS_CACHE_TTL_MS = 10 * 60 * 1000;

interface CachedJwks {
  fetchedAt: number;
  keys: Map<string, CryptoKey>;
}

const jwksCache = new Map<string, CachedJwks>();

export function base64UrlToBytes(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const binary = atob(normalized + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function decodeJsonSegment<T>(segment: string): T | null {
  try {
    const bytes = base64UrlToBytes(segment);
    return JSON.parse(new TextDecoder().decode(bytes)) as T;
  } catch {
    return null;
  }
}

export function extractAccessJwt(request: Request): string | null {
  const headerJwt = request.headers.get("cf-access-jwt-assertion")?.trim();
  if (headerJwt) return headerJwt;

  const cookieHeader = request.headers.get("cookie");
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [rawName, ...rest] = part.split("=");
    if (rawName?.trim() === "CF_Authorization") {
      const value = rest.join("=").trim();
      if (value) return value;
    }
  }
  return null;
}

async function fetchJwksKeys(
  teamDomain: string,
  fetcher: typeof fetch = fetch,
  forceRefresh = false,
): Promise<Map<string, CryptoKey>> {
  const base = teamDomain.replace(/\/+$/, "");
  const cached = jwksCache.get(base);
  if (!forceRefresh && cached && Date.now() - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }

  const res = await fetcher(`${base}/cdn-cgi/access/certs`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) {
    throw new Error(`Failed fetching Access JWKS (${res.status})`);
  }
  const jwks = (await res.json()) as JwksPayload;
  const map = new Map<string, CryptoKey>();

  for (const jwk of jwks.keys ?? []) {
    if (!jwk.kid || jwk.kty !== "RSA") continue;
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    map.set(jwk.kid, key);
  }

  jwksCache.set(base, { fetchedAt: Date.now(), keys: map });
  return map;
}

export function clearJwksCache(): void {
  jwksCache.clear();
}

export async function verifyAccessJwt(
  token: string,
  options: {
    teamDomain: string;
    expectedAud: string;
    allowedEmailDomain?: string;
    nowSeconds?: number;
    fetcher?: typeof fetch;
    overrideKeys?: Map<string, CryptoKey>;
  },
): Promise<{ ok: true; identity: VerifiedAccessIdentity } | { ok: false; error: string }> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, error: "Malformed JWT structure" };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeJsonSegment<JwtHeader>(headerB64);
  const claims = decodeJsonSegment<JwtClaims>(payloadB64);
  if (!header || !claims) {
    return { ok: false, error: "Unparseable JWT header or claims" };
  }
  if (header.alg !== "RS256" || !header.kid) {
    return { ok: false, error: "Unsupported JWT algorithm or missing kid" };
  }

  // Validate issuer
  const expectedIss = options.teamDomain.replace(/\/+$/, "");
  if (claims.iss?.replace(/\/+$/, "") !== expectedIss) {
    return { ok: false, error: "JWT issuer mismatch" };
  }

  // Validate audience
  const audList = Array.isArray(claims.aud) ? claims.aud : claims.aud ? [claims.aud] : [];
  if (!audList.includes(options.expectedAud)) {
    return { ok: false, error: "JWT audience mismatch" };
  }

  // Validate temporal bounds (60s clock skew tolerance)
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || claims.exp + 60 < now) {
    return { ok: false, error: "JWT expired" };
  }
  if (typeof claims.nbf === "number" && claims.nbf - 60 > now) {
    return { ok: false, error: "JWT not yet valid" };
  }

  // Validate email & optional domain restriction
  const email = (claims.email ?? "").trim().toLowerCase();
  if (!email || !email.includes("@")) {
    return { ok: false, error: "JWT missing email claim" };
  }
  if (options.allowedEmailDomain) {
    const allowed = options.allowedEmailDomain.trim().toLowerCase();
    if (allowed && !email.endsWith(`@${allowed}`)) {
      return { ok: false, error: `Unauthorized email domain (requires @${allowed})` };
    }
  }

  // Lookup public signing key (with 1 forced JWKS refresh on kid miss for key rotation)
  let verifyKey: CryptoKey | undefined;
  if (options.overrideKeys) {
    verifyKey = options.overrideKeys.get(header.kid);
  } else {
    const keys = await fetchJwksKeys(expectedIss, options.fetcher);
    verifyKey = keys.get(header.kid);
    if (!verifyKey) {
      const refreshed = await fetchJwksKeys(expectedIss, options.fetcher, true);
      verifyKey = refreshed.get(header.kid);
    }
  }
  if (!verifyKey) {
    return { ok: false, error: "Unknown JWT signing key (kid)" };
  }

  // Cryptographic RS256 signature verification
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = base64UrlToBytes(sigB64);
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    verifyKey,
    signature.buffer as ArrayBuffer,
    signingInput.buffer as ArrayBuffer,
  );
  if (!valid) {
    return { ok: false, error: "Invalid JWT cryptographic signature" };
  }

  return {
    ok: true,
    identity: {
      email,
      sub: claims.sub ?? email,
      iat: claims.iat ?? now,
      exp: claims.exp,
    },
  };
}
