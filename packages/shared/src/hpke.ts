import { CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import type { HpkeKeyring } from "./types";

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Chacha20Poly1305(),
});

const HEADER_VERSION_V3 = 3;
const ENCAP_KEY_LEN = 32;
const LENGTH_FIELD_LEN = 8;
const HEADER_LEN = 1 + ENCAP_KEY_LEN + LENGTH_FIELD_LEN; // 41 bytes

export function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Parses Cloudflare's matched-data v3 wire format:
 *   byte[0]      = 0x03 (version)
 *   byte[1..33]  = 32-byte X25519 encapsulated ephemeral key
 *   byte[33..41] = 8-byte little-endian uint64 plaintext length
 *   byte[41..]   = ChaCha20-Poly1305 ciphertext + 16-byte tag
 */
export function parseMatchedDataEnvelope(payloadBase64: string): {
  version: number;
  encappedKey: ArrayBuffer;
  declaredLength: number;
  ciphertext: ArrayBuffer;
} | null {
  try {
    const raw = base64ToBytes(payloadBase64);
    if (raw.byteLength < HEADER_LEN + 16) return null;
    const version = raw[0];
    if (version !== HEADER_VERSION_V3) return null;

    const encappedKey = raw.slice(1, 1 + ENCAP_KEY_LEN).buffer;
    const lenView = new DataView(raw.buffer, raw.byteOffset + 1 + ENCAP_KEY_LEN, LENGTH_FIELD_LEN);
    const declaredLength = Number(lenView.getBigUint64(0, true));
    const ciphertext = raw.slice(HEADER_LEN).buffer;

    return { version, encappedKey, declaredLength, ciphertext };
  } catch {
    return null;
  }
}

/**
 * Encrypts a plaintext payload using Cloudflare's matched-data v3 wire format.
 * Primarily used for unit testing and synthetic probe generation.
 */
export async function encryptMatchedDataV3(
  plaintext: string,
  recipientPublicKeyBase64: string,
): Promise<string> {
  const pubBytes = base64ToBytes(recipientPublicKeyBase64);
  const recipientPublicKey = await suite.kem.importKey("raw", pubBytes.buffer as ArrayBuffer, true);
  const sender = await suite.createSenderContext({ recipientPublicKey });
  const ptBytes = new TextEncoder().encode(plaintext);
  const ctBuf = await sender.seal(ptBytes.buffer as ArrayBuffer);
  const ctBytes = new Uint8Array(ctBuf);
  const encBytes = new Uint8Array(sender.enc);

  const out = new Uint8Array(HEADER_LEN + ctBytes.byteLength);
  out[0] = HEADER_VERSION_V3;
  out.set(encBytes, 1);
  const lenView = new DataView(out.buffer, 1 + ENCAP_KEY_LEN, LENGTH_FIELD_LEN);
  lenView.setBigUint64(0, BigInt(ptBytes.byteLength), true);
  out.set(ctBytes, HEADER_LEN);

  return bytesToBase64(out);
}

/**
 * Parses a keyring secret value. Supports either:
 *   1. JSON keyring: {"activeKeyId":"k1","keys":{"k1":"<b64>","k0":"<b64>"}}
 *   2. Bare base64 32-byte X25519 private key string (single-key fallback)
 */
export function parseHpkeKeyring(secretValue: string): HpkeKeyring {
  const trimmed = secretValue.trim();
  if (trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed) as Partial<HpkeKeyring>;
    if (!parsed.keys || typeof parsed.keys !== "object" || Object.keys(parsed.keys).length === 0) {
      throw new Error("Invalid HPKE keyring JSON: missing keys map");
    }
    const activeKeyId =
      parsed.activeKeyId && parsed.keys[parsed.activeKeyId]
        ? parsed.activeKeyId
        : Object.keys(parsed.keys)[0];
    return { activeKeyId, keys: parsed.keys };
  }
  return { activeKeyId: "default", keys: { default: trimmed } };
}

/**
 * Isolate-reusable HPKE decryptor with CryptoKey caching and automatic key-rotation fallback.
 */
export class HpkeDecryptor {
  private readonly orderedKeyIds: string[];
  private readonly rawKeys: Record<string, string>;
  private readonly importedKeys = new Map<string, CryptoKey>();

  constructor(keyring: HpkeKeyring) {
    this.rawKeys = keyring.keys;
    const others = Object.keys(keyring.keys).filter((id) => id !== keyring.activeKeyId);
    this.orderedKeyIds = keyring.keys[keyring.activeKeyId]
      ? [keyring.activeKeyId, ...others]
      : others;
  }

  private async getCryptoKey(keyId: string): Promise<CryptoKey> {
    const cached = this.importedKeys.get(keyId);
    if (cached) return cached;
    const raw = base64ToBytes(this.rawKeys[keyId]);
    const imported = await suite.kem.importKey("raw", raw.buffer as ArrayBuffer, false);
    this.importedKeys.set(keyId, imported);
    return imported;
  }

  async decrypt(payloadBase64: string): Promise<string | null> {
    const envelope = parseMatchedDataEnvelope(payloadBase64);
    if (!envelope) return null;

    for (const keyId of this.orderedKeyIds) {
      try {
        const recipientKey = await this.getCryptoKey(keyId);
        const recipient = await suite.createRecipientContext({
          recipientKey,
          enc: envelope.encappedKey,
        });
        const pt = await recipient.open(envelope.ciphertext);
        return new TextDecoder().decode(pt);
      } catch {
        // Try next rotated key in keyring
      }
    }
    return null;
  }
}

/**
 * Extracts top-level matched field locations (e.g. ["http.request.uri", "http.request.body.raw"])
 * from Cloudflare's decrypted matched payload JSON, if valid JSON object.
 */
export function extractMatchedLocations(decrypted: string | null): string[] | null {
  if (!decrypted) return null;
  const trimmed = decrypted.trim();
  if (!trimmed.startsWith("{")) return null;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const keys = Object.keys(parsed as Record<string, unknown>);
      return keys.length > 0 ? keys : null;
    }
  } catch {
    // Plain-text matched payload (non-JSON)
  }
  return null;
}
