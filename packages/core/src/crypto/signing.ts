/**
 * Ed25519 signing for policy packs and threat shard bundles.
 * Enterprise integrity — every intel artifact is attributable.
 */

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "crypto";
import { createHash } from "crypto";

export interface KeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  publicKeyHex: string;
}

export interface SignedEnvelope<T> {
  schema_version: number;
  payload: T;
  content_sha256: string;
  signed_at: string;
  key_id: string;
  signature: string; // base64
}

export function generateSigningKeyPair(): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyHex = Buffer.from(
    publicKey.export({ type: "spki", format: "der" })
  ).toString("hex");
  return { publicKeyPem, privateKeyPem, publicKeyHex };
}

export function signPayload<T>(
  payload: T,
  privateKeyPem: string,
  keyId: string
): SignedEnvelope<T> {
  const serialized = canonicalJson(payload);
  const content_sha256 = createHash("sha256").update(serialized).digest("hex");
  const key = createPrivateKey(privateKeyPem);
  const signature = sign(null, Buffer.from(serialized), key).toString("base64");

  return {
    schema_version: 1,
    payload,
    content_sha256,
    signed_at: new Date().toISOString(),
    key_id: keyId,
    signature,
  };
}

export function verifyEnvelope<T>(
  envelope: SignedEnvelope<T>,
  publicKeyPem: string
): { ok: boolean; error?: string } {
  try {
    const serialized = canonicalJson(envelope.payload);
    const hash = createHash("sha256").update(serialized).digest("hex");
    if (hash !== envelope.content_sha256) {
      return { ok: false, error: "content hash mismatch" };
    }
    const key = createPublicKey(publicKeyPem);
    const ok = verify(
      null,
      Buffer.from(serialized),
      key,
      Buffer.from(envelope.signature, "base64")
    );
    return ok ? { ok: true } : { ok: false, error: "invalid signature" };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      sorted[key] = sortKeys(obj[key]);
    }
    return sorted;
  }
  return value;
}
