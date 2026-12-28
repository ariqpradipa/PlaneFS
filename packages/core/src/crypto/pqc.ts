// Post-Quantum Cryptography (PQC) Hybrid Suite — NIST FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65)
// Zero native dependencies — runs identically on Cloudflare Workers Free (workerd), Bun Docker, and Node.
// - Key Wrapping (pfk2): Hybrid ML-KEM-768 + Classical KEK via HKDF-SHA-512 dual-PRF combiner + AES-256-GCM.
//   Protects all Tenant TKEKs, Object DEKs, Bot Tokens, and S3 Secret Keys against Harvest-Now-Decrypt-Later (HNDL).
// - Digital Signatures: NIST FIPS 204 ML-DSA-65 for tamper-evident audit chains & Telegram DR manifest snapshots.

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { base64ToBytes, bytesToBase64, randomBytes, sha256Hex } from "./hash.js";

export const PQC_SUITE_INFO = {
  pqcReady: true,
  kemAlgorithm: "ML-KEM-768 (NIST FIPS 203) + AES-256-GCM Hybrid",
  kemEnvelopePrefix: "pfk2",
  signatureAlgorithm: "ML-DSA-65 (NIST FIPS 204)",
  bulkCipher: "PFENC1 AES-256-GCM (128-bit Post-Quantum Symmetric)",
  kdfAlgorithm: "HKDF-SHA-512",
  transportPqc: "TLS 1.3 (X25519MLKEM768 on Cloudflare Edge)",
} as const;

const KEM_CACHE = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
const DSA_CACHE = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
const MAX_KEYPAIR_CACHE = 64;

function putBounded<K, V>(map: Map<K, V>, key: K, val: V) {
  if (map.size >= MAX_KEYPAIR_CACHE) {
    const first = map.keys().next().value;
    if (first !== undefined) map.delete(first);
  }
  map.set(key, val);
}

export async function deriveHkdfSha512(
  ikm: Uint8Array,
  salt: string | Uint8Array,
  info: string,
  lengthBytes: number,
): Promise<Uint8Array> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    ikm.slice().buffer as ArrayBuffer,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const saltBytes = typeof salt === "string" ? enc.encode(salt) : salt;
  const infoBytes = enc.encode(info);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-512",
      salt: saltBytes.slice().buffer as ArrayBuffer,
      info: infoBytes.slice().buffer as ArrayBuffer,
    },
    baseKey,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Deterministically derives a NIST FIPS 203 ML-KEM-768 keypair from a 32-byte KEK using HKDF-SHA-512.
 * Cached in-memory per KEK fingerprint so per-key wrap/unwrap costs ~0.3 ms (Cloudflare Free 10 ms CPU safe!).
 */
export async function getMlKem768KeyPair(kekBytes: Uint8Array): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }> {
  const cacheKey = await sha256Hex(kekBytes);
  const cached = KEM_CACHE.get(cacheKey);
  if (cached) return cached;
  const seed64 = await deriveHkdfSha512(kekBytes, "planefs-pqc-kem-salt-v1", "ML-KEM-768-KEYGEN-V1", 64);
  const kp = ml_kem768.keygen(seed64);
  putBounded(KEM_CACHE, cacheKey, kp);
  return kp;
}

/**
 * Deterministically derives a NIST FIPS 204 ML-DSA-65 signing keypair from a 32-byte Master KEK.
 */
export async function getMlDsa65KeyPair(masterKeyBytes: Uint8Array): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }> {
  const cacheKey = await sha256Hex(masterKeyBytes);
  const cached = DSA_CACHE.get(cacheKey);
  if (cached) return cached;
  const seed32 = await deriveHkdfSha512(masterKeyBytes, "planefs-pqc-dsa-salt-v1", "ML-DSA-65-KEYGEN-V1", 32);
  const kp = ml_dsa65.keygen(seed32);
  putBounded(DSA_CACHE, cacheKey, kp);
  return kp;
}

async function combineHybridWrappingKey(
  classicalKek: Uint8Array,
  pqcSharedSecret: Uint8Array,
  kekVersion: number | string,
): Promise<Uint8Array> {
  const combined = new Uint8Array(classicalKek.length + pqcSharedSecret.length);
  combined.set(classicalKek, 0);
  combined.set(pqcSharedSecret, classicalKek.length);
  return await deriveHkdfSha512(
    combined,
    "planefs-pfk2-hybrid-salt-v1",
    `PFK2|v${kekVersion}|ML-KEM-768+AES-256-GCM`,
    32,
  );
}

/**
 * Wraps a secret key (Tenant TKEK, Object DEK, Bot Token, or S3 Secret) using Hybrid PQC:
 *   NIST FIPS 203 ML-KEM-768 encapsulation + classical 256-bit KEK -> HKDF-SHA-512 -> AES-256-GCM.
 * Format: `pfk2:<ver>:mlkem768-aes256gcm:<b64(kemCt)>:<b64(iv12)>:<b64(aesGcmCt)>`
 */
export async function wrapKeyHybridPqc(
  kekBytes: Uint8Array,
  plaintextKey: Uint8Array,
  kekVersion = 1,
): Promise<string> {
  const kp = await getMlKem768KeyPair(kekBytes);
  const { cipherText: kemCt, sharedSecret } = ml_kem768.encapsulate(kp.publicKey);
  const hybridKey = await combineHybridWrappingKey(kekBytes, sharedSecret, kekVersion);
  const iv = randomBytes(12);
  const kemCtHash = await sha256Hex(kemCt);
  const aad = new TextEncoder().encode(`pfk2:v${kekVersion}:mlkem768-aes256gcm:${kemCtHash}`);
  const aesKey = await crypto.subtle.importKey(
    "raw",
    hybridKey.slice().buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv.slice().buffer as ArrayBuffer, additionalData: aad.slice().buffer as ArrayBuffer },
    aesKey,
    plaintextKey.slice().buffer as ArrayBuffer,
  );
  return `pfk2:${kekVersion}:mlkem768-aes256gcm:${bytesToBase64(kemCt)}:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(ct))}`;
}

/**
 * Unwraps a `pfk2:` Hybrid ML-KEM-768 + AES-256-GCM wrapped key envelope.
 */
export async function unwrapKeyHybridPqc(kekBytes: Uint8Array, wrapped: string): Promise<Uint8Array> {
  const parts = wrapped.split(":");
  if (parts.length !== 6 || parts[0] !== "pfk2" || parts[2] !== "mlkem768-aes256gcm") {
    throw new Error("Invalid pfk2 PQC hybrid wrapped key format");
  }
  const kekVersion = parts[1]!;
  const kemCt = base64ToBytes(parts[3]!);
  const iv = base64ToBytes(parts[4]!);
  const ct = base64ToBytes(parts[5]!);

  const kp = await getMlKem768KeyPair(kekBytes);
  const sharedSecret = ml_kem768.decapsulate(kemCt, kp.secretKey);
  const hybridKey = await combineHybridWrappingKey(kekBytes, sharedSecret, kekVersion);
  const kemCtHash = await sha256Hex(kemCt);
  const aad = new TextEncoder().encode(`pfk2:v${kekVersion}:mlkem768-aes256gcm:${kemCtHash}`);
  const aesKey = await crypto.subtle.importKey(
    "raw",
    hybridKey.slice().buffer as ArrayBuffer,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv.slice().buffer as ArrayBuffer, additionalData: aad.slice().buffer as ArrayBuffer },
    aesKey,
    ct.slice().buffer as ArrayBuffer,
  );
  return new Uint8Array(pt);
}

/**
 * Signs arbitrary canonical bytes (audit log entry or DR manifest snapshot) with NIST FIPS 204 ML-DSA-65.
 */
export async function signPqcMlDsa65(masterKeyBytes: Uint8Array, message: Uint8Array | string): Promise<string> {
  const kp = await getMlDsa65KeyPair(masterKeyBytes);
  const bytes = typeof message === "string" ? new TextEncoder().encode(message) : message;
  const sig = ml_dsa65.sign(bytes, kp.secretKey);
  return bytesToBase64(sig);
}

/**
 * Verifies a NIST FIPS 204 ML-DSA-65 signature against the Master KEK's derived public key.
 */
export async function verifyPqcMlDsa65(
  masterKeyBytes: Uint8Array,
  message: Uint8Array | string,
  signatureBase64: string,
): Promise<boolean> {
  try {
    const kp = await getMlDsa65KeyPair(masterKeyBytes);
    const bytes = typeof message === "string" ? new TextEncoder().encode(message) : message;
    const sig = base64ToBytes(signatureBase64);
    return ml_dsa65.verify(sig, bytes, kp.publicKey);
  } catch {
    return false;
  }
}

export async function getPqcPublicKeyFingerprints(masterKeyBytes: Uint8Array): Promise<{
  kemPublicKeySha256: string;
  dsaPublicKeySha256: string;
}> {
  const [kemKp, dsaKp] = await Promise.all([
    getMlKem768KeyPair(masterKeyBytes),
    getMlDsa65KeyPair(masterKeyBytes),
  ]);
  const [kemPublicKeySha256, dsaPublicKeySha256] = await Promise.all([
    sha256Hex(kemKp.publicKey),
    sha256Hex(dsaKp.publicKey),
  ]);
  return { kemPublicKeySha256, dsaPublicKeySha256 };
}
