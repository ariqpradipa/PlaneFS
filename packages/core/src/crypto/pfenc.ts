// PFENC1: 3-Tier Seekable AEAD Streaming Envelope Encryption (Master KEK -> Tenant TKEK -> Object DEK)
// Uses native hardware-accelerated WebCrypto AES-256-GCM (128-bit Post-Quantum symmetric security!)
// with NIST FIPS 203 ML-KEM-768 + AES-256-GCM Hybrid Key Wrapping (`pfk2`) by default (backward-compatible with `pfk1`).
// Fixed 64 KiB plaintext frames (+16 B GCM tag) enable exact O(1)-memory HTTP 206 byte-range decryption.

import { base64ToBytes, bytesToBase64, hexToBytes, hmacSha256Hex, randomBytes, sha256Bytes } from "./hash.js";
import { unwrapKeyHybridPqc, wrapKeyHybridPqc } from "./pqc.js";

export const PFENC1_FRAME_SIZE = 65_536; // 64 KiB plaintext frame
export const PFENC1_GCM_TAG_BYTES = 16;
export const PFENC1_CIPHER_FRAME_SIZE = PFENC1_FRAME_SIZE + PFENC1_GCM_TAG_BYTES;
export const PFENC1_HEADER_MAGIC = new Uint8Array([0x50, 0x46, 0x45, 0x31]); // "PFE1"
export const PFENC1_HEADER_SIZE = 32; // [magic(4) | version(1) | flags(1) | frameSize(4) | reserved(6) | noncePrefix(12) | reserved2(4)]

export interface PfencContext {
  tenantId: string;
  bucketId: string;
  objectId: string;
  chunkIndex: number;
}

export async function normalizeMasterKey(secret: string): Promise<Uint8Array> {
  const trimmed = secret.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return hexToBytes(trimmed);
  }
  return await sha256Bytes(`planefs-master-kek-v1:${trimmed}`);
}

async function importAesGcmKey(rawKey: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  return await crypto.subtle.importKey("raw", rawKey.slice().buffer as ArrayBuffer, { name: "AES-GCM" }, false, usages);
}

/**
 * Legacy classical AES-256-GCM key wrap (`pfk1`). Retained for migration testing & backward compatibility.
 */
export async function wrapKeyBytesClassical(
  kekBytes: Uint8Array,
  plaintextKey: Uint8Array,
  kekVersion = 1,
): Promise<string> {
  const iv = randomBytes(12);
  const key = await importAesGcmKey(kekBytes, ["encrypt"]);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv.buffer as ArrayBuffer, additionalData: new TextEncoder().encode(`pfk1:v${kekVersion}`) },
    key,
    plaintextKey.slice().buffer as ArrayBuffer,
  );
  return `pfk1:${kekVersion}:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(ct))}`;
}

/**
 * Default PQC-Ready Key Wrapper: wraps every Tenant TKEK, Object DEK, Bot Token, and S3 Secret
 * with Hybrid NIST FIPS 203 ML-KEM-768 + AES-256-GCM (`pfk2`) by default!
 */
export async function wrapKeyBytes(
  kekBytes: Uint8Array,
  plaintextKey: Uint8Array,
  kekVersion = 1,
): Promise<string> {
  return await wrapKeyHybridPqc(kekBytes, plaintextKey, kekVersion);
}

/**
 * Crypto-Agile Key Unwrapper: transparently unwraps BOTH `pfk2:` (Hybrid ML-KEM-768 + AES-256-GCM)
 * and legacy `pfk1:` (classical AES-256-GCM) wrapped envelopes with zero downtime!
 */
export async function unwrapKeyBytes(kekBytes: Uint8Array, wrapped: string): Promise<Uint8Array> {
  if (wrapped.startsWith("pfk2:")) {
    return await unwrapKeyHybridPqc(kekBytes, wrapped);
  }
  const parts = wrapped.split(":");
  if (parts.length !== 4 || parts[0] !== "pfk1") {
    throw new Error("Invalid wrapped key format");
  }
  const kekVersion = parts[1]!;
  const iv = base64ToBytes(parts[2]!);
  const ct = base64ToBytes(parts[3]!);
  const key = await importAesGcmKey(kekBytes, ["decrypt"]);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv.slice().buffer as ArrayBuffer, additionalData: new TextEncoder().encode(`pfk1:v${kekVersion}`) },
    key,
    ct.slice().buffer as ArrayBuffer,
  );
  return new Uint8Array(pt);
}

export function getWrappedKeyScheme(wrapped: string | null | undefined): "pqc-hybrid-pfk2" | "classical-pfk1" | "none" {
  if (!wrapped) return "none";
  if (wrapped.startsWith("pfk2:")) return "pqc-hybrid-pfk2";
  if (wrapped.startsWith("pfk1:")) return "classical-pfk1";
  return "none";
}

export async function encryptSecretString(masterKey: Uint8Array, plaintext: string, kekVersion = 1): Promise<string> {
  return await wrapKeyBytes(masterKey, new TextEncoder().encode(plaintext), kekVersion);
}

export async function decryptSecretString(masterKey: Uint8Array, ciphertext: string): Promise<string> {
  const pt = await unwrapKeyBytes(masterKey, ciphertext);
  return new TextDecoder().decode(pt);
}

export function generateRandomKeyBytes(): Uint8Array {
  return randomBytes(32);
}

function buildFrameNonce(noncePrefix: Uint8Array, chunkIndex: number, frameIndex: number): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce.set(noncePrefix.subarray(0, 12));
  const dv = new DataView(nonce.buffer);
  const lo = dv.getUint32(4, false) ^ (chunkIndex >>> 0);
  const hi = dv.getUint32(8, false) ^ (frameIndex >>> 0);
  dv.setUint32(4, lo >>> 0, false);
  dv.setUint32(8, hi >>> 0, false);
  return nonce;
}

function buildFrameAad(ctx: PfencContext, frameIndex: number, isFinal: boolean): Uint8Array {
  const str = `PFENC1|${ctx.tenantId}|${ctx.bucketId}|${ctx.objectId}|${ctx.chunkIndex}|${frameIndex}|${isFinal ? 1 : 0}`;
  return new TextEncoder().encode(str);
}

export async function encryptChunkPfenc1(
  dekBytes: Uint8Array,
  plaintext: Uint8Array,
  ctx: PfencContext,
  frameSize = PFENC1_FRAME_SIZE,
): Promise<{ ciphertext: Uint8Array; storedSize: number; plaintextSize: number; frameSize: number }> {
  const noncePrefix = randomBytes(12);
  const frameCount = plaintext.length === 0 ? 1 : Math.ceil(plaintext.length / frameSize);
  const totalOutSize = PFENC1_HEADER_SIZE + plaintext.length + frameCount * PFENC1_GCM_TAG_BYTES;
  const out = new Uint8Array(totalOutSize);

  // Write 32-byte PFENC1 header
  out.set(PFENC1_HEADER_MAGIC, 0);
  out[4] = 1; // version 1
  out[5] = 1; // flags (bit 0 = PQC-ready 256-bit AES-GCM + hybrid ML-KEM-768 DEK wrapping)
  new DataView(out.buffer).setUint32(6, frameSize >>> 0, false);
  out.set(noncePrefix, 16);

  const key = await importAesGcmKey(dekBytes, ["encrypt"]);
  let outOffset = PFENC1_HEADER_SIZE;

  for (let frameIdx = 0; frameIdx < frameCount; frameIdx++) {
    const start = frameIdx * frameSize;
    const end = Math.min(start + frameSize, plaintext.length);
    const slice = plaintext.subarray(start, end);
    const isFinal = frameIdx === frameCount - 1;
    const nonce = buildFrameNonce(noncePrefix, ctx.chunkIndex, frameIdx);
    const aad = buildFrameAad(ctx, frameIdx, isFinal);
    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce.buffer as ArrayBuffer, additionalData: aad.buffer as ArrayBuffer },
      key,
      slice.slice().buffer as ArrayBuffer,
    );
    const encBytes = new Uint8Array(encrypted);
    out.set(encBytes, outOffset);
    outOffset += encBytes.length;
  }

  return {
    ciphertext: out,
    storedSize: out.length,
    plaintextSize: plaintext.length,
    frameSize,
  };
}

export interface CipherRangePlan {
  cipherStart: number;
  cipherEnd: number; // inclusive
  firstFrameIdx: number;
  lastFrameIdx: number;
  frameSize: number;
}

export function planPfenc1CipherRange(
  plaintextStart: number,
  plaintextEndInclusive: number,
  plaintextTotalSize: number,
  frameSize = PFENC1_FRAME_SIZE,
): CipherRangePlan {
  const totalFrames = plaintextTotalSize === 0 ? 1 : Math.ceil(plaintextTotalSize / frameSize);
  const firstFrameIdx = Math.floor(plaintextStart / frameSize);
  const lastFrameIdx = Math.min(totalFrames - 1, Math.floor(plaintextEndInclusive / frameSize));
  const cipherFrameSize = frameSize + PFENC1_GCM_TAG_BYTES;
  const cipherStart = PFENC1_HEADER_SIZE + firstFrameIdx * cipherFrameSize;
  const lastFramePlainBytes =
    lastFrameIdx === totalFrames - 1
      ? plaintextTotalSize - lastFrameIdx * frameSize
      : frameSize;
  const cipherEnd =
    PFENC1_HEADER_SIZE + lastFrameIdx * cipherFrameSize + lastFramePlainBytes + PFENC1_GCM_TAG_BYTES - 1;
  return { cipherStart, cipherEnd, firstFrameIdx, lastFrameIdx, frameSize };
}

export async function decryptChunkRangePfenc1(
  dekBytes: Uint8Array,
  fullCiphertext: Uint8Array,
  ctx: PfencContext,
  rangeStart = 0,
  rangeEndInclusive?: number,
): Promise<Uint8Array> {
  if (fullCiphertext.length < PFENC1_HEADER_SIZE) {
    throw new Error("PFENC1 ciphertext too short");
  }
  for (let i = 0; i < 4; i++) {
    if (fullCiphertext[i] !== PFENC1_HEADER_MAGIC[i]) {
      throw new Error("Invalid PFENC1 header magic");
    }
  }
  const frameSize = new DataView(fullCiphertext.buffer, fullCiphertext.byteOffset, fullCiphertext.byteLength).getUint32(6, false);
  const noncePrefix = fullCiphertext.subarray(16, 28);
  const cipherFrameSize = frameSize + PFENC1_GCM_TAG_BYTES;
  const bodyLen = fullCiphertext.length - PFENC1_HEADER_SIZE;
  const totalFrames = Math.max(1, Math.ceil(bodyLen / cipherFrameSize));
  const totalPlaintextSize = bodyLen - totalFrames * PFENC1_GCM_TAG_BYTES;

  if (totalPlaintextSize === 0) {
    return new Uint8Array(0);
  }

  const start = Math.max(0, rangeStart);
  const end = Math.min(totalPlaintextSize - 1, rangeEndInclusive ?? totalPlaintextSize - 1);
  if (start > end) return new Uint8Array(0);

  const firstFrameIdx = Math.floor(start / frameSize);
  const lastFrameIdx = Math.floor(end / frameSize);
  const key = await importAesGcmKey(dekBytes, ["decrypt"]);
  const out = new Uint8Array(end - start + 1);
  let writePos = 0;

  for (let frameIdx = firstFrameIdx; frameIdx <= lastFrameIdx; frameIdx++) {
    const cStart = PFENC1_HEADER_SIZE + frameIdx * cipherFrameSize;
    const isFinal = frameIdx === totalFrames - 1;
    const cEnd = isFinal ? fullCiphertext.length : cStart + cipherFrameSize;
    const frameCipher = fullCiphertext.subarray(cStart, cEnd);
    const nonce = buildFrameNonce(noncePrefix, ctx.chunkIndex, frameIdx);
    const aad = buildFrameAad(ctx, frameIdx, isFinal);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce.buffer as ArrayBuffer, additionalData: aad.buffer as ArrayBuffer },
      key,
      frameCipher.slice().buffer as ArrayBuffer,
    );
    const plainFrame = new Uint8Array(decrypted);
    const framePlainStart = frameIdx * frameSize;
    const sliceFrom = Math.max(0, start - framePlainStart);
    const sliceTo = Math.min(plainFrame.length, end - framePlainStart + 1);
    const part = plainFrame.subarray(sliceFrom, sliceTo);
    out.set(part, writePos);
    writePos += part.length;
  }

  return out;
}

/**
 * Partial-Frame Seek Decryption for PFENC1:
 * Decrypts ONLY the exact ciphertext frames `[plan.cipherStart .. plan.cipherEnd]` fetched via HTTP/MTProto Range
 * alongside the 32-byte PFENC1 header, without ever downloading the full 16 MiB–2 GiB Telegram chunk!
 */
export async function decryptPfenc1PartialFrames(params: {
  dekBytes: Uint8Array;
  header32: Uint8Array;
  partialCipherFrames: Uint8Array;
  plaintextTotalSize: number;
  ctx: PfencContext;
  rangeStart: number;
  rangeEndInclusive: number;
}): Promise<Uint8Array> {
  if (params.header32.length < PFENC1_HEADER_SIZE) {
    throw new Error("PFENC1 header shorter than 32 bytes");
  }
  for (let i = 0; i < 4; i++) {
    if (params.header32[i] !== PFENC1_HEADER_MAGIC[i]) {
      throw new Error("Invalid PFENC1 header magic");
    }
  }
  const frameSize = new DataView(
    params.header32.buffer,
    params.header32.byteOffset,
    params.header32.byteLength,
  ).getUint32(6, false);
  const noncePrefix = params.header32.subarray(16, 28);

  if (params.plaintextTotalSize === 0) return new Uint8Array(0);
  const start = Math.max(0, params.rangeStart);
  const end = Math.min(params.plaintextTotalSize - 1, params.rangeEndInclusive);
  if (start > end) return new Uint8Array(0);

  const plan = planPfenc1CipherRange(start, end, params.plaintextTotalSize, frameSize);
  const totalFrames = Math.max(1, Math.ceil(params.plaintextTotalSize / frameSize));
  const cipherFrameSize = frameSize + PFENC1_GCM_TAG_BYTES;
  const expectedPartialLen = plan.cipherEnd - plan.cipherStart + 1;
  if (params.partialCipherFrames.length < expectedPartialLen) {
    throw new Error(
      `PFENC1 partial ciphertext truncated (${params.partialCipherFrames.length} < ${expectedPartialLen})`,
    );
  }

  const key = await importAesGcmKey(params.dekBytes, ["decrypt"]);
  const out = new Uint8Array(end - start + 1);
  let writePos = 0;

  for (let frameIdx = plan.firstFrameIdx; frameIdx <= plan.lastFrameIdx; frameIdx++) {
    const localStart = (frameIdx - plan.firstFrameIdx) * cipherFrameSize;
    const isFinal = frameIdx === totalFrames - 1;
    const localEnd = isFinal ? expectedPartialLen : localStart + cipherFrameSize;
    const frameCipher = params.partialCipherFrames.subarray(localStart, localEnd);
    const nonce = buildFrameNonce(noncePrefix, params.ctx.chunkIndex, frameIdx);
    const aad = buildFrameAad(params.ctx, frameIdx, isFinal);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce.buffer as ArrayBuffer, additionalData: aad.buffer as ArrayBuffer },
      key,
      frameCipher.slice().buffer as ArrayBuffer,
    );
    const plainFrame = new Uint8Array(decrypted);
    const framePlainStart = frameIdx * frameSize;
    const sliceFrom = Math.max(0, start - framePlainStart);
    const sliceTo = Math.min(plainFrame.length, end - framePlainStart + 1);
    const part = plainFrame.subarray(sliceFrom, sliceTo);
    out.set(part, writePos);
    writePos += part.length;
  }

  return out;
}

export async function computeTenantDedupHash(tenantKek: Uint8Array, plaintext: Uint8Array): Promise<string> {
  return await hmacSha256Hex(tenantKek, plaintext);
}
