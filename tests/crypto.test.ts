import { describe, expect, it } from "bun:test";
import {
  computeCompositeS3Checksum,
  computeFullObjectCrc,
  computeS3Checksum,
  computeTenantDedupHash,
  crc32Base64,
  crc32cBase64,
  crc64NvmeBase64,
  createPlanefsPasswordHasher,
  decryptChunkRangePfenc1,
  decryptSecretString,
  encryptChunkPfenc1,
  encryptSecretString,
  generateRandomKeyBytes,
  md5Hex,
  normalizeMasterKey,
  planPfenc1CipherRange,
  randomBytes,
  sha256Hex,
  unwrapKeyBytes,
  wrapKeyBytes,
} from "@planefs/core";

describe("PlaneFS Crypto, Checksums & PFENC1 Seekable AEAD", () => {
  it("computes standard MD5, SHA-256, CRC32, CRC32C, and CRC64NVME accurately", async () => {
    const sample = new TextEncoder().encode("The quick brown fox jumps over the lazy dog");
    expect(await md5Hex(sample)).toBe("9e107d9d372bb6826bd81d3542a419d6");
    expect(await sha256Hex(sample)).toBe("d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592");
    // Standard IEEE 802.3 CRC32 of "The quick brown fox..." = 0x414fa339 -> base64 "QU+jOQ=="
    expect(crc32Base64(sample)).toBe("QU+jOQ==");
    // Standard RFC 3720 check vector "123456789": CRC32 = 0xcbf43926 ("y/Q5Jg=="), CRC32C = 0xe3069283 ("4waSgw==")
    const digits = new TextEncoder().encode("123456789");
    expect(crc32Base64(digits)).toBe("y/Q5Jg==");
    expect(crc32cBase64(digits)).toBe("4waSgw==");
    expect(crc64NvmeBase64(sample).length).toBeGreaterThan(8);
  });

  it("algebraically combines multi-part CRC32 & CRC32C to match FULL_OBJECT checksum", async () => {
    const part1 = randomBytes(73_111);
    const part2 = randomBytes(128_409);
    const part3 = randomBytes(19_003);
    const full = new Uint8Array(part1.length + part2.length + part3.length);
    full.set(part1, 0);
    full.set(part2, part1.length);
    full.set(part3, part1.length + part2.length);

    const p1c = await computeS3Checksum("CRC32", part1);
    const p2c = await computeS3Checksum("CRC32", part2);
    const p3c = await computeS3Checksum("CRC32", part3);
    const combined32 = computeFullObjectCrc("CRC32", [
      { checksumBase64: p1c, size: part1.length },
      { checksumBase64: p2c, size: part2.length },
      { checksumBase64: p3c, size: part3.length },
    ]);
    expect(combined32).toBe(await computeS3Checksum("CRC32", full));

    const p1cc = await computeS3Checksum("CRC32C", part1);
    const p2cc = await computeS3Checksum("CRC32C", part2);
    const combined32c = computeFullObjectCrc("CRC32C", [
      { checksumBase64: p1cc, size: part1.length },
      { checksumBase64: p2cc, size: part2.length },
    ]);
    const full12 = full.subarray(0, part1.length + part2.length);
    expect(combined32c).toBe(await computeS3Checksum("CRC32C", full12));

    const comp = await computeCompositeS3Checksum("CRC32", [p1c, p2c, p3c]);
    expect(comp.endsWith("-3")).toBe(true);
  });

  it("encrypts multi-frame PFENC1 blobs and decrypts exact arbitrary byte ranges across frame boundaries", async () => {
    const dek = generateRandomKeyBytes();
    // 200 KiB payload -> spans 4 PFENC1 64 KiB frames!
    const plaintext = randomBytes(200 * 1024 + 137);
    const ctx = { tenantId: "user:u1", bucketId: "bkt_1", objectId: "v_123", chunkIndex: 0 };

    const enc = await encryptChunkPfenc1(dek, plaintext, ctx, 65_536);
    expect(enc.storedSize).toBeGreaterThan(plaintext.length);

    // Full decrypt
    const fullDec = await decryptChunkRangePfenc1(dek, enc.ciphertext, ctx);
    expect(fullDec).toEqual(plaintext);

    // Cross-frame partial range (spanning frames 0, 1, and 2)
    const rangeStart = 60_000;
    const rangeEnd = 135_000;
    const sliceDec = await decryptChunkRangePfenc1(dek, enc.ciphertext, ctx, rangeStart, rangeEnd);
    expect(sliceDec).toEqual(plaintext.subarray(rangeStart, rangeEnd + 1));

    // Range cipher planner aligns frames cleanly
    const plan = planPfenc1CipherRange(rangeStart, rangeEnd, plaintext.length, 65_536);
    expect(plan.firstFrameIdx).toBe(0);
    expect(plan.lastFrameIdx).toBe(2);

    // Tampering with AAD (wrong bucketId) MUST reject decryption!
    await expect(
      decryptChunkRangePfenc1(dek, enc.ciphertext, { ...ctx, bucketId: "bkt_evil" }, rangeStart, rangeEnd),
    ).rejects.toThrow();

    // Tampering with 1 ciphertext byte MUST reject decryption!
    const tampered = enc.ciphertext.slice();
    tampered[500] = tampered[500]! ^ 0xff;
    await expect(decryptChunkRangePfenc1(dek, tampered, ctx)).rejects.toThrow();
  });

  it("wraps 3-tier keys (Master KEK -> Tenant TKEK -> Object DEK) and isolates tenant dedup hashes", async () => {
    const master = await normalizeMasterKey("super-secret-master-key");
    const tkekA = generateRandomKeyBytes();
    const tkekB = generateRandomKeyBytes();
    const wrappedA = await wrapKeyBytes(master, tkekA, 1);
    expect(await unwrapKeyBytes(master, wrappedA)).toEqual(tkekA);

    const encTok = await encryptSecretString(master, "123456:ABC-DEF-BOT-TOKEN");
    expect(await decryptSecretString(master, encTok)).toBe("123456:ABC-DEF-BOT-TOKEN");

    const data = new TextEncoder().encode("duplicate chunk content");
    const hashA1 = await computeTenantDedupHash(tkekA, data);
    const hashA2 = await computeTenantDedupHash(tkekA, data);
    const hashB = await computeTenantDedupHash(tkekB, data);
    expect(hashA1).toBe(hashA2);
    expect(hashA1).not.toBe(hashB);
  });

  it("hashes and verifies portable CF-Free-safe PBKDF2-SHA256 (<= 100k iterations)", async () => {
    const hasher = createPlanefsPasswordHasher({ algorithm: "pbkdf2", iterations: 100_000 });
    const h = await hasher.hash("CorrectHorseBatteryStaple!2026");
    expect(h.startsWith("pbkdf2-sha256$100000$")).toBe(true);
    expect(await hasher.verify({ hash: h, password: "CorrectHorseBatteryStaple!2026" })).toBe(true);
    expect(await hasher.verify({ hash: h, password: "WrongPassword" })).toBe(false);
  });
});
