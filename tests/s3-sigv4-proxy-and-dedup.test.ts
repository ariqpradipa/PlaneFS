import { Database } from "bun:sqlite";
import { describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  deriveSigV4SigningKey,
  EMPTY_SHA256_HEX,
  extractCanonicalQueryString,
  extractCanonicalUri,
  hmacSha256Hex,
  MemoryTelegramTransport,
  parseSigV4Request,
  PlanefsStorageEngine,
  sha256Hex,
  sqliteSchema,
  type TelegramTransport,
  verifySigV4Request,
} from "@planefs/core";
import { drizzle } from "drizzle-orm/bun-sqlite";

const ACCESS_KEY = "PFSA_PROXY_TEST_KEY";
const SECRET_KEY = "super-secret-sigv4-key-for-proxy-tests-1234567890";
const REGION = "us-east-1";
const AMZ_DATE = "20261229T000000Z";
const DATE_STAMP = "20261229";
const NOW_MS = Date.parse("2026-12-29T00:01:00Z");

async function signRequest(opts: {
  method: string;
  url: string;
  signedHeaderMap: Record<string, string>;
  wireHeaderOverrides?: Record<string, string | null>;
  payloadHash?: string;
  useHttpDateHeader?: boolean;
}): Promise<Request> {
  const payloadHash = opts.payloadHash ?? EMPTY_SHA256_HEX;
  const headersToSign: Record<string, string> = {};
  for (const [k, v] of Object.entries(opts.signedHeaderMap)) {
    headersToSign[k.toLowerCase()] = v.trim().replace(/\s+/g, " ");
  }
  if (!opts.useHttpDateHeader && !headersToSign["x-amz-date"]) {
    headersToSign["x-amz-date"] = AMZ_DATE;
  }
  if (!headersToSign["x-amz-content-sha256"]) {
    headersToSign["x-amz-content-sha256"] = payloadHash;
  }

  const sortedNames = Object.keys(headersToSign).sort();
  const canonicalHeaders = sortedNames.map((k) => `${k}:${headersToSign[k]}\n`).join("");
  const signedHeadersStr = sortedNames.join(";");
  const canonicalUri = extractCanonicalUri(opts.url);
  const canonicalQuery = extractCanonicalQueryString(opts.url, false, false);
  const canonicalRequest = [
    opts.method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeadersStr,
    payloadHash,
  ].join("\n");

  const scope = `${DATE_STAMP}/${REGION}/s3/aws4_request`;
  const sts = ["AWS4-HMAC-SHA256", AMZ_DATE, scope, await sha256Hex(canonicalRequest)].join("\n");
  const signingKey = await deriveSigV4SigningKey(SECRET_KEY, DATE_STAMP, REGION, "s3");
  const signature = await hmacSha256Hex(signingKey, sts);

  const wireHeaders = new Headers();
  for (const [k, v] of Object.entries(headersToSign)) {
    wireHeaders.set(k, v);
  }
  if (opts.wireHeaderOverrides) {
    for (const [k, v] of Object.entries(opts.wireHeaderOverrides)) {
      if (v === null) wireHeaders.delete(k);
      else wireHeaders.set(k, v);
    }
  }
  wireHeaders.set(
    "authorization",
    `AWS4-HMAC-SHA256 Credential=${ACCESS_KEY}/${scope}, SignedHeaders=${signedHeadersStr}, Signature=${signature}`,
  );

  return new Request(opts.url, { method: opts.method, headers: wireHeaders });
}

describe("Reverse-Proxy Resilient AWS SigV4 (Nginx, Caddy, Cloudflare, aws-sdk-go/rclone)", () => {
  it("verifies aws-sdk-go / rclone UploadPart retry when Expect: 100-continue is in SignedHeaders but stripped by Nginx", async () => {
    const req = await signRequest({
      method: "PUT",
      url: "https://storage.example.com/pve-vzdump/_smoke/planefs-smoke-20m.bin?partNumber=1&uploadId=mp_abc123",
      signedHeaderMap: {
        "content-length": "16777216",
        "content-md5": "1B2M2Y8AsgTpgAmY7PhCfg==",
        expect: "100-continue",
        host: "storage.example.com",
      },
      // Simulate Nginx/Caddy/Cloudflare stripping hop-by-hop Expect header!
      wireHeaderOverrides: { expect: null },
      payloadHash: "UNSIGNED-PAYLOAD",
    });

    expect(req.headers.get("expect")).toBeNull();
    const parsed = parseSigV4Request(req)!;
    expect(parsed.signedHeaders).toContain("expect");

    const res = await verifySigV4Request(req, parsed, SECRET_KEY, NOW_MS);
    expect(res.valid).toBe(true);
    expect(res.signingKey).toBeDefined();

    // Wrong secret MUST still fail closed (403 SignatureDoesNotMatch)!
    const bad = await verifySigV4Request(req, parsed, "wrong-secret-key", NOW_MS);
    expect(bad.valid).toBe(false);
    expect(bad.errorCode).toBe("SignatureDoesNotMatch");
  });

  it("handles stripped Content-Length: 0 and proxy Host :443 / X-Forwarded-Host rewrites", async () => {
    // 1. Proxy strips Content-Length: 0 on empty PUT /bucket
    const reqCl = await signRequest({
      method: "PUT",
      url: "https://storage.example.com/pve-vzdump",
      signedHeaderMap: {
        "content-length": "0",
        host: "storage.example.com",
      },
      wireHeaderOverrides: { "content-length": null },
    });
    const parsedCl = parseSigV4Request(reqCl)!;
    expect((await verifySigV4Request(reqCl, parsedCl, SECRET_KEY, NOW_MS)).valid).toBe(true);

    // 2. Client signed host:storage.example.com:443 while proxy stripped :443
    const reqPort = await signRequest({
      method: "GET",
      url: "https://storage.example.com/pve-vzdump?list-type=2",
      signedHeaderMap: { host: "storage.example.com:443" },
      wireHeaderOverrides: { host: "storage.example.com", "x-forwarded-proto": "https" },
    });
    const parsedPort = parseSigV4Request(reqPort)!;
    expect((await verifySigV4Request(reqPort, parsedPort, SECRET_KEY, NOW_MS)).valid).toBe(true);

    // 3. Proxy rewrote Host to 127.0.0.1:9000 while preserving X-Forwarded-Host
    const reqXfh = await signRequest({
      method: "GET",
      url: "http://127.0.0.1:9000/pve-vzdump?list-type=2",
      signedHeaderMap: { host: "storage.example.com" },
      wireHeaderOverrides: { host: "127.0.0.1:9000", "x-forwarded-host": "storage.example.com" },
    });
    const parsedXfh = parseSigV4Request(reqXfh)!;
    expect((await verifySigV4Request(reqXfh, parsedXfh, SECRET_KEY, NOW_MS)).valid).toBe(true);
  });

  it("preserves literal '+' in query strings (Base64 continuation-token & c++ prefixes) and supports RFC 7231 Date fallback", async () => {
    // 1. Query string with literal '+' (must encode as %2B per RFC 3986, NOT %20 space!)
    const urlWithPlus = "https://storage.example.com/pve-vzdump?continuation-token=abc+def%2F123%3D&list-type=2&prefix=c++/";
    const canonicalQ = extractCanonicalQueryString(urlWithPlus, false, false);
    expect(canonicalQ).toContain("continuation-token=abc%2Bdef%2F123%3D");
    expect(canonicalQ).toContain("prefix=c%2B%2B%2F");

    const reqPlus = await signRequest({
      method: "GET",
      url: urlWithPlus,
      signedHeaderMap: { host: "storage.example.com" },
    });
    const parsedPlus = parseSigV4Request(reqPlus)!;
    expect((await verifySigV4Request(reqPlus, parsedPlus, SECRET_KEY, NOW_MS)).valid).toBe(true);

    // 2. Client uses RFC 7231 HTTP `Date` header instead of `X-Amz-Date`
    const reqDate = await signRequest({
      method: "GET",
      url: "https://storage.example.com/pve-vzdump",
      signedHeaderMap: {
        date: "Tue, 29 Dec 2026 00:00:00 GMT",
        host: "storage.example.com",
      },
      useHttpDateHeader: true,
    });
    expect(reqDate.headers.get("x-amz-date")).toBeNull();
    const parsedDate = parseSigV4Request(reqDate)!;
    expect(parsedDate.amzDate).toBe(AMZ_DATE);
    expect((await verifySigV4Request(reqDate, parsedDate, SECRET_KEY, NOW_MS)).valid).toBe(true);
  });
});

describe("Atomic Chunk Uploads, Bot Failover & Convergent Encrypted Deduplication", () => {
  it("never leaves orphan zero-replica chunk rows on Telegram upload failure and rolls back quota cleanly", async () => {
    const sqlite = new Database(":memory:");
    applySqliteSchemaSync((s) => sqlite.exec(s));
    const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });

    let failUploads = true;
    const baseMem = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });
    const flakyTransport: TelegramTransport = {
      kind: baseMem.kind,
      maxChunkBytes: baseMem.maxChunkBytes,
      supportsRangeSeek: baseMem.supportsRangeSeek,
      supportsCrossBotRead: baseMem.supportsCrossBotRead,
      async uploadChunk(p) {
        if (failUploads) throw new Error("Simulated Telegram 502 upstream error");
        return await baseMem.uploadChunk(p);
      },
      downloadChunk: (p) => baseMem.downloadChunk(p),
      deleteMessage: (p) => baseMem.deleteMessage(p),
      testBot: (t) => baseMem.testBot(t),
      probeChannel: (b, c) => baseMem.probeChannel(b, c),
    };

    const engine = new PlanefsStorageEngine({
      db,
      masterEncryptionKey: "1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c",
      defaultTransport: flakyTransport,
    });

    try {
      const now = Date.now();
      await db.insert(sqliteSchema.user).values({
        id: "u1",
        name: "Test",
        email: "t@example.com",
        emailVerified: true,
        role: "admin",
        createdAt: new Date(now),
        updatedAt: new Date(now),
      });
      await db.insert(sqliteSchema.storagePools).values({
        id: "pool_1",
        name: "Pool",
        scope: "system",
        isDefault: true,
        transportMode: "bot_api",
        chunkSizeBytes: 64 * 1024,
        createdAt: now,
      });
      // Seed bot & channel via memory engine helper using encrypted token
      const mk = await engine.getMasterKey();
      const { wrapKeyBytes } = await import("@planefs/core");
      await db.insert(sqliteSchema.telegramBots).values({
        id: "bot_1",
        poolId: "pool_1",
        label: "Bot 1",
        username: "bot_1",
        telegramBotId: "1001",
        encToken: await wrapKeyBytes(mk, new TextEncoder().encode("1001:SECRET"), 1),
        tokenHint: "1001:...CRET",
        enabled: true,
        weight: 10,
        maxConcurrency: 4,
        createdAt: now,
      });
      await db.insert(sqliteSchema.telegramChannels).values({
        id: "ch_1",
        poolId: "pool_1",
        chatId: "-1001",
        title: "Primary",
        role: "primary",
        createdAt: now,
      });
      await db.insert(sqliteSchema.buckets).values({
        id: "bkt_1",
        name: "dedup-bucket",
        ownerType: "user",
        ownerUserId: "u1",
        ownerOrgId: null,
        storagePoolId: "pool_1",
        visibility: "private",
        versioningStatus: "disabled",
        encryptionEnabled: true,
        dedupEnabled: true,
        replicationFactor: 1,
        inlineThresholdBytes: 16384,
        objectLockEnabled: false,
        createdAt: now,
      });

      const [bucket] = await db.select().from(sqliteSchema.buckets);
      const payload = new Uint8Array(80 * 1024);
      for (let i = 0; i < payload.length; i++) payload[i] = (i * 17 + 3) & 0xff;

      // Attempt 1 fails -> MUST leave 0 chunk rows and 0 used quota!
      await expect(engine.putObject({ bucket: bucket!, key: "file-a.bin", body: payload })).rejects.toThrow(
        /Simulated Telegram 502/i,
      );
      expect((await db.select().from(sqliteSchema.chunks)).length).toBe(0);
      expect((await engine.getTenantQuotaUsage("user", "u1")).usedTelegramBytes).toBe(0);

      // Attempt 2 succeeds -> uploads cleanly!
      failUploads = false;
      await engine.putObject({ bucket: bucket!, key: "file-a.bin", body: payload });
      const chunksAfterFirst = await db.select().from(sqliteSchema.chunks);
      expect(chunksAfterFirst.length).toBe(2); // 80 KiB / 64 KiB = 2 chunks

      // Upload identical content under a DIFFERENT key (and reversed chunk order in a 3rd object!) with dedup + encryption!
      await engine.putObject({ bucket: bucket!, key: "file-b.bin", body: payload });
      const reversedPayload = new Uint8Array(128 * 1024);
      const chunk0 = payload.subarray(0, 64 * 1024);
      reversedPayload.set(chunk0, 0);
      reversedPayload.set(chunk0, 64 * 1024); // Same 64 KiB chunk at BOTH chunkIndex=0 AND chunkIndex=1!
      await engine.putObject({ bucket: bucket!, key: "file-double.bin", body: reversedPayload });

      // Total physical chunks MUST STILL BE 2 (100% deduplicated, zero re-uploads)!
      expect((await db.select().from(sqliteSchema.chunks)).length).toBe(2);

      // ALL THREE encrypted deduplicated objects MUST decrypt byte-for-byte identically!
      const vA = (await engine.getObjectVersion(bucket!.id, "file-a.bin"))!;
      const vB = (await engine.getObjectVersion(bucket!.id, "file-b.bin"))!;
      const vDouble = (await engine.getObjectVersion(bucket!.id, "file-double.bin"))!;

      expect(Buffer.compare(Buffer.from((await engine.readObjectData({ bucket: bucket!, version: vA })).body), Buffer.from(payload))).toBe(0);
      expect(Buffer.compare(Buffer.from((await engine.readObjectData({ bucket: bucket!, version: vB })).body), Buffer.from(payload))).toBe(0);
      expect(Buffer.compare(Buffer.from((await engine.readObjectData({ bucket: bucket!, version: vDouble })).body), Buffer.from(reversedPayload))).toBe(0);

      // Even after deleting + GC'ing all copies, re-uploading the exact same dedup chunk MUST NOT throw UNIQUE constraint!
      await engine.deleteObject({ bucket: bucket!, key: "file-a.bin" });
      await engine.deleteObject({ bucket: bucket!, key: "file-b.bin" });
      await engine.deleteObject({ bucket: bucket!, key: "file-double.bin" });
      await engine.runGcSweep(true);

      await engine.putObject({ bucket: bucket!, key: "file-resurrected.bin", body: payload });
      const vRes = (await engine.getObjectVersion(bucket!.id, "file-resurrected.bin"))!;
      expect(Buffer.compare(Buffer.from((await engine.readObjectData({ bucket: bucket!, version: vRes })).body), Buffer.from(payload))).toBe(0);
    } finally {
      sqlite.close();
    }
  });
});
