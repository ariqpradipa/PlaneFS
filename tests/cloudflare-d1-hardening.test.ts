// Cloudflare Workers (Free & Paid) + D1 Hardening Regression Test Suite
// Covers all production break-test audit findings:
//  1. Better Auth KV secondaryStorage `.increment()` + safe memory fallback
//  2. Zero-LIKE arbitrary-length (>= 50..200 byte) prefix & substring queries (Samba .::TMPNAME: mkdir, S3, Console)
//  3. Cloudflare D1 100-param IN(...) batching (> 100 non-inline objects + > 100 chunks)
//  4. Gzip-compressed & automatically sharded DR manifest snapshots on Public Bot API
//  5. True O(1) StreamingHasher SHA-256 & MD5 ETag integrity verification (no synthetic chunk digests)
//  6. Terminal JSON 404 for unknown /_planefs/api/* routes (no SPA HTML 200 or S3 XML fallback)
//  7. Batched S3 DeleteObjects (120 objects + Object Lock + batched decrementChunkRefs)

import { Database } from "bun:sqlite";
import { describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  type BetterAuthSecondaryStorage,
  chunkForD1In,
  createPlanefsApp,
  deriveSigV4SigningKey,
  encryptSecretString,
  hmacSha256Hex,
  md5Hex,
  MemoryTelegramTransport,
  nextLexPrefix,
  normalizeMasterKey,
  sha256Hex,
  sqliteSchema,
  StreamingHasher,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const AUTH_SECRET = "cloudflare-d1-hardening-test-secret-minimum-32-chars-999999";

function makeBytes(size: number, seed = 7): Uint8Array {
  const out = new Uint8Array(size);
  let x = seed >>> 0;
  for (let i = 0; i < size; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = (x >>> 16) & 0xff;
  }
  return out;
}

async function createSeededTestStack(opts?: {
  secondaryStorage?: BetterAuthSecondaryStorage;
  maxChunkBytes?: number;
}) {
  const sqlite = new Database(":memory:");
  applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
  const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
  const transport = new MemoryTelegramTransport({ maxChunkBytes: opts?.maxChunkBytes ?? 16 * 1024 * 1024 });

  const { app, engine } = createPlanefsApp({
    db,
    dialect: "sqlite",
    baseURL: "http://localhost:9000",
    authSecret: AUTH_SECRET,
    masterEncryptionKey: MASTER_KEY,
    deploymentProfile: "cloudflare-paid",
    capabilities: {
      hasD1: true,
      hasDurableObjects: true,
      hasKv: Boolean(opts?.secondaryStorage),
      hasR2: false,
      hasQueues: true,
      hasWorkflows: false,
      hasContainers: false,
      hasExternalProcessor: false,
      hasTurnstile: false,
      hasTelegramOidc: false,
      hasCfAccess: false,
      maxSingleRequestBytes: 100 * 1024 * 1024,
      recommendedPartSizeBytes: 16 * 1024 * 1024,
      databaseDialect: "sqlite",
      transportMode: "memory",
    },
    transport,
    secondaryStorage: opts?.secondaryStorage,
  });

  // Bootstrap first admin user via real Better Auth sign-up endpoint
  const signupRes = await app.fetch(
    new Request("http://localhost:9000/_planefs/api/auth/sign-up/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "http://localhost:9000",
        "cf-connecting-ip": "198.51.100.10",
      },
      body: JSON.stringify({
        name: "CF Admin",
        email: "cf-admin@planefs.dev",
        password: "SuperStrongPassword!2026",
      }),
    }),
  );
  expect(signupRes.status).toBe(200);
  const rawSetCookie = signupRes.headers.get("set-cookie") || "";
  const cookie = rawSetCookie
    .split(/,(?=[^;]+=)/)
    .map((part) => part.split(";")[0]!.trim())
    .filter(Boolean)
    .join("; ");

  const masterKey = await normalizeMasterKey(MASTER_KEY);
  const now = Date.now();
  await db.insert(sqliteSchema.storagePools).values({
    id: "pool_cf_test",
    name: "CF Test Pool",
    scope: "system",
    isDefault: true,
    transportMode: "memory",
    chunkSizeBytes: 64 * 1024,
    createdAt: now,
  });
  await db.insert(sqliteSchema.telegramBots).values({
    id: "bot_cf_1",
    poolId: "pool_cf_test",
    label: "Bot 1",
    username: "cf_bot_1",
    telegramBotId: "111001",
    encToken: await encryptSecretString(masterKey, "111001:CF_TEST_TOKEN_ALPHA", 1),
    tokenHint: "111001...LPHA",
    enabled: true,
    weight: 10,
    maxConcurrency: 4,
    createdAt: now,
  });
  await db.insert(sqliteSchema.telegramChannels).values([
    { id: "ch_cf_pri", poolId: "pool_cf_test", chatId: "-1001001", title: "Primary", role: "primary", createdAt: now },
    { id: "ch_cf_man", poolId: "pool_cf_test", chatId: "-1001002", title: "Manifest", role: "manifest", createdAt: now },
  ]);

  return { sqlite, db, transport, app, engine, cookie };
}

describe("Cloudflare Workers & D1 Production Hardening", () => {
  it("supports Better Auth secondaryStorage.increment() on sign-in & /jwks and safely falls back when omitted", async () => {
    const kvMap = new Map<string, string>();
    let incrementCalls = 0;

    const kvWithIncrement: BetterAuthSecondaryStorage = {
      get: async (k) => kvMap.get(k) ?? null,
      set: async (k, v) => {
        kvMap.set(k, v);
      },
      delete: async (k) => {
        kvMap.delete(k);
      },
      increment: async (k) => {
        incrementCalls++;
        const next = Number.parseInt(kvMap.get(k) ?? "0", 10) + 1;
        kvMap.set(k, String(next));
        return next;
      },
    };

    const { app } = await createSeededTestStack({ secondaryStorage: kvWithIncrement });

    const signInRes = await app.fetch(
      new Request("http://localhost:9000/_planefs/api/auth/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost:9000",
          "cf-connecting-ip": "198.51.100.11",
        },
        body: JSON.stringify({
          email: "cf-admin@planefs.dev",
          password: "SuperStrongPassword!2026",
        }),
      }),
    );
    expect(signInRes.status).toBe(200);
    expect(incrementCalls).toBeGreaterThanOrEqual(1);

    const jwksRes = await app.fetch(
      new Request("http://localhost:9000/_planefs/api/auth/jwks", {
        headers: { "cf-connecting-ip": "198.51.100.11" },
      }),
    );
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as { keys?: unknown[] };
    expect(Array.isArray(jwks.keys)).toBe(true);

    // Defense-in-depth: secondaryStorage without .increment() must NOT throw HTTP 500
    const kvWithoutIncrement: BetterAuthSecondaryStorage = {
      get: async () => null,
      set: async () => {},
      delete: async () => {},
    };
    const fallbackStack = await createSeededTestStack({ secondaryStorage: kvWithoutIncrement });
    const fallbackLogin = await fallbackStack.app.fetch(
      new Request("http://localhost:9000/_planefs/api/auth/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost:9000",
          "cf-connecting-ip": "198.51.100.12",
        },
        body: JSON.stringify({
          email: "cf-admin@planefs.dev",
          password: "SuperStrongPassword!2026",
        }),
      }),
    );
    expect(fallbackLogin.status).toBe(200);
  });

  it("handles >= 50..120 byte prefixes (including Samba .::TMPNAME: mkdir probes) & long search queries without LIKE", async () => {
    // Unit-check nextLexPrefix & chunkForD1In edge cases
    expect(nextLexPrefix("abc/")).toBe("abc0");
    expect(nextLexPrefix("a\ud7ff")).toBe("a\ue000"); // skips invalid UTF-16 surrogates
    expect(nextLexPrefix("\u{10ffff}")).toBeNull();
    expect(chunkForD1In(Array.from({ length: 125 }, (_, i) => i))).toHaveLength(3);

    const { db, app, engine, cookie } = await createSeededTestStack();
    const createRes = await app.fetch(
      new Request("http://localhost:9000/_planefs/api/v1/buckets", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:9000", cookie },
        body: JSON.stringify({ name: "arr-media", encryptionEnabled: true }),
      }),
    );
    expect(createRes.status).toBe(201);
    const [bucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.name, "arr-media"));

    const sambaTmpPrefix = ".::TMPNAME:D:4389%9615745445316319214:qa-cifs-mkdir-3/";
    expect(sambaTmpPrefix.length).toBeGreaterThan(50);
    const deepLongPrefix =
      "tv/Harry_Potter_(2026)_100%_Complete_Edition/Season_01_Director_Cut_Extra_Long_Folder_Name/";
    expect(deepLongPrefix.length).toBeGreaterThan(80);

    await engine.putObject({ bucket: bucket!, key: `${sambaTmpPrefix}probe.bin`, body: new Uint8Array([1, 2, 3]) });
    await engine.putObject({ bucket: bucket!, key: `${deepLongPrefix}ep01.mkv`, body: new Uint8Array([4, 5, 6]) });
    await engine.putObject({ bucket: bucket!, key: "tv/OTHER_CASE/ep02.mkv", body: new Uint8Array([7, 8, 9]) });

    // Console object listing with Samba 54-byte `.::TMPNAME:...` prefix
    const sambaListRes = await app.fetch(
      new Request(
        `http://localhost:9000/_planefs/api/v1/buckets/arr-media/objects?prefix=${encodeURIComponent(sambaTmpPrefix)}&delimiter=/`,
        { headers: { cookie } },
      ),
    );
    expect(sambaListRes.status).toBe(200);
    const sambaList = (await sambaListRes.json()) as { objects: Array<{ key: string }> };
    expect(sambaList.objects.map((o) => o.key)).toEqual([`${sambaTmpPrefix}probe.bin`]);

    // Console object listing with 91-byte deep folder prefix containing _, %, (, )
    const deepListRes = await app.fetch(
      new Request(
        `http://localhost:9000/_planefs/api/v1/buckets/arr-media/objects?prefix=${encodeURIComponent(deepLongPrefix)}&delimiter=/`,
        { headers: { cookie } },
      ),
    );
    expect(deepListRes.status).toBe(200);
    const deepList = (await deepListRes.json()) as { objects: Array<{ key: string }> };
    expect(deepList.objects.map((o) => o.key)).toEqual([`${deepLongPrefix}ep01.mkv`]);

    // Case-sensitivity preserved (must NOT match OTHER_CASE when searching other_case)
    const lowerCaseRes = await app.fetch(
      new Request(
        `http://localhost:9000/_planefs/api/v1/buckets/arr-media/objects?prefix=${encodeURIComponent("tv/other_case/")}`,
        { headers: { cookie } },
      ),
    );
    expect(lowerCaseRes.status).toBe(200);
    const lowerList = (await lowerCaseRes.json()) as { objects: Array<{ key: string }> };
    expect(lowerList.objects).toHaveLength(0);

    // Long >= 55-byte search query on S3 keys (sqlContainsInsensitive without LIKE)
    const longSearch = "very_long_search_query_exceeding_cloudflare_d1_fifty_byte_like_limit_12345";
    const keySearchRes = await app.fetch(
      new Request(`http://localhost:9000/_planefs/api/v1/s3-keys?search=${encodeURIComponent(longSearch)}`, {
        headers: { cookie },
      }),
    );
    expect(keySearchRes.status).toBe(200);
  });

  it("batches > 100 non-inline objects on list and executes batched S3 DeleteObjects with Object Lock", async () => {
    const { db, app, engine, cookie } = await createSeededTestStack();
    const createRes = await app.fetch(
      new Request("http://localhost:9000/_planefs/api/v1/buckets", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:9000", cookie },
        body: JSON.stringify({ name: "bulk-bkt", encryptionEnabled: false, inlineThresholdBytes: 16 }),
      }),
    );
    expect(createRes.status).toBe(201);
    const [bucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.name, "bulk-bkt"));

    // Create 115 non-inline objects (> D1's 100-param cap!) + 1 Object Lock Legal Hold object
    const keys: string[] = [];
    for (let i = 0; i < 115; i++) {
      const k = `bulk/item-${String(i).padStart(3, "0")}.bin`;
      keys.push(k);
      await engine.putObject({
        bucket: bucket!,
        key: k,
        body: makeBytes(64, i + 1),
        legalHoldStatus: i === 0 ? "ON" : null,
      });
    }

    // Listing all 115 non-inline objects on one page succeeds with D1-safe <= 50 IN batches
    const listRes = await app.fetch(
      new Request("http://localhost:9000/_planefs/api/v1/buckets/bulk-bkt/objects?prefix=bulk/&pageSize=200", {
        headers: { cookie },
      }),
    );
    expect(listRes.status).toBe(200);
    const listed = (await listRes.json()) as { objects: Array<{ key: string; chunkCount: number }> };
    expect(listed.objects).toHaveLength(115);
    expect(listed.objects.every((o) => o.chunkCount === 1)).toBe(true);

    // Mint an S3 key and execute one S3 POST /bulk-bkt?delete request for all 115 keys
    const keyMint = await app.fetch(
      new Request("http://localhost:9000/_planefs/api/v1/s3-keys", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:9000", cookie },
        body: JSON.stringify({ label: "Bulk QA Key", scopes: [{ bucket: "*", actions: ["admin"] }] }),
      }),
    );
    const minted = (await keyMint.json()) as { accessKeyId: string; secretAccessKey: string };

    const deleteXml = `<Delete>${keys.map((k) => `<Object><Key>${k}</Key></Object>`).join("")}</Delete>`;
    const deleteBody = new TextEncoder().encode(deleteXml);
    const payloadSha = await sha256Hex(deleteBody);
    const now = new Date();
    const pad = (n: number) => String(n).padStart(2, "0");
    const dateStamp = `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}`;
    const amzDate = `${dateStamp}T${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}Z`;
    const canonicalReq = [
      "POST",
      "/bulk-bkt",
      "delete=",
      `host:localhost:9000\nx-amz-content-sha256:${payloadSha}\nx-amz-date:${amzDate}\n`,
      "host;x-amz-content-sha256;x-amz-date",
      payloadSha,
    ].join("\n");
    const scope = `${dateStamp}/us-east-1/s3/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${await sha256Hex(canonicalReq)}`;
    const signingKey = await deriveSigV4SigningKey(minted.secretAccessKey, dateStamp, "us-east-1", "s3");
    const signature = await hmacSha256Hex(signingKey, stringToSign);
    const signedReq = new Request("http://localhost:9000/bulk-bkt?delete", {
      method: "POST",
      headers: {
        host: "localhost:9000",
        "content-type": "application/xml",
        "x-amz-date": amzDate,
        "x-amz-content-sha256": payloadSha,
        authorization: `AWS4-HMAC-SHA256 Credential=${minted.accessKeyId}/${scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=${signature}`,
      },
      body: deleteBody,
    });
    const delRes = await app.fetch(signedReq);
    expect(delRes.status).toBe(200);
    const delXmlText = await delRes.text();
    expect(delXmlText).toContain("<Code>AccessDenied</Code>");
    expect(delXmlText).toContain("<Key>bulk/item-000.bin</Key>");

    const remaining = await db
      .select()
      .from(sqliteSchema.objectVersions)
      .where(eq(sqliteSchema.objectVersions.bucketId, bucket!.id));
    expect(remaining).toHaveLength(1);
    expect(remaining[0]!.key).toBe("bulk/item-000.bin");

    // All 114 deleted objects' chunks must be marked pending_gc via batched decrementChunkRefs!
    const pendingGc = await db
      .select()
      .from(sqliteSchema.chunks)
      .where(eq(sqliteSchema.chunks.status, "pending_gc"));
    expect(pendingGc).toHaveLength(114);
  });

  it("computes exact O(1) streaming SHA-256 & MD5 ETag on StreamingHasher and verifyObjectIntegrity", async () => {
    const payload = makeBytes(300 * 1024, 99);
    const expectedSha = await sha256Hex(payload);
    const expectedMd5 = await md5Hex(payload);

    // Feed uneven slices through StreamingHasher
    const sh = new StreamingHasher(true);
    sh.update(payload.subarray(0, 7777));
    sh.update(payload.subarray(7777, 150000));
    sh.update(payload.subarray(150000));
    const fin = sh.finalize();
    expect(fin.sha256).toBe(expectedSha);
    expect(fin.md5).toBe(expectedMd5);

    const { db, app, engine, cookie } = await createSeededTestStack();
    await app.fetch(
      new Request("http://localhost:9000/_planefs/api/v1/buckets", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:9000", cookie },
        body: JSON.stringify({ name: "verify-bkt", encryptionEnabled: true }),
      }),
    );
    const [bucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.name, "verify-bkt"));
    await engine.putObject({ bucket: bucket!, key: "multi-chunk.bin", body: payload });

    const okRes = await engine.verifyObjectIntegrity(bucket!, "multi-chunk.bin");
    expect(okRes.ok).toBe(true);
    expect(okRes.etagMatch).toBe(true);
    expect(okRes.sizeVerified).toBe(true);
    expect(okRes.sha256).toBe(expectedSha);

    // Corrupt stored ETag and verify integrity check catches it instead of silently passing!
    await db
      .update(sqliteSchema.objectVersions)
      .set({ etag: "00000000000000000000000000000000" })
      .where(eq(sqliteSchema.objectVersions.bucketId, bucket!.id));
    const badRes = await engine.verifyObjectIntegrity(bucket!, "multi-chunk.bin");
    expect(badRes.ok).toBe(false);
    expect(badRes.etagMatch).toBe(false);
    expect(badRes.sha256).toBe(expectedSha);
  });

  it("gzip-compresses and auto-shards oversized DR manifest snapshots across Telegram messages", async () => {
    // Use tiny 64 KiB transport cap so a modest metadata set triggers multi-part manifest sharding!
    const { db, app, engine, cookie } = await createSeededTestStack({ maxChunkBytes: 64 * 1024 });
    await app.fetch(
      new Request("http://localhost:9000/_planefs/api/v1/buckets", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:9000", cookie },
        body: JSON.stringify({ name: "dr-bkt", encryptionEnabled: false, inlineThresholdBytes: 128 }),
      }),
    );
    const [bucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.name, "dr-bkt"));

    // 1. Small DB -> single-part gzip-compressed snapshot
    const singleSnap = await engine.createAndPinTelegramManifestSnapshot();
    expect(singleSnap.compressed).toBe(true);
    expect(singleSnap.sharded).toBe(false);
    expect(singleSnap.partCount).toBe(1);
    expect(singleSnap.pinned).toBe(true);

    // 2. Seed enough incompressible random inline blobs so compressed manifest > 64 KiB -> auto-sharded!
    const rows = Array.from({ length: 1200 }, (_, i) => ({
      versionId: `v_dr_${i}`,
      bucketId: bucket!.id,
      key: `dr/obj-${i}-${makeBytes(32, i + 1).join("")}`,
      isLatest: true,
      isDeleteMarker: false,
      size: 64,
      etag: `etag_${i}`,
      contentType: "application/octet-stream",
      isInline: true,
      inlineBlob: Buffer.from(makeBytes(64, i + 1000)),
      state: "committed",
      createdAt: Date.now(),
    }));
    for (let i = 0; i < rows.length; i += 8) {
      await db.insert(sqliteSchema.objectVersions).values(rows.slice(i, i + 8));
    }

    const shardedSnap = await engine.createAndPinTelegramManifestSnapshot();
    expect(shardedSnap.compressed).toBe(true);
    expect(shardedSnap.sharded).toBe(true);
    expect(shardedSnap.partCount).toBeGreaterThanOrEqual(2);
    expect(shardedSnap.pinned).toBe(true);
  });

  it("returns JSON 404 for unknown /_planefs/api/* routes instead of SPA HTML or S3 XML", async () => {
    const { app } = await createSeededTestStack();

    const getRes = await app.fetch(new Request("http://localhost:9000/_planefs/api/v1/nonexistent-route"));
    expect(getRes.status).toBe(404);
    expect(getRes.headers.get("content-type")).toContain("application/json");
    const getBody = (await getRes.json()) as { error: string; path: string };
    expect(getBody.error).toContain("not found");
    expect(getBody.path).toBe("/_planefs/api/v1/nonexistent-route");

    const postRes = await app.fetch(
      new Request("http://localhost:9000/_planefs/api/v1/maintenance/gc", {
        method: "POST",
        headers: { origin: "http://localhost:9000" },
      }),
    );
    expect(postRes.status).toBe(404);
    expect(postRes.headers.get("content-type")).toContain("application/json");
    const postBody = (await postRes.json()) as { error: string };
    expect(postBody.error).toContain("not found");
  });
});
