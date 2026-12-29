import { Database } from "bun:sqlite";
import { describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  createPlanefsApp,
  createS3AccessKeyRecord,
  decodeXmlEntities,
  deriveSigV4SigningKey,
  EMPTY_SHA256_HEX,
  extractCanonicalQueryString,
  extractCanonicalUri,
  hmacSha256Hex,
  isRequestHttps,
  isRequestSecureOrLoopback,
  MemoryTelegramTransport,
  parseS3Xml,
  parseSigV4Request,
  PlanefsStorageEngine,
  resolvePublicRequestOrigin,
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

describe("Cross-Protocol Reverse-Proxy Origin Resolution (WebDAV, Streaming, FUSE/NFS/SMB/iSCSI, Console & MCP)", () => {
  it("resolves https:// public origins from X-Forwarded-Proto, Forwarded, CF-Visitor, and X-Forwarded-Host while preserving loopback", () => {
    // Multi-hop Nginx/Cloudflare X-Forwarded-Proto
    const reqXfp = new Request("http://127.0.0.1:9000/_planefs/api/v1/objects/presign", {
      headers: {
        host: "storage.example.com",
        "x-forwarded-proto": "https, http",
      },
    });
    expect(isRequestHttps(reqXfp)).toBe(true);
    expect(isRequestSecureOrLoopback(reqXfp)).toBe(true);
    expect(resolvePublicRequestOrigin(reqXfp, "https://storage.example.com")).toBe("https://storage.example.com");

    // RFC 7239 Forwarded header (Caddy / Envoy)
    const reqFwd = new Request("http://127.0.0.1:9000/_planefs/dav/media/", {
      headers: {
        host: "127.0.0.1:9000",
        forwarded: 'for=203.0.113.10;proto=https;host="files.example.com"',
      },
    });
    expect(isRequestHttps(reqFwd)).toBe(true);
    expect(isRequestSecureOrLoopback(reqFwd)).toBe(true);
    expect(resolvePublicRequestOrigin(reqFwd)).toBe("https://files.example.com");

    // Cloudflare CF-Visitor JSON header
    const reqCf = new Request("http://storage.example.com/_planefs/dav/media/", {
      headers: {
        host: "storage.example.com",
        "cf-visitor": '{"scheme":"https"}',
      },
    });
    expect(isRequestHttps(reqCf)).toBe(true);
    expect(resolvePublicRequestOrigin(reqCf)).toBe("https://storage.example.com");

    // Same-host loopback caller (planefs-gateway / planefs-smb on 127.0.0.1:9000) stays http://127.0.0.1:9000!
    const reqLoop = new Request("http://127.0.0.1:9000/_planefs/api/v1/uploads/initiate", {
      headers: { host: "127.0.0.1:9000" },
    });
    expect(resolvePublicRequestOrigin(reqLoop, "https://storage.example.com")).toBe("http://127.0.0.1:9000");

    // Custom proxy that forgot X-Forwarded-Proto but matched https:// BETTER_AUTH_URL host upgrades safely to https://
    const reqForgotProto = new Request("http://storage.example.com/_planefs/api/v1/objects/presign", {
      headers: { host: "storage.example.com" },
    });
    expect(resolvePublicRequestOrigin(reqForgotProto, "https://storage.example.com")).toBe("https://storage.example.com");
  });

  it("mints https:// URLs on /uploads/initiate, /objects/presign, /objects/stream-url, and /openapi.json behind HTTPS Nginx", async () => {
    const sqlite = new Database(":memory:");
    applySqliteSchemaSync((s) => sqlite.exec(s));
    const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    const { app } = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL: "https://storage.example.com",
      authSecret: "a9f8e7d6c5b4a39281706f5e4d3c2b1a9f8e7d6c5b4a39281706f5e4d3c2b1a0",
      masterEncryptionKey: "1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c",
      deploymentProfile: "systemd",
      capabilities: {
        hasD1: false,
        hasDurableObjects: false,
        hasKv: false,
        hasR2: true,
        hasQueues: true,
        hasWorkflows: true,
        hasContainers: false,
        hasExternalProcessor: false,
        hasTurnstile: false,
        hasTelegramOidc: false,
        hasCfAccess: false,
        maxSingleRequestBytes: 512 * 1024 * 1024,
        recommendedPartSizeBytes: 16 * 1024 * 1024,
        databaseDialect: "sqlite",
        transportMode: "memory",
      },
      transport: new MemoryTelegramTransport(),
    });

    try {
      const proxyHeaders = {
        host: "storage.example.com",
        "x-forwarded-proto": "https",
        "x-forwarded-for": "10.200.9.1",
        origin: "https://storage.example.com",
        "content-type": "application/json",
      };

      // OpenAPI & MCP discovery advertise https://
      const openApiRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/openapi.json", {
          headers: { host: "storage.example.com", "x-forwarded-proto": "https" },
        }),
      );
      expect(openApiRes.status).toBe(200);
      const openApi = (await openApiRes.json()) as {
        servers: Array<{ url: string }>;
        "x-planefs-mcp": { endpoint: string };
      };
      expect(openApi.servers[0]!.url).toBe("https://storage.example.com/_planefs/api/v1");
      expect(openApi["x-planefs-mcp"].endpoint).toBe("https://storage.example.com/_planefs/mcp");

      // Sign up admin over proxied HTTPS request (also tests CSRF check behind proxy!)
      const signUpRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/auth/sign-up/email", {
          method: "POST",
          headers: proxyHeaders,
          body: JSON.stringify({
            name: "Proxy Admin",
            email: "proxy-admin@example.com",
            password: "SuperStrongPassword123!",
          }),
        }),
      );
      expect(signUpRes.status).toBe(200);
      const cookie = (signUpRes.headers.get("set-cookie") ?? "").split(";")[0]!;
      const authedHeaders = { ...proxyHeaders, cookie };

      // Create bucket + upload test object
      const bktRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/buckets", {
          method: "POST",
          headers: authedHeaders,
          body: JSON.stringify({ name: "proxy-media" }),
        }),
      );
      expect(bktRes.status).toBe(201);

      const putRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/buckets/proxy-media/object-content", {
          method: "PUT",
          headers: authedHeaders,
          body: JSON.stringify({ key: "demo.mp4", content: "hello-media", contentType: "video/mp4" }),
        }),
      );
      expect(putRes.status).toBe(201);

      // /uploads/initiate (used by Console, FUSE, NFS, SMB) MUST mint https:// putUrl!
      const initRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/uploads/initiate", {
          method: "POST",
          headers: authedHeaders,
          body: JSON.stringify({ bucket: "proxy-media", key: "small.bin", size: 1024 }),
        }),
      );
      expect(initRes.status).toBe(200);
      const initJson = (await initRes.json()) as { mode: string; putUrl: string };
      expect(initJson.mode).toBe("single");
      expect(initJson.putUrl.startsWith("https://storage.example.com/proxy-media/small.bin?")).toBe(true);

      // /uploads/presign-parts (multipart uploads for Console, FUSE, NFS, SMB) MUST mint https:// URLs!
      const mpInitRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/uploads/initiate", {
          method: "POST",
          headers: authedHeaders,
          body: JSON.stringify({ bucket: "proxy-media", key: "big.bin", size: 64 * 1024 * 1024 }),
        }),
      );
      expect(mpInitRes.status).toBe(200);
      const mpInitJson = (await mpInitRes.json()) as { mode: string; uploadId: string };
      expect(mpInitJson.mode).toBe("multipart");
      const presignPartsRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/uploads/presign-parts", {
          method: "POST",
          headers: authedHeaders,
          body: JSON.stringify({
            bucket: "proxy-media",
            key: "big.bin",
            uploadId: mpInitJson.uploadId,
            partNumbers: [1, 2],
          }),
        }),
      );
      expect(presignPartsRes.status).toBe(200);
      const presignPartsJson = (await presignPartsRes.json()) as { urls: Record<string, string> };
      expect(presignPartsJson.urls["1"]!.startsWith("https://storage.example.com/proxy-media/big.bin?")).toBe(true);

      // /objects/presign MUST mint https:// URL!
      const presignRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/objects/presign", {
          method: "POST",
          headers: authedHeaders,
          body: JSON.stringify({ bucket: "proxy-media", key: "demo.mp4", method: "GET" }),
        }),
      );
      expect(presignRes.status).toBe(200);
      const presignJson = (await presignRes.json()) as { url: string };
      expect(presignJson.url.startsWith("https://storage.example.com/proxy-media/demo.mp4?")).toBe(true);

      // /objects/stream-url (used by Media Player, VLC, HLS) MUST mint https:// URL!
      const streamRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/api/v1/objects/stream-url", {
          method: "POST",
          headers: authedHeaders,
          body: JSON.stringify({ bucket: "proxy-media", key: "demo.mp4" }),
        }),
      );
      expect(streamRes.status).toBe(200);
      const streamJson = (await streamRes.json()) as { streamUrl: string };
      expect(streamJson.streamUrl.startsWith("https://storage.example.com/_planefs/stream/proxy-media/demo.mp4?")).toBe(
        true,
      );

      // WebDAV MOVE behind proxy (even if X-Forwarded-Proto omitted on matching https:// baseURL) MUST succeed (201), NOT 502!
      const davMoveRes = await app.fetch(
        new Request("http://127.0.0.1:9000/_planefs/dav/proxy-media/demo.mp4", {
          method: "MOVE",
          headers: {
            host: "storage.example.com",
            cookie,
            destination: "https://storage.example.com/_planefs/dav/proxy-media/renamed.mp4",
          },
        }),
      );
      expect(davMoveRes.status).toBe(201);
    } finally {
      sqlite.close();
    }
  });
});

async function signLiveS3Request(opts: {
  accessKeyId: string;
  secretAccessKey: string;
  method: string;
  url: string;
  body?: Uint8Array | string;
  extraHeaders?: Record<string, string>;
}): Promise<Request> {
  const now = new Date();
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = iso.slice(0, 8);
  const bodyBytes =
    typeof opts.body === "string"
      ? new TextEncoder().encode(opts.body)
      : opts.body ?? new Uint8Array(0);
  const payloadHash = bodyBytes.length > 0 ? await sha256Hex(bodyBytes) : EMPTY_SHA256_HEX;
  const parsedUrl = new URL(opts.url);

  const headersToSign: Record<string, string> = {
    host: parsedUrl.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": iso,
  };
  if (opts.extraHeaders) {
    for (const [k, v] of Object.entries(opts.extraHeaders)) {
      headersToSign[k.toLowerCase()] = v.trim();
    }
  }

  const sortedNames = Object.keys(headersToSign).sort();
  const canonicalHeaders = sortedNames.map((k) => `${k}:${headersToSign[k]}\n`).join("");
  const signedHeadersStr = sortedNames.join(";");
  const canonicalRequest = [
    opts.method.toUpperCase(),
    extractCanonicalUri(opts.url),
    extractCanonicalQueryString(opts.url, false, false),
    canonicalHeaders,
    signedHeadersStr,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${REGION}/s3/aws4_request`;
  const sts = ["AWS4-HMAC-SHA256", iso, scope, await sha256Hex(canonicalRequest)].join("\n");
  const signingKey = await deriveSigV4SigningKey(opts.secretAccessKey, dateStamp, REGION, "s3");
  const signature = await hmacSha256Hex(signingKey, sts);

  const headers = new Headers(headersToSign);
  headers.set(
    "authorization",
    `AWS4-HMAC-SHA256 Credential=${opts.accessKeyId}/${scope}, SignedHeaders=${signedHeadersStr}, Signature=${signature}`,
  );
  return new Request(opts.url, {
    method: opts.method,
    headers,
    ...(opts.method !== "GET" && opts.method !== "HEAD" && opts.body !== undefined ? { body: bodyBytes } : {}),
  });
}

describe("Go S3 Clients (rclone / aws-sdk-go) XML Numeric Entities, Write-Only Backup Keys, & Batch Delete Prefix Guard", () => {
  it("decodes numeric and named XML 1.0 entities without double-decoding, handles NS prefixes, and rejects XXE DOCTYPE/ENTITY", () => {
    expect(decodeXmlEntities("&#34;a06cc383&#34;")).toBe('"a06cc383"');
    expect(decodeXmlEntities("&#x22;405a1d7e&#x22;")).toBe('"405a1d7e"');
    expect(decodeXmlEntities("bob&#39;s &amp; alice&#x27;s &lt;file&gt;")).toBe("bob's & alice's <file>");
    // MUST NEVER double-decode &amp;#34; -> must stay literal &#34;
    expect(decodeXmlEntities("&amp;#34;literal&amp;quot;")).toBe("&#34;literal&quot;");

    const goCompleteXml =
      '<s3:CompleteMultipartUpload xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/">' +
      "<s3:Part><s3:ETag>&#34;a06cc3836895552fb5af600e2c804b24&#34;</s3:ETag><s3:PartNumber>1</s3:PartNumber></s3:Part>" +
      "<s3:Part><s3:ETag>&#x22;405a1d7e9cf4dc1392b9b1e157b47d81&#x22;</s3:ETag><s3:PartNumber>2</s3:PartNumber></s3:Part>" +
      "</s3:CompleteMultipartUpload>";
    const parsed = parseS3Xml(goCompleteXml);
    expect(parsed.CompleteMultipartUpload.Part).toHaveLength(2);
    expect(parsed.CompleteMultipartUpload.Part[0].ETag).toBe('"a06cc3836895552fb5af600e2c804b24"');
    expect(parsed.CompleteMultipartUpload.Part[1].ETag).toBe('"405a1d7e9cf4dc1392b9b1e157b47d81"');

    // XXE / Billion Laughs DOCTYPE MUST be rejected
    expect(() =>
      parseS3Xml('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Delete><Object><Key>&xxe;</Key></Object></Delete>'),
    ).toThrow(/DOCTYPE|ENTITY/i);
  });

  it("completes rclone/Go &#34;-encoded multipart uploads, allows write-only backup keys to abort/list-parts while blocking object delete, and enforces prefix guard on batch DeleteObjects", async () => {
    const sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    const masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    try {
      const { app } = createPlanefsApp({
        db,
        dialect: "sqlite",
        authSchema: sqliteSchema.authSchemaSqlite,
        baseURL: "https://storage.example.com",
        authSecret: "go-s3-multipart-backup-test-secret-32-chars-minimum-123456",
        masterEncryptionKey: masterKey,
        deploymentProfile: "systemd",
        capabilities: {
          hasD1: false,
          hasDurableObjects: false,
          hasKv: false,
          hasR2: false,
          hasQueues: false,
          hasWorkflows: false,
          hasContainers: false,
          hasExternalProcessor: false,
          hasTurnstile: false,
          hasTelegramOidc: false,
          hasCfAccess: false,
          maxSingleRequestBytes: 512 * 1024 * 1024,
          recommendedPartSizeBytes: 16 * 1024 * 1024,
          databaseDialect: "sqlite",
          transportMode: "memory",
        },
        transport: new MemoryTelegramTransport({ maxChunkBytes: 8 * 1024 * 1024 }),
      });

      // Bootstrap user & bucket
      const signup = await app.fetch(
        new Request("https://storage.example.com/_planefs/api/auth/sign-up/email", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://storage.example.com",
            "x-forwarded-for": "10.200.12.1",
          },
          body: JSON.stringify({ name: "Backup Admin", email: "backup@example.com", password: "BackupPassword2026!" }),
        }),
      );
      expect(signup.status).toBe(200);
      const cookie = (signup.headers.get("set-cookie") ?? "").split(";")[0]!;
      const userId = ((await signup.json()) as { user: { id: string } }).user.id;

      const createBucket = await app.fetch(
        new Request("https://storage.example.com/_planefs/api/v1/buckets", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://storage.example.com",
            cookie,
          },
          body: JSON.stringify({ name: "pve-vzdump" }),
        }),
      );
      expect(createBucket.status).toBe(201);

      // 1. Mint a ransomware-resistant backup S3 key: ["read", "write", "list"] (NO "delete"!)
      const backupKey = await createS3AccessKeyRecord({
        db,
        masterEncryptionKey: masterKey,
        userId,
        ownerType: "user",
        label: "Proxmox Backup Write-Only Key",
        scopes: [{ bucket: "pve-vzdump", actions: ["read", "write", "list"] }],
      });

      // Initiate multipart upload
      const initReq = await signLiveS3Request({
        accessKeyId: backupKey.accessKeyId,
        secretAccessKey: backupKey.secretAccessKey,
        method: "POST",
        url: "https://storage.example.com/pve-vzdump/_smoke/vzdump%20test.bin?uploads=",
      });
      const initRes = await app.fetch(initReq);
      expect(initRes.status).toBe(200);
      const initXml = await initRes.text();
      const uploadId = parseS3Xml(initXml).InitiateMultipartUploadResult.UploadId as string;
      expect(uploadId.startsWith("mp_")).toBe(true);

      // Upload Part 1 (5 MiB) & Part 2 (1 MiB)
      const part1 = new Uint8Array(5 * 1024 * 1024);
      part1.fill(0x41);
      const part2 = new Uint8Array(1 * 1024 * 1024);
      part2.fill(0x42);

      const up1Res = await app.fetch(
        await signLiveS3Request({
          accessKeyId: backupKey.accessKeyId,
          secretAccessKey: backupKey.secretAccessKey,
          method: "PUT",
          url: `https://storage.example.com/pve-vzdump/_smoke/vzdump%20test.bin?partNumber=1&uploadId=${uploadId}`,
          body: part1,
        }),
      );
      expect(up1Res.status).toBe(200);
      const etag1 = (up1Res.headers.get("etag") ?? "").replace(/^"|"$/g, "");

      const up2Res = await app.fetch(
        await signLiveS3Request({
          accessKeyId: backupKey.accessKeyId,
          secretAccessKey: backupKey.secretAccessKey,
          method: "PUT",
          url: `https://storage.example.com/pve-vzdump/_smoke/vzdump%20test.bin?partNumber=2&uploadId=${uploadId}`,
          body: part2,
        }),
      );
      expect(up2Res.status).toBe(200);
      const etag2 = (up2Res.headers.get("etag") ?? "").replace(/^"|"$/g, "");

      // CompleteMultipartUpload using EXACT Go encoding/xml &#34; & &#x22; numeric entities!
      const completeBody =
        `<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
        `<Part><ETag>&#34;${etag1}&#34;</ETag><PartNumber>1</PartNumber></Part>` +
        `<Part><ETag>&#x22;${etag2}&#x22;</ETag><PartNumber>2</PartNumber></Part>` +
        `</CompleteMultipartUpload>`;
      const compRes = await app.fetch(
        await signLiveS3Request({
          accessKeyId: backupKey.accessKeyId,
          secretAccessKey: backupKey.secretAccessKey,
          method: "POST",
          url: `https://storage.example.com/pve-vzdump/_smoke/vzdump%20test.bin?uploadId=${uploadId}`,
          body: completeBody,
        }),
      );
      expect(compRes.status).toBe(200);
      const compParsed = parseS3Xml(await compRes.text());
      expect(compParsed.CompleteMultipartUploadResult.Location).toBe(
        "https://storage.example.com/pve-vzdump/_smoke/vzdump%20test.bin",
      );
      expect(compParsed.CompleteMultipartUploadResult.ETag).toContain("-2");

      // Backup key without "delete" STILL CANNOT delete committed objects (403 AccessDenied!)
      const delCommittedRes = await app.fetch(
        await signLiveS3Request({
          accessKeyId: backupKey.accessKeyId,
          secretAccessKey: backupKey.secretAccessKey,
          method: "DELETE",
          url: "https://storage.example.com/pve-vzdump/_smoke/vzdump%20test.bin",
        }),
      );
      expect(delCommittedRes.status).toBe(403);

      // 2. Write-only key (["write"] ONLY!) CAN initiate, ListParts, and AbortMultipartUpload (204)!
      const writeOnlyKey = await createS3AccessKeyRecord({
        db,
        masterEncryptionKey: masterKey,
        userId,
        ownerType: "user",
        label: "Write-Only Abort Key",
        scopes: [{ bucket: "pve-vzdump", actions: ["write"] }],
      });
      const init2Res = await app.fetch(
        await signLiveS3Request({
          accessKeyId: writeOnlyKey.accessKeyId,
          secretAccessKey: writeOnlyKey.secretAccessKey,
          method: "POST",
          url: "https://storage.example.com/pve-vzdump/_smoke/aborted.bin?uploads=",
        }),
      );
      expect(init2Res.status).toBe(200);
      const uploadId2 = parseS3Xml(await init2Res.text()).InitiateMultipartUploadResult.UploadId as string;

      const listPartsRes = await app.fetch(
        await signLiveS3Request({
          accessKeyId: writeOnlyKey.accessKeyId,
          secretAccessKey: writeOnlyKey.secretAccessKey,
          method: "GET",
          url: `https://storage.example.com/pve-vzdump/_smoke/aborted.bin?uploadId=${uploadId2}`,
        }),
      );
      expect(listPartsRes.status).toBe(200);

      const abortRes = await app.fetch(
        await signLiveS3Request({
          accessKeyId: writeOnlyKey.accessKeyId,
          secretAccessKey: writeOnlyKey.secretAccessKey,
          method: "DELETE",
          url: `https://storage.example.com/pve-vzdump/_smoke/aborted.bin?uploadId=${uploadId2}`,
        }),
      );
      expect(abortRes.status).toBe(204);

      // 3. Batch DeleteObjects enforces per-key prefix sandbox AND decodes Go &#39; apostrophes in keys!
      const putAllowed = await app.fetch(
        await signLiveS3Request({
          accessKeyId: backupKey.accessKeyId,
          secretAccessKey: backupKey.secretAccessKey,
          method: "PUT",
          url: "https://storage.example.com/pve-vzdump/scratch/bob's.txt",
          body: "deletable",
        }),
      );
      expect(putAllowed.status).toBe(200);
      const putProtected = await app.fetch(
        await signLiveS3Request({
          accessKeyId: backupKey.accessKeyId,
          secretAccessKey: backupKey.secretAccessKey,
          method: "PUT",
          url: "https://storage.example.com/pve-vzdump/archive/locked.txt",
          body: "do not delete",
        }),
      );
      expect(putProtected.status).toBe(200);

      const prefixDeleteKey = await createS3AccessKeyRecord({
        db,
        masterEncryptionKey: masterKey,
        userId,
        ownerType: "user",
        label: "Scratch-Only Deleter",
        scopes: [{ bucket: "pve-vzdump", prefix: "scratch/*", actions: ["read", "delete"] }],
      });
      const batchDelXml =
        `<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
        `<Object><Key>scratch/bob&#39;s.txt</Key></Object>` +
        `<Object><Key>archive/locked.txt</Key></Object>` +
        `</Delete>`;
      const batchDelRes = await app.fetch(
        await signLiveS3Request({
          accessKeyId: prefixDeleteKey.accessKeyId,
          secretAccessKey: prefixDeleteKey.secretAccessKey,
          method: "POST",
          url: "https://storage.example.com/pve-vzdump?delete=",
          body: batchDelXml,
        }),
      );
      expect(batchDelRes.status).toBe(200);
      const batchDelParsed = parseS3Xml(await batchDelRes.text());
      expect(batchDelParsed.DeleteResult.Deleted.Key).toBe("scratch/bob's.txt");
      expect(batchDelParsed.DeleteResult.Error.Key).toBe("archive/locked.txt");
      expect(batchDelParsed.DeleteResult.Error.Code).toBe("AccessDenied");

      // Confirm archive/locked.txt is still intact!
      const stillThere = await app.fetch(
        await signLiveS3Request({
          accessKeyId: backupKey.accessKeyId,
          secretAccessKey: backupKey.secretAccessKey,
          method: "GET",
          url: "https://storage.example.com/pve-vzdump/archive/locked.txt",
        }),
      );
      expect(stillThere.status).toBe(200);
      expect(await stillThere.text()).toBe("do not delete");
    } finally {
      sqlite.close();
    }
  });
});
