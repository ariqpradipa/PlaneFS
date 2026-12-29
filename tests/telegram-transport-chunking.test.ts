import { Database } from "bun:sqlite";
import { describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  BotApiTransport,
  createPlanefsApp,
  DEFAULT_LOCAL_BOT_API_CHUNK_BYTES,
  isPublicTelegramApiBase,
  logOutFromCloudBotApi,
  MemoryTelegramTransport,
  PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT,
  PUBLIC_BOT_API_MAX_CHUNK_BYTES,
  resolveTelegramMaxChunkBytes,
  RustEngineTransport,
  sqliteSchema,
} from "@planefs/core";
import { drizzle } from "drizzle-orm/bun-sqlite";

const TEST_AUTH_SECRET = "a9f8e7d6c5b4a39281706f5e4d3c2b1a9f8e7d6c5b4a39281706f5e4d3c2b1a0";
const TEST_MASTER_KEY = "1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c";

function createTestHarness(opts?: {
  maxSingleRequestBytes?: number;
  transport?: BotApiTransport | RustEngineTransport | MemoryTelegramTransport;
  preferTransportChunkSize?: boolean;
}) {
  const sqlite = new Database(":memory:");
  applySqliteSchemaSync((s) => sqlite.exec(s));
  const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
  const transport = opts?.transport ?? new MemoryTelegramTransport();

  const { app, engine } = createPlanefsApp({
    db,
    dialect: "sqlite",
    authSchema: sqliteSchema.authSchemaSqlite,
    baseURL: "http://127.0.0.1:19100",
    authSecret: TEST_AUTH_SECRET,
    masterEncryptionKey: TEST_MASTER_KEY,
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
      maxSingleRequestBytes: opts?.maxSingleRequestBytes ?? 512 * 1024 * 1024,
      recommendedPartSizeBytes: Math.min(64 * 1024 * 1024, transport.maxChunkBytes),
      databaseDialect: "sqlite",
      transportMode: transport instanceof MemoryTelegramTransport ? "memory" : "telegram",
    },
    transport,
    preferTransportChunkSize: opts?.preferTransportChunkSize,
  });

  return { sqlite, db, app, engine };
}

let testIpSeq = 10;
async function registerAdminAndGetCookie(app: any): Promise<string> {
  const ip = `10.200.0.${++testIpSeq}`;
  const signUpRes = await app.fetch(
    new Request("http://127.0.0.1:19100/_planefs/api/auth/sign-up/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "http://127.0.0.1:19100",
        "x-forwarded-for": ip,
      },
      body: JSON.stringify({
        name: "Chunk Admin",
        email: "chunk-admin@example.com",
        password: "SuperStrongPassword123!",
      }),
    }),
  );
  expect(signUpRes.status).toBe(200);
  const setCookie = signUpRes.headers.get("set-cookie") ?? "";
  return setCookie.split(";")[0]!;
}

describe("Telegram Transport Chunk Safety & Local Bot API Server Support", () => {
  it("correctly detects public api.telegram.org vs Local Bot API Server and computes safe chunk sizes", () => {
    expect(isPublicTelegramApiBase("https://api.telegram.org")).toBe(true);
    expect(isPublicTelegramApiBase("https://api.telegram.org/")).toBe(true);
    expect(isPublicTelegramApiBase("")).toBe(true);
    expect(isPublicTelegramApiBase("http://127.0.0.1:8081")).toBe(false);
    expect(isPublicTelegramApiBase("http://local-bot-api:8081")).toBe(false);
    expect(isPublicTelegramApiBase("https://tg-local.internal")).toBe(false);

    // Public Bot API MUST ALWAYS clamp to 16 MiB even if caller asks for 512 MiB!
    expect(
      resolveTelegramMaxChunkBytes({
        apiBaseUrl: "https://api.telegram.org",
        requestedMaxChunkBytes: 512 * 1024 * 1024,
      }),
    ).toBe(PUBLIC_BOT_API_MAX_CHUNK_BYTES);

    // Local Bot API defaults to balanced 64 MiB and honors explicit requests up to ~95% of maxBodyBytes
    expect(
      resolveTelegramMaxChunkBytes({
        apiBaseUrl: "http://127.0.0.1:8081",
      }),
    ).toBe(DEFAULT_LOCAL_BOT_API_CHUNK_BYTES);

    expect(
      resolveTelegramMaxChunkBytes({
        apiBaseUrl: "http://127.0.0.1:8081",
        requestedMaxChunkBytes: 128 * 1024 * 1024,
        maxBodyBytes: 512 * 1024 * 1024,
      }),
    ).toBe(128 * 1024 * 1024);

    // RustEngineTransport defaults fail-safe to 16 MiB unless explicitly configured larger
    const defaultRust = new RustEngineTransport({ baseUrl: "http://127.0.0.1:8080" });
    expect(defaultRust.maxChunkBytes).toBe(PUBLIC_BOT_API_MAX_CHUNK_BYTES);

    const localRust = new RustEngineTransport({
      baseUrl: "http://127.0.0.1:8080",
      maxChunkBytes: 64 * 1024 * 1024,
    });
    expect(localRust.maxChunkBytes).toBe(64 * 1024 * 1024);
  });

  it("refuses >20 MiB uploads on public BotApiTransport before touching the network", async () => {
    const publicTransport = new BotApiTransport({ apiBaseUrl: "https://api.telegram.org" });
    expect(publicTransport.kind).toBe("bot_api");
    expect(publicTransport.maxChunkBytes).toBe(PUBLIC_BOT_API_MAX_CHUNK_BYTES);

    const oversized = new Uint8Array(PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT + 1);
    await expect(
      publicTransport.uploadChunk({
        bot: {
          id: "bot_1",
          poolId: "pool_1",
          label: "Bot",
          username: "bot",
          token: "123456:TOKEN",
          weight: 10,
          maxConcurrency: 4,
          floodWaitUntil: 0,
        },
        channel: {
          id: "ch_1",
          poolId: "pool_1",
          chatId: "-100123",
          title: "Primary",
          role: "primary",
        },
        data: oversized,
        obfuscatedFilename: "too-big.bin",
      }),
    ).rejects.toThrow(/20 MiB getFile download ceiling/i);
  });

  it("reads telegram-bot-api --local absolute file_path directly from disk (with range slicing) without HTTP 404", async () => {
    const mockLocalDisk = new Map<string, Uint8Array>([
      ["/var/lib/telegram-bot-api/123456:TOKEN/documents/file_42.bin", new TextEncoder().encode("0123456789ABCDEF")],
    ]);

    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("/getFile")) {
        return new Response(
          JSON.stringify({
            ok: true,
            result: { file_path: "/var/lib/telegram-bot-api/123456:TOKEN/documents/file_42.bin" },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/bot0:planefs_probe/getMe")) {
        return new Response(JSON.stringify({ ok: false, error_code: 401, description: "Unauthorized" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      }
      // Simulate real telegram-bot-api --local returning 404 on /file/bot...
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    try {
      const localTransport = new BotApiTransport({
        apiBaseUrl: "http://127.0.0.1:8081",
        readLocalFile: async (absPath, byteRange) => {
          const data = mockLocalDisk.get(absPath);
          if (!data) return null;
          if (byteRange) return data.subarray(byteRange.start, byteRange.endInclusive + 1);
          return data;
        },
      });

      expect(localTransport.kind).toBe("local_bot_api");
      expect(localTransport.supportsRangeSeek).toBe(true);
      expect(localTransport.maxChunkBytes).toBe(DEFAULT_LOCAL_BOT_API_CHUNK_BYTES);

      // checkHealth works cleanly against telegram-bot-api (no /health route needed)
      const health = await localTransport.checkHealth();
      expect(health.ok).toBe(true);
      expect(health.version).toBe("telegram-bot-api-local");

      const bot = {
        id: "bot_1",
        poolId: "pool_1",
        label: "Bot",
        username: "bot",
        token: "123456:TOKEN",
        weight: 10,
        maxConcurrency: 4,
        floodWaitUntil: 0,
      };
      const channel = {
        id: "ch_1",
        poolId: "pool_1",
        chatId: "-100123",
        title: "Primary",
        role: "primary" as const,
      };

      const full = await localTransport.downloadChunk({
        bot,
        channel,
        messageId: 42,
        botFileId: "BQACAgIAAxkBAAIB",
      });
      expect(new TextDecoder().decode(full)).toBe("0123456789ABCDEF");

      const slice = await localTransport.downloadChunk({
        bot,
        channel,
        messageId: 42,
        botFileId: "BQACAgIAAxkBAAIB",
        byteRange: { start: 4, endInclusive: 9 },
      });
      expect(new TextDecoder().decode(slice)).toBe("456789");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("performs full 5-step round-trip channel probe through RustEngineTransport", async () => {
    const stored = new Map<number, Uint8Array>();
    let seq = 500;
    const fakeFetcher = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/health")) {
        return new Response(JSON.stringify({ ok: true, version: "0.4.2" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/v1/bots/test")) {
        return new Response(
          JSON.stringify({ ok: true, bot_id: "123", username: "probe_bot", first_name: "Probe" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/chunks") && method === "PUT") {
        const msgId = ++seq;
        const buf = new Uint8Array(init?.body as ArrayBuffer);
        stored.set(msgId, buf);
        return new Response(
          JSON.stringify({ message_id: msgId, file_id: `fid_${msgId}`, file_unique_id: `uid_${msgId}`, dc_id: 2 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/v1/chunks/") && method === "GET") {
        const msgId = Number(url.split("/").pop());
        const data = stored.get(msgId);
        if (!data) return new Response("Not Found", { status: 404 });
        return new Response(data.slice().buffer as ArrayBuffer, { status: 200 });
      }
      if (url.includes("/v1/chunks/") && method === "DELETE") {
        const msgId = Number(url.split("/").pop());
        stored.delete(msgId);
        return new Response(JSON.stringify({ ok: true, deleted: true }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    const rustTransport = new RustEngineTransport({
      baseUrl: "http://127.0.0.1:8080",
      fetcher: fakeFetcher,
    });

    const probe = await rustTransport.probeChannel(
      {
        id: "bot_1",
        poolId: "pool_1",
        label: "Probe Bot",
        username: "probe_bot",
        token: "123:PROBE",
        weight: 10,
        maxConcurrency: 4,
        floodWaitUntil: 0,
      },
      {
        id: "ch_1",
        poolId: "pool_1",
        chatId: "-100999",
        title: "Primary",
        role: "primary",
      },
    );

    expect(probe.ok).toBe(true);
    expect(probe.steps.length).toBe(5);
    expect(probe.steps.every((s) => s.ok)).toBe(true);
    expect(stored.size).toBe(0); // Probe message was cleaned up!
  });

  it("supports PATCH /telegram/pools/:id chunk updates, clamps safely to transport max, and dynamically scales >156 GiB multipart partSize", async () => {
    const publicBotTransport = new BotApiTransport({ apiBaseUrl: "https://api.telegram.org" });
    const { sqlite, app } = createTestHarness({
      maxSingleRequestBytes: 512 * 1024 * 1024,
      transport: publicBotTransport,
    });

    try {
      const cookie = await registerAdminAndGetCookie(app);
      const headers = {
        "content-type": "application/json",
        cookie,
        origin: "http://127.0.0.1:19100",
      };

      // Complete setup so default pool exists
      const setupRes = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/setup/complete", {
          method: "POST",
          headers,
          body: JSON.stringify({
            registrationMode: "invite_only",
            poolName: "Main Pool",
            primaryChatId: "-1001000000001",
            primaryChatTitle: "Primary Storage",
          }),
        }),
      );
      expect(setupRes.status).toBe(200);

      // List pools and verify effectiveChunkSizeBytes = 16 MiB
      const poolsRes = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/telegram/pools", { headers: { cookie } }),
      );
      expect(poolsRes.status).toBe(200);
      const poolsJson = (await poolsRes.json()) as {
        pools: Array<{
          id: string;
          chunkSizeBytes: number;
          effectiveChunkSizeBytes: number;
          transportMaxChunkBytes: number;
        }>;
      };
      const poolId = poolsJson.pools[0]!.id;
      expect(poolsJson.pools[0]!.effectiveChunkSizeBytes).toBe(PUBLIC_BOT_API_MAX_CHUNK_BYTES);
      expect(poolsJson.pools[0]!.transportMaxChunkBytes).toBe(PUBLIC_BOT_API_MAX_CHUNK_BYTES);

      // Admin updates pool to 64 MiB — saved in DB, but safely clamped to 16 MiB while on public api.telegram.org!
      const patchRes = await app.fetch(
        new Request(`http://127.0.0.1:19100/_planefs/api/v1/telegram/pools/${poolId}`, {
          method: "PATCH",
          headers,
          body: JSON.stringify({ chunkSizeBytes: 64 * 1024 * 1024 }),
        }),
      );
      expect(patchRes.status).toBe(200);
      const patched = (await patchRes.json()) as {
        chunkSizeBytes: number;
        effectiveChunkSizeBytes: number;
        transportMaxChunkBytes: number;
      };
      expect(patched.chunkSizeBytes).toBe(64 * 1024 * 1024);
      expect(patched.effectiveChunkSizeBytes).toBe(PUBLIC_BOT_API_MAX_CHUNK_BYTES);

      // Create bucket & test dynamic >156 GiB multipart partSize scaling in /uploads/initiate!
      const bucketRes = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/buckets", {
          method: "POST",
          headers,
          body: JSON.stringify({ name: "huge-archives" }),
        }),
      );
      expect(bucketRes.status).toBe(201);

      // 100 GiB -> stays at 16 MiB parts (6,400 parts <= 10,000)
      const init100 = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/uploads/initiate", {
          method: "POST",
          headers,
          body: JSON.stringify({
            bucket: "huge-archives",
            key: "archive-100gb.tar",
            size: 100 * 1024 * 1024 * 1024,
          }),
        }),
      );
      expect(init100.status).toBe(200);
      const init100Json = (await init100.json()) as { mode: string; partSize: number };
      expect(init100Json.mode).toBe("multipart");
      expect(init100Json.partSize).toBe(16 * 1024 * 1024);

      // 250 GiB -> auto-scales partSize to 32 MiB (8,000 parts <= 10,000)!
      const init250 = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/uploads/initiate", {
          method: "POST",
          headers,
          body: JSON.stringify({
            bucket: "huge-archives",
            key: "archive-250gb.tar",
            size: 250 * 1024 * 1024 * 1024,
          }),
        }),
      );
      expect(init250.status).toBe(200);
      const init250Json = (await init250.json()) as { mode: string; partSize: number };
      expect(init250Json.mode).toBe("multipart");
      expect(init250Json.partSize).toBe(32 * 1024 * 1024);

      // 6 TiB (> 512 MiB * 10,000 = 5 TiB) -> fails fast with 413!
      const init6tb = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/uploads/initiate", {
          method: "POST",
          headers,
          body: JSON.stringify({
            bucket: "huge-archives",
            key: "archive-6tb.tar",
            size: 6 * 1024 * 1024 * 1024 * 1024,
          }),
        }),
      );
      expect(init6tb.status).toBe(413);

      // Registering a local-bot-api Processor Node unlocks 64 MiB effective chunks and probes cleanly!
      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: string | URL | Request) => {
        const url = String(input);
        if (url.includes("/bot0:planefs_probe/getMe")) {
          return new Response(JSON.stringify({ ok: false, error_code: 401, description: "Unauthorized" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response("Not Found", { status: 404 });
      }) as typeof fetch;

      try {
        const addNodeRes = await app.fetch(
          new Request("http://127.0.0.1:19100/_planefs/api/v1/admin/processor-nodes", {
            method: "POST",
            headers,
            body: JSON.stringify({
              name: "Local Telegram Bot API",
              kind: "local-bot-api",
              baseUrl: "http://127.0.0.1:8081",
              maxChunkBytes: 64 * 1024 * 1024,
            }),
          }),
        );
        expect(addNodeRes.status).toBe(201);
        const { id: nodeId } = (await addNodeRes.json()) as { id: string };

        const probeNodeRes = await app.fetch(
          new Request(`http://127.0.0.1:19100/_planefs/api/v1/admin/processor-nodes/${nodeId}/probe`, {
            method: "POST",
            headers,
          }),
        );
        expect(probeNodeRes.status).toBe(200);
        const probeNodeJson = (await probeNodeRes.json()) as { ok: boolean; version?: string };
        expect(probeNodeJson.ok).toBe(true);
        expect(probeNodeJson.version).toBe("telegram-bot-api-local");

        // Pool now automatically reports 64 MiB effective chunk size!
        const upgradedPoolsRes = await app.fetch(
          new Request("http://127.0.0.1:19100/_planefs/api/v1/telegram/pools", { headers: { cookie } }),
        );
        const upgradedPools = (await upgradedPoolsRes.json()) as {
          pools: Array<{ effectiveChunkSizeBytes: number; transportKind: string }>;
        };
        expect(upgradedPools.pools[0]!.effectiveChunkSizeBytes).toBe(64 * 1024 * 1024);
        expect(upgradedPools.pools[0]!.transportKind).toBe("local_bot_api");
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      sqlite.close();
    }
  });

  it("reads objects written with different chunk sizes side-by-side with zero data migration", async () => {
    const memTransport = new MemoryTelegramTransport({ maxChunkBytes: 512 * 1024 });
    const { sqlite, db, engine } = createTestHarness({ transport: memTransport });

    try {
      const now = Date.now();
      await db.insert(sqliteSchema.user).values({
        id: "user_1",
        name: "Mixed Chunk User",
        email: "mixed@example.com",
        emailVerified: true,
        role: "admin",
        createdAt: new Date(now),
        updatedAt: new Date(now),
      });
      await db.insert(sqliteSchema.buckets).values({
        id: "bkt_mixed_chunks",
        name: "mixed-chunks",
        ownerType: "user",
        ownerUserId: "user_1",
        ownerOrgId: null,
        storagePoolId: null,
        visibility: "private",
        versioningStatus: "disabled",
        encryptionEnabled: true,
        dedupEnabled: false,
        replicationFactor: 1,
        inlineThresholdBytes: 16384,
        objectLockEnabled: false,
        createdAt: now,
      });
      const [bucket] = await db.select().from(sqliteSchema.buckets);
      expect(bucket).toBeDefined();

      // Write object #1 with 512 KiB pool chunk size (300 KiB payload -> 1 chunk)
      const data1 = new Uint8Array(300 * 1024);
      for (let i = 0; i < data1.length; i++) data1[i] = (i * 7) & 0xff;
      await engine.putObject({ bucket: bucket!, key: "old-16mib-era.bin", body: data1 });

      // Update pool chunk size to 128 KiB and write object #2 -> 3 chunks
      const pools = await db.select().from(sqliteSchema.storagePools);
      expect(pools.length).toBe(1);
      await db
        .update(sqliteSchema.storagePools)
        .set({ chunkSizeBytes: 128 * 1024 });

      const data2 = new Uint8Array(300 * 1024);
      for (let i = 0; i < data2.length; i++) data2[i] = (i * 13 + 5) & 0xff;
      await engine.putObject({ bucket: bucket!, key: "new-smaller-chunk.bin", body: data2 });

      // Verify chunk counts differ cleanly while BOTH objects read back byte-for-byte identical!
      const v1 = (await engine.getObjectVersion(bucket!.id, "old-16mib-era.bin"))!;
      const v2 = (await engine.getObjectVersion(bucket!.id, "new-smaller-chunk.bin"))!;
      const allChunkLinks = await db.select().from(sqliteSchema.objectChunks);
      const c1Count = allChunkLinks.filter((c: any) => c.versionId === v1.versionId).length;
      const c2Count = allChunkLinks.filter((c: any) => c.versionId === v2.versionId).length;
      expect(c1Count).toBe(1); // 300 KiB fits in 1 x 512 KiB chunk
      expect(c2Count).toBe(3); // 300 KiB splits into 3 x 128 KiB chunks

      const read1 = await engine.readObjectData({ bucket: bucket!, version: v1 });
      const read2 = await engine.readObjectData({ bucket: bucket!, version: v2 });
      expect(Buffer.compare(Buffer.from(read1.body), Buffer.from(data1))).toBe(0);
      expect(Buffer.compare(Buffer.from(read2.body), Buffer.from(data2))).toBe(0);
    } finally {
      sqlite.close();
    }
  });

  it("migrates bots via POST /telegram/bots/logout-cloud, clears stale cached_file_path rows, and enforces admin auth", async () => {
    const publicBotTransport = new BotApiTransport({ apiBaseUrl: "https://api.telegram.org" });
    const { sqlite, db, app } = createTestHarness({ transport: publicBotTransport });
    const calledUrls: string[] = [];

    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      calledUrls.push(`${(init?.method ?? "GET").toUpperCase()} ${url}`);
      if (url.endsWith("/getMe")) {
        return new Response(
          JSON.stringify({ ok: true, result: { id: 777001, username: "migrate_bot", first_name: "Migrate" } }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/logOut")) {
        return new Response(JSON.stringify({ ok: true, result: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    try {
      // Direct helper test (strips accidental leading 'bot' prefix cleanly)
      const directRes = await logOutFromCloudBotApi("bot777001:DIRECT_TOKEN");
      expect(directRes.ok).toBe(true);
      expect(calledUrls.some((u) => u === "POST https://api.telegram.org/bot777001:DIRECT_TOKEN/logOut")).toBe(true);

      // Unauthenticated request MUST fail closed with 401
      const unauth = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/telegram/bots/logout-cloud", {
          method: "POST",
          headers: { "content-type": "application/json", origin: "http://127.0.0.1:19100" },
          body: "{}",
        }),
      );
      expect(unauth.status).toBe(401);

      const cookie = await registerAdminAndGetCookie(app);
      const headers = {
        "content-type": "application/json",
        cookie,
        origin: "http://127.0.0.1:19100",
      };

      // Complete setup so default pool & primary channel exist
      const setupRes = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/setup/complete", {
          method: "POST",
          headers,
          body: JSON.stringify({
            registrationMode: "invite_only",
            poolName: "Migration Pool",
            primaryChatId: "-100999888777",
            primaryChatTitle: "Primary",
          }),
        }),
      );
      expect(setupRes.status).toBe(200);

      const [poolRow] = await db.select().from(sqliteSchema.storagePools);
      expect(poolRow).toBeDefined();

      // Add a Telegram bot via POST /telegram/bots
      const addBotRes = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/telegram/bots", {
          method: "POST",
          headers,
          body: JSON.stringify({
            poolId: poolRow!.id,
            token: "777001:MIGRATE_BOT_SECRET",
            label: "Migrate Bot",
          }),
        }),
      );
      expect(addBotRes.status).toBe(201);

      const [botRow] = await db.select().from(sqliteSchema.telegramBots);
      const [chanRow] = await db.select().from(sqliteSchema.telegramChannels);
      expect(botRow).toBeDefined();
      expect(chanRow).toBeDefined();

      // Seed a chunk_replica with a stale Cloud Bot API cachedFilePath
      const now = Date.now();
      await db.insert(sqliteSchema.chunks).values({
        chunkHash: "chk_stale_path_01",
        plaintextSize: 1024,
        storedSize: 1088,
        cipherSpec: "PFENC1-AES256GCM",
        frameSize: 65536,
        refCount: 1,
        status: "active",
        createdAt: now,
      });
      await db.insert(sqliteSchema.chunkReplicas).values({
        id: "rep_stale_01",
        chunkHash: "chk_stale_path_01",
        channelId: chanRow!.id,
        messageId: 42,
        uploaderBotId: botRow!.id,
        botFileId: "BQAC_TEST_FID",
        fileUniqueId: "UID_TEST",
        cachedFilePath: "documents/cloud_old_path.bin",
        filePathExpiresAt: now + 3_600_000,
        createdAt: now,
      });

      // Trigger Cloud logOut migration endpoint
      const migrateRes = await app.fetch(
        new Request("http://127.0.0.1:19100/_planefs/api/v1/telegram/bots/logout-cloud", {
          method: "POST",
          headers,
          body: "{}",
        }),
      );
      expect(migrateRes.status).toBe(200);
      const migrateJson = (await migrateRes.json()) as {
        ok: boolean;
        migratedCount: number;
        results: Array<{ botId: string; username: string; ok: boolean }>;
      };
      expect(migrateJson.ok).toBe(true);
      expect(migrateJson.migratedCount).toBe(1);
      expect(migrateJson.results[0]!.botId).toBe(botRow!.id);
      expect(calledUrls.some((u) => u === "POST https://api.telegram.org/bot777001:MIGRATE_BOT_SECRET/logOut")).toBe(
        true,
      );

      // Verify stale cachedFilePath was cleared so Local Bot API resolves fresh paths!
      const [repAfter] = await db.select().from(sqliteSchema.chunkReplicas);
      expect(repAfter!.cachedFilePath).toBeNull();
      expect(repAfter!.filePathExpiresAt).toBeNull();
    } finally {
      globalThis.fetch = origFetch;
      sqlite.close();
    }
  });
});
