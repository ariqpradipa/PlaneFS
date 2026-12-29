// Multi-Bot Rotation, Multi-Primary Balancing, Cross-Bot Replica Isolation,
// Multi-Manifest DR Replication & Multi-Bot GC Failover Tests
import { Database } from "bun:sqlite";
import { describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  encryptSecretString,
  InMemoryBotPoolCoordinator,
  MemoryTelegramTransport,
  normalizeMasterKey,
  PlanefsStorageEngine,
  sqliteSchema,
  TelegramFloodWaitError,
  type DecryptedBot,
  type StorageChannelInfo,
  type TelegramTransport,
  type UploadedChunkReceipt,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "b1c2d3e4f5a60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

interface SeedTopologyOptions {
  botSpecs: Array<{ id: string; weight?: number; maxConcurrency?: number }>;
  channelSpecs: Array<{ id: string; chatId: string; role: "primary" | "replica" | "manifest" }>;
  replicationFactor?: number;
  transport?: TelegramTransport;
}

async function createTopologyHarness(opts: SeedTopologyOptions) {
  const sqlite = new Database(":memory:");
  applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
  const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
  const masterKey = await normalizeMasterKey(MASTER_KEY);
  const now = Date.now();

  const transport = opts.transport ?? new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });
  const engine = new PlanefsStorageEngine({
    db,
    dialect: "sqlite",
    masterEncryptionKey: MASTER_KEY,
    defaultTransport: transport,
  });

  await db.insert(sqliteSchema.user).values({
    id: "user_topo",
    name: "Topology Tester",
    email: "topo@planefs.dev",
    emailVerified: true,
    role: "admin",
    createdAt: new Date(now),
    updatedAt: new Date(now),
  });

  const poolId = "pool_topo";
  await db.insert(sqliteSchema.storagePools).values({
    id: poolId,
    name: "Topology Pool",
    scope: "system",
    isDefault: true,
    transportMode: "memory",
    chunkSizeBytes: 64 * 1024,
    createdAt: now,
  });

  for (let i = 0; i < opts.botSpecs.length; i++) {
    const spec = opts.botSpecs[i]!;
    const rawToken = `${100000 + i}:TOPO_TOKEN_${spec.id}`;
    await db.insert(sqliteSchema.telegramBots).values({
      id: spec.id,
      poolId,
      label: spec.id,
      username: `bot_${spec.id}`,
      telegramBotId: String(100000 + i),
      encToken: await encryptSecretString(masterKey, rawToken, 1),
      tokenHint: `${100000 + i}...${spec.id.slice(-3)}`,
      enabled: true,
      weight: spec.weight ?? 10,
      maxConcurrency: spec.maxConcurrency ?? 4,
      createdAt: now,
    });
  }

  for (const ch of opts.channelSpecs) {
    await db.insert(sqliteSchema.telegramChannels).values({
      id: ch.id,
      poolId,
      chatId: ch.chatId,
      title: `Channel ${ch.id}`,
      role: ch.role,
      createdAt: now,
    });
  }

  await db.insert(sqliteSchema.buckets).values({
    id: "bkt_topo",
    name: "topo-bucket",
    ownerType: "user",
    ownerUserId: "user_topo",
    ownerOrgId: null,
    storagePoolId: poolId,
    visibility: "private",
    versioningStatus: "disabled",
    encryptionEnabled: true,
    dedupEnabled: false,
    replicationFactor: opts.replicationFactor ?? 1,
    inlineThresholdBytes: 1024, // keep small test blobs going to Telegram
    objectLockEnabled: false,
    createdAt: now,
  });

  const [bucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.id, "bkt_topo"));
  return { sqlite, db, engine, bucket: bucket!, transport };
}

describe("Multi-Bot, Multi-Primary, Replica & Manifest Routing Best Practices", () => {
  it("rotates evenly across all 5 equal-weight bots, honors proportional weights, and respects maxConcurrency", async () => {
    const coord = new InMemoryBotPoolCoordinator();
    const makeBot = (id: string, weight = 10, maxConcurrency = 4): DecryptedBot => ({
      id,
      poolId: "p1",
      label: id,
      username: id,
      token: `1:${id}`,
      weight,
      maxConcurrency,
      floodWaitUntil: 0,
    });

    // 1. 5 equal-weight bots -> 25 sequential leases MUST hit every bot exactly 5 times!
    const fiveBots = ["b1", "b2", "b3", "b4", "b5"].map((id) => makeBot(id, 10, 4));
    const counts = new Map<string, number>();
    for (let i = 0; i < 25; i++) {
      const lease = await coord.acquireBot(fiveBots);
      counts.set(lease.bot.id, (counts.get(lease.bot.id) ?? 0) + 1);
      lease.release(1024);
    }
    for (const id of ["b1", "b2", "b3", "b4", "b5"]) {
      expect(counts.get(id)).toBe(5);
    }

    // 2. Proportional weights (20 vs 10) -> 30 sequential leases MUST give 2:1 ratio (20 vs 10)!
    const weightedCoord = new InMemoryBotPoolCoordinator();
    const weightedBots = [makeBot("heavy", 20, 4), makeBot("light", 10, 4)];
    const wCounts = new Map<string, number>();
    for (let i = 0; i < 30; i++) {
      const lease = await weightedCoord.acquireBot(weightedBots);
      wCounts.set(lease.bot.id, (wCounts.get(lease.bot.id) ?? 0) + 1);
      lease.release(1024);
    }
    expect(wCounts.get("heavy")).toBe(20);
    expect(wCounts.get("light")).toBe(10);

    // 3. Respects maxConcurrency: when bot A (maxConcurrency=1) is active, selects bot B even if bot A has higher weight!
    const capCoord = new InMemoryBotPoolCoordinator();
    const capBots = [makeBot("high_weight_capped", 100, 1), makeBot("spare_bot", 10, 4)];
    const lease1 = await capCoord.acquireBot(capBots);
    expect(lease1.bot.id).toBe("high_weight_capped");
    const lease2 = await capCoord.acquireBot(capBots);
    expect(lease2.bot.id).toBe("spare_bot");
    lease1.release();
    lease2.release();
  });

  it("distributes single-chunk files AND multipart parts across 2 primary channels, and fails over if Primary 1 fails", async () => {
    const inner = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });
    const failingChannels = new Set<string>();
    const uploadEvents: Array<{ botId: string; channelId: string }> = [];

    const spyTransport: TelegramTransport = {
      kind: "memory",
      maxChunkBytes: 64 * 1024,
      supportsRangeSeek: false,
      supportsCrossBotRead: false,
      async uploadChunk(p) {
        if (failingChannels.has(p.channel.id)) {
          throw new Error(`Telegram 403 CHAT_WRITE_FORBIDDEN on ${p.channel.id}`);
        }
        uploadEvents.push({ botId: p.bot.id, channelId: p.channel.id });
        return await inner.uploadChunk(p);
      },
      downloadChunk: (p) => inner.downloadChunk(p),
      deleteMessage: (p) => inner.deleteMessage(p),
      pinMessage: (p) => inner.pinMessage!(p),
      testBot: (t) => inner.testBot(t),
      probeChannel: (b, c) => inner.probeChannel(b, c),
    };

    const { sqlite, engine, bucket } = await createTopologyHarness({
      botSpecs: [{ id: "b1" }, { id: "b2" }, { id: "b3" }, { id: "b4" }, { id: "b5" }],
      channelSpecs: [
        { id: "primary_1", chatId: "-1001001", role: "primary" },
        { id: "primary_2", chatId: "-1001002", role: "primary" },
      ],
      replicationFactor: 1,
      transport: spyTransport,
    });

    try {
      // 1. Upload 30 single-chunk objects (all chunkIndex=0) -> MUST spread across BOTH primary_1 & primary_2 and ALL 5 bots!
      for (let i = 0; i < 30; i++) {
        const payload = new Uint8Array(2048);
        payload.fill((i * 19 + 7) & 0xff);
        payload[0] = i;
        await engine.putObject({ bucket, key: `small-${i}.bin`, body: payload });
      }

      const p1Count = uploadEvents.filter((e) => e.channelId === "primary_1").length;
      const p2Count = uploadEvents.filter((e) => e.channelId === "primary_2").length;
      expect(p1Count).toBeGreaterThan(5);
      expect(p2Count).toBeGreaterThan(5);
      expect(p1Count + p2Count).toBe(30);

      const distinctBots = new Set(uploadEvents.map((e) => e.botId));
      expect(distinctBots.size).toBe(5);

      // 2. Upload 20 multipart parts (each 1 chunk -> chunkIndex=0) -> MUST ALSO spread across BOTH primary channels!
      uploadEvents.length = 0;
      const mp = await engine.createMultipartUpload({ bucket, key: "multi.bin" });
      const parts: Array<{ partNumber: number; etag: string }> = [];
      for (let pn = 1; pn <= 20; pn++) {
        const partBuf = new Uint8Array(2048);
        partBuf.fill((pn * 37 + 3) & 0xff);
        partBuf[0] = pn;
        const uploaded = await engine.uploadPart({
          bucket,
          uploadId: mp.uploadId,
          partNumber: pn,
          body: partBuf,
        });
        parts.push({ partNumber: pn, etag: uploaded.etag });
      }
      await engine.completeMultipartUpload({
        bucket,
        uploadId: mp.uploadId,
        parts,
        enforceMinPartSize: false,
      });
      expect(uploadEvents.filter((e) => e.channelId === "primary_1").length).toBeGreaterThan(3);
      expect(uploadEvents.filter((e) => e.channelId === "primary_2").length).toBeGreaterThan(3);

      // 3. Primary channel failover: take primary_1 offline -> upload still succeeds on primary_2 and reads back intact!
      failingChannels.add("primary_1");
      const failoverData = new Uint8Array(4096);
      for (let i = 0; i < failoverData.length; i++) failoverData[i] = (i * 13) & 0xff;
      await engine.putObject({ bucket, key: "failover.bin", body: failoverData });
      const ver = (await engine.getObjectVersion(bucket.id, "failover.bin"))!;
      const readBack = await engine.readObjectData({ bucket, version: ver });
      expect(Buffer.compare(Buffer.from(readBack.body), Buffer.from(failoverData))).toBe(0);
    } finally {
      sqlite.close();
    }
  });

  it("enforces distinct-bot cross-channel replica placement, 5-bot FloodWait failover, and strict-bot read failover", async () => {
    const inner = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });
    const floodWaitUploadBots = new Set<string>();
    const floodWaitDownloadBots = new Set<string>();
    const wrongBotDownloads: string[] = [];
    const fileOwnerByFileId = new Map<string, string>();

    const strictBotTransport: TelegramTransport = {
      kind: "memory",
      maxChunkBytes: 64 * 1024,
      supportsRangeSeek: false,
      supportsCrossBotRead: false,
      async uploadChunk(p): Promise<UploadedChunkReceipt> {
        if (floodWaitUploadBots.has(p.bot.id)) {
          throw new TelegramFloodWaitError(60, undefined, `FloodWait on ${p.bot.id}`);
        }
        const rec = await inner.uploadChunk(p);
        fileOwnerByFileId.set(rec.botFileId, p.bot.id);
        return rec;
      },
      async downloadChunk(p) {
        const owner = fileOwnerByFileId.get(p.botFileId);
        if (owner && owner !== p.bot.id) {
          wrongBotDownloads.push(`bot=${p.bot.id} tried file owned by ${owner}`);
          throw new Error("400 Bad Request: wrong file_id");
        }
        if (floodWaitDownloadBots.has(p.bot.id)) {
          throw new TelegramFloodWaitError(30, undefined, `Download FloodWait on ${p.bot.id}`);
        }
        return await inner.downloadChunk(p);
      },
      deleteMessage: (p) => inner.deleteMessage(p),
      pinMessage: (p) => inner.pinMessage!(p),
      testBot: (t) => inner.testBot(t),
      probeChannel: (b, c) => inner.probeChannel(b, c),
    };

    const { sqlite, db, engine, bucket } = await createTopologyHarness({
      botSpecs: [{ id: "b1" }, { id: "b2" }, { id: "b3" }, { id: "b4" }, { id: "b5" }],
      channelSpecs: [
        { id: "primary_1", chatId: "-1002001", role: "primary" },
        { id: "primary_2", chatId: "-1002002", role: "primary" },
        { id: "replica_1", chatId: "-1002003", role: "replica" },
      ],
      replicationFactor: 2,
      transport: strictBotTransport,
    });

    try {
      // 1. Write object with replicationFactor=2 -> primary copy goes to primary_1/primary_2,
      //    replica copy goes to replica_1, and BOTH copies MUST be uploaded by DIFFERENT bots!
      const payload = new Uint8Array(3072);
      for (let i = 0; i < payload.length; i++) payload[i] = (i * 29 + 11) & 0xff;
      await engine.putObject({ bucket, key: "replicated.bin", body: payload });

      const replicas = await db.select().from(sqliteSchema.chunkReplicas);
      expect(replicas.length).toBe(2);
      const chIds = replicas.map((r: any) => r.channelId);
      expect(chIds.some((c: string) => c === "primary_1" || c === "primary_2")).toBe(true);
      expect(chIds).toContain("replica_1");
      expect(replicas[0]!.uploaderBotId).not.toBe(replicas[1]!.uploaderBotId);

      // 2. Put the primary replica's uploader bot into FloodWait -> read MUST seamlessly fail over
      //    to replica_1's uploader bot WITHOUT ever sending a file_id to the wrong bot!
      const primaryRep = replicas.find((r: any) => r.channelId !== "replica_1")!;
      floodWaitDownloadBots.add(primaryRep.uploaderBotId);
      const ver = (await engine.getObjectVersion(bucket.id, "replicated.bin"))!;
      const read1 = await engine.readObjectData({ bucket, version: ver });
      expect(Buffer.compare(Buffer.from(read1.body), Buffer.from(payload))).toBe(0);
      expect(wrongBotDownloads.length).toBe(0);

      // 3. Even if the primary uploader bot is completely DISABLED in DB, read STILL succeeds via replica_1!
      await db
        .update(sqliteSchema.telegramBots)
        .set({ enabled: false })
        .where(eq(sqliteSchema.telegramBots.id, primaryRep.uploaderBotId));
      const read2 = await engine.readObjectData({ bucket, version: ver });
      expect(Buffer.compare(Buffer.from(read2.body), Buffer.from(payload))).toBe(0);
      expect(wrongBotDownloads.length).toBe(0);

      // Re-enable bot and verify 4-of-5 bots in FloodWait still succeeds via the 5th healthy bot!
      await db
        .update(sqliteSchema.telegramBots)
        .set({ enabled: true })
        .where(eq(sqliteSchema.telegramBots.id, primaryRep.uploaderBotId));
      floodWaitUploadBots.add("b1");
      floodWaitUploadBots.add("b2");
      floodWaitUploadBots.add("b3");
      floodWaitUploadBots.add("b4");
      // Only b5 is healthy -> upload with replicationFactor=2 still succeeds using b5 on both channels!
      const payload5 = new Uint8Array(2048);
      payload5.fill(0x5a);
      await engine.putObject({ bucket, key: "fifth-bot-rescue.bin", body: payload5 });
      const ver5 = (await engine.getObjectVersion(bucket.id, "fifth-bot-rescue.bin"))!;
      const read5 = await engine.readObjectData({ bucket, version: ver5 });
      expect(Buffer.compare(Buffer.from(read5.body), Buffer.from(payload5))).toBe(0);
    } finally {
      sqlite.close();
    }
  });

  it("spills replicas across distinct primary channels when 0 replica channels exist, replicates DR snapshots across all manifest channels, and cleans up GC with fallback bots", async () => {
    const inner = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });
    const deletedViaBots: string[] = [];
    const manifestUploads: Array<{ botId: string; channelId: string }> = [];

    const spyTransport: TelegramTransport = {
      kind: "memory",
      maxChunkBytes: 64 * 1024,
      supportsRangeSeek: false,
      supportsCrossBotRead: false,
      async uploadChunk(p) {
        if (p.channel.role === "manifest") {
          manifestUploads.push({ botId: p.bot.id, channelId: p.channel.id });
        }
        return await inner.uploadChunk(p);
      },
      downloadChunk: (p) => inner.downloadChunk(p),
      async deleteMessage(p) {
        deletedViaBots.push(p.bot.id);
        return await inner.deleteMessage(p);
      },
      pinMessage: (p) => inner.pinMessage!(p),
      testBot: (t) => inner.testBot(t),
      probeChannel: (b, c) => inner.probeChannel(b, c),
    };

    const { sqlite, db, engine, bucket } = await createTopologyHarness({
      botSpecs: [{ id: "b1" }, { id: "b2" }, { id: "b3" }],
      channelSpecs: [
        { id: "primary_1", chatId: "-1003001", role: "primary" },
        { id: "primary_2", chatId: "-1003002", role: "primary" },
        { id: "manifest_1", chatId: "-1003091", role: "manifest" },
        { id: "manifest_2", chatId: "-1003092", role: "manifest" },
      ],
      replicationFactor: 2, // 0 dedicated replica channels -> MUST spill onto the 2nd primary channel!
      transport: spyTransport,
    });

    try {
      const data = new Uint8Array(2048);
      data.fill(0x7c);
      await engine.putObject({ bucket, key: "spillover.bin", body: data });

      // 1. Replica spilled cleanly across BOTH primary_1 and primary_2 with 2 distinct bots!
      const reps = await db.select().from(sqliteSchema.chunkReplicas);
      expect(reps.length).toBe(2);
      expect(new Set(reps.map((r: any) => r.channelId))).toEqual(new Set(["primary_1", "primary_2"]));
      expect(new Set(reps.map((r: any) => r.uploaderBotId)).size).toBe(2);

      // 2. DR manifest snapshot replicates & pins to BOTH manifest_1 and manifest_2 using distinct bots!
      const snap = await engine.createAndPinTelegramManifestSnapshot();
      expect(snap.replicatedCount).toBe(2);
      expect(snap.snapshots.length).toBe(2);
      expect(new Set(manifestUploads.map((u) => u.channelId))).toEqual(new Set(["manifest_1", "manifest_2"]));
      expect(new Set(manifestUploads.map((u) => u.botId)).size).toBe(2);

      // 3. Delete object, remove one of the original uploader bots, and run GC -> fallback bot STILL deletes both messages!
      const retiredBotId = reps[0]!.uploaderBotId;
      await engine.deleteObject({ bucket, key: "spillover.bin" });
      await db.delete(sqliteSchema.telegramBots).where(eq(sqliteSchema.telegramBots.id, retiredBotId));

      const gc = await engine.runGcSweep(true);
      expect(gc.deletedChunks).toBe(1);
      expect(gc.deletedMessages).toBe(2);
      expect(deletedViaBots.length).toBe(2);
      expect(deletedViaBots).not.toContain(retiredBotId);
    } finally {
      sqlite.close();
    }
  });
});
