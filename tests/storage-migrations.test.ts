// Built-In Storage Migrations, Re-Chunking, Per-Pool Transport Binding,
// Replication Repair, Cryptographic Integrity Scrub, REST API & Scoped MCP RBAC Tests
import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  applySqliteSchemaSync,
  BotApiTransport,
  createPlanefsApp,
  encryptSecretString,
  isSafeEphemeralTelegramMediaPath,
  MemoryTelegramTransport,
  normalizeMasterKey,
  PlanefsStorageEngine,
  sha256Hex,
  sqliteSchema,
  StorageMigrationManager,
} from "@planefs/core";
import {
  createLocalTelegramFileDeleter,
  createLocalTelegramFileReader,
  pruneDirectoryToMaxBytes,
  pruneLocalTelegramMediaCache,
} from "../apps/server/src/local-disk.js";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "c1d2e3f4a5b60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const AUTH_SECRET = "storage-migrations-enterprise-test-secret-minimum-32-chars-7777";

function makeDeterministicPayload(size: number, seed = 17): Uint8Array {
  const buf = new Uint8Array(size);
  let x = seed >>> 0;
  for (let i = 0; i < size; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    buf[i] = (x >>> 16) & 0xff;
  }
  return buf;
}

async function readAllBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      parts.push(value);
      total += value.length;
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

async function seedDualPoolEngine() {
  const sqlite = new Database(":memory:");
  applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
  const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
  const masterKey = await normalizeMasterKey(MASTER_KEY);
  const now = Date.now();

  // Backing transport simulates 64 MiB capability; Pool A binds to "direct" (16 MiB cap),
  // Pool B binds to a 64 MiB local-bot-api processor node!
  const transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 * 1024 });
  const engine = new PlanefsStorageEngine({
    db,
    masterEncryptionKey: MASTER_KEY,
    defaultTransport: transport,
  });
  const migrations = new StorageMigrationManager(engine);

  await db.insert(sqliteSchema.user).values({
    id: "admin_mig",
    name: "Migration Admin",
    email: "admin@planefs.dev",
    emailVerified: true,
    role: "admin",
    createdAt: new Date(now),
    updatedAt: new Date(now),
  });

  // Register a 64 MiB Local Bot API processor node
  await db.insert(sqliteSchema.processorNodes).values({
    id: "node_local_64m",
    name: "Local Bot API 64M",
    kind: "local-bot-api",
    baseUrl: "http://127.0.0.1:8081",
    enabled: true,
    supportsMtproto: false,
    supportsThumbnails: false,
    maxChunkBytes: 64 * 1024 * 1024,
    priority: 10,
    lastStatus: "healthy",
    createdAt: now,
  });

  // Pool B: Local Bot API large-chunk pool (256 KiB test chunks to run ultra-fast in CI!)
  await db.insert(sqliteSchema.storagePools).values({
    id: "pool_local_large",
    name: "VPS Local Bot API Pool",
    scope: "system",
    isDefault: true,
    transportMode: "bot_api",
    processorNodeId: "node_local_64m",
    chunkSizeBytes: 256 * 1024,
    createdAt: now,
  });

  // Pool A: Direct Public Bot API Cloudflare pool (64 KiB test chunks, capped at 16 MiB transport ceiling)
  await db.insert(sqliteSchema.storagePools).values({
    id: "pool_cf_direct",
    name: "Cloudflare Direct Pool",
    scope: "system",
    isDefault: false,
    transportMode: "public_bot_api",
    processorNodeId: "direct",
    chunkSizeBytes: 64 * 1024,
    createdAt: now,
  });

  // Bots & channels for Pool B (2 bots + primary + replica)
  for (const [id, poolId, tok] of [
    ["bot_b1", "pool_local_large", "200001:LOCAL_BOT_ONE"],
    ["bot_b2", "pool_local_large", "200002:LOCAL_BOT_TWO"],
    ["bot_a1", "pool_cf_direct", "300001:CF_DIRECT_BOT_ONE"],
    ["bot_a2", "pool_cf_direct", "300002:CF_DIRECT_BOT_TWO"],
  ] as const) {
    await db.insert(sqliteSchema.telegramBots).values({
      id,
      poolId,
      label: id,
      username: id,
      telegramBotId: tok.split(":")[0]!,
      encToken: await encryptSecretString(masterKey, tok, 1),
      tokenHint: `${tok.slice(0, 6)}...${tok.slice(-3)}`,
      enabled: true,
      weight: 10,
      maxConcurrency: 4,
      createdAt: now,
    });
  }

  for (const [id, poolId, chatId, role] of [
    ["ch_b_pri", "pool_local_large", "-1002000000001", "primary"],
    ["ch_b_rep", "pool_local_large", "-1002000000002", "replica"],
    ["ch_a_pri", "pool_cf_direct", "-1003000000001", "primary"],
    ["ch_a_rep", "pool_cf_direct", "-1003000000002", "replica"],
  ] as const) {
    await db.insert(sqliteSchema.telegramChannels).values({
      id,
      poolId,
      chatId,
      title: `Channel ${id}`,
      role,
      createdAt: now,
    });
  }

  const bucketId = "bkt_media";
  await db.insert(sqliteSchema.buckets).values({
    id: bucketId,
    name: "arr-media",
    region: "us-east-1",
    ownerType: "user",
    ownerUserId: "admin_mig",
    storagePoolId: "pool_local_large",
    versioningStatus: "disabled",
    encryptionEnabled: true,
    dedupEnabled: false,
    inlineThresholdBytes: 1024,
    replicationFactor: 1,
    createdAt: now,
  });

  const [bucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.id, bucketId));
  return { sqlite, db, transport, engine, migrations, bucket: bucket! };
}

describe("Built-In Storage Migrations, Re-Chunking & Dual-Pool Transport Engine", () => {
  it("resolves per-pool transport caps independently (direct 16 MiB vs local-bot-api 64 MiB) and supports mixed-pool reads", async () => {
    const { db, engine, bucket } = await seedDualPoolEngine();

    const cfCtx = await engine.resolvePoolContextById("pool_cf_direct");
    const localCtx = await engine.resolvePoolContextById("pool_local_large");
    expect(cfCtx.transport.maxChunkBytes).toBe(16 * 1024 * 1024);
    expect(localCtx.transport.maxChunkBytes).toBe(64 * 1024 * 1024);

    // Upload object while bucket points to pool_local_large
    const data = makeDeterministicPayload(192 * 1024, 42);
    await engine.putObject({ bucket, key: "movies/old.bin", body: data });

    // Flip bucket to pool_cf_direct WITHOUT migrating yet — existing object in pool_local_large must STILL read cleanly!
    await db
      .update(sqliteSchema.buckets)
      .set({ storagePoolId: "pool_cf_direct" })
      .where(eq(sqliteSchema.buckets.id, bucket.id));
    const [updatedBucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.id, bucket.id));

    const v = await engine.getObjectVersion(updatedBucket!.id, "movies/old.bin");
    const { stream } = await engine.readObjectStream({ bucket: updatedBucket!, version: v! });
    const roundtrip = await readAllBytes(stream);
    expect(await sha256Hex(roundtrip)).toBe(await sha256Hex(data));
  });

  it("plans accurately (skipping already-compliant & inline objects) and blocks targetChunkBytes above transport ceiling", async () => {
    const { engine, migrations, bucket } = await seedDualPoolEngine();

    // 1 inline object (512 B), 1 already-small chunk object (48 KiB), 1 oversized chunk object (240 KiB)
    await engine.putObject({ bucket, key: "inline.txt", body: makeDeterministicPayload(512, 1) });
    await engine.putObject({ bucket, key: "small.bin", body: makeDeterministicPayload(48 * 1024, 2) });
    await engine.putObject({ bucket, key: "large.bin", body: makeDeterministicPayload(240 * 1024, 3) });

    // Dry-run rechunk to 64 KiB in same pool -> ONLY large.bin is eligible; small.bin already <= 64 KiB!
    const planOk = await migrations.planMigration({
      kind: "rechunk",
      bucket: bucket.name,
      prefix: "",
      targetChunkBytes: 64 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "deferred",
      concurrency: 2,
    });
    expect(planOk.canStart).toBe(true);
    expect(planOk.eligibleObjects).toBe(1);
    expect(planOk.alreadyCompliantObjects).toBe(1);
    expect(planOk.inlineSkippedObjects).toBe(1);
    expect(planOk.estimatedSourceChunks).toBe(1);
    expect(planOk.estimatedTargetChunks).toBe(4);

    // Dry-run targeting pool_cf_direct (16 MiB cap) with 64 MiB chunk request -> MUST be blocked!
    const planBlocked = await migrations.planMigration({
      kind: "rechunk",
      bucket: bucket.name,
      prefix: "",
      targetPoolId: "pool_cf_direct",
      targetChunkBytes: 64 * 1024 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "deferred",
      concurrency: 2,
    });
    expect(planBlocked.canStart).toBe(false);
    expect(planBlocked.warnings.some((w) => w.code === "CHUNK_SIZE_EXCEEDS_TRANSPORT_CAP")).toBe(true);
  });

  it("re-chunks down (256 KiB -> 64 KiB) and up (64 KiB -> 256 KiB) with SHA-256 verify, metadata preservation, and immediate Telegram GC", async () => {
    const { db, transport, engine, migrations, bucket } = await seedDualPoolEngine();

    const payload = makeDeterministicPayload(230 * 1024, 99);
    const putRes = await engine.putObject({
      bucket,
      key: "tv/show_s01e01.mkv",
      body: payload,
      contentType: "video/x-matroska",
      metadata: { show: "planefs" },
      tags: { tier: "hot" },
    });

    const originalVersion = (await engine.getObjectVersion(bucket.id, "tv/show_s01e01.mkv"))!;
    const beforeChunks = await db
      .select()
      .from(sqliteSchema.objectChunks)
      .where(eq(sqliteSchema.objectChunks.versionId, originalVersion.versionId));
    expect(beforeChunks.length).toBe(1);
    expect(transport.getStoredMessageCount()).toBe(1);

    // 1. Re-chunk DOWN: 230 KiB (1 chunk) -> 64 KiB shards (4 chunks) with verifyAfterWrite + immediate GC
    const { job: downJob } = await migrations.createJob({
      kind: "rechunk",
      bucket: bucket.name,
      prefix: "tv/",
      targetChunkBytes: 64 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "immediate",
      concurrency: 2,
    });
    const downStep = await migrations.stepJob(downJob.id, 10);
    expect(downStep.job.status).toBe("completed");
    expect(downStep.job.migratedObjects).toBe(1);
    expect(downStep.job.gcDeletedChunks).toBe(1);
    expect(downStep.job.gcDeletedMessages).toBe(1);
    expect(transport.getStoredMessageCount()).toBe(4); // Old 1 chunk deleted from Telegram; 4 new chunks live!

    const afterDownVersion = (await engine.getObjectVersion(bucket.id, "tv/show_s01e01.mkv"))!;
    expect(afterDownVersion.versionId).toBe(originalVersion.versionId);
    expect(afterDownVersion.etag).toBe(putRes.etag);
    expect(afterDownVersion.metadataJson).toBe(originalVersion.metadataJson);
    expect(afterDownVersion.tagsJson).toBe(originalVersion.tagsJson);
    expect(afterDownVersion.createdAt).toBe(originalVersion.createdAt);

    const afterDownChunks = await db
      .select()
      .from(sqliteSchema.objectChunks)
      .where(eq(sqliteSchema.objectChunks.versionId, afterDownVersion.versionId));
    expect(afterDownChunks.length).toBe(4);

    // Verify full read & integrity
    const verify1 = await engine.verifyObjectIntegrity(bucket, "tv/show_s01e01.mkv");
    expect(verify1.ok).toBe(true);
    expect(verify1.sha256).toBe(await sha256Hex(payload));

    // 2. Re-chunk UP (coalesce): 4 x 64 KiB shards -> 1 x 256 KiB chunk + immediate GC deletes all 4 old chunks!
    const { job: upJob } = await migrations.createJob({
      kind: "rechunk",
      bucket: bucket.name,
      prefix: "tv/",
      targetChunkBytes: 256 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "immediate",
      concurrency: 2,
    });
    const upStep = await migrations.stepJob(upJob.id, 10);
    expect(upStep.job.status).toBe("completed");
    expect(upStep.job.gcDeletedChunks).toBe(4);
    expect(upStep.job.gcDeletedMessages).toBe(4);
    expect(transport.getStoredMessageCount()).toBe(1);

    const verify2 = await engine.verifyObjectIntegrity(bucket, "tv/show_s01e01.mkv");
    expect(verify2.ok).toBe(true);
    expect(verify2.sha256).toBe(await sha256Hex(payload));
  });

  it("preserves shared deduplicated chunks for unmigrated objects during re-chunking + GC", async () => {
    const { db, transport, engine, migrations, bucket } = await seedDualPoolEngine();
    await db
      .update(sqliteSchema.buckets)
      .set({ dedupEnabled: true })
      .where(eq(sqliteSchema.buckets.id, bucket.id));
    const [dedupBucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.id, bucket.id));

    const identical = makeDeterministicPayload(140 * 1024, 55);
    await engine.putObject({ bucket: dedupBucket!, key: "migrate/a.bin", body: identical });
    await engine.putObject({ bucket: dedupBucket!, key: "keep/b.bin", body: identical });
    expect(transport.getStoredMessageCount()).toBe(1); // Shared dedup chunk (refCount=2)

    // Re-chunk ONLY `migrate/` into 64 KiB shards with immediate GC!
    const { job } = await migrations.createJob({
      kind: "rechunk",
      bucket: dedupBucket!.name,
      prefix: "migrate/",
      targetChunkBytes: 64 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "immediate",
      concurrency: 1,
    });
    const step = await migrations.stepJob(job.id, 10);
    expect(step.job.status).toBe("completed");
    expect(step.job.gcDeletedChunks).toBe(0); // Shared chunk still referenced by keep/b.bin!
    expect(transport.getStoredMessageCount()).toBe(1 + 3); // Original shared 1 + 3 new shards

    // Both objects must verify 100% identically!
    const vA = await engine.verifyObjectIntegrity(dedupBucket!, "migrate/a.bin");
    const vB = await engine.verifyObjectIntegrity(dedupBucket!, "keep/b.bin");
    expect(vA.ok).toBe(true);
    expect(vB.ok).toBe(true);
    expect(vA.sha256).toBe(await sha256Hex(identical));
    expect(vB.sha256).toBe(await sha256Hex(identical));
  });

  it("migrates across distinct pools (pool_local_large -> pool_cf_direct), flips bucket default pool, and cleans old pool messages", async () => {
    const { db, transport, engine, migrations, bucket } = await seedDualPoolEngine();

    const p1 = makeDeterministicPayload(150 * 1024, 11);
    const p2 = makeDeterministicPayload(90 * 1024, 12);
    await engine.putObject({ bucket, key: "pub/a.bin", body: p1 });
    await engine.putObject({ bucket, key: "pub/b.bin", body: p2 });
    expect(transport.getStoredMessageCount()).toBe(2);

    const { job } = await migrations.createJob({
      kind: "pool_migrate",
      bucket: bucket.name,
      prefix: "",
      targetPoolId: "pool_cf_direct",
      targetChunkBytes: 64 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: true,
      gcMode: "immediate",
      concurrency: 2,
    });
    const res = await migrations.stepJob(job.id, 10);
    expect(res.job.status).toBe("completed");
    expect(res.job.migratedObjects).toBe(2);
    expect(res.job.gcDeletedChunks).toBe(2);
    expect(res.job.gcDeletedMessages).toBe(2);

    // Bucket's storagePoolId must now automatically point to pool_cf_direct!
    const [flippedBucket] = await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.id, bucket.id));
    expect(flippedBucket!.storagePoolId).toBe("pool_cf_direct");

    // Every remaining chunk replica must physically live in pool_cf_direct's channel(s)!
    const allReplicas = await db.select().from(sqliteSchema.chunkReplicas);
    expect(allReplicas.length).toBe(3 + 2); // ceil(150/64)=3 + ceil(90/64)=2
    expect(allReplicas.every((r: any) => r.channelId === "ch_a_pri" || r.channelId === "ch_a_rep")).toBe(true);

    // Data verifies 100% cleanly!
    expect((await engine.verifyObjectIntegrity(flippedBucket!, "pub/a.bin")).sha256).toBe(await sha256Hex(p1));
    expect((await engine.verifyObjectIntegrity(flippedBucket!, "pub/b.bin")).sha256).toBe(await sha256Hex(p2));
  });

  it("heals 1x -> 2x replication across distinct channels/bots and safely prunes 2x -> 1x excess replicas", async () => {
    const { db, transport, engine, migrations, bucket } = await seedDualPoolEngine();

    const data = makeDeterministicPayload(100 * 1024, 77);
    await engine.putObject({ bucket, key: "important/doc.bin", body: data });
    expect(transport.getStoredMessageCount()).toBe(1);

    // Upgrade 1x -> 2x via replicate_repair (without decrypt/re-encrypt!)
    const { job: upRep } = await migrations.createJob({
      kind: "replicate_repair",
      bucket: bucket.name,
      prefix: "important/",
      targetReplicationFactor: 2,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: true,
      gcMode: "deferred",
      concurrency: 1,
    });
    const upRes = await migrations.stepJob(upRep.id, 10);
    expect(upRes.job.status).toBe("completed");
    expect(upRes.job.migratedObjects).toBe(1);
    expect(transport.getStoredMessageCount()).toBe(2);

    const replicasAfterUp = await db.select().from(sqliteSchema.chunkReplicas);
    expect(replicasAfterUp.length).toBe(2);
    expect(new Set(replicasAfterUp.map((r: any) => r.channelId)).size).toBe(2);
    expect(new Set(replicasAfterUp.map((r: any) => r.uploaderBotId)).size).toBe(2);

    // Downgrade 2x -> 1x with pruneExcessReplicas=true
    const { job: downRep } = await migrations.createJob({
      kind: "replicate_repair",
      bucket: bucket.name,
      prefix: "important/",
      targetReplicationFactor: 1,
      pruneExcessReplicas: true,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: true,
      gcMode: "deferred",
      concurrency: 1,
    });
    const downRes = await migrations.stepJob(downRep.id, 10);
    expect(downRes.job.status).toBe("completed");
    expect(transport.getStoredMessageCount()).toBe(1);

    const verify = await engine.verifyObjectIntegrity(bucket, "important/doc.bin");
    expect(verify.ok).toBe(true);
    expect(verify.sha256).toBe(await sha256Hex(data));
  });

  it("handles concurrent overwrite safely (skips stale version without leaking new chunks) and supports verify_scrub + pause/resume/cancel", async () => {
    const { db, transport, engine, migrations, bucket } = await seedDualPoolEngine();

    const v1Data = makeDeterministicPayload(160 * 1024, 31);
    const v2Data = makeDeterministicPayload(180 * 1024, 32);
    await engine.putObject({ bucket, key: "race/file.bin", body: v1Data });
    await engine.putObject({ bucket, key: "scrub/ok.bin", body: makeDeterministicPayload(130 * 1024, 33) });

    // Queue rechunk job, then concurrently overwrite race/file.bin BEFORE stepping!
    const { job } = await migrations.createJob({
      kind: "rechunk",
      bucket: bucket.name,
      prefix: "",
      targetChunkBytes: 64 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "deferred",
      concurrency: 1,
    });

    // Pause -> Resume check
    const paused = await migrations.pauseJob(job.id);
    expect(paused.status).toBe("paused");
    const pausedStep = await migrations.stepJob(job.id, 5);
    expect(pausedStep.processedInStep).toBe(0);

    const resumed = await migrations.resumeJob(job.id);
    expect(resumed.status).toBe("queued");

    // Overwrite race/file.bin concurrently (unversioned bucket deletes old versionId!)
    await engine.putObject({ bucket, key: "race/file.bin", body: v2Data });

    const done = await migrations.stepJob(job.id, 10);
    expect(done.job.status).toBe("completed");
    expect(done.job.migratedObjects).toBe(1); // scrub/ok.bin migrated
    expect(done.job.skippedObjects).toBe(1); // race/file.bin cleanly skipped!

    // New v2Data must be 100% intact!
    expect((await engine.verifyObjectIntegrity(bucket, "race/file.bin")).sha256).toBe(await sha256Hex(v2Data));

    // Deep cryptographic scrub (`verify_scrub`) passes on healthy objects & catches missing/corrupted Telegram message!
    const { job: scrubOk } = await migrations.createJob({
      kind: "verify_scrub",
      bucket: bucket.name,
      prefix: "",
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "deferred",
      concurrency: 2,
    });
    const scrubOkRes = await migrations.stepJob(scrubOk.id, 10);
    expect(scrubOkRes.job.status).toBe("completed");
    expect(scrubOkRes.job.migratedObjects).toBe(2);
    expect(scrubOkRes.job.failedObjects).toBe(0);

    // Simulate physical Telegram message loss for race/file.bin -> verify_scrub detects and flags failure!
    const latestRace = (await engine.getObjectVersion(bucket.id, "race/file.bin"))!;
    const [raceOc] = await db
      .select()
      .from(sqliteSchema.objectChunks)
      .where(eq(sqliteSchema.objectChunks.versionId, latestRace.versionId));
    const [raceRep] = await db
      .select()
      .from(sqliteSchema.chunkReplicas)
      .where(eq(sqliteSchema.chunkReplicas.chunkHash, raceOc!.chunkHash));
    await transport.deleteMessage({
      bot: { id: "bot_b1", poolId: "pool_local_large", label: "", username: "", token: "", weight: 1, maxConcurrency: 1, floodWaitUntil: 0 },
      channel: { id: raceRep!.channelId, poolId: "pool_local_large", chatId: "", title: "", role: "primary" },
      messageId: raceRep!.messageId,
    });

    const { job: scrubBad } = await migrations.createJob({
      kind: "verify_scrub",
      bucket: bucket.name,
      prefix: "race/",
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "deferred",
      concurrency: 1,
    });
    const scrubBadRes = await migrations.stepJob(scrubBad.id, 10);
    expect(scrubBadRes.job.status).toBe("completed_with_errors");
    expect(scrubBadRes.job.failedObjects).toBe(1);

    // Retry failed transitions back to queued
    const retried = await migrations.retryFailedItems(scrubBad.id);
    expect(retried.status).toBe("queued");
    expect(retried.failedObjects).toBe(0);

    // Cancel & delete job history
    const cancelled = await migrations.cancelJob(scrubBad.id);
    expect(cancelled.status).toBe("cancelled");
    await migrations.deleteJob(scrubBad.id);
    expect(await migrations.getJob(scrubBad.id)).toBeNull();
  });

  it("runs autonomously in the background via kick(), reports byte-weighted progressPct/speed/ETA mid-flight, and recovers interrupted jobs on restart", async () => {
    const { db, engine, migrations, bucket } = await seedDualPoolEngine();

    // Upload 3 multi-chunk objects (~160 KiB each)
    const p1 = makeDeterministicPayload(160 * 1024, 101);
    const p2 = makeDeterministicPayload(160 * 1024, 102);
    const p3 = makeDeterministicPayload(160 * 1024, 103);
    await engine.putObject({ bucket, key: "bg/a.bin", body: p1 });
    await engine.putObject({ bucket, key: "bg/b.bin", body: p2 });
    await engine.putObject({ bucket, key: "bg/c.bin", body: p3 });

    // 1. Mid-flight byte-weighted progress %, throughput & ETA after stepping 1 of 3 objects
    const { job: midJob } = await migrations.createJob({
      kind: "rechunk",
      bucket: bucket.name,
      prefix: "bg/",
      targetChunkBytes: 64 * 1024,
      pruneExcessReplicas: false,
      includeNonLatestVersions: false,
      verifyAfterWrite: true,
      switchBucketPoolOnComplete: false,
      gcMode: "deferred",
      concurrency: 1,
    });
    const step1 = await migrations.stepJob(midJob.id, 1, { keepRunningStatus: true });
    expect(step1.hasMore).toBe(true);
    expect(step1.job.status).toBe("running");
    expect(step1.job.progressPct).toBeGreaterThan(20);
    expect(step1.job.progressPct).toBeLessThan(50);
    expect(step1.job.bytesPerSecond).toBeGreaterThan(0);
    expect(step1.job.etaSeconds).not.toBeNull();
    expect(step1.job.etaSeconds!).toBeGreaterThan(0);
    expect(step1.job.estimatedCompletionAt).not.toBeNull();
    expect(step1.job.estimatedCompletionAt!).toBeGreaterThan(Date.now() - 5000);

    // 2. Simulate abrupt crash while status='running' & an item is mid-flight, then recover on startup!
    await db
      .update(sqliteSchema.storageMigrationItems)
      .set({ status: "running", bytesMigrated: 65536 })
      .where(eq(sqliteSchema.storageMigrationItems.key, "bg/b.bin"));
    const recovered = await migrations.recoverStaleRunningJobs();
    expect(recovered).toBe(1);
    const afterRecover = (await migrations.getJob(midJob.id))!;
    expect(afterRecover.status).toBe("queued");

    // 3. Wire autonomous background drain (`onJobQueued -> kick`) and finish completely unattended!
    migrations.setOnJobQueued(() => migrations.kick());
    migrations.kick();

    const deadline = Date.now() + 5000;
    let finalJob = (await migrations.getJob(midJob.id))!;
    while ((finalJob.status === "queued" || finalJob.status === "running") && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
      finalJob = (await migrations.getJob(midJob.id))!;
    }
    migrations.stopBackgroundDrain();

    expect(finalJob.status).toBe("completed");
    expect(finalJob.progressPct).toBe(100);
    expect(finalJob.etaSeconds).toBe(0);
    expect(finalJob.bytesPerSecond).toBeGreaterThan(0);
    expect(finalJob.currentItemKey).toBeNull();
    expect(finalJob.migratedObjects).toBe(3);

    expect((await engine.verifyObjectIntegrity(bucket, "bg/a.bin")).sha256).toBe(await sha256Hex(p1));
    expect((await engine.verifyObjectIntegrity(bucket, "bg/b.bin")).sha256).toBe(await sha256Hex(p2));
    expect((await engine.verifyObjectIntegrity(bucket, "bg/c.bin")).sha256).toBe(await sha256Hex(p3));
  });
});

describe("Storage Migrations REST API & Scoped MCP RBAC", () => {
  let sqlite: Database;
  let db: any;
  let server: ReturnType<typeof Bun.serve>;
  let baseURL: string;
  let adminCookie = "";
  let memberCookie = "";
  let adminMcpToken = "";
  let memberMcpToken = "";

  async function apiReq(path: string, init?: RequestInit & { cookie?: string; bearer?: string }) {
    const headers = new Headers(init?.headers);
    if (init?.cookie) headers.set("cookie", init.cookie);
    if (init?.bearer) headers.set("authorization", `Bearer ${init.bearer}`);
    if (init?.body && !headers.has("content-type")) headers.set("content-type", "application/json");
    const res = await fetch(`${baseURL}/_planefs/api/v1${path}`, { ...init, headers });
    const json = await res.json().catch(() => null);
    return { status: res.status, json };
  }

  async function mcpCall(token: string, name: string, args: Record<string, unknown>) {
    const res = await fetch(`${baseURL}/_planefs/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    return { status: res.status, json: (await res.json()) as any };
  }

  beforeAll(async () => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    const transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 * 1024 });

    let appRef: ReturnType<typeof createPlanefsApp>["app"];
    server = Bun.serve({ port: 0, fetch: (req) => appRef.fetch(req) });
    baseURL = `http://127.0.0.1:${server.port}`;

    const created = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL,
      authSecret: AUTH_SECRET,
      masterEncryptionKey: MASTER_KEY,
      deploymentProfile: "systemd",
      capabilities: {
        hasD1: false,
        hasDurableObjects: false,
        hasKv: false,
        hasR2: false,
        hasQueues: true,
        hasWorkflows: true,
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
    });
    appRef = created.app;

    // Sign up Instance Admin (first user)
    const suAdmin = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.77" },
      body: JSON.stringify({ email: "migadmin@planefs.dev", password: "SuperPassword!123", name: "Mig Admin" }),
    });
    if (suAdmin.status !== 200) {
      throw new Error(`suAdmin failed (${suAdmin.status}): ${await suAdmin.text()}`);
    }
    adminCookie = suAdmin.headers.get("set-cookie")?.split(";")[0] ?? "";

    // Complete setup in demo memory mode + open registration for member user
    const setupRes = await apiReq("/setup/complete", {
      method: "POST",
      cookie: adminCookie,
      body: JSON.stringify({
        registrationMode: "open",
        useDemoMemoryPool: true,
        firstBucketName: "api-mig-bucket",
      }),
    });
    if (setupRes.status !== 200) {
      throw new Error(`setup/complete failed (${setupRes.status}): ${JSON.stringify(setupRes.json)}`);
    }

    // Sign up standard member
    const suMem = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.78" },
      body: JSON.stringify({ email: "member@planefs.dev", password: "SuperPassword!123", name: "Member" }),
    });
    if (suMem.status !== 200) {
      throw new Error(`suMem failed (${suMem.status}): ${await suMem.text()}`);
    }
    memberCookie = suMem.headers.get("set-cookie")?.split(";")[0] ?? "";

    // Mint scoped MCP tokens (instance_admin & member)
    const tAdmin = await apiReq("/tokens", {
      method: "POST",
      cookie: adminCookie,
      body: JSON.stringify({ name: "admin-mcp", kind: "mcp", tier: "instance_admin" }),
    });
    adminMcpToken = tAdmin.json.secret;

    const tMember = await apiReq("/tokens", {
      method: "POST",
      cookie: memberCookie,
      body: JSON.stringify({ name: "member-mcp", kind: "mcp", tier: "member" }),
    });
    memberMcpToken = tMember.json.secret;

    // Upload a 150 KiB object into api-mig-bucket so migrations have real multi-chunk data
    const [bkt] = await db
      .select()
      .from(sqliteSchema.buckets)
      .where(eq(sqliteSchema.buckets.name, "api-mig-bucket"));
    await created.engine.putObject({
      bucket: bkt!,
      key: "videos/sample.bin",
      body: makeDeterministicPayload(150 * 1024, 88),
    });
  });

  afterAll(() => {
    server.stop(true);
    sqlite.close();
  });

  it("supports creating a second pool via REST API, dry-run planning, stepping, paginated inspection, and enforces instance_admin RBAC", async () => {
    // 1. Create second storage pool bound to "direct" Public Bot API (16 MiB)
    const createdPool = await apiReq("/telegram/pools", {
      method: "POST",
      cookie: adminCookie,
      body: JSON.stringify({
        name: "CF Direct 16M",
        processorNodeId: "direct",
        transportMode: "public_bot_api",
        chunkSizeBytes: 16 * 1024 * 1024,
      }),
    });
    expect(createdPool.status).toBe(201);
    expect(createdPool.json.processorNodeId).toBe("direct");
    expect(createdPool.json.transportMaxChunkBytes).toBe(16 * 1024 * 1024);

    // Non-admin member MUST get 403 on pool creation & migrations!
    const deniedPool = await apiReq("/telegram/pools", {
      method: "POST",
      cookie: memberCookie,
      body: JSON.stringify({ name: "Forbidden Pool" }),
    });
    expect(deniedPool.status).toBe(403);

    const deniedPlan = await apiReq("/migrations/plan", {
      method: "POST",
      cookie: memberCookie,
      body: JSON.stringify({ kind: "rechunk", bucket: "api-mig-bucket", targetChunkBytes: 64 * 1024 }),
    });
    expect(deniedPlan.status).toBe(403);

    // 2. Admin dry-run plan + create + step via REST API
    const planRes = await apiReq("/migrations/plan", {
      method: "POST",
      cookie: adminCookie,
      body: JSON.stringify({ kind: "rechunk", bucket: "api-mig-bucket", targetChunkBytes: 64 * 1024 }),
    });
    expect(planRes.status).toBe(200);
    expect(planRes.json.plan.eligibleObjects).toBe(1);

    const createRes = await apiReq("/migrations", {
      method: "POST",
      cookie: adminCookie,
      body: JSON.stringify({
        kind: "rechunk",
        bucket: "api-mig-bucket",
        targetChunkBytes: 64 * 1024,
        gcMode: "immediate",
      }),
    });
    expect(createRes.status).toBe(201);
    const jobId = createRes.json.job.id as string;

    const stepRes = await apiReq(`/migrations/${jobId}/step`, {
      method: "POST",
      cookie: adminCookie,
      body: JSON.stringify({ maxItems: 5 }),
    });
    expect(stepRes.status).toBe(200);
    expect(stepRes.json.job.status).toBe("completed");
    expect(stepRes.json.job.migratedObjects).toBe(1);

    // 3. Paginated jobs & items inspection
    const listRes = await apiReq("/migrations?page=1&pageSize=10", { cookie: adminCookie });
    expect(listRes.status).toBe(200);
    expect(listRes.json.jobs.length).toBe(1);
    expect(listRes.json.pagination.total).toBe(1);

    const itemsRes = await apiReq(`/migrations/${jobId}/items?page=1&pageSize=10`, { cookie: adminCookie });
    expect(itemsRes.status).toBe(200);
    expect(itemsRes.json.items.length).toBe(1);
    expect(itemsRes.json.items[0].status).toBe("completed");
    expect(itemsRes.json.items[0].targetChunkCount).toBe(3);

    // 4. Scoped MCP tools: instance_admin allowed, member denied!
    const mcpPlanOk = await mcpCall(adminMcpToken, "planefs_plan_storage_migration", {
      kind: "verify_scrub",
      bucket: "api-mig-bucket",
    });
    expect(mcpPlanOk.status).toBe(200);
    expect(mcpPlanOk.json.error).toBeUndefined();

    const mcpListOk = await mcpCall(adminMcpToken, "planefs_manage_storage_migrations", {
      action: "list",
    });
    expect(mcpListOk.status).toBe(200);
    expect(mcpListOk.json.error).toBeUndefined();

    const mcpDenied = await mcpCall(memberMcpToken, "planefs_manage_storage_migrations", {
      action: "list",
    });
    expect(mcpDenied.json.error).toBeDefined();

    // 5. Pool deletion safety guardrails:
    //    - Deleting the default pool that STILL stores api-mig-bucket's chunks MUST fail with 409!
    const deleteBusyPool = await apiReq("/telegram/pools/pool_system_default", {
      method: "DELETE",
      cookie: adminCookie,
    });
    expect(deleteBusyPool.status).toBe(409);

    //    - Member cannot delete pools (403)
    const memberDeletePool = await apiReq(`/telegram/pools/${createdPool.json.id}`, {
      method: "DELETE",
      cookie: memberCookie,
    });
    expect(memberDeletePool.status).toBe(403);

    //    - Admin cleanly deletes the empty newly created pool (200)
    const deleteEmptyPool = await apiReq(`/telegram/pools/${createdPool.json.id}`, {
      method: "DELETE",
      cookie: adminCookie,
    });
    expect(deleteEmptyPool.status).toBe(200);
    expect(deleteEmptyPool.json.ok).toBe(true);

    //    - Deleting the ONLY remaining pool MUST fail with 400!
    const deleteLastPool = await apiReq("/telegram/pools/pool_system_default", {
      method: "DELETE",
      cookie: adminCookie,
    });
    expect(deleteLastPool.status).toBe(400);

    // 6. Bot & channel management actions (probe enrolled bot, edit bot label/weight, edit channel, safe channel delete)
    const poolsSnap = await apiReq("/telegram/pools", { cookie: adminCookie });
    const defPool = poolsSnap.json.pools[0];
    const botId = defPool.bots[0].id as string;
    const chId = defPool.channels[0].id as string;

    const probeBotRes = await apiReq(`/telegram/bots/${botId}/probe`, {
      method: "POST",
      cookie: adminCookie,
    });
    expect(probeBotRes.status).toBe(200);
    expect(probeBotRes.json.ok).toBe(true);

    const editBotRes = await apiReq(`/telegram/bots/${botId}`, {
      method: "PATCH",
      cookie: adminCookie,
      body: JSON.stringify({ label: "Renamed Demo Bot", weight: 25, maxConcurrency: 6 }),
    });
    expect(editBotRes.status).toBe(200);

    const editChRes = await apiReq(`/telegram/channels/${chId}`, {
      method: "PATCH",
      cookie: adminCookie,
      body: JSON.stringify({ title: "Primary Vault Renamed", role: "primary" }),
    });
    expect(editChRes.status).toBe(200);

    // Deleting a channel with live chunk replicas MUST be blocked with 409!
    const delBusyCh = await apiReq(`/telegram/channels/${chId}`, {
      method: "DELETE",
      cookie: adminCookie,
    });
    expect(delBusyCh.status).toBe(409);

    // Creating and deleting an empty channel succeeds cleanly (200)
    const newCh = await apiReq("/telegram/channels", {
      method: "POST",
      cookie: adminCookie,
      body: JSON.stringify({
        poolId: defPool.id,
        chatId: "-100999888777",
        title: "Temp Replica",
        role: "replica",
      }),
    });
    expect(newCh.status).toBe(201);
    const delEmptyCh = await apiReq(`/telegram/channels/${newCh.json.id}`, {
      method: "DELETE",
      cookie: adminCookie,
    });
    expect(delEmptyCh.status).toBe(200);
  });

  it("enforces zero local-disk bloat: safe ephemeral media deleter, LRU pruner, cache bypass, progressive GC, and low-disk auto-pause", async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "planefs-disk-hygiene-"));
    const tgRoot = path.join(tmpBase, "telegram-bot-api");
    const outsideDir = path.join(tmpBase, "outside");
    const cacheDir = path.join(tmpBase, "micro-cache");
    const botDir = path.join(tgRoot, "123456:TEST_BOT_TOKEN");
    const docsDir = path.join(botDir, "documents");
    const tgTmpDir = path.join(tgRoot, "tmp");

    try {
      fs.mkdirSync(docsDir, { recursive: true });
      fs.mkdirSync(tgTmpDir, { recursive: true });
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.mkdirSync(cacheDir, { recursive: true });

      const binlog = path.join(botDir, "td.binlog");
      const sqliteDb = path.join(botDir, "db.sqlite");
      const doc1 = path.join(docsDir, "file_001.bin");
      const doc2 = path.join(docsDir, "file_002.bin");
      const doc3 = path.join(docsDir, "file_003.bin");
      const tmpUpload = path.join(tgTmpDir, "upload_part.tmp");
      const secretOutside = path.join(outsideDir, "secret.txt");

      fs.writeFileSync(binlog, "TDLIB_SESSION_DATA");
      fs.writeFileSync(sqliteDb, "SQLITE_SESSION");
      fs.writeFileSync(doc1, Buffer.alloc(4096, 0xaa));
      fs.writeFileSync(doc2, Buffer.alloc(4096, 0xbb));
      fs.writeFileSync(doc3, Buffer.alloc(4096, 0xcc));
      fs.writeFileSync(tmpUpload, Buffer.alloc(2048, 0xdd));
      fs.writeFileSync(secretOutside, "DO_NOT_DELETE");

      // 1. Path guard classification & safe deleter never touch TDLib DBs or outside paths
      const canonRoot = fs.realpathSync(tgRoot);
      expect(isSafeEphemeralTelegramMediaPath(canonRoot, fs.realpathSync(doc1))).toBe(true);
      expect(isSafeEphemeralTelegramMediaPath(canonRoot, fs.realpathSync(tmpUpload))).toBe(true);
      expect(isSafeEphemeralTelegramMediaPath(canonRoot, fs.realpathSync(binlog))).toBe(false);
      expect(isSafeEphemeralTelegramMediaPath(canonRoot, fs.realpathSync(sqliteDb))).toBe(false);
      expect(isSafeEphemeralTelegramMediaPath(canonRoot, fs.realpathSync(secretOutside))).toBe(false);

      const reader = createLocalTelegramFileReader([tgRoot]);
      const deleter = createLocalTelegramFileDeleter([tgRoot]);
      expect(await deleter(binlog)).toBe(false);
      expect(await deleter(sqliteDb)).toBe(false);
      expect(await deleter(secretOutside)).toBe(false);
      expect(fs.existsSync(binlog)).toBe(true);
      expect(fs.existsSync(sqliteDb)).toBe(true);
      expect(fs.existsSync(secretOutside)).toBe(true);

      // 2. BotApiTransport deletes local file immediately when ephemeralLocalRead=true (and leaves intact when false)
      const localTransport = new BotApiTransport({
        apiBaseUrl: "http://127.0.0.1:8081",
        isLocalBotApi: true,
        readLocalFile: reader,
        deleteLocalFile: deleter,
      });
      const fakeBot = {
        id: "bot_local",
        poolId: "pool_1",
        label: "local",
        username: "local_bot",
        token: "123456:TEST_BOT_TOKEN",
        weight: 10,
        maxConcurrency: 4,
        floodWaitUntil: 0,
      };
      const fakeChannel = {
        id: "ch_1",
        poolId: "pool_1",
        chatId: "-1001",
        title: "Primary",
        role: "primary" as const,
      };

      const normalRead = await localTransport.downloadChunk({
        bot: fakeBot,
        channel: fakeChannel,
        messageId: 1,
        botFileId: "fid_1",
        cachedFilePath: doc1,
        filePathExpiresAt: Date.now() + 60_000,
        ephemeralLocalRead: false,
      });
      expect(normalRead.length).toBe(4096);
      expect(fs.existsSync(doc1)).toBe(true);

      let pathClearedCount = 0;
      const ephemeralRead = await localTransport.downloadChunk({
        bot: fakeBot,
        channel: fakeChannel,
        messageId: 1,
        botFileId: "fid_1",
        cachedFilePath: doc1,
        filePathExpiresAt: Date.now() + 60_000,
        ephemeralLocalRead: true,
        onFilePathCleared: async () => {
          pathClearedCount++;
        },
      });
      expect(ephemeralRead.length).toBe(4096);
      expect(fs.existsSync(doc1)).toBe(false);
      expect(pathClearedCount).toBe(1);

      // 3. Size-capped LRU pruner caps media/temp files while preserving TDLib session DBs
      const pruneRes = pruneLocalTelegramMediaCache([tgRoot], {
        maxBytes: 4096,
        maxAgeMs: 60 * 60 * 1000,
        minProtectAgeMs: 0,
      });
      expect(pruneRes.deletedFiles).toBeGreaterThanOrEqual(2);
      expect(pruneRes.remainingBytes).toBeLessThanOrEqual(4096);
      expect(fs.existsSync(binlog)).toBe(true);
      expect(fs.existsSync(sqliteDb)).toBe(true);

      // 4. LOCAL_CACHE_DIR cap pruner evicts oldest files down to maxBytes
      fs.writeFileSync(path.join(cacheDir, "c1.bin"), Buffer.alloc(3000, 1));
      fs.writeFileSync(path.join(cacheDir, "c2.bin"), Buffer.alloc(3000, 2));
      fs.writeFileSync(path.join(cacheDir, "c3.bin"), Buffer.alloc(3000, 3));
      const cachePrune = pruneDirectoryToMaxBytes(cacheDir, 4000);
      expect(cachePrune.deletedFiles).toBe(2);
      expect(cachePrune.remainingBytes).toBe(3000);

      // 5. Migration bypasses microR2 & edgeCache, sets ephemeralLocalRead=true, runs progressive immediate GC,
      //    and auto-pauses cleanly when free disk drops below minFreeDiskBytes!
      const { db, bucket } = await seedDualPoolEngine();
      await db.update(sqliteSchema.systemSettings).set({ r2CacheEnabled: true, r2CacheCapBytes: 64 * 1024 * 1024 });

      let edgePutCount = 0;
      let microPutCount = 0;
      let ephemeralDownloadCalls = 0;
      let totalDownloadCalls = 0;

      class SpyMemoryTransport extends MemoryTelegramTransport {
        override async downloadChunk(p: Parameters<MemoryTelegramTransport["downloadChunk"]>[0]) {
          totalDownloadCalls++;
          if (p.ephemeralLocalRead) ephemeralDownloadCalls++;
          return await super.downloadChunk(p);
        }
      }
      const spyTransport = new SpyMemoryTransport({ maxChunkBytes: 64 * 1024 * 1024 });

      const trackedEngine = new PlanefsStorageEngine({
        db,
        masterEncryptionKey: MASTER_KEY,
        defaultTransport: spyTransport,
        edgeCache: {
          get: async () => null,
          put: async () => {
            edgePutCount++;
          },
          delete: async () => {},
        },
        microR2: {
          get: async () => null,
          put: async () => {
            microPutCount++;
          },
          delete: async () => {},
        },
      });

      const f1 = makeDeterministicPayload(300 * 1024, 91);
      const f2 = makeDeterministicPayload(300 * 1024, 92);
      await trackedEngine.putObject({ bucket, key: "big/ep1.bin", body: f1 });
      await trackedEngine.putObject({ bucket, key: "big/ep2.bin", body: f2 });

      let simulatedFreeBytes = 200 * 1024 * 1024; // 200 MiB (below 512 MiB floor!)
      let aggressiveCalls = 0;
      const guardedMigrations = new StorageMigrationManager(trackedEngine, {
        minFreeDiskBytes: 512 * 1024 * 1024,
        reclaimLocalDisk: async (opts) => {
          if (opts?.aggressive) aggressiveCalls++;
          return { freedBytes: 0, freeDiskBytes: simulatedFreeBytes };
        },
      });

      const created = await guardedMigrations.createJob({
        kind: "rechunk",
        bucket: bucket.name,
        prefix: "big/",
        targetPoolId: "pool_cf_direct",
        targetChunkBytes: 64 * 1024,
        pruneExcessReplicas: false,
        includeNonLatestVersions: false,
        verifyAfterWrite: true,
        switchBucketPoolOnComplete: false,
        gcMode: "immediate",
        concurrency: 1,
      });

      // Step 1 under low disk -> must trigger aggressive reclaim and auto-pause cleanly!
      const lowDiskStep = await guardedMigrations.stepJob(created.job.id, 1);
      expect(lowDiskStep.job.status).toBe("paused");
      expect(aggressiveCalls).toBeGreaterThanOrEqual(1);
      expect(lowDiskStep.job.lastError).toContain("low local disk space");
      expect(lowDiskStep.job.processedObjects).toBe(0);

      // Free disk recovers -> resume and step 1 object; progressive immediate GC must already delete old messages!
      simulatedFreeBytes = 10 * 1024 * 1024 * 1024;
      await guardedMigrations.resumeJob(created.job.id);
      const stepOne = await guardedMigrations.stepJob(created.job.id, 1);
      expect(stepOne.job.migratedObjects).toBe(1);
      expect(stepOne.job.gcDeletedMessages).toBeGreaterThan(0);

      // Finish second object
      const stepTwo = await guardedMigrations.stepJob(created.job.id, 5);
      expect(stepTwo.job.status).toBe("completed");
      expect(stepTwo.job.migratedObjects).toBe(2);
      // Zero cache pollution on both L1 edgeCache and L2 microR2!
      expect(edgePutCount).toBe(0);
      expect(microPutCount).toBe(0);
      // Every single migration read + post-write verification read set ephemeralLocalRead=true!
      expect(totalDownloadCalls).toBeGreaterThan(0);
      expect(ephemeralDownloadCalls).toBe(totalDownloadCalls);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});
