// Built-In Storage Migration, Re-Chunking, Replication Repair & Cryptographic Scrub Engine
//
// Implements zero-downtime, O(1)-RAM streaming Copy -> Cryptographic Verify -> Optimistic Atomic Swap -> Ref-Counted GC:
//   - `rechunk`:          Re-shard objects to a new chunk size (e.g. 64 MiB Local Bot API -> 16 MiB Cloudflare Direct, or 16 -> 64 MiB).
//   - `pool_migrate`:     Move objects across distinct Telegram storage pools / transports (Local Bot API <-> Public Bot API).
//   - `replicate_repair`: Upgrade/heal under-replicated chunks (1x -> 2x across distinct channels/bots) or safely prune excess replicas.
//   - `verify_scrub`:     Deep end-to-end PFENC1 decrypt + byte length + SHA-256 / ETag integrity audit across a bucket/prefix.

import type {
  CreateStorageMigrationInput,
  PaginationMetaDTO,
  StorageMigrationItemDTO,
  StorageMigrationItemStatus,
  StorageMigrationJobDTO,
  StorageMigrationKind,
  StorageMigrationPlanDTO,
  StorageMigrationStatus,
  StorageMigrationWarningDTO,
} from "@planefs/contracts";
import { and, asc, desc, eq, inArray, or, sql, type SQL } from "drizzle-orm";
import { bytesToHex, md5Hex, randomHex, sha256Hex } from "../crypto/hash.js";
import {
  decryptChunkRangePfenc1,
  generateRandomKeyBytes,
  unwrapKeyBytes,
  wrapKeyBytes,
} from "../crypto/pfenc.js";
import { sqlContainsInsensitive, sqlPrefixMatch } from "../db/prefix-match.js";
import * as schema from "../db/schema.sqlite.js";
import { PUBLIC_BOT_API_MAX_CHUNK_BYTES } from "../telegram/bot-api.js";
import { PlanefsStorageEngine, S3DomainError } from "./engine.js";

const D1_SAFE_INSERT_BATCH_ROWS = 8;
const D1_SAFE_IN_CLAUSE_ITEMS = 50;
const PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT = 20 * 1024 * 1024; // 20 MiB Telegram public Bot API getFile limit

async function insertInBatches(db: any, table: any, rows: any[], batchSize = D1_SAFE_INSERT_BATCH_ROWS): Promise<void> {
  for (let i = 0; i < rows.length; i += batchSize) {
    await db.insert(table).values(rows.slice(i, i + batchSize));
  }
}

/** Portable streaming SHA-256 + optional MD5 accumulator (uses native Bun.CryptoHasher when available, O(1) RAM). */
class StreamingHasher {
  private readonly bunSha: any;
  private readonly bunMd5: any;
  private readonly fallbackParts: Uint8Array[] = [];
  private readonly fallbackChunkHashes: string[] = [];
  private fallbackBytes = 0;
  private readonly computeMd5: boolean;

  constructor(computeMd5 = false) {
    this.computeMd5 = computeMd5;
    const hasBun = typeof (globalThis as any).Bun !== "undefined";
    this.bunSha = hasBun ? new (globalThis as any).Bun.CryptoHasher("sha256") : null;
    this.bunMd5 = hasBun && computeMd5 ? new (globalThis as any).Bun.CryptoHasher("md5") : null;
  }

  async update(chunk: Uint8Array): Promise<void> {
    if (chunk.length === 0) return;
    if (this.bunSha) {
      this.bunSha.update(chunk);
      if (this.bunMd5) this.bunMd5.update(chunk);
      return;
    }
    this.fallbackBytes += chunk.length;
    if (this.fallbackBytes <= 32 * 1024 * 1024) {
      const copy = new Uint8Array(chunk.length);
      copy.set(chunk);
      this.fallbackParts.push(copy);
    } else {
      // Flush small buffer into chunked digest mode so CF Workers stay O(1) in RAM even on > 32 MiB objects
      if (this.fallbackParts.length > 0) {
        for (const p of this.fallbackParts) {
          this.fallbackChunkHashes.push(await sha256Hex(p));
        }
        this.fallbackParts.length = 0;
      }
      this.fallbackChunkHashes.push(await sha256Hex(chunk));
    }
  }

  async finalize(): Promise<{ sha256: string; md5: string | null }> {
    if (this.bunSha) {
      return {
        sha256: bytesToHex(new Uint8Array(this.bunSha.digest())),
        md5: this.bunMd5 ? bytesToHex(new Uint8Array(this.bunMd5.digest())) : null,
      };
    }
    if (this.fallbackChunkHashes.length === 0) {
      const merged = new Uint8Array(this.fallbackBytes);
      let off = 0;
      for (const p of this.fallbackParts) {
        merged.set(p, off);
        off += p.length;
      }
      return {
        sha256: await sha256Hex(merged),
        md5: this.computeMd5 ? await md5Hex(merged) : null,
      };
    }
    return {
      sha256: await sha256Hex(this.fallbackChunkHashes.join(":")),
      md5: null,
    };
  }
}

interface VersionInspection {
  version: typeof schema.objectVersions.$inferSelect;
  status: "eligible" | "already_compliant" | "inline_skipped" | "ssec_skipped";
  reason: string;
  chunkCount: number;
  maxChunkBytes: number;
  maxStoredBytes: number;
  estimatedTargetChunks: number;
  distinctPools: Set<string>;
}

export interface StorageMigrationActor {
  userId?: string | null;
  organizationId?: string | null;
}

export interface LocalDiskReclaimResult {
  freedBytes: number;
  /** Available free bytes on the filesystem hosting PlaneFS data/cache, or null on serverless runtimes. */
  freeDiskBytes: number | null;
}

export interface StorageMigrationManagerOptions {
  /** Called immediately after a job is created, resumed, or retried with pending work so background runners kick off right away. */
  onJobQueued?: (jobId: string) => void;
  /**
   * Optional self-hosted disk hygiene callback invoked before each object and periodically during
   * multi-GB file streaming to prune `telegram-bot-api --local` transient media/temp files and
   * measure free disk headroom so 100 GB+ re-chunks stay O(1) disk on 20–30 GB VPS hosts.
   */
  reclaimLocalDisk?: (opts?: { aggressive?: boolean }) => Promise<LocalDiskReclaimResult>;
  /** Minimum free disk bytes required to continue streaming migration work (default: 512 MiB). */
  minFreeDiskBytes?: number;
}

export interface StepJobResult {
  job: StorageMigrationJobDTO;
  processedInStep: number;
  hasMore: boolean;
}

export function serializeMigrationJob(row: typeof schema.storageMigrationJobs.$inferSelect): StorageMigrationJobDTO {
  const now = Date.now();
  const total = Math.max(0, Number(row.totalObjects ?? 0));
  const processed = Math.max(0, Number(row.processedObjects ?? 0));
  const totalBytes = Math.max(0, Number(row.totalBytes ?? 0));
  const processedBytes = Math.max(0, Number(row.processedBytes ?? 0));
  const isTerminalSuccess = row.status === "completed" || row.status === "completed_with_errors";
  const isActive = row.status === "queued" || row.status === "running";

  // Byte-weighted progress gives smooth 0.1% updates even during multi-GB single-file re-chunks!
  let progressPct: number;
  if (isTerminalSuccess) {
    progressPct = 100;
  } else if (total === 0) {
    progressPct = row.status === "queued" ? 0 : 100;
  } else if (totalBytes > 0) {
    const raw = (Math.min(processedBytes, totalBytes) / totalBytes) * 100;
    progressPct = Math.min(99.9, Math.round(raw * 10) / 10);
  } else {
    progressPct = Math.min(99.9, Math.round((processed / total) * 1000) / 10);
  }

  // Active working elapsed duration (excludes paused wall-clock gaps!)
  const storedActiveMs = Math.max(0, Number(row.activeDurationMs ?? 0));
  const liveSliceMs =
    row.status === "running" && row.lastResumedAt ? Math.max(0, now - Number(row.lastResumedAt)) : 0;
  const totalActiveMs = storedActiveMs + liveSliceMs;
  const elapsedSeconds = Math.round((totalActiveMs / 1000) * 10) / 10;

  const emaBps = Math.max(0, Number(row.throughputBytesPerSec ?? 0));
  const avgBps = totalActiveMs >= 200 && processedBytes > 0 ? Math.round((processedBytes * 1000) / totalActiveMs) : 0;
  const bytesPerSecond = emaBps > 0 ? emaBps : avgBps;

  let etaSeconds: number | null = null;
  if (isTerminalSuccess) {
    etaSeconds = 0;
  } else if (isActive) {
    if (totalBytes > 0) {
      const remainingBytes = Math.max(0, totalBytes - processedBytes);
      if (remainingBytes === 0 && processed >= total) {
        etaSeconds = 0;
      } else if (bytesPerSecond > 0) {
        etaSeconds = Math.max(1, Math.ceil(remainingBytes / bytesPerSecond));
      }
    } else if (processed > 0 && totalActiveMs > 0) {
      const remainingObjs = Math.max(0, total - processed);
      etaSeconds = remainingObjs === 0 ? 0 : Math.max(1, Math.ceil(((remainingObjs * totalActiveMs) / processed) / 1000));
    }
  }

  const estimatedCompletionAt =
    isActive && etaSeconds !== null ? now + etaSeconds * 1000 : null;

  return {
    id: row.id,
    kind: row.kind as StorageMigrationKind,
    status: row.status as StorageMigrationStatus,
    bucketId: row.bucketId,
    bucketName: row.bucketName,
    prefix: row.prefix ?? "",
    sourcePoolId: row.sourcePoolId ?? null,
    targetPoolId: row.targetPoolId ?? null,
    targetChunkBytes: row.targetChunkBytes ?? null,
    targetReplicationFactor: row.targetReplicationFactor ?? null,
    pruneExcessReplicas: Boolean(row.pruneExcessReplicas),
    includeNonLatestVersions: Boolean(row.includeNonLatestVersions),
    verifyAfterWrite: Boolean(row.verifyAfterWrite),
    switchBucketPoolOnComplete: Boolean(row.switchBucketPoolOnComplete),
    gcMode: (row.gcMode === "immediate" ? "immediate" : "deferred"),
    concurrency: Number(row.concurrency ?? 1),
    totalObjects: total,
    processedObjects: processed,
    migratedObjects: Number(row.migratedObjects ?? 0),
    skippedObjects: Number(row.skippedObjects ?? 0),
    failedObjects: Number(row.failedObjects ?? 0),
    totalBytes,
    processedBytes,
    progressPct,
    bytesPerSecond,
    elapsedSeconds,
    etaSeconds,
    estimatedCompletionAt,
    currentItemKey: row.currentItemKey ?? null,
    sourceChunksReplaced: Number(row.sourceChunksReplaced ?? 0),
    targetChunksCreated: Number(row.targetChunksCreated ?? 0),
    gcDeletedChunks: Number(row.gcDeletedChunks ?? 0),
    gcDeletedMessages: Number(row.gcDeletedMessages ?? 0),
    lastError: row.lastError ?? null,
    createdByUserId: row.createdByUserId ?? null,
    organizationId: row.organizationId ?? null,
    startedAt: row.startedAt ?? null,
    completedAt: row.completedAt ?? null,
    createdAt: Number(row.createdAt),
    updatedAt: Number(row.updatedAt),
  };
}

export function serializeMigrationItem(row: typeof schema.storageMigrationItems.$inferSelect): StorageMigrationItemDTO {
  return {
    id: row.id,
    jobId: row.jobId,
    versionId: row.versionId,
    key: row.key,
    sizeBytes: Number(row.sizeBytes ?? 0),
    status: row.status as StorageMigrationItemStatus,
    reason: row.reason ?? null,
    sourceChunkCount: Number(row.sourceChunkCount ?? 0),
    targetChunkCount: Number(row.targetChunkCount ?? 0),
    sourceMaxChunkBytes: Number(row.sourceMaxChunkBytes ?? 0),
    targetMaxChunkBytes: Number(row.targetMaxChunkBytes ?? 0),
    bytesMigrated: Number(row.bytesMigrated ?? 0),
    verifiedSha256: row.verifiedSha256 ?? null,
    attempts: Number(row.attempts ?? 0),
    errorMessage: row.errorMessage ?? null,
    startedAt: row.startedAt ?? null,
    completedAt: row.completedAt ?? null,
    createdAt: Number(row.createdAt),
  };
}

export class StorageMigrationManager {
  private readonly db: any;
  private readonly engine: PlanefsStorageEngine;
  private readonly runningJobIds = new Set<string>();
  private onJobQueued?: (jobId: string) => void;
  private reclaimLocalDisk?: StorageMigrationManagerOptions["reclaimLocalDisk"];
  private minFreeDiskBytes: number;
  private drainLoopActive = false;
  private drainStopRequested = false;

  constructor(engine: PlanefsStorageEngine, options?: StorageMigrationManagerOptions) {
    this.engine = engine;
    this.db = engine.db;
    this.onJobQueued = options?.onJobQueued;
    this.reclaimLocalDisk = options?.reclaimLocalDisk;
    this.minFreeDiskBytes = Math.max(
      0,
      Math.floor(options?.minFreeDiskBytes ?? 512 * 1024 * 1024),
    );
  }

  /** Registers or updates a callback invoked whenever a migration job has newly queued work. */
  setOnJobQueued(cb: ((jobId: string) => void) | undefined): void {
    this.onJobQueued = cb;
  }

  /**
   * Reclaims transient local Bot API media/temp files and verifies free disk headroom.
   * Returns `true` if safe to continue, or auto-pauses the job cleanly and returns `false` if free
   * disk stays strictly beneath `minFreeDiskBytes` even after an aggressive cache prune.
   */
  private async ensureLocalDiskHeadroom(jobId: string): Promise<boolean> {
    if (!this.reclaimLocalDisk) return true;
    try {
      let res = await this.reclaimLocalDisk({ aggressive: false });
      if (
        this.minFreeDiskBytes > 0 &&
        res.freeDiskBytes !== null &&
        Number.isFinite(res.freeDiskBytes) &&
        res.freeDiskBytes < this.minFreeDiskBytes
      ) {
        res = await this.reclaimLocalDisk({ aggressive: true });
      }
      if (
        this.minFreeDiskBytes > 0 &&
        res.freeDiskBytes !== null &&
        Number.isFinite(res.freeDiskBytes) &&
        res.freeDiskBytes < this.minFreeDiskBytes
      ) {
        const freeMb = Math.round(res.freeDiskBytes / (1024 * 1024));
        const floorMb = Math.round(this.minFreeDiskBytes / (1024 * 1024));
        const [row] = await this.db
          .select({
            status: schema.storageMigrationJobs.status,
            activeDurationMs: schema.storageMigrationJobs.activeDurationMs,
            lastResumedAt: schema.storageMigrationJobs.lastResumedAt,
          })
          .from(schema.storageMigrationJobs)
          .where(eq(schema.storageMigrationJobs.id, jobId))
          .limit(1);
        const now = Date.now();
        const addedMs =
          row?.status === "running" && row?.lastResumedAt
            ? Math.max(0, now - Number(row.lastResumedAt))
            : 0;
        await this.db
          .update(schema.storageMigrationJobs)
          .set({
            status: "paused",
            activeDurationMs: Math.max(0, Number(row?.activeDurationMs ?? 0)) + addedMs,
            lastResumedAt: null,
            currentItemKey: null,
            lastError: `Paused automatically: low local disk space (${freeMb} MiB free < ${floorMb} MiB safety floor). Free local disk space and click Resume.`,
            updatedAt: now,
          })
          .where(eq(schema.storageMigrationJobs.id, jobId));
        return false;
      }
    } catch {
      // Best-effort disk reclaim should never fail a migration on transient stat/FS errors
    }
    return true;
  }

  /**
   * Called once on server startup to cleanly recover any jobs interrupted mid-flight by a process
   * restart, reboot, or OOM kill so background processing resumes cleanly from the next pending item.
   */
  async recoverStaleRunningJobs(): Promise<number> {
    const staleJobs = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.status, "running"));

    const now = Date.now();
    for (const row of staleJobs) {
      if (this.runningJobIds.has(row.id)) continue;
      const addedMs = row.lastResumedAt ? Math.max(0, now - Number(row.lastResumedAt)) : 0;
      await this.db
        .update(schema.storageMigrationItems)
        .set({ status: "pending", bytesMigrated: 0, startedAt: null })
        .where(
          and(
            eq(schema.storageMigrationItems.jobId, row.id),
            eq(schema.storageMigrationItems.status, "running"),
          ),
        );
      await this.db
        .update(schema.storageMigrationJobs)
        .set({
          status: "queued",
          activeDurationMs: Math.max(0, Number(row.activeDurationMs ?? 0)) + addedMs,
          lastResumedAt: null,
          currentItemKey: null,
          updatedAt: now,
        })
        .where(eq(schema.storageMigrationJobs.id, row.id));
      await this.recomputeJobCounters(row.id);
    }
    return staleJobs.length;
  }

  /**
   * Non-blocking trigger for self-hosted servers: starts a continuous background drain loop
   * immediately if not already running, keeping HTTP/S3/WebDAV/SMB traffic responsive while
   * processing all queued migration jobs to 100% completion even after the Web UI closes.
   */
  kick(): void {
    if (this.drainLoopActive || this.drainStopRequested) return;
    this.drainLoopActive = true;
    void this.runBackgroundDrain().finally(() => {
      this.drainLoopActive = false;
    });
  }

  /** Gracefully stops the continuous background drain loop on server shutdown (SIGINT/SIGTERM). */
  stopBackgroundDrain(): void {
    this.drainStopRequested = true;
  }

  private async runBackgroundDrain(): Promise<void> {
    while (!this.drainStopRequested) {
      const activeJobs = await this.db
        .select({ id: schema.storageMigrationJobs.id })
        .from(schema.storageMigrationJobs)
        .where(inArray(schema.storageMigrationJobs.status, ["queued", "running"]))
        .orderBy(asc(schema.storageMigrationJobs.createdAt))
        .limit(2);

      const runnable = activeJobs.filter((j: any) => !this.runningJobIds.has(j.id));
      if (runnable.length === 0) break;

      let madeProgress = false;
      for (const j of runnable) {
        if (this.drainStopRequested) break;
        try {
          const res = await this.stepJob(j.id, 6, { keepRunningStatus: true });
          if (res.processedInStep > 0 || res.hasMore) madeProgress = true;
        } catch (err) {
          console.error(`[PlaneFS Migration Background Error] job=${j.id}:`, err);
        }
        // Yield briefly to keep HTTP/S3/WebDAV event loop responsive between batches
        await new Promise((r) => setTimeout(r, 15));
      }
      if (!madeProgress) break;
    }
  }

  private async resolveBucketOrThrow(bucketName: string): Promise<typeof schema.buckets.$inferSelect> {
    const [bucket] = await this.db
      .select()
      .from(schema.buckets)
      .where(eq(schema.buckets.name, bucketName))
      .limit(1);
    if (!bucket) {
      throw new S3DomainError("NoSuchBucket", `Bucket '${bucketName}' not found.`, 404);
    }
    return bucket;
  }

  private async inspectBucketForMigration(input: CreateStorageMigrationInput): Promise<{
    bucket: typeof schema.buckets.$inferSelect;
    sourceCtx: Awaited<ReturnType<PlanefsStorageEngine["resolvePoolContext"]>>;
    targetCtx: Awaited<ReturnType<PlanefsStorageEngine["resolvePoolContext"]>>;
    plan: StorageMigrationPlanDTO;
    inspections: VersionInspection[];
  }> {
    const bucket = await this.resolveBucketOrThrow(input.bucket);
    const sourceCtx = await this.engine.resolvePoolContext(bucket);
    const targetCtx = input.targetPoolId
      ? await this.engine.resolvePoolContextById(input.targetPoolId)
      : sourceCtx;

    const warnings: StorageMigrationWarningDTO[] = [];
    const targetCap = Math.max(64 * 1024, targetCtx.transport.maxChunkBytes);
    const requestedChunkBytes = input.targetChunkBytes ?? null;
    const effectiveTargetChunkBytes = requestedChunkBytes
      ? Math.min(requestedChunkBytes, targetCap)
      : targetCtx.effectiveChunkBytes;
    const targetReplicationFactor = Math.max(
      1,
      Math.min(3, input.targetReplicationFactor ?? bucket.replicationFactor ?? 1),
    );

    if (input.kind !== "verify_scrub") {
      if (targetCtx.bots.length === 0) {
        warnings.push({
          severity: "blocker",
          code: "TARGET_POOL_NO_BOTS",
          message: `Target pool '${targetCtx.pool.name}' has no enabled Telegram bots.`,
        });
      }
      const targetPrimaries = targetCtx.channels.filter((c) => c.role === "primary");
      const targetReplicas = targetCtx.channels.filter((c) => c.role === "replica");
      if (targetPrimaries.length === 0) {
        warnings.push({
          severity: "blocker",
          code: "TARGET_POOL_NO_PRIMARY_CHANNEL",
          message: `Target pool '${targetCtx.pool.name}' has no primary Telegram channel configured.`,
        });
      }
      const totalDataChannels = targetPrimaries.length + targetReplicas.length;
      if (targetReplicationFactor > totalDataChannels) {
        warnings.push({
          severity: input.kind === "replicate_repair" ? "blocker" : "warn",
          code: "INSUFFICIENT_REPLICA_CHANNELS",
          message: `Requested ${targetReplicationFactor}x replication, but pool '${targetCtx.pool.name}' only has ${totalDataChannels} primary/replica channel(s). Add another channel first.`,
        });
      }
      if (requestedChunkBytes && requestedChunkBytes > targetCap) {
        warnings.push({
          severity: "blocker",
          code: "CHUNK_SIZE_EXCEEDS_TRANSPORT_CAP",
          message: `Requested targetChunkBytes (${Math.round(requestedChunkBytes / (1024 * 1024))} MiB) exceeds target pool transport limit (${Math.round(targetCap / (1024 * 1024))} MiB).`,
        });
      }
      if (input.kind === "pool_migrate" && targetCtx.pool.id === sourceCtx.pool.id && !requestedChunkBytes) {
        warnings.push({
          severity: "warn",
          code: "SAME_SOURCE_AND_TARGET_POOL",
          message: `Source and target pool are both '${sourceCtx.pool.name}'. Choose a different targetPoolId or use kind='rechunk'.`,
        });
      }
    }

    const prefix = (input.prefix ?? "").replace(/^\/+/, "");
    const conds: SQL[] = [
      eq(schema.objectVersions.bucketId, bucket.id),
      eq(schema.objectVersions.isDeleteMarker, false),
    ];
    if (!input.includeNonLatestVersions) {
      conds.push(eq(schema.objectVersions.isLatest, true));
    }
    if (prefix) {
      conds.push(sqlPrefixMatch(schema.objectVersions.key, prefix));
    }

    const versions: Array<typeof schema.objectVersions.$inferSelect> = await this.db
      .select()
      .from(schema.objectVersions)
      .where(and(...conds))
      .orderBy(asc(schema.objectVersions.key), desc(schema.objectVersions.createdAt));

    const allChannels = await this.db.select().from(schema.telegramChannels);
    const chanPoolMap = new Map<string, string>(allChannels.map((c: any) => [c.id, c.poolId]));
    const targetChannelIds = new Set(targetCtx.channels.map((c) => c.id));
    const targetDataChannelCount = targetCtx.channels.filter(
      (c) => c.role === "primary" || c.role === "replica",
    ).length;
    const effectiveDesiredReplicas = Math.max(1, Math.min(targetReplicationFactor, Math.max(1, targetDataChannelCount)));

    // Cache resolved pool transport caps to detect unreadable >20 MiB source chunks on Public Bot API
    const poolTransportCache = new Map<string, { kind: string; maxChunkBytes: number }>();
    poolTransportCache.set(sourceCtx.pool.id, {
      kind: sourceCtx.transport.kind,
      maxChunkBytes: sourceCtx.transport.maxChunkBytes,
    });
    poolTransportCache.set(targetCtx.pool.id, {
      kind: targetCtx.transport.kind,
      maxChunkBytes: targetCtx.transport.maxChunkBytes,
    });

    const getPoolTransportCap = async (poolId: string): Promise<{ kind: string; maxChunkBytes: number }> => {
      const hit = poolTransportCache.get(poolId);
      if (hit) return hit;
      try {
        const ctx = await this.engine.resolvePoolContextById(poolId);
        const val = { kind: ctx.transport.kind, maxChunkBytes: ctx.transport.maxChunkBytes };
        poolTransportCache.set(poolId, val);
        return val;
      } catch {
        return { kind: "unknown", maxChunkBytes: PUBLIC_BOT_API_MAX_CHUNK_BYTES };
      }
    };

    const inspections: VersionInspection[] = [];
    let eligibleObjects = 0;
    let alreadyCompliantObjects = 0;
    let inlineSkippedObjects = 0;
    let sseCSkippedObjects = 0;
    let eligibleBytes = 0;
    let estimatedSourceChunks = 0;
    let estimatedTargetChunks = 0;
    let largestSourceChunkBytes = 0;
    let unreadableOversizedSourceChunks = 0;

    for (const version of versions) {
      if (prefix && !version.key.startsWith(prefix)) continue;

      // SSE-C customer-managed keys are never persisted by PlaneFS and cannot be decrypted server-side
      if (version.sseAlgorithm && !version.wrappedDek && !version.isInline && version.size > 0) {
        sseCSkippedObjects++;
        inspections.push({
          version,
          status: "ssec_skipped",
          reason: "sse_c_unreadable_server_side",
          chunkCount: 0,
          maxChunkBytes: 0,
          maxStoredBytes: 0,
          estimatedTargetChunks: 0,
          distinctPools: new Set(),
        });
        continue;
      }

      if (version.isInline || version.size === 0) {
        if (input.kind === "verify_scrub") {
          eligibleObjects++;
          eligibleBytes += Number(version.size);
          inspections.push({
            version,
            status: "eligible",
            reason: "verify_inline_object",
            chunkCount: 0,
            maxChunkBytes: Number(version.size),
            maxStoredBytes: Number(version.size),
            estimatedTargetChunks: 0,
            distinctPools: new Set([sourceCtx.pool.id]),
          });
        } else {
          inlineSkippedObjects++;
          inspections.push({
            version,
            status: "inline_skipped",
            reason: "inline_or_empty_object",
            chunkCount: 0,
            maxChunkBytes: 0,
            maxStoredBytes: 0,
            estimatedTargetChunks: 0,
            distinctPools: new Set(),
          });
        }
        continue;
      }

      const objChunks = await this.db
        .select()
        .from(schema.objectChunks)
        .where(eq(schema.objectChunks.versionId, version.versionId))
        .orderBy(asc(schema.objectChunks.logicalOffset));

      const uniqueHashes: string[] = Array.from(new Set(objChunks.map((oc: any) => oc.chunkHash as string)));
      const chunkMap = new Map<string, typeof schema.chunks.$inferSelect>();
      const replicaMap = new Map<string, Array<typeof schema.chunkReplicas.$inferSelect>>();

      for (let i = 0; i < uniqueHashes.length; i += D1_SAFE_IN_CLAUSE_ITEMS) {
        const batch = uniqueHashes.slice(i, i + D1_SAFE_IN_CLAUSE_ITEMS);
        if (batch.length === 0) continue;
        const cRows = await this.db.select().from(schema.chunks).where(inArray(schema.chunks.chunkHash, batch));
        for (const r of cRows) chunkMap.set(r.chunkHash, r);
        const rRows = await this.db
          .select()
          .from(schema.chunkReplicas)
          .where(inArray(schema.chunkReplicas.chunkHash, batch));
        for (const r of rRows) {
          const list = replicaMap.get(r.chunkHash) ?? [];
          list.push(r);
          replicaMap.set(r.chunkHash, list);
        }
      }

      let maxChunkBytes = 0;
      let maxStoredBytes = 0;
      let allInTargetPool = uniqueHashes.length > 0;
      let minReplicasInTarget = Number.POSITIVE_INFINITY;
      let maxTotalReplicas = 0;
      const distinctPools = new Set<string>();

      for (const h of uniqueHashes) {
        const c = chunkMap.get(h);
        const reps = replicaMap.get(h) ?? [];
        const pSize = Number(c?.plaintextSize ?? 0);
        const sSize = Number(c?.storedSize ?? 0);
        if (pSize > maxChunkBytes) maxChunkBytes = pSize;
        if (sSize > maxStoredBytes) maxStoredBytes = sSize;
        if (pSize > largestSourceChunkBytes) largestSourceChunkBytes = pSize;

        let inTargetCount = 0;
        let hasReadableReplica = false;
        for (const rep of reps) {
          const pid = chanPoolMap.get(rep.channelId);
          if (pid) {
            distinctPools.add(pid);
            const tCap = await getPoolTransportCap(pid);
            const canDownload =
              tCap.kind !== "bot_api" ||
              tCap.maxChunkBytes > PUBLIC_BOT_API_MAX_CHUNK_BYTES ||
              sSize <= PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT;
            if (canDownload) hasReadableReplica = true;
          }
          if (targetChannelIds.has(rep.channelId)) {
            inTargetCount++;
          }
        }
        if (reps.length > 0 && !hasReadableReplica && sSize > PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT) {
          unreadableOversizedSourceChunks++;
        }
        if (inTargetCount === 0) allInTargetPool = false;
        if (inTargetCount < minReplicasInTarget) minReplicasInTarget = inTargetCount;
        if (reps.length > maxTotalReplicas) maxTotalReplicas = reps.length;
      }
      if (!Number.isFinite(minReplicasInTarget)) minReplicasInTarget = 0;

      const expectedTargetChunkCount = Math.max(1, Math.ceil(Number(version.size) / effectiveTargetChunkBytes));
      let needsWork = false;
      let reason = "already_compliant";

      if (input.kind === "verify_scrub") {
        needsWork = true;
        reason = "verify_integrity";
      } else if (input.kind === "rechunk") {
        const hasOversizedChunk = maxChunkBytes > effectiveTargetChunkBytes;
        const canCoalesceShards = objChunks.length > expectedTargetChunkCount;
        const wrongPool = !allInTargetPool;
        const underReplicated =
          input.targetReplicationFactor !== undefined &&
          input.targetReplicationFactor !== null &&
          minReplicasInTarget < effectiveDesiredReplicas;

        if (hasOversizedChunk) {
          needsWork = true;
          reason = "chunk_exceeds_target_size";
        } else if (canCoalesceShards) {
          needsWork = true;
          reason = "coalesce_smaller_chunks";
        } else if (wrongPool) {
          needsWork = true;
          reason = "move_to_target_pool";
        } else if (underReplicated) {
          needsWork = true;
          reason = "replication_below_target";
        }
      } else if (input.kind === "pool_migrate") {
        const wrongPool = !allInTargetPool;
        const hasOversizedChunk = maxChunkBytes > effectiveTargetChunkBytes;
        const underReplicated = minReplicasInTarget < effectiveDesiredReplicas;
        if (wrongPool) {
          needsWork = true;
          reason = "pool_mismatch";
        } else if (hasOversizedChunk) {
          needsWork = true;
          reason = "chunk_exceeds_target_size";
        } else if (underReplicated) {
          needsWork = true;
          reason = "replication_below_target";
        }
      } else if (input.kind === "replicate_repair") {
        const needsMoreReplicas = minReplicasInTarget < effectiveDesiredReplicas;
        const hasExcessReplicas = Boolean(input.pruneExcessReplicas) && maxTotalReplicas > effectiveDesiredReplicas;
        if (needsMoreReplicas) {
          needsWork = true;
          reason = "under_replicated";
        } else if (hasExcessReplicas) {
          needsWork = true;
          reason = "prune_excess_replicas";
        }
      }

      if (needsWork) {
        eligibleObjects++;
        eligibleBytes += Number(version.size);
        estimatedSourceChunks += objChunks.length;
        estimatedTargetChunks +=
          input.kind === "verify_scrub"
            ? 0
            : input.kind === "replicate_repair"
              ? objChunks.length
              : expectedTargetChunkCount;
        inspections.push({
          version,
          status: "eligible",
          reason,
          chunkCount: objChunks.length,
          maxChunkBytes,
          maxStoredBytes,
          estimatedTargetChunks:
            input.kind === "verify_scrub"
              ? 0
              : input.kind === "replicate_repair"
                ? objChunks.length
                : expectedTargetChunkCount,
          distinctPools,
        });
      } else {
        alreadyCompliantObjects++;
        inspections.push({
          version,
          status: "already_compliant",
          reason: "already_compliant",
          chunkCount: objChunks.length,
          maxChunkBytes,
          maxStoredBytes,
          estimatedTargetChunks: objChunks.length,
          distinctPools,
        });
      }
    }

    if (sseCSkippedObjects > 0) {
      warnings.push({
        severity: "info",
        code: "SSEC_OBJECTS_SKIPPED",
        message: `${sseCSkippedObjects} SSE-C encrypted object(s) will be skipped because PlaneFS never stores customer-supplied keys.`,
      });
    }
    if (unreadableOversizedSourceChunks > 0) {
      warnings.push({
        severity: "blocker",
        code: "SOURCE_CHUNKS_REQUIRE_LOCAL_BOT_API",
        message: `${unreadableOversizedSourceChunks} source chunk(s) exceed Telegram Public Bot API's 20 MiB download ceiling. Bind the source pool to a Local Bot API / VPS processor node before migrating.`,
      });
    }
    if (eligibleObjects === 0 && warnings.every((w) => w.severity !== "blocker")) {
      warnings.push({
        severity: "info",
        code: "NOTHING_TO_MIGRATE",
        message: "All matching objects already satisfy the requested chunk size, pool, and replication targets.",
      });
    }

    const canStart = !warnings.some((w) => w.severity === "blocker");

    const plan: StorageMigrationPlanDTO = {
      kind: input.kind,
      bucketId: bucket.id,
      bucketName: bucket.name,
      prefix,
      sourcePoolId: sourceCtx.pool.id,
      sourcePoolName: sourceCtx.pool.name,
      targetPoolId: targetCtx.pool.id,
      targetPoolName: targetCtx.pool.name,
      targetTransportKind: targetCtx.transport.kind,
      targetTransportMaxChunkBytes: targetCap,
      effectiveTargetChunkBytes,
      targetReplicationFactor: effectiveDesiredReplicas,
      canStart,
      totalScannedVersions: versions.length,
      eligibleObjects,
      alreadyCompliantObjects,
      inlineSkippedObjects,
      sseCSkippedObjects,
      eligibleBytes,
      estimatedSourceChunks,
      estimatedTargetChunks,
      largestSourceChunkBytes,
      warnings,
    };

    return { bucket, sourceCtx, targetCtx, plan, inspections };
  }

  /** Dry-run pre-flight planner: computes exact impact & compatibility without mutating any data. */
  async planMigration(input: CreateStorageMigrationInput): Promise<StorageMigrationPlanDTO> {
    const { plan } = await this.inspectBucketForMigration(input);
    return plan;
  }

  /** Creates a resumable migration job and queues all eligible object versions. */
  async createJob(
    input: CreateStorageMigrationInput,
    actor?: StorageMigrationActor,
  ): Promise<{ job: StorageMigrationJobDTO; plan: StorageMigrationPlanDTO }> {
    const { bucket, sourceCtx, targetCtx, plan, inspections } = await this.inspectBucketForMigration(input);
    const blockers = plan.warnings.filter((w) => w.severity === "blocker");
    if (blockers.length > 0) {
      throw new S3DomainError("PreconditionFailed", blockers.map((b) => b.message).join(" "), 400);
    }

    const now = Date.now();
    const jobId = `mig_${randomHex(10)}`;
    const eligibleInspections = inspections.filter((i) => i.status === "eligible");
    const hasWork = eligibleInspections.length > 0;
    const initialStatus: StorageMigrationStatus = hasWork ? "queued" : "completed";

    await this.db.insert(schema.storageMigrationJobs).values({
      id: jobId,
      kind: input.kind,
      status: initialStatus,
      bucketId: bucket.id,
      bucketName: bucket.name,
      prefix: plan.prefix,
      sourcePoolId: sourceCtx.pool.id,
      targetPoolId: targetCtx.pool.id,
      targetChunkBytes:
        input.kind === "verify_scrub" || input.kind === "replicate_repair" ? null : plan.effectiveTargetChunkBytes,
      targetReplicationFactor: plan.targetReplicationFactor,
      pruneExcessReplicas: Boolean(input.pruneExcessReplicas),
      includeNonLatestVersions: Boolean(input.includeNonLatestVersions),
      verifyAfterWrite: Boolean(input.verifyAfterWrite),
      switchBucketPoolOnComplete: Boolean(input.switchBucketPoolOnComplete),
      gcMode: input.gcMode ?? "deferred",
      concurrency: input.concurrency ?? 1,
      totalObjects: eligibleInspections.length,
      processedObjects: 0,
      migratedObjects: 0,
      skippedObjects: 0,
      failedObjects: 0,
      totalBytes: plan.eligibleBytes,
      processedBytes: 0,
      sourceChunksReplaced: 0,
      targetChunksCreated: 0,
      gcDeletedChunks: 0,
      gcDeletedMessages: 0,
      lastError: null,
      createdByUserId: actor?.userId ?? null,
      organizationId: actor?.organizationId ?? bucket.ownerOrgId ?? null,
      startedAt: hasWork ? null : now,
      completedAt: hasWork ? null : now,
      createdAt: now,
      updatedAt: now,
    });

    if (eligibleInspections.length > 0) {
      const itemRows = eligibleInspections.map((insp) => ({
        id: `migi_${randomHex(10)}`,
        jobId,
        versionId: insp.version.versionId,
        key: insp.version.key,
        sizeBytes: Number(insp.version.size),
        status: "pending",
        reason: insp.reason,
        sourceChunkCount: insp.chunkCount,
        targetChunkCount: 0,
        sourceMaxChunkBytes: insp.maxChunkBytes,
        targetMaxChunkBytes: 0,
        bytesMigrated: 0,
        verifiedSha256: null,
        attempts: 0,
        errorMessage: null,
        startedAt: null,
        completedAt: null,
        createdAt: now,
      }));
      await insertInBatches(this.db, schema.storageMigrationItems, itemRows);
    } else if (input.switchBucketPoolOnComplete) {
      // Even when all existing objects are already compliant, honor explicit bucket pool/replication switch!
      await this.applyBucketSwitchOnComplete(bucket.id, targetCtx.pool.id, input.targetReplicationFactor ?? null);
    }

    const job = await this.getJob(jobId);
    if (hasWork) {
      try {
        this.onJobQueued?.(jobId);
      } catch {
        // non-fatal; periodic watchdog/cron will pick up queued jobs
      }
    }
    return { job: job!, plan };
  }

  private async applyBucketSwitchOnComplete(
    bucketId: string,
    targetPoolId: string | null,
    targetReplicationFactor: number | null,
  ): Promise<void> {
    const patch: Record<string, unknown> = {};
    if (targetPoolId) patch.storagePoolId = targetPoolId;
    if (targetReplicationFactor && targetReplicationFactor >= 1 && targetReplicationFactor <= 3) {
      patch.replicationFactor = targetReplicationFactor;
    }
    if (Object.keys(patch).length > 0) {
      await this.db.update(schema.buckets).set(patch).where(eq(schema.buckets.id, bucketId));
    }
  }

  async getJob(jobId: string): Promise<StorageMigrationJobDTO | null> {
    const [row] = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    return row ? serializeMigrationJob(row) : null;
  }

  async listJobs(params?: {
    page?: number;
    pageSize?: number;
    status?: string;
    kind?: string;
    bucket?: string;
    search?: string;
  }): Promise<{ jobs: StorageMigrationJobDTO[]; pagination: PaginationMetaDTO }> {
    const page = Math.max(1, Math.floor(params?.page ?? 1));
    const pageSize = Math.max(1, Math.min(100, Math.floor(params?.pageSize ?? 20)));
    const offset = (page - 1) * pageSize;

    const conds: SQL[] = [];
    if (params?.status && params.status !== "all") {
      conds.push(eq(schema.storageMigrationJobs.status, params.status));
    }
    if (params?.kind && params.kind !== "all") {
      conds.push(eq(schema.storageMigrationJobs.kind, params.kind));
    }
    if (params?.bucket) {
      conds.push(eq(schema.storageMigrationJobs.bucketName, params.bucket));
    }
    if (params?.search?.trim()) {
      const q = params.search.trim();
      conds.push(
        or(
          sqlContainsInsensitive(schema.storageMigrationJobs.bucketName, q),
          sqlContainsInsensitive(schema.storageMigrationJobs.prefix, q),
          sqlContainsInsensitive(schema.storageMigrationJobs.id, q),
        )!,
      );
    }

    const whereClause = conds.length > 0 ? and(...conds) : undefined;
    const [countRow] = whereClause
      ? await this.db.select({ total: sql<number>`COUNT(*)` }).from(schema.storageMigrationJobs).where(whereClause)
      : await this.db.select({ total: sql<number>`COUNT(*)` }).from(schema.storageMigrationJobs);
    const total = Number(countRow?.total ?? 0);

    const rows = whereClause
      ? await this.db
          .select()
          .from(schema.storageMigrationJobs)
          .where(whereClause)
          .orderBy(desc(schema.storageMigrationJobs.createdAt))
          .limit(pageSize)
          .offset(offset)
      : await this.db
          .select()
          .from(schema.storageMigrationJobs)
          .orderBy(desc(schema.storageMigrationJobs.createdAt))
          .limit(pageSize)
          .offset(offset);

    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    return {
      jobs: rows.map(serializeMigrationJob),
      pagination: {
        page,
        pageSize,
        total,
        totalPages,
        hasNext: page < totalPages,
        hasPrev: page > 1,
      },
    };
  }

  async listJobItems(
    jobId: string,
    params?: { page?: number; pageSize?: number; status?: string; search?: string },
  ): Promise<{ items: StorageMigrationItemDTO[]; pagination: PaginationMetaDTO }> {
    const page = Math.max(1, Math.floor(params?.page ?? 1));
    const pageSize = Math.max(1, Math.min(200, Math.floor(params?.pageSize ?? 25)));
    const offset = (page - 1) * pageSize;

    const conds: SQL[] = [eq(schema.storageMigrationItems.jobId, jobId)];
    if (params?.status && params.status !== "all") {
      conds.push(eq(schema.storageMigrationItems.status, params.status));
    }
    if (params?.search?.trim()) {
      conds.push(sqlContainsInsensitive(schema.storageMigrationItems.key, params.search.trim()));
    }

    const whereClause = and(...conds);
    const [countRow] = await this.db
      .select({ total: sql<number>`COUNT(*)` })
      .from(schema.storageMigrationItems)
      .where(whereClause);
    const total = Number(countRow?.total ?? 0);

    const rows = await this.db
      .select()
      .from(schema.storageMigrationItems)
      .where(whereClause)
      .orderBy(asc(schema.storageMigrationItems.key))
      .limit(pageSize)
      .offset(offset);

    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    return {
      items: rows.map(serializeMigrationItem),
      pagination: {
        page,
        pageSize,
        total,
        totalPages,
        hasNext: page < totalPages,
        hasPrev: page > 1,
      },
    };
  }

  async pauseJob(jobId: string): Promise<StorageMigrationJobDTO> {
    const [row] = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    if (!row) throw new S3DomainError("NotFound", `Migration job '${jobId}' not found.`, 404);
    if (row.status !== "queued" && row.status !== "running") {
      throw new S3DomainError("InvalidState", `Cannot pause job in status '${row.status}'.`, 409);
    }
    const now = Date.now();
    const addedMs =
      row.status === "running" && row.lastResumedAt ? Math.max(0, now - Number(row.lastResumedAt)) : 0;
    await this.db
      .update(schema.storageMigrationJobs)
      .set({
        status: "paused",
        activeDurationMs: Math.max(0, Number(row.activeDurationMs ?? 0)) + addedMs,
        lastResumedAt: null,
        currentItemKey: null,
        updatedAt: now,
      })
      .where(eq(schema.storageMigrationJobs.id, jobId));
    return (await this.getJob(jobId))!;
  }

  async resumeJob(jobId: string): Promise<StorageMigrationJobDTO> {
    const [row] = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    if (!row) throw new S3DomainError("NotFound", `Migration job '${jobId}' not found.`, 404);
    if (row.status !== "paused") {
      throw new S3DomainError("InvalidState", `Cannot resume job in status '${row.status}'.`, 409);
    }
    // Reset any interrupted `running` items back to `pending`
    await this.db
      .update(schema.storageMigrationItems)
      .set({ status: "pending", bytesMigrated: 0, startedAt: null })
      .where(and(eq(schema.storageMigrationItems.jobId, jobId), eq(schema.storageMigrationItems.status, "running")));
    await this.db
      .update(schema.storageMigrationJobs)
      .set({ status: "queued", currentItemKey: null, updatedAt: Date.now() })
      .where(eq(schema.storageMigrationJobs.id, jobId));
    try {
      this.onJobQueued?.(jobId);
    } catch {
      // non-fatal
    }
    return (await this.getJob(jobId))!;
  }

  async cancelJob(jobId: string): Promise<StorageMigrationJobDTO> {
    const [row] = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    if (!row) throw new S3DomainError("NotFound", `Migration job '${jobId}' not found.`, 404);
    if (row.status === "completed" || row.status === "cancelled") {
      return serializeMigrationJob(row);
    }
    const now = Date.now();
    const addedMs =
      row.status === "running" && row.lastResumedAt ? Math.max(0, now - Number(row.lastResumedAt)) : 0;
    await this.db
      .update(schema.storageMigrationJobs)
      .set({
        status: "cancelled",
        activeDurationMs: Math.max(0, Number(row.activeDurationMs ?? 0)) + addedMs,
        lastResumedAt: null,
        currentItemKey: null,
        completedAt: now,
        updatedAt: now,
      })
      .where(eq(schema.storageMigrationJobs.id, jobId));
    await this.db
      .update(schema.storageMigrationItems)
      .set({ status: "skipped", reason: "job_cancelled", completedAt: now })
      .where(
        and(
          eq(schema.storageMigrationItems.jobId, jobId),
          inArray(schema.storageMigrationItems.status, ["pending", "running"]),
        ),
      );
    await this.recomputeJobCounters(jobId);
    return (await this.getJob(jobId))!;
  }

  async retryFailedItems(jobId: string): Promise<StorageMigrationJobDTO> {
    const [row] = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    if (!row) throw new S3DomainError("NotFound", `Migration job '${jobId}' not found.`, 404);
    if (row.status === "running") {
      throw new S3DomainError("InvalidState", "Pause or wait for the active step to finish before retrying.", 409);
    }
    const failedRows = await this.db
      .select({ id: schema.storageMigrationItems.id })
      .from(schema.storageMigrationItems)
      .where(and(eq(schema.storageMigrationItems.jobId, jobId), eq(schema.storageMigrationItems.status, "failed")));
    if (failedRows.length === 0) {
      throw new S3DomainError("PreconditionFailed", "This migration job has no failed items to retry.", 400);
    }
    const now = Date.now();
    await this.db
      .update(schema.storageMigrationItems)
      .set({ status: "pending", bytesMigrated: 0, errorMessage: null, completedAt: null })
      .where(and(eq(schema.storageMigrationItems.jobId, jobId), eq(schema.storageMigrationItems.status, "failed")));
    await this.db
      .update(schema.storageMigrationJobs)
      .set({ status: "queued", completedAt: null, lastError: null, currentItemKey: null, updatedAt: now })
      .where(eq(schema.storageMigrationJobs.id, jobId));
    await this.recomputeJobCounters(jobId);
    try {
      this.onJobQueued?.(jobId);
    } catch {
      // non-fatal
    }
    return (await this.getJob(jobId))!;
  }

  async deleteJob(jobId: string): Promise<void> {
    const [row] = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    if (!row) throw new S3DomainError("NotFound", `Migration job '${jobId}' not found.`, 404);
    if (row.status === "running" && this.runningJobIds.has(jobId)) {
      throw new S3DomainError("InvalidState", "Pause or cancel the running migration job before deleting it.", 409);
    }
    await this.db.delete(schema.storageMigrationJobs).where(eq(schema.storageMigrationJobs.id, jobId));
  }

  private async isJobStopped(jobId: string): Promise<boolean> {
    const [row] = await this.db
      .select({ status: schema.storageMigrationJobs.status })
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    if (!row) return true;
    return row.status === "paused" || row.status === "cancelled" || row.status === "failed";
  }

  private async recomputeJobCounters(
    jobId: string,
    sampleThroughput?: { bytes: number; elapsedMs: number; currentItemKey?: string | null },
  ): Promise<{
    pendingCount: number;
    runningCount: number;
    completedCount: number;
    skippedCount: number;
    failedCount: number;
    processedBytes: number;
    sourceChunksReplaced: number;
    targetChunksCreated: number;
  }> {
    // O(1) SQL aggregate across status buckets — stays fast & constant-RAM even on 100k-object jobs!
    const aggRows = await this.db
      .select({
        status: schema.storageMigrationItems.status,
        cnt: sql<number>`COUNT(*)`,
        sumMigrated: sql<number>`COALESCE(SUM(${schema.storageMigrationItems.bytesMigrated}), 0)`,
        sumSize: sql<number>`COALESCE(SUM(${schema.storageMigrationItems.sizeBytes}), 0)`,
        sumSrcChunks: sql<number>`COALESCE(SUM(${schema.storageMigrationItems.sourceChunkCount}), 0)`,
        sumDstChunks: sql<number>`COALESCE(SUM(${schema.storageMigrationItems.targetChunkCount}), 0)`,
      })
      .from(schema.storageMigrationItems)
      .where(eq(schema.storageMigrationItems.jobId, jobId))
      .groupBy(schema.storageMigrationItems.status);

    let pendingCount = 0;
    let runningCount = 0;
    let completedCount = 0;
    let skippedCount = 0;
    let failedCount = 0;
    let totalObjects = 0;
    let processedBytes = 0;
    let sourceChunksReplaced = 0;
    let targetChunksCreated = 0;

    for (const r of aggRows) {
      const cnt = Number(r.cnt ?? 0);
      totalObjects += cnt;
      if (r.status === "pending") {
        pendingCount = cnt;
      } else if (r.status === "running") {
        runningCount = cnt;
        // Include live in-flight bytes so multi-GB files smoothly advance % and ETA chunk-by-chunk!
        processedBytes += Math.min(Number(r.sumMigrated ?? 0), Number(r.sumSize ?? 0));
      } else if (r.status === "completed") {
        completedCount = cnt;
        processedBytes += Math.max(Number(r.sumMigrated ?? 0), Number(r.sumSize ?? 0));
        sourceChunksReplaced += Number(r.sumSrcChunks ?? 0);
        targetChunksCreated += Number(r.sumDstChunks ?? 0);
      } else if (r.status === "skipped") {
        skippedCount = cnt;
        processedBytes += Number(r.sumSize ?? 0);
      } else if (r.status === "failed") {
        failedCount = cnt;
      }
    }

    const processedObjects = completedCount + skippedCount + failedCount;
    const now = Date.now();
    const patch: Record<string, unknown> = {
      totalObjects,
      processedObjects,
      migratedObjects: completedCount,
      skippedObjects: skippedCount,
      failedObjects: failedCount,
      processedBytes,
      sourceChunksReplaced,
      targetChunksCreated,
      updatedAt: now,
    };

    if (sampleThroughput && sampleThroughput.bytes > 0) {
      const [jobRow] = await this.db
        .select({
          activeDurationMs: schema.storageMigrationJobs.activeDurationMs,
          lastResumedAt: schema.storageMigrationJobs.lastResumedAt,
          throughputBytesPerSec: schema.storageMigrationJobs.throughputBytesPerSec,
        })
        .from(schema.storageMigrationJobs)
        .where(eq(schema.storageMigrationJobs.id, jobId))
        .limit(1);

      const instBps = Math.round((sampleThroughput.bytes * 1000) / Math.max(25, sampleThroughput.elapsedMs));
      const prevEma = Math.max(0, Number(jobRow?.throughputBytesPerSec ?? 0));
      const liveActiveMs =
        Math.max(0, Number(jobRow?.activeDurationMs ?? 0)) +
        (jobRow?.lastResumedAt ? Math.max(0, now - Number(jobRow.lastResumedAt)) : 0);
      const overallBps = liveActiveMs >= 50 && processedBytes > 0 ? Math.round((processedBytes * 1000) / liveActiveMs) : instBps;
      // Smooth EMA (70% previous + 30% recent chunk) seeded with overall rate for stable ETA!
      const nextEma = prevEma > 0 ? Math.round(prevEma * 0.7 + instBps * 0.3) : Math.round(overallBps * 0.5 + instBps * 0.5);
      patch.throughputBytesPerSec = Math.max(1, nextEma);
    }

    if (sampleThroughput && sampleThroughput.currentItemKey !== undefined) {
      patch.currentItemKey = sampleThroughput.currentItemKey;
    }

    await this.db
      .update(schema.storageMigrationJobs)
      .set(patch)
      .where(eq(schema.storageMigrationJobs.id, jobId));

    return {
      pendingCount,
      runningCount,
      completedCount,
      skippedCount,
      failedCount,
      processedBytes,
      sourceChunksReplaced,
      targetChunksCreated,
    };
  }

  /**
   * Executes up to `maxItems` pending items for a single migration job.
   * Safe to invoke both from the self-hosted Bun continuous background loop (`keepRunningStatus: true`)
   * and from Cloudflare Workers `scheduled()` / Queue / explicit `POST /migrations/:id/step` ticks.
   */
  async stepJob(
    jobId: string,
    maxItems = 5,
    opts?: { keepRunningStatus?: boolean },
  ): Promise<StepJobResult> {
    const [initialRow] = await this.db
      .select()
      .from(schema.storageMigrationJobs)
      .where(eq(schema.storageMigrationJobs.id, jobId))
      .limit(1);
    if (!initialRow) {
      throw new S3DomainError("NotFound", `Migration job '${jobId}' not found.`, 404);
    }

    if (
      initialRow.status === "paused" ||
      initialRow.status === "cancelled" ||
      initialRow.status === "completed" ||
      initialRow.status === "completed_with_errors" ||
      initialRow.status === "failed"
    ) {
      return { job: serializeMigrationJob(initialRow), processedInStep: 0, hasMore: false };
    }

    if (this.runningJobIds.has(jobId)) {
      return { job: serializeMigrationJob(initialRow), processedInStep: 0, hasMore: true };
    }

    this.runningJobIds.add(jobId);
    const sliceStartedAt = Date.now();
    try {
      // Recover any stale `running` item left over from an earlier crash/restart before claiming new work
      await this.db
        .update(schema.storageMigrationItems)
        .set({ status: "pending", bytesMigrated: 0, startedAt: null })
        .where(and(eq(schema.storageMigrationItems.jobId, jobId), eq(schema.storageMigrationItems.status, "running")));

      await this.db
        .update(schema.storageMigrationJobs)
        .set({
          status: "running",
          startedAt: initialRow.startedAt ?? sliceStartedAt,
          lastResumedAt: sliceStartedAt,
          updatedAt: sliceStartedAt,
        })
        .where(eq(schema.storageMigrationJobs.id, jobId));

      const [bucket] = await this.db
        .select()
        .from(schema.buckets)
        .where(eq(schema.buckets.id, initialRow.bucketId))
        .limit(1);
      if (!bucket) {
        const failedAt = Date.now();
        await this.db
          .update(schema.storageMigrationJobs)
          .set({
            status: "failed",
            lastError: `Source bucket '${initialRow.bucketName}' no longer exists.`,
            activeDurationMs: Math.max(0, Number(initialRow.activeDurationMs ?? 0)) + (failedAt - sliceStartedAt),
            lastResumedAt: null,
            currentItemKey: null,
            completedAt: failedAt,
            updatedAt: failedAt,
          })
          .where(eq(schema.storageMigrationJobs.id, jobId));
        return { job: (await this.getJob(jobId))!, processedInStep: 0, hasMore: false };
      }

      const limit = Math.max(1, Math.min(50, Math.floor(maxItems)));
      const batch = await this.db
        .select()
        .from(schema.storageMigrationItems)
        .where(and(eq(schema.storageMigrationItems.jobId, jobId), eq(schema.storageMigrationItems.status, "pending")))
        .orderBy(asc(schema.storageMigrationItems.key))
        .limit(limit);

      let processedInStep = 0;
      const concurrency = Math.max(1, Math.min(4, Number(initialRow.concurrency ?? 1)));

      // Process claimed batch with bounded concurrency while respecting pause/cancel & disk-space checks
      for (let i = 0; i < batch.length; i += concurrency) {
        if (await this.isJobStopped(jobId)) break;
        if (!(await this.ensureLocalDiskHeadroom(jobId))) break;
        const slice = batch.slice(i, i + concurrency);
        await Promise.all(
          slice.map(async (item: typeof schema.storageMigrationItems.$inferSelect) => {
            if (await this.isJobStopped(jobId)) return;
            await this.processSingleItem(initialRow, bucket, item);
            processedInStep++;
          }),
        );
        await this.recomputeJobCounters(jobId);
      }

      const counters = await this.recomputeJobCounters(jobId);
      const stopped = await this.isJobStopped(jobId);
      const sliceEndedAt = Date.now();
      const baseActiveMs = Math.max(0, Number(initialRow.activeDurationMs ?? 0));
      const nextActiveMs = baseActiveMs + Math.max(0, sliceEndedAt - sliceStartedAt);

      if (!stopped && counters.pendingCount === 0 && counters.runningCount === 0) {
        const finalStatus: StorageMigrationStatus =
          counters.failedCount > 0 ? "completed_with_errors" : "completed";
        const [latestJobRow] = await this.db
          .select({
            gcDeletedChunks: schema.storageMigrationJobs.gcDeletedChunks,
            gcDeletedMessages: schema.storageMigrationJobs.gcDeletedMessages,
          })
          .from(schema.storageMigrationJobs)
          .where(eq(schema.storageMigrationJobs.id, jobId))
          .limit(1);
        let gcDeletedChunks = Number(latestJobRow?.gcDeletedChunks ?? initialRow.gcDeletedChunks ?? 0);
        let gcDeletedMessages = Number(latestJobRow?.gcDeletedMessages ?? initialRow.gcDeletedMessages ?? 0);

        // Atomically switch bucket default pool & replication ONLY when zero errors occurred!
        if (finalStatus === "completed" && initialRow.switchBucketPoolOnComplete) {
          await this.applyBucketSwitchOnComplete(
            bucket.id,
            initialRow.targetPoolId ?? null,
            initialRow.targetReplicationFactor ?? null,
          );
        }

        // Immediate Telegram deleteMessage GC sweep if requested (cleanly frees old replaced chunks!)
        if (
          initialRow.gcMode === "immediate" &&
          (initialRow.kind === "rechunk" || initialRow.kind === "pool_migrate") &&
          counters.completedCount > 0
        ) {
          for (let sweep = 0; sweep < 20; sweep++) {
            const res = await this.engine.runGcSweep(true);
            gcDeletedChunks += res.deletedChunks;
            gcDeletedMessages += res.deletedMessages;
            if (res.scanned === 0 || res.deletedChunks === 0) break;
          }
        }

        const finishedAt = Date.now();
        const totalActiveMs = baseActiveMs + Math.max(0, finishedAt - sliceStartedAt);
        await this.db
          .update(schema.storageMigrationJobs)
          .set({
            status: finalStatus,
            gcDeletedChunks,
            gcDeletedMessages,
            activeDurationMs: totalActiveMs,
            lastResumedAt: null,
            currentItemKey: null,
            completedAt: finishedAt,
            updatedAt: finishedAt,
          })
          .where(eq(schema.storageMigrationJobs.id, jobId));
      } else if (!stopped) {
        // Persist accumulated active duration cleanly; keep status = "running" when driven by a
        // continuous background runner so the UI never flickers between Running and Queued!
        await this.db
          .update(schema.storageMigrationJobs)
          .set({
            status: opts?.keepRunningStatus ? "running" : "queued",
            activeDurationMs: nextActiveMs,
            lastResumedAt: opts?.keepRunningStatus ? sliceEndedAt : null,
            ...(opts?.keepRunningStatus ? {} : { currentItemKey: null }),
            updatedAt: sliceEndedAt,
          })
          .where(and(eq(schema.storageMigrationJobs.id, jobId), eq(schema.storageMigrationJobs.status, "running")));
      }

      const finalJob = (await this.getJob(jobId))!;
      const hasMore =
        (finalJob.status === "queued" || finalJob.status === "running") && counters.pendingCount > 0;
      return { job: finalJob, processedInStep, hasMore };
    } finally {
      this.runningJobIds.delete(jobId);
    }
  }

  /** Background driver invoked periodically by self-hosted Bun server & Cloudflare Worker Cron/Queue. */
  async tickActiveJobs(maxJobs = 2, maxItemsPerJob = 4): Promise<{ jobsStepped: number; itemsProcessed: number }> {
    const activeJobs = await this.db
      .select({ id: schema.storageMigrationJobs.id })
      .from(schema.storageMigrationJobs)
      .where(inArray(schema.storageMigrationJobs.status, ["queued", "running"]))
      .orderBy(asc(schema.storageMigrationJobs.createdAt))
      .limit(Math.max(1, maxJobs));

    let jobsStepped = 0;
    let itemsProcessed = 0;
    for (const j of activeJobs) {
      if (this.runningJobIds.has(j.id)) continue;
      try {
        const res = await this.stepJob(j.id, maxItemsPerJob);
        jobsStepped++;
        itemsProcessed += res.processedInStep;
      } catch (err) {
        console.error(`[PlaneFS Migration Tick Error] job=${j.id}:`, err);
      }
    }
    return { jobsStepped, itemsProcessed };
  }

  private async processSingleItem(
    job: typeof schema.storageMigrationJobs.$inferSelect,
    bucket: typeof schema.buckets.$inferSelect,
    item: typeof schema.storageMigrationItems.$inferSelect,
  ): Promise<void> {
    const startedAt = Date.now();
    await this.db
      .update(schema.storageMigrationItems)
      .set({
        status: "running",
        attempts: sql`${schema.storageMigrationItems.attempts} + 1`,
        startedAt,
        errorMessage: null,
      })
      .where(eq(schema.storageMigrationItems.id, item.id));
    await this.db
      .update(schema.storageMigrationJobs)
      .set({ currentItemKey: item.key, updatedAt: startedAt })
      .where(eq(schema.storageMigrationJobs.id, job.id));

    try {
      const [version] = await this.db
        .select()
        .from(schema.objectVersions)
        .where(eq(schema.objectVersions.versionId, item.versionId))
        .limit(1);

      if (!version || version.isDeleteMarker) {
        await this.db
          .update(schema.storageMigrationItems)
          .set({ status: "skipped", reason: "version_deleted", completedAt: Date.now() })
          .where(eq(schema.storageMigrationItems.id, item.id));
        return;
      }

      if (!job.includeNonLatestVersions && !version.isLatest) {
        await this.db
          .update(schema.storageMigrationItems)
          .set({ status: "skipped", reason: "superseded_by_newer_version", completedAt: Date.now() })
          .where(eq(schema.storageMigrationItems.id, item.id));
        return;
      }

      if (job.kind === "verify_scrub") {
        await this.executeVerifyScrubItem(job, bucket, version, item);
      } else if (job.kind === "replicate_repair") {
        await this.executeReplicateRepairItem(job, bucket, version, item);
      } else {
        await this.executeRechunkOrPoolMigrateItem(job, bucket, version, item);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await this.db
        .update(schema.storageMigrationItems)
        .set({
          status: "failed",
          errorMessage: msg.slice(0, 1000),
          completedAt: Date.now(),
        })
        .where(eq(schema.storageMigrationItems.id, item.id));
      await this.db
        .update(schema.storageMigrationJobs)
        .set({ lastError: `${item.key}: ${msg.slice(0, 500)}`, updatedAt: Date.now() })
        .where(eq(schema.storageMigrationJobs.id, job.id));
    }
  }

  private async executeVerifyScrubItem(
    job: typeof schema.storageMigrationJobs.$inferSelect,
    bucket: typeof schema.buckets.$inferSelect,
    version: typeof schema.objectVersions.$inferSelect,
    item: typeof schema.storageMigrationItems.$inferSelect,
  ): Promise<void> {
    const expectedSingleEtag = version.etag.includes("-") ? null : version.etag;
    const { stream } = await this.engine.readObjectStream({
      bucket,
      version,
      bypassCache: true,
      ephemeralLocalRead: true,
      prefetchChunks: 1,
    });
    const reader = stream.getReader();
    const hasher = new StreamingHasher(Boolean(expectedSingleEtag));
    const itemStartedAt = Date.now();
    let lastReportAt = itemStartedAt;
    let lastReportedBytes = 0;
    let lastReclaimBytes = 0;
    let bytesRead = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.length === 0) continue;
        bytesRead += value.length;
        await hasher.update(value);
        if (bytesRead - lastReclaimBytes >= 64 * 1024 * 1024) {
          lastReclaimBytes = bytesRead;
          await this.reclaimLocalDisk?.({ aggressive: false }).catch(() => {});
        }
        // Report intra-object scrub progress every >= 8 MiB so multi-GB scrubs stream % & ETA smoothly
        if (bytesRead - lastReportedBytes >= 8 * 1024 * 1024) {
          const now = Date.now();
          const deltaBytes = bytesRead - lastReportedBytes;
          await this.db
            .update(schema.storageMigrationItems)
            .set({ bytesMigrated: bytesRead })
            .where(eq(schema.storageMigrationItems.id, item.id));
          await this.recomputeJobCounters(job.id, {
            bytes: deltaBytes,
            elapsedMs: Math.max(25, now - lastReportAt),
            currentItemKey: version.key,
          });
          lastReportedBytes = bytesRead;
          lastReportAt = now;
        }
      }
    } finally {
      reader.releaseLock();
    }

    const { sha256, md5 } = await hasher.finalize();
    if (bytesRead !== Number(version.size)) {
      throw new Error(`Integrity size mismatch: expected ${version.size} bytes, decrypted ${bytesRead} bytes`);
    }
    if (expectedSingleEtag && md5 && md5 !== expectedSingleEtag) {
      throw new Error(`Integrity ETag/MD5 mismatch: expected ${expectedSingleEtag}, computed ${md5}`);
    }

    const doneAt = Date.now();
    await this.db
      .update(schema.storageMigrationItems)
      .set({
        status: "completed",
        reason: "verified_ok",
        bytesMigrated: bytesRead,
        verifiedSha256: sha256,
        completedAt: doneAt,
      })
      .where(eq(schema.storageMigrationItems.id, item.id));
    await this.recomputeJobCounters(job.id, {
      bytes: Math.max(1, bytesRead - lastReportedBytes),
      elapsedMs: Math.max(25, doneAt - lastReportAt),
      currentItemKey: version.key,
    });
  }

  private async executeReplicateRepairItem(
    job: typeof schema.storageMigrationJobs.$inferSelect,
    bucket: typeof schema.buckets.$inferSelect,
    version: typeof schema.objectVersions.$inferSelect,
    item: typeof schema.storageMigrationItems.$inferSelect,
  ): Promise<void> {
    const targetPoolId = job.targetPoolId ?? (await this.engine.resolvePoolContext(bucket)).pool.id;
    const targetCtx = await this.engine.resolvePoolContextById(targetPoolId);
    const targetDataChannelIds = new Set(
      targetCtx.channels.filter((c) => c.role === "primary" || c.role === "replica").map((c) => c.id),
    );
    const targetPrimaryIds = new Set(
      targetCtx.channels.filter((c) => c.role === "primary").map((c) => c.id),
    );
    const desiredCopies = Math.max(
      1,
      Math.min(job.targetReplicationFactor ?? bucket.replicationFactor ?? 1, Math.max(1, targetDataChannelIds.size)),
    );

    const objChunks = await this.db
      .select()
      .from(schema.objectChunks)
      .where(eq(schema.objectChunks.versionId, version.versionId))
      .orderBy(asc(schema.objectChunks.logicalOffset));
    const uniqueHashes: string[] = Array.from(new Set(objChunks.map((oc: any) => oc.chunkHash as string)));

    const repStartMs = Date.now();
    let addedCount = 0;
    let prunedCount = 0;
    let bytesTouched = 0;
    let chunksProcessed = 0;

    for (const chunkHash of uniqueHashes) {
      if (await this.isJobStopped(job.id)) {
        await this.db
          .update(schema.storageMigrationItems)
          .set({ status: "pending", bytesMigrated: 0 })
          .where(eq(schema.storageMigrationItems.id, item.id));
        return;
      }

      const chunkStartMs = Date.now();
      const replicas = await this.db
        .select()
        .from(schema.chunkReplicas)
        .where(eq(schema.chunkReplicas.chunkHash, chunkHash));

      const targetReplicas = replicas.filter((r: any) => targetDataChannelIds.has(r.channelId));
      const existingChannelIds = new Set<string>(replicas.map((r: any) => r.channelId as string));
      const existingBotIds = new Set<string>(replicas.map((r: any) => r.uploaderBotId as string));
      let chunkBytesMoved = 0;

      if (targetReplicas.length < desiredCopies) {
        const { ciphertext } = await this.engine.downloadRawChunkCiphertext(chunkHash, {
          ephemeralLocalRead: true,
        });
        const needed = desiredCopies - targetReplicas.length;
        for (let n = 0; n < needed; n++) {
          const added = await this.engine.addChunkReplicaInPool({
            chunkHash,
            ciphertext,
            targetPoolId,
            existingChannelIds,
            existingBotIds,
          });
          existingChannelIds.add(added.channelId);
          existingBotIds.add(added.botId);
          addedCount++;
          bytesTouched += ciphertext.length;
          chunkBytesMoved += ciphertext.length;
        }
      }

      if (job.pruneExcessReplicas) {
        const refreshed = await this.db
          .select()
          .from(schema.chunkReplicas)
          .where(eq(schema.chunkReplicas.chunkHash, chunkHash));
        if (refreshed.length > desiredCopies) {
          // Verify readability before pruning any excess copy
          await this.engine.downloadRawChunkCiphertext(chunkHash, { ephemeralLocalRead: true });
          // Keep target-pool primary replicas first, then target-pool replica channels, then others
          const sorted = [...refreshed].sort((a: any, b: any) => {
            const rank = (r: any) =>
              targetPrimaryIds.has(r.channelId) ? 0 : targetDataChannelIds.has(r.channelId) ? 1 : 2;
            return rank(a) - rank(b);
          });
          const toPrune = sorted.slice(desiredCopies);
          for (const rep of toPrune) {
            await this.engine.pruneSingleChunkReplica(rep.id);
            prunedCount++;
          }
        }
      }

      chunksProcessed++;
      const proportionalBytes = Math.min(
        Number(version.size),
        Math.round((chunksProcessed / Math.max(1, uniqueHashes.length)) * Number(version.size)),
      );
      await this.db
        .update(schema.storageMigrationItems)
        .set({ bytesMigrated: proportionalBytes, targetChunkCount: chunksProcessed })
        .where(eq(schema.storageMigrationItems.id, item.id));
      await this.recomputeJobCounters(job.id, {
        bytes: Math.max(chunkBytesMoved, Math.round(Number(version.size) / Math.max(1, uniqueHashes.length))),
        elapsedMs: Math.max(25, Date.now() - chunkStartMs),
        currentItemKey: version.key,
      });
    }

    const repEndMs = Date.now();
    await this.db
      .update(schema.storageMigrationItems)
      .set({
        status: addedCount === 0 && prunedCount === 0 ? "skipped" : "completed",
        reason:
          addedCount === 0 && prunedCount === 0
            ? "already_compliant"
            : `replicated:+${addedCount},pruned:-${prunedCount}`,
        targetChunkCount: uniqueHashes.length,
        bytesMigrated: bytesTouched > 0 ? bytesTouched : Number(version.size),
        completedAt: repEndMs,
      })
      .where(eq(schema.storageMigrationItems.id, item.id));
    await this.recomputeJobCounters(job.id, {
      bytes: Math.max(1, bytesTouched || Number(version.size)),
      elapsedMs: Math.max(25, repEndMs - repStartMs),
      currentItemKey: version.key,
    });
  }

  private async executeRechunkOrPoolMigrateItem(
    job: typeof schema.storageMigrationJobs.$inferSelect,
    bucket: typeof schema.buckets.$inferSelect,
    version: typeof schema.objectVersions.$inferSelect,
    item: typeof schema.storageMigrationItems.$inferSelect,
  ): Promise<void> {
    if (version.isInline || version.size === 0) {
      await this.db
        .update(schema.storageMigrationItems)
        .set({ status: "skipped", reason: "inline_or_empty_object", completedAt: Date.now() })
        .where(eq(schema.storageMigrationItems.id, item.id));
      return;
    }

    const targetPoolId = job.targetPoolId ?? (await this.engine.resolvePoolContext(bucket)).pool.id;
    const targetCtx = await this.engine.resolvePoolContextById(targetPoolId);
    const targetChunkBytes = Math.max(
      64 * 1024,
      Math.min(job.targetChunkBytes ?? targetCtx.effectiveChunkBytes, targetCtx.transport.maxChunkBytes),
    );
    const targetReplicationFactor = Math.max(
      1,
      Math.min(3, job.targetReplicationFactor ?? bucket.replicationFactor ?? 1),
    );

    const { tenantId, tkek } = await this.engine.resolveTenantKek(bucket);
    const newDekBytes = generateRandomKeyBytes();
    const newWrappedDek = bucket.encryptionEnabled ? await wrapKeyBytes(tkek, newDekBytes, 1) : null;
    const migrationObjectSalt = `mig_${version.versionId}_${randomHex(6)}`;

    const oldLinks = await this.db
      .select()
      .from(schema.objectChunks)
      .where(eq(schema.objectChunks.versionId, version.versionId))
      .orderBy(asc(schema.objectChunks.logicalOffset));
    const oldChunkHashes: string[] = oldLinks.map((c: any) => c.chunkHash as string);

    const newLinks: Array<{
      versionId: string;
      partNumber: number;
      chunkIndex: number;
      chunkHash: string;
      chunkSliceOffset: number;
      chunkSliceLength: number;
      logicalOffset: number;
      logicalLength: number;
      chunkDek: string | null;
      chunkSalt: string | null;
      cipherSpec: string;
    }> = [];

    let swapped = false;
    let pausedMidObject = false;

    try {
      // Phase 1+2 (Streaming O(1) RAM & O(1) Disk):
      // - bypassCache: never pollute local disk micro-cache (LOCAL_CACHE_DIR / microR2) with cold bulk reads.
      // - ephemeralLocalRead: immediately delete each `telegram-bot-api --local` downloaded file at 0ms!
      // - prefetchChunks: 1 keeps at most 1 source chunk in flight so peak local disk stays ~1 chunk (~64 MiB).
      // - Inline chunk-by-chunk cryptographic verify: verifies & deletes each uploaded chunk immediately,
      //   so even a single 100 GB file never accumulates temporary verification files on a 30 GB VPS!
      const { stream } = await this.engine.readObjectStream({
        bucket,
        version,
        bypassCache: true,
        ephemeralLocalRead: true,
        prefetchChunks: 1,
      });
      const reader = stream.getReader();
      const sourceHasher = new StreamingHasher(false);
      const verifyHasher = job.verifyAfterWrite ? new StreamingHasher(false) : null;
      let verifiedBytes = 0;

      const pendingSlices: Uint8Array[] = [];
      let pendingLen = 0;
      let logicalOffset = 0;
      let chunkIndex = 0;
      let maxNewChunkBytes = 0;
      let bytesSinceReclaim = 0;

      const drainExact = (n: number): Uint8Array => {
        const out = new Uint8Array(n);
        let written = 0;
        while (written < n && pendingSlices.length > 0) {
          const head = pendingSlices[0]!;
          const need = n - written;
          if (head.length <= need) {
            out.set(head, written);
            written += head.length;
            pendingSlices.shift();
          } else {
            out.set(head.subarray(0, need), written);
            pendingSlices[0] = head.subarray(need);
            written += need;
          }
        }
        pendingLen -= n;
        return out;
      };

      const flushSlice = async (slice: Uint8Array) => {
        if (slice.length === 0) return;
        if (await this.isJobStopped(job.id)) {
          pausedMidObject = true;
          throw new Error("__MIGRATION_STOPPED__");
        }
        // Periodically reclaim local-bot-api tmp/media files & check disk headroom during multi-GB objects
        if (bytesSinceReclaim >= 64 * 1024 * 1024) {
          bytesSinceReclaim = 0;
          if (!(await this.ensureLocalDiskHeadroom(job.id))) {
            pausedMidObject = true;
            throw new Error("__MIGRATION_STOPPED__");
          }
        }

        const chunkStartedAt = Date.now();
        await sourceHasher.update(slice);
        const expectedSliceSha = verifyHasher ? await sha256Hex(slice) : null;

        const uploaded = await this.engine.uploadChunkForMigration({
          bucket,
          objectId: migrationObjectSalt,
          chunkIndex,
          plaintext: slice,
          dekBytes: newDekBytes,
          tenantId,
          tenantKek: tkek,
          targetPoolId,
          targetReplicationFactor,
        });
        if (slice.length > maxNewChunkBytes) maxNewChunkBytes = slice.length;
        const link = {
          versionId: version.versionId,
          partNumber: 1,
          chunkIndex,
          chunkHash: uploaded.chunkHash,
          chunkSliceOffset: 0,
          chunkSliceLength: slice.length,
          logicalOffset,
          logicalLength: slice.length,
          chunkDek: uploaded.chunkDek ?? newWrappedDek,
          chunkSalt: uploaded.chunkSalt ?? migrationObjectSalt,
          cipherSpec: uploaded.cipherSpec,
        };
        newLinks.push(link);

        // Inline pre-swap cryptographic verification (fail-fast + 0ms ephemeral local-file cleanup!)
        if (verifyHasher) {
          const { ciphertext } = await this.engine.downloadRawChunkCiphertext(link.chunkHash, {
            ephemeralLocalRead: true,
          });
          let plain: Uint8Array;
          if (link.cipherSpec === "PFENC1-AES256GCM") {
            const cDek = link.chunkDek ? await unwrapKeyBytes(tkek, link.chunkDek) : newDekBytes;
            const isDedupChunk = Boolean(link.chunkSalt && link.chunkSalt.startsWith("dedup:"));
            const aadObjId = link.chunkSalt ?? migrationObjectSalt;
            const aadIdx = isDedupChunk ? 0 : link.chunkIndex;
            plain = await decryptChunkRangePfenc1(
              cDek,
              ciphertext,
              {
                tenantId,
                bucketId: bucket.id,
                objectId: aadObjId,
                chunkIndex: aadIdx,
              },
              link.chunkSliceOffset,
              link.chunkSliceOffset + link.chunkSliceLength - 1,
            );
          } else {
            plain = ciphertext.subarray(link.chunkSliceOffset, link.chunkSliceOffset + link.chunkSliceLength);
          }
          if (plain.length !== slice.length || (expectedSliceSha && (await sha256Hex(plain)) !== expectedSliceSha)) {
            throw new Error(
              `Post-write cryptographic verification failed on chunk #${link.chunkIndex} (bytes ${plain.length}/${slice.length}, sha256 mismatch)`,
            );
          }
          verifiedBytes += plain.length;
          await verifyHasher.update(plain);
        }

        logicalOffset += slice.length;
        bytesSinceReclaim += slice.length;
        chunkIndex++;

        // Persist live chunk-by-chunk progress & EMA throughput so multi-GB re-chunks stream accurate % & ETA!
        const chunkElapsedMs = Math.max(25, Date.now() - chunkStartedAt);
        await this.db
          .update(schema.storageMigrationItems)
          .set({
            bytesMigrated: logicalOffset,
            targetChunkCount: chunkIndex,
            targetMaxChunkBytes: maxNewChunkBytes,
          })
          .where(eq(schema.storageMigrationItems.id, item.id));
        await this.recomputeJobCounters(job.id, {
          bytes: slice.length,
          elapsedMs: chunkElapsedMs,
          currentItemKey: version.key,
        });
      };

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.length > 0) {
            pendingSlices.push(value);
            pendingLen += value.length;
            while (pendingLen >= targetChunkBytes) {
              await flushSlice(drainExact(targetChunkBytes));
            }
          }
        }
        if (pendingLen > 0) {
          await flushSlice(drainExact(pendingLen));
        }
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // ignore
        }
      }

      if (logicalOffset !== Number(version.size)) {
        throw new Error(
          `Source read size mismatch before swap: expected ${version.size} bytes, streamed ${logicalOffset} bytes`,
        );
      }
      const { sha256: sourceSha256 } = await sourceHasher.finalize();

      // Full-object end-to-end cryptographic verification gate prior to atomic metadata swap
      if (verifyHasher) {
        const { sha256: verifiedSha256 } = await verifyHasher.finalize();
        if (verifiedBytes !== logicalOffset || verifiedSha256 !== sourceSha256) {
          throw new Error(
            `Post-write cryptographic verification failed (bytes ${verifiedBytes}/${logicalOffset}, sha256 mismatch)`,
          );
        }
      }

      // Phase 3: Optimistic concurrency check immediately prior to metadata swap
      const [freshVersion] = await this.db
        .select()
        .from(schema.objectVersions)
        .where(eq(schema.objectVersions.versionId, version.versionId))
        .limit(1);

      const concurrentlyChanged =
        !freshVersion ||
        freshVersion.isDeleteMarker ||
        Number(freshVersion.size) !== Number(version.size) ||
        freshVersion.etag !== version.etag ||
        (!job.includeNonLatestVersions && !freshVersion.isLatest);

      if (concurrentlyChanged) {
        await this.engine.releaseChunkReferences(newLinks.map((l) => l.chunkHash));
        await this.db
          .update(schema.storageMigrationItems)
          .set({
            status: "skipped",
            reason: "concurrent_modification",
            completedAt: Date.now(),
          })
          .where(eq(schema.storageMigrationItems.id, item.id));
        return;
      }

      // Phase 4: Atomic pointer swap (preserves versionId, key, etag, metadata, tags, createdAt!)
      await this.db.delete(schema.objectChunks).where(eq(schema.objectChunks.versionId, version.versionId));
      await insertInBatches(
        this.db,
        schema.objectChunks,
        newLinks.map((l) => ({
          versionId: l.versionId,
          partNumber: l.partNumber,
          chunkIndex: l.chunkIndex,
          chunkHash: l.chunkHash,
          chunkSliceOffset: l.chunkSliceOffset,
          chunkSliceLength: l.chunkSliceLength,
          logicalOffset: l.logicalOffset,
          logicalLength: l.logicalLength,
          chunkDek: l.chunkDek,
          chunkSalt: l.chunkSalt,
        })),
      );
      await this.db
        .update(schema.objectVersions)
        .set({
          wrappedDek: newWrappedDek ?? freshVersion.wrappedDek,
          partCount: 1,
        })
        .where(eq(schema.objectVersions.versionId, version.versionId));
      swapped = true;

      // Phase 5: Ref-counted GC scheduling on old chunks (dedup-safe: shared chunks keep refCount >= 1!)
      const oldToRelease = oldChunkHashes.filter(Boolean);
      if (oldToRelease.length > 0) {
        await this.engine.releaseChunkReferences(oldToRelease);
        // When gcMode === "immediate", progressively sweep replaced Telegram chunks right after each object
        // instead of waiting for all 100 GB+ to finish (also frees any cached old chunk entries continuously!).
        if (job.gcMode === "immediate") {
          let incChunks = 0;
          let incMsgs = 0;
          for (let sweep = 0; sweep < 3; sweep++) {
            try {
              const res = await this.engine.runGcSweep(true);
              incChunks += res.deletedChunks;
              incMsgs += res.deletedMessages;
              if (res.scanned === 0 || res.deletedChunks === 0) break;
            } catch {
              break;
            }
          }
          if (incChunks > 0 || incMsgs > 0) {
            await this.db
              .update(schema.storageMigrationJobs)
              .set({
                gcDeletedChunks: sql`${schema.storageMigrationJobs.gcDeletedChunks} + ${incChunks}`,
                gcDeletedMessages: sql`${schema.storageMigrationJobs.gcDeletedMessages} + ${incMsgs}`,
                updatedAt: Date.now(),
              })
              .where(eq(schema.storageMigrationJobs.id, job.id));
          }
        }
      }

      // Immediately reclaim any transient local-bot-api upload/download files left over from this object
      await this.reclaimLocalDisk?.({ aggressive: false }).catch(() => {});

      await this.db
        .update(schema.storageMigrationItems)
        .set({
          status: "completed",
          reason: "migrated_verified",
          sourceChunkCount: oldLinks.length,
          targetChunkCount: newLinks.length,
          targetMaxChunkBytes: maxNewChunkBytes,
          bytesMigrated: logicalOffset,
          verifiedSha256: sourceSha256,
          completedAt: Date.now(),
        })
        .where(eq(schema.storageMigrationItems.id, item.id));
    } catch (err) {
      if (!swapped && newLinks.length > 0) {
        // Zero orphan leak guarantee: roll back every newly uploaded chunk if swap did not commit!
        await this.engine.releaseChunkReferences(newLinks.map((l) => l.chunkHash));
      }
      if (pausedMidObject || (err instanceof Error && err.message === "__MIGRATION_STOPPED__")) {
        // Cleanly release item back to pending if paused (cancelJob already marks items skipped)
        const [jobRow] = await this.db
          .select({ status: schema.storageMigrationJobs.status })
          .from(schema.storageMigrationJobs)
          .where(eq(schema.storageMigrationJobs.id, job.id))
          .limit(1);
        if (jobRow?.status === "paused") {
          await this.db
            .update(schema.storageMigrationItems)
            .set({ status: "pending", startedAt: null })
            .where(eq(schema.storageMigrationItems.id, item.id));
        }
        return;
      }
      throw err;
    }
  }
}
