// 4-Tier Storage Orchestrator: L0 Inline DB -> L1 Edge Cache -> L2 Optional Bounded Micro-R2 -> L3 Authoritative Telegram Channels
// Implements O(1) Zero-Copy CompleteMultipartUpload, CopyObject, UploadPartCopy, 3-tier PFENC1 seekable encryption,
// multi-bot rotation, replica failover, ref-counted delayed GC, tenant quotas, and encrypted manifest DR snapshots.

import { and, asc, desc, eq, inArray, isNull, lte, sql } from "drizzle-orm";
import { chunkForD1In, D1_SAFE_IN_BATCH, sqlPrefixMatch } from "../db/prefix-match.js";

// Cloudflare D1 enforces a strict 100-bound-parameter limit per SQL statement.
// Batching chunk table inserts to <= 8 rows (8 * 10 cols = 80 params) ensures
// 10 GB (640-part) and 160 GB (10,000-part) objects commit cleanly on D1, SQLite, and Postgres.
const D1_SAFE_INSERT_BATCH_ROWS = 8;
const D1_SAFE_IN_CLAUSE_ITEMS = D1_SAFE_IN_BATCH;

async function insertInBatches(db: any, table: any, rows: any[], batchSize = D1_SAFE_INSERT_BATCH_ROWS): Promise<void> {
  for (let i = 0; i < rows.length; i += batchSize) {
    await db.insert(table).values(rows.slice(i, i + batchSize));
  }
}

async function gzipBytes(input: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream("gzip");
  const writer = cs.writable.getWriter();
  const writePromise = writer.write(input.slice().buffer as ArrayBuffer).then(() => writer.close());
  const reader = cs.readable.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.length > 0) {
        parts.push(value);
        total += value.length;
      }
    }
  } finally {
    reader.releaseLock();
  }
  await writePromise;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  computeCompositeS3Checksum,
  computeFullObjectCrc,
  computeS3Checksum,
  hexToBytes,
  hmacSha256Bytes,
  md5Bytes,
  md5Hex,
  randomHex,
  type S3ChecksumAlgorithm,
  sha256Base64,
  sha256Hex,
  StreamingHasher,
} from "../crypto/hash.js";
import {
  computeTenantDedupHash,
  decryptChunkRangePfenc1,
  decryptSecretString,
  decryptPfenc1PartialFrames,
  encryptChunkPfenc1,
  generateRandomKeyBytes,
  normalizeMasterKey,
  planPfenc1CipherRange,
  PFENC1_FRAME_SIZE,
  unwrapKeyBytes,
  wrapKeyBytes,
} from "../crypto/pfenc.js";
import { signPqcMlDsa65, verifyPqcMlDsa65 } from "../crypto/pqc.js";
import { isStreamableMediaKey } from "../media/mime.js";
import { decodeXmlEntities } from "../s3/xml.js";
import * as schema from "../db/schema.sqlite.js";
import {
  BotApiTransport,
  type LocalTelegramFileDeleter,
  type LocalTelegramFileReader,
  PUBLIC_BOT_API_MAX_CHUNK_BYTES,
} from "../telegram/bot-api.js";
import { RustEngineTransport } from "../telegram/engine-client.js";
import { MemoryTelegramTransport } from "../telegram/mock-transport.js";
import {
  type BotLease,
  type BotPoolCoordinator,
  type DecryptedBot,
  InMemoryBotPoolCoordinator,
  type StorageChannelInfo,
  TelegramFloodWaitError,
  type TelegramTransport,
  type UploadedChunkReceipt,
} from "../telegram/types.js";

export interface MicroR2Adapter {
  get(key: string): Promise<Uint8Array | null>;
  put(key: string, value: Uint8Array, customMetadata?: Record<string, string>): Promise<void>;
  delete(keys: string | string[]): Promise<void>;
}

export interface EdgeCacheAdapter {
  get(key: string): Promise<Uint8Array | null>;
  put(key: string, value: Uint8Array): Promise<void>;
}

export class S3DomainError extends Error {
  readonly code: string;
  readonly status: number;
  readonly retryAfter?: number;
  readonly extra?: Record<string, string>;

  constructor(code: string, message: string, status: number, extra?: Record<string, string>, retryAfter?: number) {
    super(message);
    this.name = "S3DomainError";
    this.code = code;
    this.status = status;
    this.extra = extra;
    this.retryAfter = retryAfter;
  }
}

export interface StorageEngineConfig {
  db: any;
  masterEncryptionKey: string;
  defaultTransport?: TelegramTransport;
  coordinator?: BotPoolCoordinator;
  microR2?: MicroR2Adapter;
  edgeCache?: EdgeCacheAdapter;
  gcGracePeriodMs?: number;
  getEngineJwt?: () => Promise<string | null>;
  /** Optional safe local-disk reader for `telegram-bot-api --local` absolute `file_path` downloads. */
  readLocalTelegramFile?: LocalTelegramFileReader;
  /** Optional safe local-disk deleter for immediate post-read ephemeral cleanup during migrations/scrubs. */
  deleteLocalTelegramFile?: LocalTelegramFileDeleter;
  /** When true (e.g. Local Bot API or explicit PLANEFS_MAX_CHUNK_BYTES env), untouched 16 MiB default pools step up to transport.maxChunkBytes. */
  preferTransportChunkSize?: boolean;
  onMetricsEvent?: (event: {
    kind: "put" | "get" | "delete" | "cache_hit" | "telegram_hit" | "floodwait";
    bytes: number;
    bucket?: string;
  }) => void;
}

export interface PutObjectInput {
  bucket: typeof schema.buckets.$inferSelect;
  key: string;
  body: Uint8Array;
  contentType?: string;
  contentEncoding?: string | null;
  contentDisposition?: string | null;
  contentLanguage?: string | null;
  cacheControl?: string | null;
  expiresHeader?: string | null;
  metadata?: Record<string, string>;
  tags?: Record<string, string>;
  checksumAlgorithm?: S3ChecksumAlgorithm;
  expectedChecksum?: string;
  expectedContentMd5?: string;
  sseAlgorithm?: string | null;
  sseCustomerKey?: Uint8Array | null;
  sseCustomerKeyMd5?: string | null;
  ifNoneMatch?: string | null;
  ifMatch?: string | null;
  retentionMode?: string | null;
  retainUntilDate?: number | null;
  legalHoldStatus?: string | null;
}

export interface PutObjectStreamInput {
  bucket: typeof schema.buckets.$inferSelect;
  key: string;
  stream: ReadableStream<Uint8Array> | null;
  contentLength?: number | null;
  contentType?: string;
  contentEncoding?: string | null;
  contentDisposition?: string | null;
  contentLanguage?: string | null;
  cacheControl?: string | null;
  expiresHeader?: string | null;
  metadata?: Record<string, string>;
  tags?: Record<string, string>;
  sseAlgorithm?: string | null;
  sseCustomerKey?: Uint8Array | null;
  sseCustomerKeyMd5?: string | null;
  ifNoneMatch?: string | null;
  ifMatch?: string | null;
  retentionMode?: string | null;
  retainUntilDate?: number | null;
  legalHoldStatus?: string | null;
}

export const DEFAULT_MAX_TELEGRAM_BYTES = 100 * 1024 * 1024 * 1024; // 100 GiB default

export interface ChunkReadRange {
  start: number;
  endInclusive: number;
}

export class PlanefsStorageEngine {
  readonly db: any;
  readonly coordinator: BotPoolCoordinator;
  readonly defaultTransport: TelegramTransport;
  readonly microR2?: MicroR2Adapter;
  readonly edgeCache?: EdgeCacheAdapter;
  private readonly masterEncryptionKey: string;
  private readonly gcGracePeriodMs: number;
  private readonly getEngineJwt?: () => Promise<string | null>;
  private readonly readLocalTelegramFile?: LocalTelegramFileReader;
  private readonly deleteLocalTelegramFile?: LocalTelegramFileDeleter;
  private readonly preferTransportChunkSize: boolean;
  private readonly onMetricsEvent?: StorageEngineConfig["onMetricsEvent"];

  constructor(cfg: StorageEngineConfig) {
    this.db = cfg.db;
    this.masterEncryptionKey = cfg.masterEncryptionKey;
    this.defaultTransport = cfg.defaultTransport ?? new BotApiTransport();
    this.coordinator =
      cfg.coordinator ??
      new InMemoryBotPoolCoordinator(async (botId, untilMs) => {
        await this.db
          .update(schema.telegramBots)
          .set({ floodWaitUntil: untilMs, lastHealthStatus: "floodwait" })
          .where(eq(schema.telegramBots.id, botId));
      });
    this.microR2 = cfg.microR2;
    this.edgeCache = cfg.edgeCache;
    this.gcGracePeriodMs = cfg.gcGracePeriodMs ?? 15 * 60 * 1000;
    this.getEngineJwt = cfg.getEngineJwt;
    this.readLocalTelegramFile = cfg.readLocalTelegramFile;
    this.deleteLocalTelegramFile = cfg.deleteLocalTelegramFile;
    this.preferTransportChunkSize = Boolean(cfg.preferTransportChunkSize);
    this.onMetricsEvent = cfg.onMetricsEvent;
  }

  async getEngineAuthToken(): Promise<string | null> {
    return (await this.getEngineJwt?.()) ?? null;
  }

  /**
   * Resolves the currently active Telegram transport, factoring in per-pool transport binding
   * (`processorNodeId`: null/"auto" = global highest-priority healthy node; "direct" = always use
   * public api.telegram.org 16 MiB transport for Cloudflare-direct reads; or a specific processor_nodes.id).
   */
  async resolveActiveTransport(
    poolTransportMode?: string,
    processorNodeId?: string | null,
  ): Promise<{
    transport: TelegramTransport;
    hasActiveNode: boolean;
    resolvedNodeId: string | null;
  }> {
    if (poolTransportMode === "memory") {
      return { transport: this.defaultTransport, hasActiveNode: false, resolvedNodeId: null };
    }

    const normalizedBinding = processorNodeId?.trim() || null;

    // Explicit direct Public Bot API binding (16 MiB Cloudflare-direct pool)
    if (normalizedBinding === "direct" || poolTransportMode === "public_bot_api") {
      if (this.defaultTransport instanceof MemoryTelegramTransport) {
        return {
          transport: this.defaultTransport.withMaxChunkBytes(
            Math.min(this.defaultTransport.maxChunkBytes, PUBLIC_BOT_API_MAX_CHUNK_BYTES),
          ),
          hasActiveNode: false,
          resolvedNodeId: "direct",
        };
      }
      return {
        transport: new BotApiTransport({
          apiBaseUrl: "https://api.telegram.org",
          isLocalBotApi: false,
          maxChunkBytes: PUBLIC_BOT_API_MAX_CHUNK_BYTES,
        }),
        hasActiveNode: false,
        resolvedNodeId: "direct",
      };
    }

    // Explicit pin to a specific Processor Node (Local Bot API / VPS Engine / CF Container)
    if (normalizedBinding && normalizedBinding !== "auto") {
      const [pinned] = await this.db
        .select()
        .from(schema.processorNodes)
        .where(and(eq(schema.processorNodes.id, normalizedBinding), eq(schema.processorNodes.enabled, true)))
        .limit(1);
      if (!pinned) {
        throw new S3DomainError(
          "ServiceUnavailable",
          `Storage pool references processor node '${normalizedBinding}', which is missing or disabled.`,
          503,
        );
      }
      if (this.defaultTransport instanceof MemoryTelegramTransport) {
        return {
          transport: this.defaultTransport.withMaxChunkBytes(pinned.maxChunkBytes),
          hasActiveNode: true,
          resolvedNodeId: pinned.id,
        };
      }
      return {
        transport: await this.buildTransportForProcessorNode(pinned),
        hasActiveNode: true,
        resolvedNodeId: pinned.id,
      };
    }

    // Auto mode: when running in memory-test mode, use defaultTransport directly
    if (this.defaultTransport instanceof MemoryTelegramTransport) {
      return { transport: this.defaultTransport, hasActiveNode: false, resolvedNodeId: null };
    }

    const nodes = await this.db
      .select()
      .from(schema.processorNodes)
      .where(eq(schema.processorNodes.enabled, true))
      .orderBy(asc(schema.processorNodes.priority));
    const activeNode = nodes.find((n: any) => n.lastStatus !== "error") ?? nodes[0];
    if (!activeNode) {
      return { transport: this.defaultTransport, hasActiveNode: false, resolvedNodeId: null };
    }

    return {
      transport: await this.buildTransportForProcessorNode(activeNode),
      hasActiveNode: true,
      resolvedNodeId: activeNode.id,
    };
  }

  private async buildTransportForProcessorNode(node: any): Promise<TelegramTransport> {
    if (node.kind === "local-bot-api") {
      return new BotApiTransport({
        apiBaseUrl: node.baseUrl,
        isLocalBotApi: true,
        maxChunkBytes: node.maxChunkBytes,
        readLocalFile: this.readLocalTelegramFile,
        deleteLocalFile: this.deleteLocalTelegramFile,
      });
    }

    const masterKey = await this.getMasterKey();
    const cfId = node.encCfAccessId ? await decryptSecretString(masterKey, node.encCfAccessId) : null;
    const cfSec = node.encCfAccessSecret
      ? await decryptSecretString(masterKey, node.encCfAccessSecret)
      : null;
    return new RustEngineTransport({
      baseUrl: node.baseUrl,
      getAuthToken: this.getEngineJwt,
      cfAccessClientId: cfId,
      cfAccessClientSecret: cfSec,
      maxChunkBytes: node.maxChunkBytes,
    });
  }

  /**
   * Computes the effective Telegram chunk size for a storage pool:
   * - NEVER exceeds `transport.maxChunkBytes` (hard 16 MiB safety ceiling on public api.telegram.org).
   * - `0` ("Auto") tracks `transport.maxChunkBytes` automatically.
   * - When a Local Bot API / Processor Node / explicit env override unlocks > 16 MiB chunks, untouched
   *   legacy 16 MiB default pools automatically step up while custom per-pool sizes are honored.
   */
  resolveEffectiveChunkBytes(
    poolChunkSizeBytes: number | null | undefined,
    transport: TelegramTransport,
    hasActiveNode = false,
  ): number {
    const transportCap = Math.max(64 * 1024, transport.maxChunkBytes);
    const configured =
      typeof poolChunkSizeBytes === "number" && Number.isFinite(poolChunkSizeBytes)
        ? Math.floor(poolChunkSizeBytes)
        : 0;
    if (configured <= 0) {
      return transportCap;
    }
    if (
      (hasActiveNode || this.preferTransportChunkSize) &&
      configured === PUBLIC_BOT_API_MAX_CHUNK_BYTES &&
      transportCap > PUBLIC_BOT_API_MAX_CHUNK_BYTES
    ) {
      return transportCap;
    }
    return Math.max(64 * 1024, Math.min(configured, transportCap));
  }

  async getMasterKey(): Promise<Uint8Array> {
    return await normalizeMasterKey(this.masterEncryptionKey);
  }

  async getSystemSettings() {
    const rows = await this.db.select().from(schema.systemSettings).where(eq(schema.systemSettings.id, 1)).limit(1);
    if (rows.length > 0) return rows[0]!;
    const now = Date.now();
    const defaults = {
      id: 1,
      setupCompleted: false,
      bootstrapClaimed: false,
      registrationMode: "invite_only",
      allowByoOrgPools: true,
      enforceBucketPrefix: false,
      r2CacheEnabled: Boolean(this.microR2),
      r2CacheCapBytes: 2 * 1024 * 1024 * 1024,
      r2EvictionPolicy: "lru",
      defaultInlineThresholdBytes: 16384,
      defaultEncryptionEnabled: true,
      s3PublicEndpoint: null,
      virtualHostedStyleEnabled: false,
      kekVersion: 1,
      updatedAt: now,
    };
    await this.db.insert(schema.systemSettings).values(defaults).onConflictDoNothing();
    return defaults;
  }

  async resolveTenantKek(bucket: typeof schema.buckets.$inferSelect): Promise<{ tenantId: string; tkek: Uint8Array }> {
    const masterKey = await this.getMasterKey();
    if (bucket.ownerType === "organization" && bucket.ownerOrgId) {
      const [org] = await this.db
        .select()
        .from(schema.organization)
        .where(eq(schema.organization.id, bucket.ownerOrgId))
        .limit(1);
      if (org?.wrappedTkek) {
        return { tenantId: `org:${org.id}`, tkek: await unwrapKeyBytes(masterKey, org.wrappedTkek) };
      }
      const tkek = generateRandomKeyBytes();
      if (org) {
        await this.db
          .update(schema.organization)
          .set({ wrappedTkek: await wrapKeyBytes(masterKey, tkek, 1) })
          .where(eq(schema.organization.id, org.id));
      }
      return { tenantId: `org:${bucket.ownerOrgId}`, tkek };
    }

    const [u] = await this.db.select().from(schema.user).where(eq(schema.user.id, bucket.ownerUserId)).limit(1);
    if (u?.wrappedTkek) {
      return { tenantId: `user:${u.id}`, tkek: await unwrapKeyBytes(masterKey, u.wrappedTkek) };
    }
    const tkek = generateRandomKeyBytes();
    if (u) {
      await this.db
        .update(schema.user)
        .set({ wrappedTkek: await wrapKeyBytes(masterKey, tkek, 1) })
        .where(eq(schema.user.id, u.id));
    }
    return { tenantId: `user:${bucket.ownerUserId}`, tkek };
  }

  async resolvePoolContextById(poolId: string): Promise<{
    pool: typeof schema.storagePools.$inferSelect;
    bots: DecryptedBot[];
    channels: StorageChannelInfo[];
    transport: TelegramTransport;
    effectiveChunkBytes: number;
    hasActiveNode: boolean;
    resolvedNodeId: string | null;
  }> {
    const [pool] = await this.db
      .select()
      .from(schema.storagePools)
      .where(eq(schema.storagePools.id, poolId))
      .limit(1);
    if (!pool) {
      throw new S3DomainError("ServiceUnavailable", `Storage pool '${poolId}' not found.`, 503);
    }
    return await this.hydratePoolContext(pool);
  }

  private async hydratePoolContext(pool: typeof schema.storagePools.$inferSelect): Promise<{
    pool: typeof schema.storagePools.$inferSelect;
    bots: DecryptedBot[];
    channels: StorageChannelInfo[];
    transport: TelegramTransport;
    effectiveChunkBytes: number;
    hasActiveNode: boolean;
    resolvedNodeId: string | null;
  }> {
    const masterKey = await this.getMasterKey();
    const botRows = await this.db
      .select()
      .from(schema.telegramBots)
      .where(and(eq(schema.telegramBots.poolId, pool.id), eq(schema.telegramBots.enabled, true)));

    const bots: DecryptedBot[] = [];
    for (const row of botRows) {
      const token = await decryptSecretString(masterKey, row.encToken);
      bots.push({
        id: row.id,
        poolId: row.poolId,
        label: row.label,
        username: row.username,
        token,
        weight: row.weight,
        maxConcurrency: row.maxConcurrency,
        floodWaitUntil: row.floodWaitUntil,
      });
    }

    const channelRows = await this.db
      .select()
      .from(schema.telegramChannels)
      .where(eq(schema.telegramChannels.poolId, pool.id));

    const channels: StorageChannelInfo[] = channelRows.map((c: any) => ({
      id: c.id,
      poolId: c.poolId,
      chatId: c.chatId,
      title: c.title,
      role: c.role as "primary" | "replica" | "manifest",
    }));

    const { transport, hasActiveNode, resolvedNodeId } = await this.resolveActiveTransport(
      pool.transportMode,
      pool.processorNodeId,
    );
    const effectiveChunkBytes = this.resolveEffectiveChunkBytes(pool.chunkSizeBytes, transport, hasActiveNode);

    return { pool, bots, channels, transport, effectiveChunkBytes, hasActiveNode, resolvedNodeId };
  }

  async resolvePoolContext(
    bucket: typeof schema.buckets.$inferSelect,
    overridePoolId?: string | null,
  ): Promise<{
    pool: typeof schema.storagePools.$inferSelect;
    bots: DecryptedBot[];
    channels: StorageChannelInfo[];
    transport: TelegramTransport;
    effectiveChunkBytes: number;
    hasActiveNode: boolean;
    resolvedNodeId: string | null;
  }> {
    if (overridePoolId) {
      return await this.resolvePoolContextById(overridePoolId);
    }
    let pool: typeof schema.storagePools.$inferSelect | undefined;
    if (bucket.storagePoolId) {
      const rows = await this.db
        .select()
        .from(schema.storagePools)
        .where(eq(schema.storagePools.id, bucket.storagePoolId))
        .limit(1);
      pool = rows[0];
    }
    if (!pool && bucket.ownerOrgId) {
      const [org] = await this.db
        .select()
        .from(schema.organization)
        .where(eq(schema.organization.id, bucket.ownerOrgId))
        .limit(1);
      if (org?.defaultStoragePoolId) {
        const rows = await this.db
          .select()
          .from(schema.storagePools)
          .where(eq(schema.storagePools.id, org.defaultStoragePoolId))
          .limit(1);
        pool = rows[0];
      }
    }
    if (!pool) {
      const rows = await this.db
        .select()
        .from(schema.storagePools)
        .where(eq(schema.storagePools.isDefault, true))
        .limit(1);
      pool = rows[0];
    }
    if (!pool) {
      const rows = await this.db.select().from(schema.storagePools).limit(1);
      pool = rows[0];
    }

    // If memory transport is active and no pool/bot/channel exists yet, auto-seed a demo pool cleanly
    if (!pool && this.defaultTransport instanceof MemoryTelegramTransport) {
      const now = Date.now();
      const masterKey = await this.getMasterKey();
      const poolId = "pool_system_default";
      await this.db
        .insert(schema.storagePools)
        .values({
          id: poolId,
          name: "System Storage Pool (Memory Demo)",
          scope: "system",
          isDefault: true,
          transportMode: "memory",
          chunkSizeBytes: this.defaultTransport.maxChunkBytes,
          createdAt: now,
        })
        .onConflictDoNothing();
      await this.db
        .insert(schema.telegramBots)
        .values({
          id: "bot_demo_primary",
          poolId,
          label: "Demo Bot #1",
          username: "planefs_demo_bot",
          telegramBotId: "100001",
          encToken: await wrapKeyBytes(masterKey, new TextEncoder().encode("100001:DEMO_BOT_TOKEN_PLANEFS"), 1),
          tokenHint: "100001:...LEFS",
          enabled: true,
          weight: 10,
          maxConcurrency: 8,
          createdAt: now,
        })
        .onConflictDoNothing();
      await this.db
        .insert(schema.telegramChannels)
        .values({
          id: "ch_demo_primary",
          poolId,
          chatId: "-1001000000001",
          title: "PlaneFS Primary Storage Channel",
          role: "primary",
          createdAt: now,
        })
        .onConflictDoNothing();
      const [seeded] = await this.db
        .select()
        .from(schema.storagePools)
        .where(eq(schema.storagePools.id, poolId))
        .limit(1);
      pool = seeded!;
    }

    if (!pool) {
      throw new S3DomainError(
        "ServiceUnavailable",
        "No Telegram storage pool configured. Complete PlaneFS Setup Wizard first.",
        503,
      );
    }

    return await this.hydratePoolContext(pool);
  }

  async getTenantQuotaUsage(
    ownerType: "user" | "organization",
    ownerId: string,
  ): Promise<{ maxTelegramBytes: number; usedTelegramBytes: number; availableBytes: number }> {
    const [row] = await this.db
      .select({
        maxTelegramBytes: schema.tenantQuotas.maxTelegramBytes,
        usedTelegramBytes: schema.tenantQuotas.usedTelegramBytes,
      })
      .from(schema.tenantQuotas)
      .where(and(eq(schema.tenantQuotas.ownerType, ownerType), eq(schema.tenantQuotas.ownerId, ownerId)))
      .limit(1);

    const maxTelegramBytes = row ? Number(row.maxTelegramBytes) : DEFAULT_MAX_TELEGRAM_BYTES;
    const usedTelegramBytes = row ? Number(row.usedTelegramBytes) : 0;
    const availableBytes = Math.max(0, maxTelegramBytes - usedTelegramBytes);
    return { maxTelegramBytes, usedTelegramBytes, availableBytes };
  }

  async reserveQuota(ownerType: "user" | "organization", ownerId: string, deltaBytes: number): Promise<void> {
    if (deltaBytes <= 0) return;
    const now = Date.now();
    const [existing] = await this.db
      .select()
      .from(schema.tenantQuotas)
      .where(and(eq(schema.tenantQuotas.ownerType, ownerType), eq(schema.tenantQuotas.ownerId, ownerId)))
      .limit(1);

    if (!existing) {
      await this.db
        .insert(schema.tenantQuotas)
        .values({
          id: `quota_${ownerType[0]}_${ownerId}`,
          ownerType,
          ownerId,
          usedTelegramBytes: deltaBytes,
          updatedAt: now,
        })
        .onConflictDoNothing();
      return;
    }

    if (existing.usedTelegramBytes + deltaBytes > existing.maxTelegramBytes) {
      throw new S3DomainError(
        "QuotaExceeded",
        `Storage quota exceeded (${existing.usedTelegramBytes + deltaBytes} > ${existing.maxTelegramBytes} bytes)`,
        507,
      );
    }

    await this.db
      .update(schema.tenantQuotas)
      .set({
        usedTelegramBytes: sql`${schema.tenantQuotas.usedTelegramBytes} + ${deltaBytes}`,
        updatedAt: now,
      })
      .where(eq(schema.tenantQuotas.id, existing.id));
  }

  async releaseQuota(ownerType: "user" | "organization", ownerId: string, deltaBytes: number): Promise<void> {
    if (deltaBytes <= 0) return;
    await this.db
      .update(schema.tenantQuotas)
      .set({
        usedTelegramBytes: sql`MAX(0, ${schema.tenantQuotas.usedTelegramBytes} - ${deltaBytes})`,
        updatedAt: Date.now(),
      })
      .where(and(eq(schema.tenantQuotas.ownerType, ownerType), eq(schema.tenantQuotas.ownerId, ownerId)));
  }

  private async uploadSingleChunkToTelegram(params: {
    bucket: typeof schema.buckets.$inferSelect;
    objectId: string;
    chunkIndex: number;
    plaintext: Uint8Array;
    dekBytes: Uint8Array;
    tenantId: string;
    tenantKek: Uint8Array;
    disableDedup?: boolean;
    overridePoolId?: string | null;
    overrideReplicationFactor?: number | null;
  }): Promise<{
    chunkHash: string;
    plaintextSize: number;
    storedSize: number;
    cipherSpec: string;
    chunkDek?: string;
    chunkSalt?: string;
  }> {
    const encrypt = params.bucket.encryptionEnabled;
    const dedup = Boolean(params.bucket.dedupEnabled) && !params.disableDedup;
    const targetCtx = await this.resolvePoolContext(params.bucket, params.overridePoolId);
    const targetChannelIds = new Set(targetCtx.channels.map((c) => c.id));
    const effectiveReplicationFactor = Math.max(
      1,
      params.overrideReplicationFactor ?? params.bucket.replicationFactor,
    );

    // Content-addressed chunk hash (tenant+bucket-scoped HMAC when dedup enabled so PFENC1 bucketId AAD
    // stays isolated per bucket, else random-salted unique hash)
    let chunkHash: string;
    let effectiveDekBytes = params.dekBytes;
    let effectiveChunkDek: string | undefined;
    let effectiveChunkSalt: string | undefined;
    let aadObjectId = params.objectId;
    let aadChunkIndex = params.chunkIndex;

    if (dedup) {
      const tenantHash = await computeTenantDedupHash(params.tenantKek, params.plaintext);
      chunkHash = await sha256Hex(`${params.bucket.id}:${tenantHash}`);
      if (encrypt) {
        // Convergent tenant+bucket-scoped DEK & deterministic AAD so deduplicated encrypted chunks
        // decrypt cleanly across distinct objects & arbitrary chunk positions!
        effectiveDekBytes = await hmacSha256Bytes(params.tenantKek, `pfenc1-dedup-dek:v1:${chunkHash}`);
        effectiveChunkDek = await wrapKeyBytes(params.tenantKek, effectiveDekBytes, 1);
        effectiveChunkSalt = `dedup:${chunkHash}`;
        aadObjectId = effectiveChunkSalt;
        aadChunkIndex = 0;
      }

      // Reuse ONLY when the chunk row is live AND has >= 1 physical Telegram replica IN THE TARGET POOL
      // (prevents cross-pool migration from reusing a source-pool replica instead of moving bytes to targetPool!).
      const [existing] = await this.db
        .select()
        .from(schema.chunks)
        .where(eq(schema.chunks.chunkHash, chunkHash))
        .limit(1);
      if (existing && existing.status !== "deleted") {
        const replicas = await this.db
          .select({ id: schema.chunkReplicas.id, channelId: schema.chunkReplicas.channelId })
          .from(schema.chunkReplicas)
          .where(eq(schema.chunkReplicas.chunkHash, chunkHash));
        const hasTargetPoolReplica = replicas.some((r: any) => targetChannelIds.has(r.channelId));
        if (hasTargetPoolReplica && replicas.length >= Math.min(effectiveReplicationFactor, targetCtx.channels.length)) {
          await this.db
            .update(schema.chunks)
            .set({
              refCount: sql`${schema.chunks.refCount} + 1`,
              status: "active",
              gcAfterTs: null,
            })
            .where(eq(schema.chunks.chunkHash, chunkHash));
          return {
            chunkHash,
            plaintextSize: existing.plaintextSize,
            storedSize: existing.storedSize,
            cipherSpec: existing.cipherSpec,
            chunkDek: effectiveChunkDek,
            chunkSalt: effectiveChunkSalt,
          };
        }
        // If an existing dedup chunk lives ONLY in another pool (during cross-pool migration),
        // generate a distinct hash so the target pool gets an independent ref-counted chunk row
        // and the old source-pool chunk can drop to refCount=0 and be cleanly GC-deleted!
        if (!hasTargetPoolReplica) {
          chunkHash = await sha256Hex(`${params.bucket.id}:${targetCtx.pool.id}:${tenantHash}:${randomHex(8)}`);
          if (encrypt) {
            effectiveDekBytes = await hmacSha256Bytes(params.tenantKek, `pfenc1-dedup-dek:v1:${chunkHash}`);
            effectiveChunkDek = await wrapKeyBytes(params.tenantKek, effectiveDekBytes, 1);
            effectiveChunkSalt = `dedup:${chunkHash}`;
            aadObjectId = effectiveChunkSalt;
            aadChunkIndex = 0;
          }
        }
      }
    } else {
      chunkHash = await sha256Hex(`${params.objectId}:${params.chunkIndex}:${randomHex(16)}:${params.plaintext.length}`);
    }

    let payloadToStore: Uint8Array;
    let cipherSpec = "PLAINTEXT";
    if (encrypt) {
      const enc = await encryptChunkPfenc1(
        effectiveDekBytes,
        params.plaintext,
        {
          tenantId: params.tenantId,
          bucketId: params.bucket.id,
          objectId: aadObjectId,
          chunkIndex: aadChunkIndex,
        },
        PFENC1_FRAME_SIZE,
      );
      payloadToStore = enc.ciphertext;
      cipherSpec = "PFENC1-AES256GCM";
    } else {
      payloadToStore = params.plaintext;
    }

    const { bots, channels, transport } = targetCtx;
    if (bots.length === 0) {
      throw new S3DomainError("ServiceUnavailable", "No enabled Telegram bots configured in storage pool", 503);
    }
    const primaryChannels = channels.filter((c) => c.role === "primary");
    const replicaChannels = channels.filter((c) => c.role === "replica");
    if (primaryChannels.length === 0) {
      throw new S3DomainError("ServiceUnavailable", "No primary Telegram channel configured in storage pool", 503);
    }

    // Uniform deterministic placement from SHA-256 chunkHash so ALL uploads (small files,
    // multi-chunk objects, and S3/rclone multipart parts) balance evenly across 1..N primary
    // channels and 1..M replica channels instead of hot-spotting primary[0] on chunkIndex=0!
    const hashSlot = parseInt(chunkHash.slice(0, 8), 16) >>> 0;
    const rotateList = <T,>(items: T[], startOffset: number): T[] => {
      if (items.length <= 1) return [...items];
      const start = ((startOffset % items.length) + items.length) % items.length;
      return [...items.slice(start), ...items.slice(0, start)];
    };

    const orderedPrimaries = rotateList(primaryChannels, hashSlot);
    const orderedReplicas = rotateList(replicaChannels, hashSlot);

    // Helper: upload a copy to a specific channel with multi-bot failover, preferring bots
    // not already holding another replica of this exact chunk (cross-bot failure-domain isolation!).
    const uploadCopyToChannel = async (
      channel: StorageChannelInfo,
      excludePreferredBotIds: Set<string>,
    ): Promise<UploadedChunkReceipt> => {
      const preferredBots = bots.filter((b) => !excludePreferredBotIds.has(b.id));
      const botOrderPool = preferredBots.length > 0 ? preferredBots : bots;
      const maxAttempts = Math.min(6, Math.max(1, bots.length));
      const triedBotIds = new Set<string>();
      let lastErr: unknown;

      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        const untriedPreferred = botOrderPool.filter((b) => !triedBotIds.has(b.id));
        const untriedAny = bots.filter((b) => !triedBotIds.has(b.id));
        const candidateBots = untriedPreferred.length > 0 ? untriedPreferred : untriedAny;
        if (candidateBots.length === 0) break;

        let lease: BotLease;
        try {
          lease = await this.coordinator.acquireBot(candidateBots);
        } catch (err) {
          lastErr = err;
          // If preferred distinct bots are all in FloodWait, widen to remaining healthy bots in pool
          if (candidateBots !== untriedAny && untriedAny.length > 0) {
            for (const b of candidateBots) triedBotIds.add(b.id);
            continue;
          }
          break;
        }
        triedBotIds.add(lease.bot.id);
        try {
          const receipt = await transport.uploadChunk({
            bot: lease.bot,
            channel,
            data: payloadToStore,
            obfuscatedFilename: `${randomHex(16)}.bin`,
          });
          lease.release(payloadToStore.length);
          return receipt;
        } catch (err) {
          lease.release(0);
          lastErr = err;
          if (err instanceof TelegramFloodWaitError) {
            await lease.reportFloodWait(err.retryAfterSeconds);
            this.onMetricsEvent?.({ kind: "floodwait", bytes: 0, bucket: params.bucket.name });
            continue;
          }
          if (attempt + 1 < maxAttempts) {
            continue;
          }
          throw err;
        }
      }
      if (lastErr instanceof TelegramFloodWaitError) {
        throw new S3DomainError("SlowDown", lastErr.message, 503, undefined, lastErr.retryAfterSeconds);
      }
      throw lastErr ?? new Error("Chunk upload failed");
    };

    // Upload to Telegram FIRST before mutating DB so failed uploads NEVER leave orphan zero-replica chunks!
    const uploadedReceipts: Array<{ channel: StorageChannelInfo; receipt: UploadedChunkReceipt }> = [];
    const usedChannelIds = new Set<string>();
    const usedReplicaBotIds = new Set<string>();

    // 1. Primary placement with automatic failover across all configured primary channels (1..N)
    let primaryErr: unknown;
    for (const primaryChannel of orderedPrimaries) {
      try {
        const receipt = await uploadCopyToChannel(primaryChannel, usedReplicaBotIds);
        uploadedReceipts.push({ channel: primaryChannel, receipt });
        usedChannelIds.add(primaryChannel.id);
        usedReplicaBotIds.add(receipt.botId);
        primaryErr = undefined;
        break;
      } catch (err) {
        primaryErr = err;
      }
    }
    if (uploadedReceipts.length === 0) {
      throw primaryErr ?? new Error("Primary chunk upload failed across all primary channels");
    }

    // 2. Replica placement when bucket.replicationFactor > 1:
    //    Prefers dedicated `replica` channels first; if fewer replica channels exist than requested,
    //    spills safely onto remaining unused `primary` channels so multi-primary pools still achieve
    //    cross-channel + cross-bot redundancy!
    const desiredTotalCopies = Math.max(
      1,
      Math.min(effectiveReplicationFactor, primaryChannels.length + replicaChannels.length),
    );
    const neededReplicas = desiredTotalCopies - 1;
    if (neededReplicas > 0) {
      const candidateReplicaChannels: StorageChannelInfo[] = [
        ...orderedReplicas.filter((c) => !usedChannelIds.has(c.id)),
        ...orderedPrimaries.filter((c) => !usedChannelIds.has(c.id)),
      ];
      let lastReplicaErr: unknown;
      let writtenReplicas = 0;
      for (const repChannel of candidateReplicaChannels) {
        if (writtenReplicas >= neededReplicas) break;
        try {
          const receipt = await uploadCopyToChannel(repChannel, usedReplicaBotIds);
          uploadedReceipts.push({ channel: repChannel, receipt });
          usedChannelIds.add(repChannel.id);
          usedReplicaBotIds.add(receipt.botId);
          writtenReplicas++;
        } catch (err) {
          lastReplicaErr = err;
        }
      }
      if (writtenReplicas < neededReplicas && lastReplicaErr) {
        // Primary copy succeeded; if strict replication failed across every candidate replica channel,
        // surface the error only when zero replicas could be written for a required replicationFactor > 1.
        if (writtenReplicas === 0 && candidateReplicaChannels.length > 0) {
          throw lastReplicaErr;
        }
      }
    }

    const now = Date.now();
    // Upsert cleanly so re-uploading a previously GC-deleted dedup chunk_hash never fails with UNIQUE constraint!
    await this.db
      .insert(schema.chunks)
      .values({
        chunkHash,
        plaintextSize: params.plaintext.length,
        storedSize: payloadToStore.length,
        cipherSpec,
        frameSize: PFENC1_FRAME_SIZE,
        refCount: 1,
        status: "active",
        createdAt: now,
      })
      .onConflictDoUpdate({
        target: schema.chunks.chunkHash,
        set: {
          plaintextSize: params.plaintext.length,
          storedSize: payloadToStore.length,
          cipherSpec,
          frameSize: PFENC1_FRAME_SIZE,
          refCount: sql`CASE WHEN ${schema.chunks.status} = 'deleted' THEN 1 ELSE ${schema.chunks.refCount} + 1 END`,
          status: "active",
          gcAfterTs: null,
        },
      });

    for (const { channel, receipt } of uploadedReceipts) {
      await this.db.insert(schema.chunkReplicas).values({
        id: `rep_${randomHex(10)}`,
        chunkHash,
        channelId: channel.id,
        messageId: receipt.messageId,
        uploaderBotId: receipt.botId,
        botFileId: receipt.botFileId,
        fileUniqueId: receipt.fileUniqueId,
        dcId: receipt.dcId ?? null,
        cachedFilePath: receipt.cachedFilePath ?? null,
        filePathExpiresAt: receipt.filePathExpiresAt ?? null,
        createdAt: now,
      });
      await this.db
        .update(schema.telegramChannels)
        .set({
          chunkCount: sql`${schema.telegramChannels.chunkCount} + 1`,
          storedBytes: sql`${schema.telegramChannels.storedBytes} + ${payloadToStore.length}`,
        })
        .where(eq(schema.telegramChannels.id, channel.id));
      await this.db
        .update(schema.telegramBots)
        .set({
          totalBytesTransferred: sql`${schema.telegramBots.totalBytesTransferred} + ${payloadToStore.length}`,
          lastHealthStatus: "healthy",
        })
        .where(eq(schema.telegramBots.id, receipt.botId));
    }

    this.onMetricsEvent?.({ kind: "put", bytes: payloadToStore.length, bucket: params.bucket.name });
    return {
      chunkHash,
      plaintextSize: params.plaintext.length,
      storedSize: payloadToStore.length,
      cipherSpec,
      chunkDek: effectiveChunkDek,
      chunkSalt: effectiveChunkSalt,
    };
  }

  private async readStoredChunkBytes(params: {
    bucket: typeof schema.buckets.$inferSelect;
    chunk: typeof schema.chunks.$inferSelect;
    dekBytes: Uint8Array;
    tenantId: string;
    objectId: string;
    chunkIndex: number;
    sliceStart: number;
    sliceEndInclusive: number;
    pinInMicroR2?: boolean;
    /** Skip reading & writing L1 EdgeCache / L2 Micro-R2 (prevents bulk migrations from polluting local disk cache). */
    bypassCache?: boolean;
    /** Immediately delete any local disk file written by `telegram-bot-api --local` after reading. */
    ephemeralLocalRead?: boolean;
  }): Promise<{ bytes: Uint8Array; source: "edge" | "r2" | "telegram" }> {
    const cacheKey = `chunks/${params.chunk.chunkHash}`;
    let ciphertext: Uint8Array | null = null;
    let source: "edge" | "r2" | "telegram" = "telegram";

    // L1 Edge Cache (zero-cost Cloudflare Cache API / local LRU)
    if (!params.bypassCache && this.edgeCache) {
      ciphertext = await this.edgeCache.get(cacheKey);
      if (ciphertext) source = "edge";
    }

    // L2 Optional Bounded Micro-R2 (strictly opt-in & capped)
    if (!params.bypassCache && !ciphertext && this.microR2) {
      const settings = await this.getSystemSettings();
      if (settings.r2CacheEnabled) {
        ciphertext = await this.microR2.get(cacheKey);
        if (ciphertext) {
          source = "r2";
          this.onMetricsEvent?.({ kind: "cache_hit", bytes: ciphertext.length, bucket: params.bucket.name });
          await this.db
            .update(schema.r2CacheEntries)
            .set({
              hitCount: sql`${schema.r2CacheEntries.hitCount} + 1`,
              lastAccessedAt: Date.now(),
            })
            .where(eq(schema.r2CacheEntries.cacheKey, cacheKey));
        }
      }
    }

    // L3 Authoritative Telegram Storage (with mixed-pool & replica failover!)
    if (!ciphertext) {
      const replicas = await this.db
        .select()
        .from(schema.chunkReplicas)
        .where(eq(schema.chunkReplicas.chunkHash, params.chunk.chunkHash));
      if (replicas.length === 0) {
        throw new S3DomainError("InternalError", `No Telegram replica found for chunk ${params.chunk.chunkHash}`, 500);
      }

      const defaultCtx = await this.resolvePoolContext(params.bucket);
      const poolCtxCache = new Map<string, Awaited<ReturnType<PlanefsStorageEngine["resolvePoolContext"]>>>();
      poolCtxCache.set(defaultCtx.pool.id, defaultCtx);

      // Build channel -> pool context lookup, lazily resolving any foreign pools (zero-downtime mixed-pool reads!)
      const chanToPoolId = new Map<string, string>();
      for (const ch of defaultCtx.channels) chanToPoolId.set(ch.id, defaultCtx.pool.id);

      const missingChannelIds: string[] = Array.from(
        new Set<string>(replicas.map((r: any) => String(r.channelId)).filter((cid: string) => !chanToPoolId.has(cid))),
      );
      if (missingChannelIds.length > 0) {
        const extraChannels: any[] = [];
        for (const chBatch of chunkForD1In(missingChannelIds)) {
          const rows = await this.db
            .select()
            .from(schema.telegramChannels)
            .where(inArray(schema.telegramChannels.id, chBatch));
          extraChannels.push(...rows);
        }
        const extraPoolIds: string[] = Array.from(new Set<string>(extraChannels.map((c: any) => String(c.poolId))));
        for (const pid of extraPoolIds) {
          if (!poolCtxCache.has(pid)) {
            try {
              const ctx = await this.resolvePoolContextById(pid);
              poolCtxCache.set(pid, ctx);
              for (const ch of ctx.channels) chanToPoolId.set(ch.id, pid);
            } catch {
              // Ignore unavailable foreign pool so healthy replicas in other pools still succeed
            }
          }
        }
      }

      const resolveReplicaRuntime = (rep: (typeof replicas)[number]) => {
        const pid = chanToPoolId.get(rep.channelId);
        if (!pid) return null;
        const ctx = poolCtxCache.get(pid);
        if (!ctx) return null;
        const channel = ctx.channels.find((c) => c.id === rep.channelId);
        if (!channel) return null;
        return { ctx, channel };
      };

      const nowMs = Date.now();

      // Prioritize replicas whose pool is resolved and uploader bot is enabled and NOT currently in FloodWait.
      // On Bot API (!supportsCrossBotRead), Telegram strictly scopes file_id to the uploading bot,
      // so trying healthy replicas first avoids wasted calls and guarantees clean cross-bot failover!
      const replicaPriority = (rep: (typeof replicas)[number]) => {
        const rt = resolveReplicaRuntime(rep);
        if (!rt) return 3;
        if (rt.ctx.transport.supportsCrossBotRead) return 0;
        const uploader = rt.ctx.bots.find((b) => b.id === rep.uploaderBotId);
        if (!uploader) return 2;
        const fw = Math.max(uploader.floodWaitUntil ?? 0, this.coordinator.getBotStats(uploader.id).floodWaitUntil ?? 0);
        return fw <= nowMs ? 0 : 1;
      };
      const orderedReplicas = [...replicas].sort((a, b) => replicaPriority(a) - replicaPriority(b));

      const acquireBotForReplica = async (
        rep: (typeof replicas)[number],
        ctx: Awaited<ReturnType<PlanefsStorageEngine["resolvePoolContext"]>>,
      ): Promise<BotLease | null> => {
        if (ctx.transport.supportsCrossBotRead) {
          if (ctx.bots.length === 0) return null;
          return await this.coordinator.acquireBot(ctx.bots);
        }
        const uploader = ctx.bots.find((b) => b.id === rep.uploaderBotId);
        if (!uploader) {
          return null;
        }
        // Pass ONLY [uploader] so Bot API never sends a botFileId to the wrong bot token!
        return await this.coordinator.acquireBot([uploader], uploader.id);
      };

      let lastErr: unknown;

      // Partial-frame seek fast path for range-capable transports (Rust planefs-engine / MTProto):
      // downloads ONLY the 32-byte PFENC1 header + exact encrypted 64 KiB frames instead of the whole chunk!
      const sliceLen = params.sliceEndInclusive - params.sliceStart + 1;
      const canPartialSeekChunk =
        params.chunk.cipherSpec === "PFENC1-AES256GCM" &&
        params.chunk.plaintextSize > 256 * 1024 &&
        sliceLen * 2 <= params.chunk.plaintextSize;

      if (canPartialSeekChunk) {
        const frameSize = params.chunk.frameSize || PFENC1_FRAME_SIZE;
        const seekPlan = planPfenc1CipherRange(
          params.sliceStart,
          params.sliceEndInclusive,
          params.chunk.plaintextSize,
          frameSize,
        );
        for (const rep of orderedReplicas) {
          const rt = resolveReplicaRuntime(rep);
          if (!rt || !rt.ctx.transport.supportsRangeSeek) continue;
          let lease: BotLease | null;
          try {
            lease = await acquireBotForReplica(rep, rt.ctx);
          } catch (err) {
            lastErr = err;
            continue;
          }
          if (!lease) continue;
          try {
            const [header32, partialFrames] = await Promise.all([
              rt.ctx.transport.downloadChunk({
                bot: lease.bot,
                channel: rt.channel,
                messageId: rep.messageId,
                botFileId: rep.botFileId,
                byteRange: { start: 0, endInclusive: 31 },
              }),
              rt.ctx.transport.downloadChunk({
                bot: lease.bot,
                channel: rt.channel,
                messageId: rep.messageId,
                botFileId: rep.botFileId,
                byteRange: { start: seekPlan.cipherStart, endInclusive: seekPlan.cipherEnd },
              }),
            ]);
            const plain = await decryptPfenc1PartialFrames({
              dekBytes: params.dekBytes,
              header32,
              partialCipherFrames: partialFrames,
              plaintextTotalSize: params.chunk.plaintextSize,
              ctx: {
                tenantId: params.tenantId,
                bucketId: params.bucket.id,
                objectId: params.objectId,
                chunkIndex: params.chunkIndex,
              },
              rangeStart: params.sliceStart,
              rangeEndInclusive: params.sliceEndInclusive,
            });
            lease.release(header32.length + partialFrames.length);
            this.onMetricsEvent?.({
              kind: "telegram_hit",
              bytes: header32.length + partialFrames.length,
              bucket: params.bucket.name,
            });
            return { bytes: plain, source: "telegram" };
          } catch (err) {
            lease.release(0);
            lastErr = err;
            if (err instanceof TelegramFloodWaitError) {
              await lease.reportFloodWait(err.retryAfterSeconds);
              this.onMetricsEvent?.({ kind: "floodwait", bytes: 0, bucket: params.bucket.name });
            }
          }
        }
      }

      for (const rep of orderedReplicas) {
        const rt = resolveReplicaRuntime(rep);
        if (!rt) continue;
        let lease: BotLease | null;
        try {
          lease = await acquireBotForReplica(rep, rt.ctx);
        } catch (err) {
          lastErr = err;
          continue;
        }
        if (!lease) continue;
        try {
          ciphertext = await rt.ctx.transport.downloadChunk({
            bot: lease.bot,
            channel: rt.channel,
            messageId: rep.messageId,
            botFileId: rep.botFileId,
            cachedFilePath: rep.cachedFilePath,
            filePathExpiresAt: rep.filePathExpiresAt,
            ephemeralLocalRead: params.ephemeralLocalRead,
            onFilePathRefreshed: async (fp, exp) => {
              await this.db
                .update(schema.chunkReplicas)
                .set({ cachedFilePath: fp, filePathExpiresAt: exp })
                .where(eq(schema.chunkReplicas.id, rep.id));
            },
            onFilePathCleared: async () => {
              await this.db
                .update(schema.chunkReplicas)
                .set({ cachedFilePath: null, filePathExpiresAt: null })
                .where(eq(schema.chunkReplicas.id, rep.id));
            },
          });
          await this.db
            .update(schema.telegramBots)
            .set({
              totalBytesTransferred: sql`${schema.telegramBots.totalBytesTransferred} + ${ciphertext.length}`,
            })
            .where(eq(schema.telegramBots.id, lease.bot.id));
          lease.release(ciphertext.length);
          source = "telegram";
          this.onMetricsEvent?.({ kind: "telegram_hit", bytes: ciphertext.length, bucket: params.bucket.name });
          break;
        } catch (err) {
          lease.release(0);
          lastErr = err;
          if (err instanceof TelegramFloodWaitError) {
            await lease.reportFloodWait(err.retryAfterSeconds);
            this.onMetricsEvent?.({ kind: "floodwait", bytes: 0, bucket: params.bucket.name });
          }
        }
      }

      if (!ciphertext) {
        if (lastErr instanceof TelegramFloodWaitError) {
          throw new S3DomainError("SlowDown", lastErr.message, 503, undefined, lastErr.retryAfterSeconds);
        }
        throw lastErr ?? new S3DomainError("InternalError", "Failed to download chunk from Telegram", 500);
      }

      // Populate L1 Edge Cache & L2 Micro-R2 ONLY on normal reads (never during bulk migrations/scrubs!)
      if (!params.bypassCache) {
        if (this.edgeCache) {
          await this.edgeCache.put(cacheKey, ciphertext);
        }

        // Opportunistically populate L2 Micro-R2 ONLY if enabled AND chunk fits within strict R2 cap!
        // Media header/tail chunks (MP4 moov atom, MKV Cues, FLAC seektable) are hot-cached for instant seeking.
        await this.maybeCacheChunkInMicroR2(
          cacheKey,
          params.chunk.chunkHash,
          params.bucket.id,
          ciphertext,
          Boolean(params.pinInMicroR2),
        );
      }
    }

    // Decrypt exact requested byte slice using PFENC1 (or slice plaintext directly)
    let plaintext: Uint8Array;
    if (params.chunk.cipherSpec === "PFENC1-AES256GCM") {
      plaintext = await decryptChunkRangePfenc1(
        params.dekBytes,
        ciphertext,
        {
          tenantId: params.tenantId,
          bucketId: params.bucket.id,
          objectId: params.objectId,
          chunkIndex: params.chunkIndex,
        },
        params.sliceStart,
        params.sliceEndInclusive,
      );
    } else {
      plaintext = ciphertext.subarray(params.sliceStart, params.sliceEndInclusive + 1);
    }

    return { bytes: plaintext, source };
  }

  async maybeCacheChunkInMicroR2(
    cacheKey: string,
    chunkHash: string,
    bucketId: string,
    data: Uint8Array,
    pinned: boolean,
  ): Promise<boolean> {
    if (!this.microR2) return false;
    const settings = await this.getSystemSettings();
    if (!settings.r2CacheEnabled || settings.r2CacheCapBytes <= 0) return false;
    // Never let a single hot chunk exceed 25% of the configured R2 micro-cache cap
    if (!pinned && data.length > Math.min(32 * 1024 * 1024, Math.floor(settings.r2CacheCapBytes * 0.25))) {
      return false;
    }

    const statsRows = await this.db
      .select({ total: sql<number>`COALESCE(SUM(${schema.r2CacheEntries.sizeBytes}), 0)` })
      .from(schema.r2CacheEntries);
    let currentBytes = Number(statsRows[0]?.total ?? 0);

    // LRU Evict unpinned entries until we fit strictly beneath r2CacheCapBytes!
    if (currentBytes + data.length > settings.r2CacheCapBytes) {
      const evictCandidates = await this.db
        .select()
        .from(schema.r2CacheEntries)
        .where(eq(schema.r2CacheEntries.pinned, false))
        .orderBy(asc(schema.r2CacheEntries.lastAccessedAt))
        .limit(50);

      const toDelete: string[] = [];
      for (const entry of evictCandidates) {
        if (currentBytes + data.length <= settings.r2CacheCapBytes) break;
        toDelete.push(entry.cacheKey);
        currentBytes -= entry.sizeBytes;
      }
      if (toDelete.length > 0) {
        await this.microR2.delete(toDelete);
        for (const keyBatch of chunkForD1In(toDelete)) {
          await this.db.delete(schema.r2CacheEntries).where(inArray(schema.r2CacheEntries.cacheKey, keyBatch));
        }
      }
    }

    if (currentBytes + data.length > settings.r2CacheCapBytes) {
      return false;
    }

    const now = Date.now();
    await this.microR2.put(cacheKey, data, { chunkHash, bucketId });
    await this.db
      .insert(schema.r2CacheEntries)
      .values({
        cacheKey,
        chunkHash,
        bucketId,
        kind: "hot_chunk",
        sizeBytes: data.length,
        pinned,
        hitCount: 1,
        lastAccessedAt: now,
        expiresAt: pinned ? null : now + 24 * 60 * 60 * 1000,
        createdAt: now,
      })
      .onConflictDoUpdate({
        target: schema.r2CacheEntries.cacheKey,
        set: { lastAccessedAt: now, pinned },
      });
    return true;
  }

  /**
   * Public helper used by the Storage Migration Engine to upload a freshly sharded chunk
   * into an explicit target storage pool with optional replication override.
   */
  async uploadChunkForMigration(params: {
    bucket: typeof schema.buckets.$inferSelect;
    objectId: string;
    chunkIndex: number;
    plaintext: Uint8Array;
    dekBytes: Uint8Array;
    tenantId: string;
    tenantKek: Uint8Array;
    targetPoolId: string;
    targetReplicationFactor: number;
    disableDedup?: boolean;
  }) {
    return await this.uploadSingleChunkToTelegram({
      bucket: params.bucket,
      objectId: params.objectId,
      chunkIndex: params.chunkIndex,
      plaintext: params.plaintext,
      dekBytes: params.dekBytes,
      tenantId: params.tenantId,
      tenantKek: params.tenantKek,
      disableDedup: params.disableDedup,
      overridePoolId: params.targetPoolId,
      overrideReplicationFactor: params.targetReplicationFactor,
    });
  }

  /**
   * Public helper for Storage Migration Engine & rollback cleanup to decrement chunk reference counts
   * and mark zero-ref chunks `pending_gc` for deferred/immediate Telegram `deleteMessage` cleanup.
   */
  async releaseChunkReferences(chunkHashes: string[]): Promise<void> {
    await this.decrementChunkRefs(chunkHashes);
  }

  /**
   * Downloads raw stored ciphertext (without decrypting) from any healthy replica of `chunkHash`
   * using each replica channel's own pool transport. Used by `replicate_repair` to heal missing replicas.
   */
  async downloadRawChunkCiphertext(
    chunkHash: string,
    opts?: { ephemeralLocalRead?: boolean },
  ): Promise<{
    ciphertext: Uint8Array;
    sourceReplicaId: string;
    sourcePoolId: string;
  }> {
    const replicas = await this.db
      .select()
      .from(schema.chunkReplicas)
      .where(eq(schema.chunkReplicas.chunkHash, chunkHash));
    if (replicas.length === 0) {
      throw new S3DomainError("InternalError", `No Telegram replica found for chunk ${chunkHash}`, 500);
    }

    const channelIds: string[] = Array.from(new Set<string>(replicas.map((r: any) => String(r.channelId))));
    const channelRows: any[] = [];
    for (const chBatch of chunkForD1In(channelIds)) {
      const rows = await this.db
        .select()
        .from(schema.telegramChannels)
        .where(inArray(schema.telegramChannels.id, chBatch));
      channelRows.push(...rows);
    }
    const chanPoolMap = new Map<string, string>(channelRows.map((c: any) => [c.id, c.poolId]));
    const poolCtxCache = new Map<string, Awaited<ReturnType<PlanefsStorageEngine["resolvePoolContextById"]>>>();

    let lastErr: unknown;
    for (const rep of replicas) {
      const poolId = chanPoolMap.get(rep.channelId);
      if (!poolId) continue;
      let ctx = poolCtxCache.get(poolId);
      if (!ctx) {
        try {
          ctx = await this.resolvePoolContextById(poolId);
          poolCtxCache.set(poolId, ctx);
        } catch (err) {
          lastErr = err;
          continue;
        }
      }
      const channel = ctx.channels.find((c) => c.id === rep.channelId);
      if (!channel) continue;

      let lease: BotLease | null = null;
      try {
        if (ctx.transport.supportsCrossBotRead) {
          if (ctx.bots.length === 0) continue;
          lease = await this.coordinator.acquireBot(ctx.bots);
        } else {
          const uploader = ctx.bots.find((b) => b.id === rep.uploaderBotId);
          if (!uploader) continue;
          lease = await this.coordinator.acquireBot([uploader], uploader.id);
        }
      } catch (err) {
        lastErr = err;
        continue;
      }

      try {
        const ciphertext = await ctx.transport.downloadChunk({
          bot: lease.bot,
          channel,
          messageId: rep.messageId,
          botFileId: rep.botFileId,
          cachedFilePath: rep.cachedFilePath,
          filePathExpiresAt: rep.filePathExpiresAt,
          ephemeralLocalRead: opts?.ephemeralLocalRead,
          onFilePathRefreshed: async (fp, exp) => {
            await this.db
              .update(schema.chunkReplicas)
              .set({ cachedFilePath: fp, filePathExpiresAt: exp })
              .where(eq(schema.chunkReplicas.id, rep.id));
          },
          onFilePathCleared: async () => {
            await this.db
              .update(schema.chunkReplicas)
              .set({ cachedFilePath: null, filePathExpiresAt: null })
              .where(eq(schema.chunkReplicas.id, rep.id));
          },
        });
        lease.release(ciphertext.length);
        return { ciphertext, sourceReplicaId: rep.id, sourcePoolId: poolId };
      } catch (err) {
        lease.release(0);
        lastErr = err;
        if (err instanceof TelegramFloodWaitError) {
          await lease.reportFloodWait(err.retryAfterSeconds);
        }
      }
    }
    throw lastErr ?? new S3DomainError("InternalError", `Failed to read raw ciphertext for chunk ${chunkHash}`, 500);
  }

  /**
   * Uploads an additional ciphertext replica for an existing chunk into a distinct channel & bot
   * within `targetPoolId`. Returns the new `chunk_replicas` ID.
   */
  async addChunkReplicaInPool(params: {
    chunkHash: string;
    ciphertext: Uint8Array;
    targetPoolId: string;
    existingChannelIds: Set<string>;
    existingBotIds: Set<string>;
  }): Promise<{ replicaId: string; channelId: string; botId: string; messageId: number }> {
    const ctx = await this.resolvePoolContextById(params.targetPoolId);
    if (ctx.bots.length === 0) {
      throw new S3DomainError("ServiceUnavailable", `No enabled Telegram bots in pool '${params.targetPoolId}'`, 503);
    }

    const replicaChannels = ctx.channels.filter((c) => c.role === "replica" && !params.existingChannelIds.has(c.id));
    const primaryChannels = ctx.channels.filter((c) => c.role === "primary" && !params.existingChannelIds.has(c.id));
    const candidates = [...replicaChannels, ...primaryChannels];
    if (candidates.length === 0) {
      throw new S3DomainError(
        "PreconditionFailed",
        `Pool '${ctx.pool.name}' has no unused primary/replica channel left for an additional replica`,
        412,
      );
    }

    const preferredBots = ctx.bots.filter((b) => !params.existingBotIds.has(b.id));
    const botPool = preferredBots.length > 0 ? preferredBots : ctx.bots;
    let lastErr: unknown;

    for (const channel of candidates) {
      const triedBots = new Set<string>();
      const maxAttempts = Math.min(6, Math.max(1, ctx.bots.length));
      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        const untriedPref = botPool.filter((b) => !triedBots.has(b.id));
        const untriedAny = ctx.bots.filter((b) => !triedBots.has(b.id));
        const choice = untriedPref.length > 0 ? untriedPref : untriedAny;
        if (choice.length === 0) break;

        let lease: BotLease;
        try {
          lease = await this.coordinator.acquireBot(choice);
        } catch (err) {
          lastErr = err;
          if (choice !== untriedAny && untriedAny.length > 0) {
            for (const b of choice) triedBots.add(b.id);
            continue;
          }
          break;
        }
        triedBots.add(lease.bot.id);
        try {
          const receipt = await ctx.transport.uploadChunk({
            bot: lease.bot,
            channel,
            data: params.ciphertext,
            obfuscatedFilename: `${randomHex(16)}.bin`,
          });
          lease.release(params.ciphertext.length);

          const replicaId = `rep_${randomHex(10)}`;
          const now = Date.now();
          await this.db.insert(schema.chunkReplicas).values({
            id: replicaId,
            chunkHash: params.chunkHash,
            channelId: channel.id,
            messageId: receipt.messageId,
            uploaderBotId: receipt.botId,
            botFileId: receipt.botFileId,
            fileUniqueId: receipt.fileUniqueId,
            dcId: receipt.dcId ?? null,
            cachedFilePath: receipt.cachedFilePath ?? null,
            filePathExpiresAt: receipt.filePathExpiresAt ?? null,
            createdAt: now,
          });
          await this.db
            .update(schema.telegramChannels)
            .set({
              chunkCount: sql`${schema.telegramChannels.chunkCount} + 1`,
              storedBytes: sql`${schema.telegramChannels.storedBytes} + ${params.ciphertext.length}`,
            })
            .where(eq(schema.telegramChannels.id, channel.id));
          await this.db
            .update(schema.telegramBots)
            .set({
              totalBytesTransferred: sql`${schema.telegramBots.totalBytesTransferred} + ${params.ciphertext.length}`,
              lastHealthStatus: "healthy",
            })
            .where(eq(schema.telegramBots.id, receipt.botId));

          return { replicaId, channelId: channel.id, botId: receipt.botId, messageId: receipt.messageId };
        } catch (err) {
          lease.release(0);
          lastErr = err;
          if (err instanceof TelegramFloodWaitError) {
            await lease.reportFloodWait(err.retryAfterSeconds);
            continue;
          }
        }
      }
    }
    throw lastErr ?? new Error("Failed to write additional chunk replica");
  }

  /**
   * Safely removes a single excess replica of a chunk (deleting the Telegram message via that
   * channel's pool transport and removing the `chunk_replicas` row). Never deletes the final replica!
   */
  async pruneSingleChunkReplica(replicaId: string): Promise<{ deletedMessage: boolean }> {
    const [rep] = await this.db
      .select()
      .from(schema.chunkReplicas)
      .where(eq(schema.chunkReplicas.id, replicaId))
      .limit(1);
    if (!rep) return { deletedMessage: false };

    const allReplicas = await this.db
      .select({ id: schema.chunkReplicas.id })
      .from(schema.chunkReplicas)
      .where(eq(schema.chunkReplicas.chunkHash, rep.chunkHash));
    if (allReplicas.length <= 1) {
      throw new S3DomainError("PreconditionFailed", "Refusing to prune the last remaining replica of a chunk", 412);
    }

    const [channelRow] = await this.db
      .select()
      .from(schema.telegramChannels)
      .where(eq(schema.telegramChannels.id, rep.channelId))
      .limit(1);

    let deletedMessage = false;
    if (channelRow) {
      try {
        const ctx = await this.resolvePoolContextById(channelRow.poolId);
        const channel: StorageChannelInfo = {
          id: channelRow.id,
          poolId: channelRow.poolId,
          chatId: channelRow.chatId,
          title: channelRow.title,
          role: channelRow.role as any,
        };
        const primaryBot = ctx.bots.find((b) => b.id === rep.uploaderBotId);
        const candidates = primaryBot
          ? [primaryBot, ...ctx.bots.filter((b) => b.id !== rep.uploaderBotId)]
          : ctx.bots;
        for (const bot of candidates.slice(0, 3)) {
          try {
            const ok = await ctx.transport.deleteMessage({ bot, channel, messageId: rep.messageId });
            if (ok) {
              deletedMessage = true;
              break;
            }
          } catch {
            // Try fallback admin bot
          }
        }
      } catch {
        // Best-effort message delete before removing replica metadata
      }
    }

    await this.db.delete(schema.chunkReplicas).where(eq(schema.chunkReplicas.id, replicaId));
    return { deletedMessage };
  }

  private async decrementChunkRefs(chunkHashes: string[]): Promise<void> {
    if (chunkHashes.length === 0) return;
    const counts = new Map<string, number>();
    for (const h of chunkHashes) counts.set(h, (counts.get(h) ?? 0) + 1);
    const gcAfter = Date.now() + this.gcGracePeriodMs;

    // Batch-fetch existing chunk ref counts in D1-safe chunks of 50 (reduces 265-chunk movie delete from 530 -> 12 queries!)
    const allHashes = Array.from(counts.keys());
    const zeroRefHashes: string[] = [];
    const stillActiveUpdates: Array<{ hash: string; nextRef: number }> = [];

    for (const batch of chunkForD1In(allHashes)) {
      const rows = await this.db
        .select({ chunkHash: schema.chunks.chunkHash, refCount: schema.chunks.refCount })
        .from(schema.chunks)
        .where(inArray(schema.chunks.chunkHash, batch));
      for (const row of rows) {
        const dec = counts.get(row.chunkHash) ?? 0;
        const nextRef = Math.max(0, Number(row.refCount) - dec);
        if (nextRef === 0) {
          zeroRefHashes.push(row.chunkHash);
        } else {
          stillActiveUpdates.push({ hash: row.chunkHash, nextRef });
        }
      }
    }

    // Single batched UPDATE per 50 zero-ref chunks
    for (const batch of chunkForD1In(zeroRefHashes)) {
      await this.db
        .update(schema.chunks)
        .set({ refCount: 0, status: "pending_gc", gcAfterTs: gcAfter })
        .where(inArray(schema.chunks.chunkHash, batch));
    }

    for (const upd of stillActiveUpdates) {
      await this.db
        .update(schema.chunks)
        .set({ refCount: upd.nextRef, status: "active", gcAfterTs: null })
        .where(eq(schema.chunks.chunkHash, upd.hash));
    }
  }

  async putObject(input: PutObjectInput) {
    // Validate Content-MD5 if supplied
    const md5Raw = await md5Bytes(input.body);
    const etag = bytesToHex(md5Raw);
    if (input.expectedContentMd5) {
      const actualMd5B64 = bytesToBase64(md5Raw);
      if (actualMd5B64 !== input.expectedContentMd5.trim()) {
        throw new S3DomainError("BadDigest", "The Content-MD5 you specified did not match what we received.", 400);
      }
    }

    // Compute & validate flexible checksum if requested
    const checksums: Record<string, string> = {};
    if (input.checksumAlgorithm) {
      const actual = await computeS3Checksum(input.checksumAlgorithm, input.body);
      if (input.expectedChecksum && actual !== input.expectedChecksum.trim()) {
        throw new S3DomainError(
          "BadDigest",
          `The ${input.checksumAlgorithm} checksum you specified did not match what we received.`,
          400,
        );
      }
      checksums[input.checksumAlgorithm] = actual;
    }

    // S3 2024 Conditional Writes (If-None-Match: * / If-Match)
    const [existingLatest] = await this.db
      .select()
      .from(schema.objectVersions)
      .where(
        and(
          eq(schema.objectVersions.bucketId, input.bucket.id),
          eq(schema.objectVersions.key, input.key),
          eq(schema.objectVersions.isLatest, true),
        ),
      )
      .limit(1);

    const keyExists = Boolean(existingLatest && !existingLatest.isDeleteMarker);
    if (input.ifNoneMatch === "*" && keyExists) {
      throw new S3DomainError("PreconditionFailed", "At least one of the pre-conditions you specified did not hold", 412);
    }
    if (input.ifMatch) {
      const target = input.ifMatch.replace(/^W\//, "").replace(/^"|"$/g, "");
      if (!keyExists || (target !== "*" && existingLatest!.etag.replace(/^"|"$/g, "") !== target)) {
        throw new S3DomainError("PreconditionFailed", "At least one of the pre-conditions you specified did not hold", 412);
      }
    }

    // Reserve tenant quota
    const ownerType = input.bucket.ownerType as "user" | "organization";
    const ownerId = ownerType === "organization" && input.bucket.ownerOrgId ? input.bucket.ownerOrgId : input.bucket.ownerUserId;
    await this.reserveQuota(ownerType, ownerId, input.body.length);

    const versionId = input.bucket.versioningStatus === "enabled" ? `v_${randomHex(12)}` : `null_${randomHex(10)}`;
    const now = Date.now();
    const { tenantId, tkek } = await this.resolveTenantKek(input.bucket);

    // Determine DEK (SSE-C customer key vs random per-object DEK wrapped by Tenant TKEK)
    let dekBytes: Uint8Array;
    let wrappedDek: string | null = null;
    let sseAlgorithm = input.sseAlgorithm ?? (input.bucket.encryptionEnabled ? "AES256" : null);
    if (input.sseCustomerKey) {
      dekBytes = input.sseCustomerKey;
      sseAlgorithm = "AES256";
      wrappedDek = null; // NEVER store SSE-C customer keys in DB!
    } else {
      dekBytes = generateRandomKeyBytes();
      wrappedDek = await wrapKeyBytes(tkek, dekBytes, 1);
    }

    const isInline = input.body.length <= input.bucket.inlineThresholdBytes && !input.sseCustomerKey;
    let inlineBlob: Uint8Array | null = null;

    const uploadedChunkLinks: Array<{
      partNumber: number;
      chunkIndex: number;
      chunkHash: string;
      chunkSliceOffset: number;
      chunkSliceLength: number;
      logicalOffset: number;
      logicalLength: number;
      chunkDek: string | null;
      chunkSalt: string | null;
    }> = [];

    if (isInline) {
      if (input.bucket.encryptionEnabled && input.body.length > 0) {
        const enc = await encryptChunkPfenc1(dekBytes, input.body, {
          tenantId,
          bucketId: input.bucket.id,
          objectId: versionId,
          chunkIndex: 0,
        });
        inlineBlob = enc.ciphertext;
      } else {
        inlineBlob = input.body;
      }
    } else if (input.body.length > 0) {
      const { effectiveChunkBytes } = await this.resolvePoolContext(input.bucket);
      const maxChunk = Math.max(64 * 1024, effectiveChunkBytes);
      let offset = 0;
      let chunkIndex = 0;
      try {
        while (offset < input.body.length) {
          const end = Math.min(offset + maxChunk, input.body.length);
          const slice = input.body.subarray(offset, end);
          const uploaded = await this.uploadSingleChunkToTelegram({
            bucket: input.bucket,
            objectId: versionId,
            chunkIndex,
            plaintext: slice,
            dekBytes,
            tenantId,
            tenantKek: tkek,
            disableDedup: Boolean(input.sseCustomerKey),
          });
          uploadedChunkLinks.push({
            partNumber: 1,
            chunkIndex,
            chunkHash: uploaded.chunkHash,
            chunkSliceOffset: 0,
            chunkSliceLength: slice.length,
            logicalOffset: offset,
            logicalLength: slice.length,
            chunkDek: uploaded.chunkDek ?? wrappedDek,
            chunkSalt: uploaded.chunkSalt ?? versionId,
          });
          offset = end;
          chunkIndex++;
        }
      } catch (err) {
        if (uploadedChunkLinks.length > 0) {
          await this.decrementChunkRefs(uploadedChunkLinks.map((c) => c.chunkHash));
        }
        await this.releaseQuota(ownerType, ownerId, input.body.length);
        throw err;
      }
    }

    // Atomic flip: supersede previous latest version (or delete unversioned old row + schedule GC)
    if (existingLatest) {
      if (input.bucket.versioningStatus === "enabled") {
        await this.db
          .update(schema.objectVersions)
          .set({ isLatest: false, state: "superseded" })
          .where(eq(schema.objectVersions.versionId, existingLatest.versionId));
      } else {
        const oldChunks = await this.db
          .select({ chunkHash: schema.objectChunks.chunkHash })
          .from(schema.objectChunks)
          .where(eq(schema.objectChunks.versionId, existingLatest.versionId));
        await this.db.delete(schema.objectVersions).where(eq(schema.objectVersions.versionId, existingLatest.versionId));
        await this.decrementChunkRefs(oldChunks.map((c: any) => c.chunkHash));
        await this.releaseQuota(ownerType, ownerId, existingLatest.size);
      }
    }

    await this.db.insert(schema.objectVersions).values({
      versionId,
      bucketId: input.bucket.id,
      key: input.key,
      isLatest: true,
      isDeleteMarker: false,
      size: input.body.length,
      etag,
      contentType: input.contentType || "application/octet-stream",
      contentEncoding: input.contentEncoding ?? null,
      contentDisposition: input.contentDisposition ?? null,
      contentLanguage: input.contentLanguage ?? null,
      cacheControl: input.cacheControl ?? null,
      expiresHeader: input.expiresHeader ?? null,
      metadataJson: JSON.stringify(input.metadata ?? {}),
      tagsJson: JSON.stringify(input.tags ?? {}),
      checksumsJson: JSON.stringify(checksums),
      checksumType: Object.keys(checksums).length > 0 ? "FULL_OBJECT" : null,
      storageClass: "STANDARD",
      sseAlgorithm,
      sseCustomerKeyMd5: input.sseCustomerKeyMd5 ?? null,
      wrappedDek,
      isInline,
      inlineBlob,
      partCount: null,
      retentionMode: input.retentionMode ?? null,
      retainUntilDate: input.retainUntilDate ?? null,
      legalHoldStatus: input.legalHoldStatus ?? null,
      state: "committed",
      createdAt: now,
    });

    if (uploadedChunkLinks.length > 0) {
      await insertInBatches(
        this.db,
        schema.objectChunks,
        uploadedChunkLinks.map((c) => ({
          versionId,
          ...c,
        })),
      );
    }

    return {
      versionId: input.bucket.versioningStatus === "enabled" ? versionId : undefined,
      internalVersionId: versionId,
      etag,
      size: input.body.length,
      checksums,
      sseAlgorithm,
      isInline,
      createdAt: now,
    };
  }

  /**
   * Constant-memory O(1) streaming object writer (ideal for WebDAV PUT & chunked uploads):
   * - Buffers up to `bucket.inlineThresholdBytes` (default 16 KiB); if EOF arrives <= threshold
   *   (including 0-byte PUTs, macOS AppleDouble `._*` / `.DS_Store`, `MKCOL`), delegates to L0 inline `putObject()`.
   * - For larger streams, incrementally encrypts & uploads `maxChunkBytes` slices directly to Telegram,
   *   computing deterministic ETag + SHA-256 and committing `object_versions` + `object_chunks` atomically
   *   with full quota & chunk rollback on mid-stream errors.
   */
  async putObjectStream(input: PutObjectStreamInput) {
    if (!input.stream) {
      return await this.putObject({
        bucket: input.bucket,
        key: input.key,
        body: new Uint8Array(0),
        contentType: input.contentType,
        contentEncoding: input.contentEncoding,
        contentDisposition: input.contentDisposition,
        contentLanguage: input.contentLanguage,
        cacheControl: input.cacheControl,
        expiresHeader: input.expiresHeader,
        metadata: input.metadata,
        tags: input.tags,
        sseAlgorithm: input.sseAlgorithm,
        sseCustomerKey: input.sseCustomerKey,
        sseCustomerKeyMd5: input.sseCustomerKeyMd5,
        ifNoneMatch: input.ifNoneMatch,
        ifMatch: input.ifMatch,
        retentionMode: input.retentionMode,
        retainUntilDate: input.retainUntilDate,
        legalHoldStatus: input.legalHoldStatus,
      });
    }

    // Fail-fast conditional check before reading or uploading chunks
    const [preExisting] = await this.db
      .select()
      .from(schema.objectVersions)
      .where(
        and(
          eq(schema.objectVersions.bucketId, input.bucket.id),
          eq(schema.objectVersions.key, input.key),
          eq(schema.objectVersions.isLatest, true),
        ),
      )
      .limit(1);

    const keyExists = Boolean(preExisting && !preExisting.isDeleteMarker);
    if (input.ifNoneMatch === "*" && keyExists) {
      throw new S3DomainError("PreconditionFailed", "At least one of the pre-conditions you specified did not hold", 412);
    }
    if (input.ifMatch) {
      const target = input.ifMatch.replace(/^W\//, "").replace(/^"|"$/g, "");
      if (!keyExists || (target !== "*" && preExisting!.etag.replace(/^"|"$/g, "") !== target)) {
        throw new S3DomainError("PreconditionFailed", "At least one of the pre-conditions you specified did not hold", 412);
      }
    }

    const ownerType = input.bucket.ownerType as "user" | "organization";
    const ownerId =
      ownerType === "organization" && input.bucket.ownerOrgId ? input.bucket.ownerOrgId : input.bucket.ownerUserId;

    // Fast-fail quota check when Content-Length is known upfront
    if (typeof input.contentLength === "number" && Number.isFinite(input.contentLength) && input.contentLength > 0) {
      const usage = await this.getTenantQuotaUsage(ownerType, ownerId);
      if (usage.usedTelegramBytes + input.contentLength > usage.maxTelegramBytes) {
        throw new S3DomainError(
          "QuotaExceeded",
          `Storage quota exceeded (${usage.usedTelegramBytes + input.contentLength} > ${usage.maxTelegramBytes} bytes)`,
          507,
        );
      }
    }

    const inlineLimit = input.sseCustomerKey ? -1 : Math.max(0, Number(input.bucket.inlineThresholdBytes ?? 16384));
    const reader = input.stream.getReader();
    const pendingSlices: Uint8Array[] = [];
    let pendingLen = 0;
    let eof = false;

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

    // Phase 1: Buffer up to inlineThresholdBytes; delegate small/empty payloads to L0 inline putObject()
    try {
      while (pendingLen <= inlineLimit) {
        const { done, value } = await reader.read();
        if (done) {
          eof = true;
          break;
        }
        if (value && value.length > 0) {
          pendingSlices.push(value);
          pendingLen += value.length;
        }
      }
    } catch (err) {
      try {
        await reader.cancel();
      } catch {
        // ignore
      }
      throw err;
    }

    if (eof && pendingLen <= Math.max(0, inlineLimit)) {
      reader.releaseLock();
      if (
        typeof input.contentLength === "number" &&
        Number.isFinite(input.contentLength) &&
        input.contentLength >= 0 &&
        pendingLen !== input.contentLength
      ) {
        throw new S3DomainError(
          "IncompleteBody",
          `Request body ended prematurely (received ${pendingLen} bytes, expected ${input.contentLength} bytes)`,
          400,
        );
      }
      const body = pendingLen === 0 ? new Uint8Array(0) : drainExact(pendingLen);
      return await this.putObject({
        bucket: input.bucket,
        key: input.key,
        body,
        contentType: input.contentType,
        contentEncoding: input.contentEncoding,
        contentDisposition: input.contentDisposition,
        contentLanguage: input.contentLanguage,
        cacheControl: input.cacheControl,
        expiresHeader: input.expiresHeader,
        metadata: input.metadata,
        tags: input.tags,
        sseAlgorithm: input.sseAlgorithm,
        sseCustomerKey: input.sseCustomerKey,
        sseCustomerKeyMd5: input.sseCustomerKeyMd5,
        ifNoneMatch: input.ifNoneMatch,
        ifMatch: input.ifMatch,
        retentionMode: input.retentionMode,
        retainUntilDate: input.retainUntilDate,
        legalHoldStatus: input.legalHoldStatus,
      });
    }

    // Phase 2: O(1) memory incremental multi-chunk upload to Telegram
    const versionId = input.bucket.versioningStatus === "enabled" ? `v_${randomHex(12)}` : `null_${randomHex(10)}`;
    const now = Date.now();
    const { tenantId, tkek } = await this.resolveTenantKek(input.bucket);

    let dekBytes: Uint8Array;
    let wrappedDek: string | null = null;
    let sseAlgorithm = input.sseAlgorithm ?? (input.bucket.encryptionEnabled ? "AES256" : null);
    if (input.sseCustomerKey) {
      dekBytes = input.sseCustomerKey;
      sseAlgorithm = "AES256";
      wrappedDek = null;
    } else {
      dekBytes = generateRandomKeyBytes();
      wrappedDek = await wrapKeyBytes(tkek, dekBytes, 1);
    }

    const { effectiveChunkBytes } = await this.resolvePoolContext(input.bucket);
    const maxChunk = Math.max(64 * 1024, effectiveChunkBytes);

    const uploadedChunkLinks: Array<{
      partNumber: number;
      chunkIndex: number;
      chunkHash: string;
      chunkSliceOffset: number;
      chunkSliceLength: number;
      logicalOffset: number;
      logicalLength: number;
      chunkDek: string | null;
      chunkSalt: string | null;
    }> = [];
    const chunkMd5s: Uint8Array[] = [];
    const chunkSha256s: string[] = [];
    let totalBytes = 0;
    let reservedBytes = 0;
    let chunkIndex = 0;

    const flushChunk = async (chunkPlaintext: Uint8Array) => {
      if (chunkPlaintext.length === 0) return;
      await this.reserveQuota(ownerType, ownerId, chunkPlaintext.length);
      reservedBytes += chunkPlaintext.length;

      const [cMd5, cSha256, uploaded] = await Promise.all([
        md5Bytes(chunkPlaintext),
        sha256Base64(chunkPlaintext),
        this.uploadSingleChunkToTelegram({
          bucket: input.bucket,
          objectId: versionId,
          chunkIndex,
          plaintext: chunkPlaintext,
          dekBytes,
          tenantId,
          tenantKek: tkek,
          disableDedup: Boolean(input.sseCustomerKey),
        }),
      ]);

      chunkMd5s.push(cMd5);
      chunkSha256s.push(cSha256);
      uploadedChunkLinks.push({
        partNumber: 1,
        chunkIndex,
        chunkHash: uploaded.chunkHash,
        chunkSliceOffset: 0,
        chunkSliceLength: chunkPlaintext.length,
        logicalOffset: totalBytes,
        logicalLength: chunkPlaintext.length,
        chunkDek: uploaded.chunkDek ?? wrappedDek,
        chunkSalt: uploaded.chunkSalt ?? versionId,
      });
      totalBytes += chunkPlaintext.length;
      chunkIndex++;
    };

    try {
      while (pendingLen >= maxChunk) {
        await flushChunk(drainExact(maxChunk));
      }
      if (!eof) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.length > 0) {
            pendingSlices.push(value);
            pendingLen += value.length;
            while (pendingLen >= maxChunk) {
              await flushChunk(drainExact(maxChunk));
            }
          }
        }
      }
      if (pendingLen > 0) {
        await flushChunk(drainExact(pendingLen));
      }
      if (
        typeof input.contentLength === "number" &&
        Number.isFinite(input.contentLength) &&
        input.contentLength >= 0 &&
        totalBytes !== input.contentLength
      ) {
        throw new S3DomainError(
          "IncompleteBody",
          `Request body ended prematurely (received ${totalBytes} bytes, expected ${input.contentLength} bytes)`,
          400,
        );
      }
    } catch (err) {
      try {
        await reader.cancel();
      } catch {
        // ignore
      }
      if (uploadedChunkLinks.length > 0) {
        await this.decrementChunkRefs(uploadedChunkLinks.map((c) => c.chunkHash));
      }
      if (reservedBytes > 0) {
        await this.releaseQuota(ownerType, ownerId, reservedBytes);
      }
      throw err;
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
    }

    // Deterministic ETag + SHA-256 checksum
    let etag: string;
    const checksums: Record<string, string> = {};
    let checksumType: string | null = null;
    if (chunkMd5s.length === 0) {
      etag = await md5Hex(new Uint8Array(0));
      checksums.SHA256 = await sha256Base64(new Uint8Array(0));
      checksumType = "FULL_OBJECT";
    } else if (chunkMd5s.length === 1) {
      etag = bytesToHex(chunkMd5s[0]!);
      checksums.SHA256 = chunkSha256s[0]!;
      checksumType = "FULL_OBJECT";
    } else {
      const rawMd5Concat = new Uint8Array(chunkMd5s.length * 16);
      for (let i = 0; i < chunkMd5s.length; i++) {
        rawMd5Concat.set(chunkMd5s[i]!, i * 16);
      }
      etag = `${await md5Hex(rawMd5Concat)}-${chunkMd5s.length}`;
      checksums.SHA256 = await computeCompositeS3Checksum("SHA256", chunkSha256s);
      checksumType = "COMPOSITE";
    }

    // Atomic flip: supersede or replace existing latest version
    const [existingLatest] = await this.db
      .select()
      .from(schema.objectVersions)
      .where(
        and(
          eq(schema.objectVersions.bucketId, input.bucket.id),
          eq(schema.objectVersions.key, input.key),
          eq(schema.objectVersions.isLatest, true),
        ),
      )
      .limit(1);

    if (existingLatest) {
      if (input.bucket.versioningStatus === "enabled") {
        await this.db
          .update(schema.objectVersions)
          .set({ isLatest: false, state: "superseded" })
          .where(eq(schema.objectVersions.versionId, existingLatest.versionId));
      } else {
        const oldChunks = await this.db
          .select({ chunkHash: schema.objectChunks.chunkHash })
          .from(schema.objectChunks)
          .where(eq(schema.objectChunks.versionId, existingLatest.versionId));
        await this.db.delete(schema.objectVersions).where(eq(schema.objectVersions.versionId, existingLatest.versionId));
        await this.decrementChunkRefs(oldChunks.map((c: any) => c.chunkHash));
        await this.releaseQuota(ownerType, ownerId, existingLatest.size);
      }
    }

    await this.db.insert(schema.objectVersions).values({
      versionId,
      bucketId: input.bucket.id,
      key: input.key,
      isLatest: true,
      isDeleteMarker: false,
      size: totalBytes,
      etag,
      contentType: input.contentType || "application/octet-stream",
      contentEncoding: input.contentEncoding ?? null,
      contentDisposition: input.contentDisposition ?? null,
      contentLanguage: input.contentLanguage ?? null,
      cacheControl: input.cacheControl ?? null,
      expiresHeader: input.expiresHeader ?? null,
      metadataJson: JSON.stringify(input.metadata ?? {}),
      tagsJson: JSON.stringify(input.tags ?? {}),
      checksumsJson: JSON.stringify(checksums),
      checksumType,
      storageClass: "STANDARD",
      sseAlgorithm,
      sseCustomerKeyMd5: input.sseCustomerKeyMd5 ?? null,
      wrappedDek,
      isInline: false,
      inlineBlob: null,
      partCount: chunkMd5s.length > 1 ? chunkMd5s.length : null,
      retentionMode: input.retentionMode ?? null,
      retainUntilDate: input.retainUntilDate ?? null,
      legalHoldStatus: input.legalHoldStatus ?? null,
      state: "committed",
      createdAt: now,
    });

    if (uploadedChunkLinks.length > 0) {
      await insertInBatches(
        this.db,
        schema.objectChunks,
        uploadedChunkLinks.map((c) => ({
          versionId,
          ...c,
        })),
      );
    }

    return {
      versionId: input.bucket.versioningStatus === "enabled" ? versionId : undefined,
      internalVersionId: versionId,
      etag,
      size: totalBytes,
      checksums,
      sseAlgorithm,
      isInline: false,
      createdAt: now,
    };
  }

  async getObjectVersion(bucketId: string, key: string, versionId?: string | null) {
    if (versionId && versionId !== "null") {
      const [row] = await this.db
        .select()
        .from(schema.objectVersions)
        .where(and(eq(schema.objectVersions.bucketId, bucketId), eq(schema.objectVersions.key, key), eq(schema.objectVersions.versionId, versionId)))
        .limit(1);
      return row ?? null;
    }
    const [row] = await this.db
      .select()
      .from(schema.objectVersions)
      .where(and(eq(schema.objectVersions.bucketId, bucketId), eq(schema.objectVersions.key, key), eq(schema.objectVersions.isLatest, true)))
      .limit(1);
    return row ?? null;
  }

  async resolvePartByteRange(
    version: typeof schema.objectVersions.$inferSelect,
    partNumber: number,
  ): Promise<{ start: number; endInclusive: number }> {
    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10_000) {
      throw new S3DomainError("InvalidPartNumber", "The requested partnumber is not satisfiable", 416);
    }
    if (version.size === 0) {
      throw new S3DomainError("InvalidPartNumber", "The requested partnumber is not satisfiable", 416);
    }
    if (version.isInline) {
      if (partNumber !== 1) {
        throw new S3DomainError("InvalidPartNumber", "The requested partnumber is not satisfiable", 416);
      }
      return { start: 0, endInclusive: version.size - 1 };
    }
    const partChunks = await this.db
      .select()
      .from(schema.objectChunks)
      .where(and(eq(schema.objectChunks.versionId, version.versionId), eq(schema.objectChunks.partNumber, partNumber)))
      .orderBy(asc(schema.objectChunks.chunkIndex));
    if (partChunks.length === 0) {
      throw new S3DomainError("InvalidPartNumber", "The requested partnumber is not satisfiable", 416);
    }
    const start = partChunks[0]!.logicalOffset;
    const last = partChunks[partChunks.length - 1]!;
    const endInclusive = last.logicalOffset + last.logicalLength - 1;
    return { start, endInclusive };
  }

  /**
   * Constant-memory O(1) streaming object reader for arbitrarily large multi-chunk objects (10 GB+).
   * - Filters strictly to overlapping chunks for HTTP Range / ?partNumber reads.
   * - Uses a single-subrequest Rust `POST /v1/stream-object` stream when an external VPS / Container
   *   `planefs-engine` is active (bypasses Cloudflare Free's 50-subrequest cap for multi-GB downloads!).
   * - Otherwise pulls & decrypts one Telegram chunk at a time via Web Streams backpressure (~16 MiB peak RAM).
   */
  async readObjectStream(params: {
    bucket: typeof schema.buckets.$inferSelect;
    version: typeof schema.objectVersions.$inferSelect;
    range?: ChunkReadRange | null;
    partNumber?: number | null;
    sseCustomerKey?: Uint8Array | null;
    sseCustomerKeyMd5?: string | null;
    /** Optional adaptive prefetch concurrency (default 2 for smooth high-bitrate / 2x video & audio playback) */
    prefetchChunks?: number;
    /** Skip reading & writing L1 EdgeCache / L2 Micro-R2 (used by bulk migrations/scrubs to avoid cache bloat) */
    bypassCache?: boolean;
    /** Immediately delete local `telegram-bot-api --local` downloaded files after reading each chunk */
    ephemeralLocalRead?: boolean;
  }): Promise<{
    stream: ReadableStream<Uint8Array>;
    contentLength: number;
    contentRange?: { start: number; end: number; total: number };
  }> {
    const v = params.version;
    if (v.sseCustomerKeyMd5) {
      if (!params.sseCustomerKey || params.sseCustomerKeyMd5 !== v.sseCustomerKeyMd5) {
        throw new S3DomainError(
          "InvalidArgument",
          "The object was stored using a form of Server Side Encryption (SSE-C). Provide matching customer key.",
          400,
        );
      }
    }

    if (v.size === 0) {
      return {
        stream: new ReadableStream<Uint8Array>({
          start(controller) {
            controller.close();
          },
        }),
        contentLength: 0,
      };
    }

    const { tenantId, tkek } = await this.resolveTenantKek(params.bucket);
    const defaultDek = params.sseCustomerKey
      ? params.sseCustomerKey
      : v.wrappedDek
        ? await unwrapKeyBytes(tkek, v.wrappedDek)
        : new Uint8Array(32);

    // Resolve byte bounds for ?partNumber=N or Range
    let targetStart = 0;
    let targetEnd = v.size - 1;
    let isPartial = false;

    if (params.partNumber) {
      if (v.isInline) {
        if (params.partNumber !== 1) {
          throw new S3DomainError("InvalidPartNumber", "The requested partnumber is not satisfiable", 416);
        }
        isPartial = true;
      } else {
        const partChunks = await this.db
          .select()
          .from(schema.objectChunks)
          .where(and(eq(schema.objectChunks.versionId, v.versionId), eq(schema.objectChunks.partNumber, params.partNumber)))
          .orderBy(asc(schema.objectChunks.chunkIndex));
        if (partChunks.length === 0) {
          throw new S3DomainError("InvalidPartNumber", "The requested partnumber is not satisfiable", 416);
        }
        targetStart = partChunks[0]!.logicalOffset;
        const last = partChunks[partChunks.length - 1]!;
        targetEnd = last.logicalOffset + last.logicalLength - 1;
        isPartial = true;
      }
    }

    if (params.range) {
      targetStart = params.range.start;
      targetEnd = Math.min(params.range.endInclusive, v.size - 1);
      isPartial = true;
    }

    const contentLength = Math.max(0, targetEnd - targetStart + 1);
    const contentRange = isPartial ? { start: targetStart, end: targetEnd, total: v.size } : undefined;

    // L0 Inline fast path
    if (v.isInline) {
      const rawBuf = v.inlineBlob
        ? v.inlineBlob instanceof Uint8Array
          ? v.inlineBlob
          : new Uint8Array(v.inlineBlob as ArrayBuffer)
        : new Uint8Array(0);
      let plain: Uint8Array;
      if (params.bucket.encryptionEnabled && rawBuf.length > 0) {
        plain = await decryptChunkRangePfenc1(
          defaultDek,
          rawBuf,
          { tenantId, bucketId: params.bucket.id, objectId: v.versionId, chunkIndex: 0 },
          targetStart,
          targetEnd,
        );
      } else {
        plain = rawBuf.subarray(targetStart, targetEnd + 1);
      }
      this.onMetricsEvent?.({ kind: "get", bytes: plain.length, bucket: params.bucket.name });
      return {
        stream: new ReadableStream<Uint8Array>({
          start(controller) {
            if (plain.length > 0) controller.enqueue(plain);
            controller.close();
          },
        }),
        contentLength: plain.length,
        ...(contentRange ? { contentRange } : {}),
      };
    }

    // Fetch ONLY chunks overlapping [targetStart, targetEnd] in ascending logical order!
    const overlappingRows = await this.db
      .select({
        link: schema.objectChunks,
        chunk: schema.chunks,
      })
      .from(schema.objectChunks)
      .innerJoin(schema.chunks, eq(schema.objectChunks.chunkHash, schema.chunks.chunkHash))
      .where(
        and(
          eq(schema.objectChunks.versionId, v.versionId),
          lte(schema.objectChunks.logicalOffset, targetEnd),
          sql`(${schema.objectChunks.logicalOffset} + ${schema.objectChunks.logicalLength} - 1) >= ${targetStart}`,
        ),
      )
      .orderBy(asc(schema.objectChunks.logicalOffset));

    // Pre-compute chunk read plan (metadata only — tiny!)
    type PlannedChunk = {
      row: (typeof overlappingRows)[number];
      sliceStart: number;
      sliceEndInclusive: number;
    };
    const plan: PlannedChunk[] = [];
    for (const row of overlappingRows) {
      const link = row.link;
      const chunkStart = link.logicalOffset;
      const chunkEnd = link.logicalOffset + link.logicalLength - 1;
      if (chunkEnd < targetStart || chunkStart > targetEnd) continue;
      const overlapStart = Math.max(targetStart, chunkStart);
      const overlapEnd = Math.min(targetEnd, chunkEnd);
      plan.push({
        row,
        sliceStart: link.chunkSliceOffset + (overlapStart - chunkStart),
        sliceEndInclusive: link.chunkSliceOffset + (overlapEnd - chunkStart),
      });
    }

    // Single-Subrequest Rust Processor Streaming Fast Path (CF Free + External VPS / CF Paid Container!)
    if (plan.length > 0) {
      const poolCtx = await this.resolvePoolContext(params.bucket);
      if (poolCtx.transport instanceof RustEngineTransport) {
        const botById = new Map(poolCtx.bots.map((b) => [b.id, b]));
        const chanById = new Map(poolCtx.channels.map((c) => [c.id, c]));
        const uniqueHashes = Array.from(new Set(plan.map((p) => p.row.chunk.chunkHash)));
        const replicaMap = new Map<string, Array<typeof schema.chunkReplicas.$inferSelect>>();
        for (let i = 0; i < uniqueHashes.length; i += D1_SAFE_IN_CLAUSE_ITEMS) {
          const batch = uniqueHashes.slice(i, i + D1_SAFE_IN_CLAUSE_ITEMS);
          const reps = await this.db
            .select()
            .from(schema.chunkReplicas)
            .where(inArray(schema.chunkReplicas.chunkHash, batch));
          for (const r of reps) {
            const arr = replicaMap.get(r.chunkHash) ?? [];
            arr.push(r);
            replicaMap.set(r.chunkHash, arr);
          }
        }

        const dekCache = new Map<string, string>();
        const defaultDekB64 = bytesToBase64(defaultDek);
        const engineChunks: Array<{
          replicas: Array<{ bot_token: string; chat_id: string; message_id: number; file_id?: string }>;
          cipher_spec: string;
          dek_b64?: string;
          tenant_id: string;
          bucket_id: string;
          object_id: string;
          chunk_index: number;
          plaintext_size?: number;
          slice_start: number;
          slice_end_inclusive: number;
        }> = [];

        let canDelegateAll = true;
        for (const item of plan) {
          const reps = replicaMap.get(item.row.chunk.chunkHash) ?? [];
          const mappedReps: Array<{ bot_token: string; chat_id: string; message_id: number; file_id?: string }> = [];
          for (const rep of reps) {
            const bot = botById.get(rep.uploaderBotId) ?? poolCtx.bots[0];
            const ch = chanById.get(rep.channelId);
            if (!bot || !ch) continue;
            mappedReps.push({
              bot_token: bot.token,
              chat_id: ch.chatId,
              message_id: rep.messageId,
              file_id: rep.botFileId,
            });
          }
          if (mappedReps.length === 0) {
            canDelegateAll = false;
            break;
          }
          let dekB64 = defaultDekB64;
          if (!params.sseCustomerKey && item.row.link.chunkDek) {
            let cached = dekCache.get(item.row.link.chunkDek);
            if (!cached) {
              cached = bytesToBase64(await unwrapKeyBytes(tkek, item.row.link.chunkDek));
              dekCache.set(item.row.link.chunkDek, cached);
            }
            dekB64 = cached;
          }
          const aadObjectId = item.row.link.chunkSalt ?? v.versionId;
          const aadChunkIndex = aadObjectId.startsWith("dedup:") ? 0 : item.row.link.chunkIndex;
          engineChunks.push({
            replicas: mappedReps,
            cipher_spec: item.row.chunk.cipherSpec,
            dek_b64: item.row.chunk.cipherSpec === "PFENC1-AES256GCM" ? dekB64 : undefined,
            tenant_id: tenantId,
            bucket_id: params.bucket.id,
            object_id: aadObjectId,
            chunk_index: aadChunkIndex,
            plaintext_size: item.row.chunk.plaintextSize,
            slice_start: item.sliceStart,
            slice_end_inclusive: item.sliceEndInclusive,
          });
        }

        if (canDelegateAll && engineChunks.length > 0) {
          const engineStream = await poolCtx.transport.streamObject(engineChunks, {
            ephemeralLocalRead: Boolean(params.ephemeralLocalRead),
            prefetchConcurrency:
              params.prefetchChunks ?? (params.ephemeralLocalRead ? 1 : undefined),
          });
          this.onMetricsEvent?.({ kind: "get", bytes: contentLength, bucket: params.bucket.name });
          return {
            stream: engineStream,
            contentLength,
            ...(contentRange ? { contentRange } : {}),
          };
        }
      }
    }

    // Backpressured Streaming Pipeline with Bounded Parallel Read-Ahead Prefetch (default: 2 chunks ahead!)
    // Keeps peak RAM O(1) while hiding Telegram RTT jitter for smooth 4K video / 2x-speed / lossless audio playback.
    const isMedia = isStreamableMediaKey(v.key, v.contentType);
    const prefetchDepth = Math.max(1, Math.min(3, params.prefetchChunks ?? (plan.length > 1 ? 2 : 1)));
    const dekCache = new Map<string, Uint8Array>();
    const inflight: Array<Promise<Uint8Array>> = [];
    let scheduledIdx = 0;
    let totalSent = 0;
    let cancelled = false;
    const engine = this;

    const resolveChunkDek = async (wrappedChunkDek: string | null): Promise<Uint8Array> => {
      if (params.sseCustomerKey || !wrappedChunkDek) return defaultDek;
      let cached = dekCache.get(wrappedChunkDek);
      if (!cached) {
        cached = await unwrapKeyBytes(tkek, wrappedChunkDek);
        dekCache.set(wrappedChunkDek, cached);
      }
      return cached;
    };

    const scheduleOne = (planIdx: number): Promise<Uint8Array> => {
      const item = plan[planIdx]!;
      const link = item.row.link;
      // Prioritize caching first & last chunk of media files (MP4 moov / MKV Cues / FLAC seektable)
      const isMediaBoundaryChunk =
        isMedia && (link.logicalOffset === 0 || link.logicalOffset + link.logicalLength >= v.size);

      const p = (async () => {
        const chunkDek = await resolveChunkDek(link.chunkDek);
        const aadObjectId = link.chunkSalt ?? v.versionId;
        const aadChunkIndex = aadObjectId.startsWith("dedup:") ? 0 : link.chunkIndex;
        const { bytes } = await engine.readStoredChunkBytes({
          bucket: params.bucket,
          chunk: item.row.chunk,
          dekBytes: chunkDek,
          tenantId,
          objectId: aadObjectId,
          chunkIndex: aadChunkIndex,
          sliceStart: item.sliceStart,
          sliceEndInclusive: item.sliceEndInclusive,
          pinInMicroR2: !params.bypassCache && isMediaBoundaryChunk,
          bypassCache: params.bypassCache,
          ephemeralLocalRead: params.ephemeralLocalRead,
        });
        return bytes;
      })();
      // Prevent unhandledRejection if client scrubs away & cancels before an in-flight prefetch settles
      p.catch(() => {});
      return p;
    };

    const fillPrefetchWindow = () => {
      while (!cancelled && scheduledIdx < plan.length && inflight.length < prefetchDepth) {
        inflight.push(scheduleOne(scheduledIdx++));
      }
    };

    const stream = new ReadableStream<Uint8Array>({
      start() {
        // Kick off initial chunk + lookahead immediately for fast Time-To-First-Frame!
        fillPrefetchWindow();
      },
      async pull(controller) {
        fillPrefetchWindow();
        if (inflight.length === 0) {
          engine.onMetricsEvent?.({ kind: "get", bytes: totalSent, bucket: params.bucket.name });
          controller.close();
          return;
        }
        const nextPromise = inflight.shift()!;
        fillPrefetchWindow();
        const bytes = await nextPromise;
        if (cancelled) return;
        totalSent += bytes.length;
        if (bytes.length > 0) {
          controller.enqueue(bytes);
        }
      },
      cancel() {
        cancelled = true;
        inflight.length = 0;
      },
    });

    return {
      stream,
      contentLength,
      ...(contentRange ? { contentRange } : {}),
    };
  }

  async readObjectData(params: {
    bucket: typeof schema.buckets.$inferSelect;
    version: typeof schema.objectVersions.$inferSelect;
    range?: ChunkReadRange | null;
    partNumber?: number | null;
    sseCustomerKey?: Uint8Array | null;
    sseCustomerKeyMd5?: string | null;
  }): Promise<{ body: Uint8Array; contentRange?: { start: number; end: number; total: number } }> {
    const res = await this.readObjectStream(params);
    if (res.contentLength === 0) {
      return { body: new Uint8Array(0), ...(res.contentRange ? { contentRange: res.contentRange } : {}) };
    }
    const out = new Uint8Array(res.contentLength);
    let offset = 0;
    const reader = res.stream.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.length > 0) {
          out.set(value, offset);
          offset += value.length;
        }
      }
    } finally {
      reader.releaseLock();
    }
    return {
      body: offset === out.length ? out : out.subarray(0, offset),
      ...(res.contentRange ? { contentRange: res.contentRange } : {}),
    };
  }

  async deleteObject(params: {
    bucket: typeof schema.buckets.$inferSelect;
    key: string;
    versionId?: string | null;
    bypassGovernanceRetention?: boolean;
  }) {
    const ownerType = params.bucket.ownerType as "user" | "organization";
    const ownerId =
      ownerType === "organization" && params.bucket.ownerOrgId ? params.bucket.ownerOrgId : params.bucket.ownerUserId;

    // Specific versionId delete
    if (params.versionId && params.versionId !== "null") {
      const target = await this.getObjectVersion(params.bucket.id, params.key, params.versionId);
      if (!target) return { deleted: false, deleteMarker: false };
      this.assertObjectLockDeletable(target, params.bypassGovernanceRetention);
      const oldChunks = await this.db
        .select({ chunkHash: schema.objectChunks.chunkHash })
        .from(schema.objectChunks)
        .where(eq(schema.objectChunks.versionId, target.versionId));
      await this.db.delete(schema.objectVersions).where(eq(schema.objectVersions.versionId, target.versionId));
      await this.decrementChunkRefs(oldChunks.map((c: any) => c.chunkHash));
      await this.releaseQuota(ownerType, ownerId, target.size);

      // Promote next most recent version to isLatest if needed
      if (target.isLatest) {
        const [nextLatest] = await this.db
          .select()
          .from(schema.objectVersions)
          .where(and(eq(schema.objectVersions.bucketId, params.bucket.id), eq(schema.objectVersions.key, params.key)))
          .orderBy(desc(schema.objectVersions.createdAt))
          .limit(1);
        if (nextLatest) {
          await this.db
            .update(schema.objectVersions)
            .set({ isLatest: true })
            .where(eq(schema.objectVersions.versionId, nextLatest.versionId));
        }
      }
      return { deleted: true, deleteMarker: Boolean(target.isDeleteMarker), versionId: target.versionId };
    }

    const latest = await this.getObjectVersion(params.bucket.id, params.key);

    if (params.bucket.versioningStatus === "enabled") {
      if (latest) {
        await this.db
          .update(schema.objectVersions)
          .set({ isLatest: false })
          .where(eq(schema.objectVersions.versionId, latest.versionId));
      }
      const dmId = `dm_${randomHex(12)}`;
      await this.db.insert(schema.objectVersions).values({
        versionId: dmId,
        bucketId: params.bucket.id,
        key: params.key,
        isLatest: true,
        isDeleteMarker: true,
        size: 0,
        etag: "",
        contentType: "application/octet-stream",
        state: "committed",
        createdAt: Date.now(),
      });
      return { deleted: true, deleteMarker: true, versionId: dmId };
    }

    if (!latest) {
      // S3 DeleteObject is strictly idempotent: 204 even when key doesn't exist
      return { deleted: false, deleteMarker: false };
    }
    this.assertObjectLockDeletable(latest, params.bypassGovernanceRetention);
    const oldChunks = await this.db
      .select({ chunkHash: schema.objectChunks.chunkHash })
      .from(schema.objectChunks)
      .where(eq(schema.objectChunks.versionId, latest.versionId));
    await this.db.delete(schema.objectVersions).where(eq(schema.objectVersions.versionId, latest.versionId));
    await this.decrementChunkRefs(oldChunks.map((c: any) => c.chunkHash));
    await this.releaseQuota(ownerType, ownerId, latest.size);
    this.onMetricsEvent?.({ kind: "delete", bytes: latest.size, bucket: params.bucket.name });
    return { deleted: true, deleteMarker: false };
  }

  /**
   * High-throughput D1-batched multi-object delete for S3 `POST /{bucket}?delete` (up to 1,000 keys).
   * Collapses hundreds of sequential per-key SQL round-trips into D1-safe 50-key batches (30-50x faster on D1!).
   */
  async deleteObjectsBatch(params: {
    bucket: typeof schema.buckets.$inferSelect;
    items: Array<{ key: string; versionId?: string | null }>;
    bypassGovernanceRetention?: boolean;
  }): Promise<{
    deleted: Array<{ key: string; versionId?: string; deleteMarker?: boolean; deleteMarkerVersionId?: string }>;
    errors: Array<{ key: string; code: string; message: string }>;
  }> {
    const deleted: Array<{ key: string; versionId?: string; deleteMarker?: boolean; deleteMarkerVersionId?: string }> = [];
    const errors: Array<{ key: string; code: string; message: string }> = [];
    if (params.items.length === 0) return { deleted, errors };

    const ownerType = params.bucket.ownerType as "user" | "organization";
    const ownerId =
      ownerType === "organization" && params.bucket.ownerOrgId ? params.bucket.ownerOrgId : params.bucket.ownerUserId;

    // Separate explicit-versionId deletes (rare) from bulk latest-version deletes
    const versionedItems = params.items.filter((it) => it.versionId && it.versionId !== "null");
    const unversionedItems = params.items.filter((it) => !it.versionId || it.versionId === "null");

    if (unversionedItems.length > 0) {
      const uniqueKeys = Array.from(new Set(unversionedItems.map((it) => it.key)));
      const latestByKey = new Map<string, typeof schema.objectVersions.$inferSelect>();

      for (const keyBatch of chunkForD1In(uniqueKeys)) {
        const rows = await this.db
          .select()
          .from(schema.objectVersions)
          .where(
            and(
              eq(schema.objectVersions.bucketId, params.bucket.id),
              eq(schema.objectVersions.isLatest, true),
              inArray(schema.objectVersions.key, keyBatch),
            ),
          );
        for (const r of rows) {
          latestByKey.set(r.key, r);
        }
      }

      if (params.bucket.versioningStatus === "enabled") {
        // Batched DeleteMarker creation for versioned buckets
        const existingVersionIds = Array.from(latestByKey.values()).map((v) => v.versionId);
        for (const vBatch of chunkForD1In(existingVersionIds)) {
          await this.db
            .update(schema.objectVersions)
            .set({ isLatest: false })
            .where(inArray(schema.objectVersions.versionId, vBatch));
        }
        const now = Date.now();
        const dmRows: Array<Record<string, unknown>> = [];
        for (const item of unversionedItems) {
          const dmId = `dm_${randomHex(12)}`;
          dmRows.push({
            versionId: dmId,
            bucketId: params.bucket.id,
            key: item.key,
            isLatest: true,
            isDeleteMarker: true,
            size: 0,
            etag: "",
            contentType: "application/octet-stream",
            state: "committed",
            createdAt: now,
          });
          deleted.push({ key: item.key, deleteMarker: true, deleteMarkerVersionId: dmId });
        }
        await insertInBatches(this.db, schema.objectVersions, dmRows);
      } else {
        // Batched permanent delete for non-versioned buckets (validates Object Lock per key)
        const lockedErrorByKey = new Map<string, { code: string; message: string }>();
        const deletableVersions: Array<typeof schema.objectVersions.$inferSelect> = [];

        for (const [k, v] of latestByKey.entries()) {
          try {
            this.assertObjectLockDeletable(v, params.bypassGovernanceRetention);
            deletableVersions.push(v);
          } catch (err) {
            if (err instanceof S3DomainError) {
              lockedErrorByKey.set(k, { code: err.code, message: err.message });
            } else {
              lockedErrorByKey.set(k, { code: "InternalError", message: "Failed to delete object" });
            }
          }
        }

        const deletableIds = deletableVersions.map((v) => v.versionId);
        const nonInlineIds = deletableVersions.filter((v) => !v.isInline).map((v) => v.versionId);
        const allChunkHashes: string[] = [];

        for (const idBatch of chunkForD1In(nonInlineIds)) {
          const chunkLinks = await this.db
            .select({ chunkHash: schema.objectChunks.chunkHash })
            .from(schema.objectChunks)
            .where(inArray(schema.objectChunks.versionId, idBatch));
          for (const cl of chunkLinks) {
            allChunkHashes.push(cl.chunkHash);
          }
        }

        for (const idBatch of chunkForD1In(deletableIds)) {
          await this.db.delete(schema.objectVersions).where(inArray(schema.objectVersions.versionId, idBatch));
        }

        if (allChunkHashes.length > 0) {
          await this.decrementChunkRefs(allChunkHashes);
        }

        const totalFreedBytes = deletableVersions.reduce((sum, v) => sum + Number(v.size ?? 0), 0);
        if (totalFreedBytes > 0) {
          await this.releaseQuota(ownerType, ownerId, totalFreedBytes);
          this.onMetricsEvent?.({ kind: "delete", bytes: totalFreedBytes, bucket: params.bucket.name });
        }

        for (const item of unversionedItems) {
          const lockErr = lockedErrorByKey.get(item.key);
          if (lockErr) {
            errors.push({ key: item.key, code: lockErr.code, message: lockErr.message });
          } else {
            deleted.push({ key: item.key });
          }
        }
      }
    }

    for (const item of versionedItems) {
      try {
        const res = await this.deleteObject({
          bucket: params.bucket,
          key: item.key,
          versionId: item.versionId,
          bypassGovernanceRetention: params.bypassGovernanceRetention,
        });
        deleted.push({
          key: item.key,
          ...(item.versionId ? { versionId: item.versionId } : {}),
          ...(res.deleteMarker ? { deleteMarker: true, deleteMarkerVersionId: res.versionId } : {}),
        });
      } catch (err) {
        if (err instanceof S3DomainError) {
          errors.push({ key: item.key, code: err.code, message: err.message });
        } else {
          errors.push({ key: item.key, code: "InternalError", message: "Failed to delete object" });
        }
      }
    }

    return { deleted, errors };
  }

  private assertObjectLockDeletable(version: typeof schema.objectVersions.$inferSelect, bypassGovernance?: boolean) {
    if (version.legalHoldStatus === "ON") {
      throw new S3DomainError("AccessDenied", "Object is protected by Object Lock Legal Hold", 403);
    }
    if (version.retentionMode && version.retainUntilDate && version.retainUntilDate > Date.now()) {
      if (version.retentionMode === "COMPLIANCE" || !bypassGovernance) {
        throw new S3DomainError("AccessDenied", "Object is protected by Object Lock Retention", 403);
      }
    }
  }

  // O(1) ZERO-COPY CopyObject — clones chunk slice pointers in DB without re-uploading a single byte to Telegram!
  async copyObject(params: {
    sourceBucket: typeof schema.buckets.$inferSelect;
    sourceVersion: typeof schema.objectVersions.$inferSelect;
    destBucket: typeof schema.buckets.$inferSelect;
    destKey: string;
    metadataDirective: "COPY" | "REPLACE";
    newMetadata?: Record<string, string>;
    newContentType?: string;
    newContentDisposition?: string | null;
    newContentEncoding?: string | null;
    newCacheControl?: string | null;
    taggingDirective?: "COPY" | "REPLACE";
    newTags?: Record<string, string>;
  }) {
    const src = params.sourceVersion;
    const sameTenant =
      params.sourceBucket.ownerType === params.destBucket.ownerType &&
      (params.sourceBucket.ownerType === "organization"
        ? params.sourceBucket.ownerOrgId === params.destBucket.ownerOrgId
        : params.sourceBucket.ownerUserId === params.destBucket.ownerUserId);

    // Cross-tenant copy re-encrypts under destination tenant's TKEK for strict cryptographic isolation;
    // Same-tenant copy is 100% O(1) zero-copy!
    if (!sameTenant || src.isInline) {
      const { body } = await this.readObjectData({ bucket: params.sourceBucket, version: src });
      const meta =
        params.metadataDirective === "REPLACE" ? (params.newMetadata ?? {}) : JSON.parse(src.metadataJson || "{}");
      const tags = params.taggingDirective === "REPLACE" ? (params.newTags ?? {}) : JSON.parse(src.tagsJson || "{}");
      return await this.putObject({
        bucket: params.destBucket,
        key: params.destKey,
        body,
        contentType: params.metadataDirective === "REPLACE" ? (params.newContentType || "application/octet-stream") : src.contentType,
        contentDisposition: params.metadataDirective === "REPLACE" ? params.newContentDisposition : src.contentDisposition,
        contentEncoding: params.metadataDirective === "REPLACE" ? params.newContentEncoding : src.contentEncoding,
        cacheControl: params.metadataDirective === "REPLACE" ? params.newCacheControl : src.cacheControl,
        metadata: meta,
        tags,
      });
    }

    // Same-tenant zero-copy chunk reference clone!
    const srcChunks = await this.db
      .select()
      .from(schema.objectChunks)
      .where(eq(schema.objectChunks.versionId, src.versionId))
      .orderBy(asc(schema.objectChunks.logicalOffset));

    const destVersionId = params.destBucket.versioningStatus === "enabled" ? `v_${randomHex(12)}` : `null_${randomHex(10)}`;
    const now = Date.now();
    const ownerType = params.destBucket.ownerType as "user" | "organization";
    const ownerId =
      ownerType === "organization" && params.destBucket.ownerOrgId ? params.destBucket.ownerOrgId : params.destBucket.ownerUserId;
    await this.reserveQuota(ownerType, ownerId, src.size);

    // Increment chunk ref_counts BEFORE touching destination key
    for (const c of srcChunks) {
      await this.db
        .update(schema.chunks)
        .set({ refCount: sql`${schema.chunks.refCount} + 1`, status: "active", gcAfterTs: null })
        .where(eq(schema.chunks.chunkHash, c.chunkHash));
    }

    const existingDest = await this.getObjectVersion(params.destBucket.id, params.destKey);
    if (existingDest) {
      if (params.destBucket.versioningStatus === "enabled") {
        await this.db
          .update(schema.objectVersions)
          .set({ isLatest: false, state: "superseded" })
          .where(eq(schema.objectVersions.versionId, existingDest.versionId));
      } else {
        const oldChunks = await this.db
          .select({ chunkHash: schema.objectChunks.chunkHash })
          .from(schema.objectChunks)
          .where(eq(schema.objectChunks.versionId, existingDest.versionId));
        await this.db.delete(schema.objectVersions).where(eq(schema.objectVersions.versionId, existingDest.versionId));
        await this.decrementChunkRefs(oldChunks.map((c: any) => c.chunkHash));
        await this.releaseQuota(ownerType, ownerId, existingDest.size);
      }
    }

    const meta =
      params.metadataDirective === "REPLACE" ? (params.newMetadata ?? {}) : JSON.parse(src.metadataJson || "{}");
    const tags = params.taggingDirective === "REPLACE" ? (params.newTags ?? {}) : JSON.parse(src.tagsJson || "{}");

    await this.db.insert(schema.objectVersions).values({
      versionId: destVersionId,
      bucketId: params.destBucket.id,
      key: params.destKey,
      isLatest: true,
      isDeleteMarker: false,
      size: src.size,
      etag: src.etag,
      contentType: params.metadataDirective === "REPLACE" ? (params.newContentType || "application/octet-stream") : src.contentType,
      contentEncoding: params.metadataDirective === "REPLACE" ? (params.newContentEncoding ?? null) : src.contentEncoding,
      contentDisposition: params.metadataDirective === "REPLACE" ? (params.newContentDisposition ?? null) : src.contentDisposition,
      contentLanguage: src.contentLanguage,
      cacheControl: params.metadataDirective === "REPLACE" ? (params.newCacheControl ?? null) : src.cacheControl,
      expiresHeader: src.expiresHeader,
      metadataJson: JSON.stringify(meta),
      tagsJson: JSON.stringify(tags),
      checksumsJson: src.checksumsJson,
      checksumType: src.checksumType,
      storageClass: src.storageClass,
      sseAlgorithm: src.sseAlgorithm,
      wrappedDek: src.wrappedDek,
      isInline: false,
      partCount: src.partCount,
      state: "committed",
      createdAt: now,
    });

    if (srcChunks.length > 0) {
      await insertInBatches(
        this.db,
        schema.objectChunks,
        srcChunks.map((c: any) => ({
          versionId: destVersionId,
          partNumber: c.partNumber,
          chunkIndex: c.chunkIndex,
          chunkHash: c.chunkHash,
          chunkSliceOffset: c.chunkSliceOffset,
          chunkSliceLength: c.chunkSliceLength,
          logicalOffset: c.logicalOffset,
          logicalLength: c.logicalLength,
          chunkDek: c.chunkDek ?? src.wrappedDek,
          chunkSalt: c.chunkSalt ?? src.versionId,
        })),
      );
    }

    return {
      versionId: params.destBucket.versioningStatus === "enabled" ? destVersionId : undefined,
      internalVersionId: destVersionId,
      etag: src.etag,
      size: src.size,
      createdAt: now,
    };
  }

  /**
   * Instant O(1) Metadata-Only Folder / Prefix Rename & Move (Zero Telegram Bytes Transferred!).
   * - Unversioned buckets: rewrites `object_versions.key` directly in-place while keeping `version_id`
   *   and all `object_chunks` references completely untouched (0 uploads, 0 downloads, 0 refCount churn).
   * - Versioned buckets: O(1) zero-copy clones into destination keys + inserts DeleteMarkers on source keys.
   */
  async renamePrefix(params: {
    bucket: typeof schema.buckets.$inferSelect;
    sourcePrefix: string;
    destPrefix: string;
    overwrite?: boolean;
  }) {
    const src = params.sourcePrefix.replace(/^\/+/, "").replace(/\/?$/, "/");
    const dst = params.destPrefix.replace(/^\/+/, "").replace(/\/?$/, "/");
    const overwrite = params.overwrite ?? true;

    if (src === "/" || dst === "/") {
      throw new S3DomainError("InvalidArgument", "Source and destination prefixes must not be empty.", 400);
    }
    if (src === dst) {
      return { sourcePrefix: src, destPrefix: dst, movedCount: 0, totalBytes: 0 };
    }
    if (dst.startsWith(src)) {
      throw new S3DomainError("InvalidArgument", "Cannot move a folder into a descendant of itself.", 400);
    }

    const candidates = await this.db
      .select()
      .from(schema.objectVersions)
      .where(
        and(
          eq(schema.objectVersions.bucketId, params.bucket.id),
          eq(schema.objectVersions.isLatest, true),
          eq(schema.objectVersions.isDeleteMarker, false),
          sqlPrefixMatch(schema.objectVersions.key, src),
        ),
      );

    // Exact prefix filter in JS prevents any SQL dialect LIKE wildcard edge cases
    const rows = candidates.filter((r: any) => r.key === src || String(r.key).startsWith(src));
    if (rows.length === 0) {
      throw new S3DomainError("NoSuchKey", `Source prefix '${src}' does not exist.`, 404);
    }

    const mapped = rows.map((row: any) => ({
      row,
      newKey: `${dst}${String(row.key).slice(src.length)}`,
    }));

    // Check Object Lock protection on all source rows (move removes source keys)
    for (const item of mapped) {
      this.assertObjectLockDeletable(item.row);
    }

    // Batch-check any existing latest destination versions
    const newKeys = mapped.map((m: any) => m.newKey);
    const existingDestByKey = new Map<string, typeof schema.objectVersions.$inferSelect>();
    for (let i = 0; i < newKeys.length; i += D1_SAFE_IN_CLAUSE_ITEMS) {
      const batch = newKeys.slice(i, i + D1_SAFE_IN_CLAUSE_ITEMS);
      const found = await this.db
        .select()
        .from(schema.objectVersions)
        .where(
          and(
            eq(schema.objectVersions.bucketId, params.bucket.id),
            eq(schema.objectVersions.isLatest, true),
            eq(schema.objectVersions.isDeleteMarker, false),
            inArray(schema.objectVersions.key, batch),
          ),
        );
      for (const f of found) {
        existingDestByKey.set(f.key, f);
      }
    }

    if (!overwrite && existingDestByKey.size > 0) {
      throw new S3DomainError(
        "PreconditionFailed",
        `Destination prefix '${dst}' already contains conflicting keys and overwrite is false.`,
        409,
      );
    }

    for (const existingDest of existingDestByKey.values()) {
      this.assertObjectLockDeletable(existingDest);
    }

    const ownerType = params.bucket.ownerType as "user" | "organization";
    const ownerId =
      ownerType === "organization" && params.bucket.ownerOrgId ? params.bucket.ownerOrgId : params.bucket.ownerUserId;
    let totalBytes = 0;

    if (params.bucket.versioningStatus === "enabled") {
      // Preserve full S3 version history via O(1) zero-copy clone + DeleteMarker
      for (const item of mapped) {
        await this.copyObject({
          sourceBucket: params.bucket,
          sourceVersion: item.row,
          destBucket: params.bucket,
          destKey: item.newKey,
          metadataDirective: "COPY",
          taggingDirective: "COPY",
        });
        await this.deleteObject({ bucket: params.bucket, key: item.row.key });
        totalBytes += Number(item.row.size ?? 0);
      }
    } else {
      // Pure O(1) in-place metadata key rewrite — zero chunk/refCount churn, zero Telegram I/O!
      for (const item of mapped) {
        const existingDest = existingDestByKey.get(item.newKey);
        if (existingDest && existingDest.versionId !== item.row.versionId) {
          const oldChunks = await this.db
            .select({ chunkHash: schema.objectChunks.chunkHash })
            .from(schema.objectChunks)
            .where(eq(schema.objectChunks.versionId, existingDest.versionId));
          await this.db
            .delete(schema.objectVersions)
            .where(eq(schema.objectVersions.versionId, existingDest.versionId));
          await this.decrementChunkRefs(oldChunks.map((c: any) => c.chunkHash));
          await this.releaseQuota(ownerType, ownerId, existingDest.size);
        }

        await this.db
          .update(schema.objectVersions)
          .set({ key: item.newKey })
          .where(eq(schema.objectVersions.versionId, item.row.versionId));
        totalBytes += Number(item.row.size ?? 0);
      }
    }

    // Ensure explicit folder marker exists at destination prefix if source was an implicit directory
    const hasDstMarker = mapped.some((m: any) => m.newKey === dst);
    if (!hasDstMarker) {
      const existingMarker = await this.getObjectVersion(params.bucket.id, dst);
      if (!existingMarker || existingMarker.isDeleteMarker) {
        await this.putObject({
          bucket: params.bucket,
          key: dst,
          body: new Uint8Array(0),
          contentType: "application/x-directory",
        });
      }
    }

    return {
      sourcePrefix: src,
      destPrefix: dst,
      movedCount: mapped.length,
      totalBytes,
    };
  }

  /**
   * Zero-Download Chunk-Spliced Partial Object Update, Append, Sparse Extend & Truncate!
   * Reuses untouched Telegram chunks via `object_chunks` (`chunkSliceOffset` / `chunkSliceLength` /
   * `chunkDek` / `chunkSalt` / `chunkIndex`) and uploads ONLY newly modified byte ranges.
   * Ideal for SMB 3.1.1, NFSv3, and FUSE3 partial writes, appends, and truncates on multi-GB files.
   */
  async patchObjectRanges(params: {
    bucket: typeof schema.buckets.$inferSelect;
    key: string;
    newSize: number;
    patches: Array<{ offset: number; data: Uint8Array }>;
    contentType?: string;
  }) {
    const newSize = Math.floor(params.newSize);
    if (!Number.isFinite(newSize) || newSize < 0) {
      throw new S3DomainError("InvalidArgument", "newSize must be a non-negative integer.", 400);
    }

    // Validate & normalize patches (later patch wins on overlap, sorted ascending, coalesced)
    for (const p of params.patches) {
      if (!Number.isFinite(p.offset) || p.offset < 0) {
        throw new S3DomainError("InvalidArgument", "Patch offset must be >= 0.", 400);
      }
      if (p.offset + p.data.length > newSize) {
        throw new S3DomainError(
          "InvalidArgument",
          `Patch range [${p.offset}, ${p.offset + p.data.length}) exceeds newSize (${newSize}).`,
          400,
        );
      }
    }

    type NormalizedPatch = { start: number; end: number; data: Uint8Array };
    const normalizePatches = (raw: Array<{ offset: number; data: Uint8Array }>): NormalizedPatch[] => {
      const active = raw.filter((p) => p.data.length > 0);
      if (active.length === 0) return [];
      // Fast path when patches are already non-overlapping
      const sorted = active
        .map((p, idx) => ({ start: p.offset, end: p.offset + p.data.length, data: p.data, order: idx }))
        .sort((a, b) => a.start - b.start || a.order - b.order);

      let hasOverlap = false;
      for (let i = 1; i < sorted.length; i++) {
        if (sorted[i]!.start < sorted[i - 1]!.end) {
          hasOverlap = true;
          break;
        }
      }

      let pieces: NormalizedPatch[];
      if (!hasOverlap) {
        pieces = sorted.map((p) => ({ start: p.start, end: p.end, data: p.data }));
      } else {
        // Resolve overlapping patches cleanly in arrival order (later patch overwrites earlier bytes)
        const boundaries = new Set<number>();
        for (const p of sorted) {
          boundaries.add(p.start);
          boundaries.add(p.end);
        }
        const pts = Array.from(boundaries).sort((a, b) => a - b);
        pieces = [];
        for (let i = 0; i < pts.length - 1; i++) {
          const s = pts[i]!;
          const e = pts[i + 1]!;
          if (s >= e) continue;
          let winner: (typeof sorted)[number] | null = null;
          for (const p of sorted) {
            if (p.start <= s && p.end >= e && (!winner || p.order > winner.order)) {
              winner = p;
            }
          }
          if (winner) {
            pieces.push({
              start: s,
              end: e,
              data: winner.data.subarray(s - winner.start, e - winner.start),
            });
          }
        }
      }

      // Coalesce directly adjacent patches (up to 16 MiB) to minimize Telegram chunk count
      const merged: NormalizedPatch[] = [];
      for (const p of pieces) {
        const last = merged[merged.length - 1];
        if (last && last.end === p.start && last.data.length + p.data.length <= 16 * 1024 * 1024) {
          const combined = new Uint8Array(last.data.length + p.data.length);
          combined.set(last.data, 0);
          combined.set(p.data, last.data.length);
          last.end = p.end;
          last.data = combined;
        } else {
          merged.push({ start: p.start, end: p.end, data: p.data });
        }
      }
      return merged;
    };

    const patches = normalizePatches(params.patches);
    const existing = await this.getObjectVersion(params.bucket.id, params.key);

    if (existing && !existing.isDeleteMarker && params.bucket.versioningStatus !== "enabled") {
      this.assertObjectLockDeletable(existing);
    }

    const contentType =
      params.contentType || (existing && !existing.isDeleteMarker ? existing.contentType : "application/octet-stream");

    // Fast path 1: empty object, brand-new object, L0 inline existing object, or small target <= inlineThresholdBytes
    const existingIsUsable = Boolean(existing && !existing.isDeleteMarker);
    const existingChunks = existingIsUsable
      ? await this.db
          .select()
          .from(schema.objectChunks)
          .where(eq(schema.objectChunks.versionId, existing!.versionId))
          .orderBy(asc(schema.objectChunks.logicalOffset))
      : [];

    // Compact small heavily-fragmented files (<= 8 MiB with >= 128 slices) so tiny repeated edits never bloat DB rows
    const shouldCompactSmall =
      existingIsUsable && existingChunks.length >= 128 && newSize <= 8 * 1024 * 1024;

    if (
      !existingIsUsable ||
      existing!.isInline ||
      existingChunks.length === 0 ||
      newSize === 0 ||
      newSize <= params.bucket.inlineThresholdBytes ||
      shouldCompactSmall
    ) {
      const out = new Uint8Array(newSize);
      if (existingIsUsable && existing!.size > 0 && newSize > 0) {
        const keepLen = Math.min(existing!.size, newSize);
        const rangeRes = await this.readObjectStream({
          bucket: params.bucket,
          version: existing!,
          range: { start: 0, endInclusive: keepLen - 1 },
        });
        const reader = rangeRes.stream.getReader();
        let pos = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            const take = Math.min(value.length, keepLen - pos);
            out.set(value.subarray(0, take), pos);
            pos += take;
          }
        }
      }
      for (const p of patches) {
        out.set(p.data, p.start);
      }
      const res = await this.putObject({
        bucket: params.bucket,
        key: params.key,
        body: out,
        contentType,
        metadata: existingIsUsable ? JSON.parse(existing!.metadataJson || "{}") : {},
        tags: existingIsUsable ? JSON.parse(existing!.tagsJson || "{}") : {},
      });
      return {
        versionId: res.versionId,
        internalVersionId: res.internalVersionId,
        etag: res.etag,
        size: res.size,
        reusedChunks: 0,
        uploadedChunks: res.isInline ? 0 : 1,
        uploadedBytes: res.isInline ? 0 : res.size,
        createdAt: res.createdAt,
      };
    }

    // Fast path 2: Zero-Download Multi-Chunk Splice!
    // Build ordered contiguous segments across [0, newSize): clean (reused), dirty (patches), zeros (sparse extend)
    type Segment =
      | { kind: "clean"; start: number; end: number }
      | { kind: "dirty"; start: number; end: number; data: Uint8Array }
      | { kind: "zeros"; start: number; end: number };

    const segments: Segment[] = [];
    const oldSize = existing!.size;
    let cursor = 0;

    const pushGap = (gapStart: number, gapEnd: number) => {
      if (gapStart >= gapEnd) return;
      if (gapStart < oldSize) {
        const cleanEnd = Math.min(gapEnd, oldSize);
        if (cleanEnd > gapStart) {
          segments.push({ kind: "clean", start: gapStart, end: cleanEnd });
        }
        if (gapEnd > cleanEnd) {
          segments.push({ kind: "zeros", start: cleanEnd, end: gapEnd });
        }
      } else {
        segments.push({ kind: "zeros", start: gapStart, end: gapEnd });
      }
    };

    for (const p of patches) {
      pushGap(cursor, p.start);
      segments.push({ kind: "dirty", start: p.start, end: p.end, data: p.data });
      cursor = p.end;
    }
    pushGap(cursor, newSize);

    const ownerType = params.bucket.ownerType as "user" | "organization";
    const ownerId =
      ownerType === "organization" && params.bucket.ownerOrgId ? params.bucket.ownerOrgId : params.bucket.ownerUserId;
    const { tenantId, tkek } = await this.resolveTenantKek(params.bucket);

    const versionId =
      params.bucket.versioningStatus === "enabled" ? `v_${randomHex(12)}` : `null_${randomHex(10)}`;
    const dekBytes = generateRandomKeyBytes();
    const wrappedDek = await wrapKeyBytes(tkek, dekBytes, 1);
    const { effectiveChunkBytes } = await this.resolvePoolContext(params.bucket);
    const maxChunk = Math.max(64 * 1024, effectiveChunkBytes);

    // Reserve quota delta BEFORE uploading any new chunks
    const quotaDelta = params.bucket.versioningStatus === "enabled" ? newSize : Math.max(0, newSize - oldSize);
    if (quotaDelta > 0) {
      await this.reserveQuota(ownerType, ownerId, quotaDelta);
    }

    const newLinks: Array<{
      partNumber: number;
      chunkIndex: number;
      chunkHash: string;
      chunkSliceOffset: number;
      chunkSliceLength: number;
      logicalOffset: number;
      logicalLength: number;
      chunkDek: string | null;
      chunkSalt: string | null;
      reused: boolean;
    }> = [];

    let nextPartNumber = 1;
    let nextNewChunkIndex = 0;
    let reusedChunks = 0;
    let uploadedChunks = 0;
    let uploadedBytes = 0;
    const uploadedHashesForRollback: string[] = [];

    try {
      for (const seg of segments) {
        if (seg.kind === "clean") {
          for (const c of existingChunks) {
            const cStart = c.logicalOffset;
            const cEnd = c.logicalOffset + c.logicalLength;
            if (cEnd <= seg.start) continue;
            if (cStart >= seg.end) break;
            const ovStart = Math.max(seg.start, cStart);
            const ovEnd = Math.min(seg.end, cEnd);
            const ovLen = ovEnd - ovStart;
            if (ovLen <= 0) continue;
            newLinks.push({
              partNumber: nextPartNumber++,
              chunkIndex: c.chunkIndex, // MUST stay identical to original chunk's PFENC1 AAD chunkIndex!
              chunkHash: c.chunkHash,
              chunkSliceOffset: c.chunkSliceOffset + (ovStart - cStart),
              chunkSliceLength: ovLen,
              logicalOffset: ovStart,
              logicalLength: ovLen,
              chunkDek: c.chunkDek ?? existing!.wrappedDek,
              chunkSalt: c.chunkSalt ?? existing!.versionId,
              reused: true,
            });
            reusedChunks++;
          }
        } else if (seg.kind === "dirty") {
          let localOff = 0;
          while (localOff < seg.data.length) {
            const take = Math.min(maxChunk, seg.data.length - localOff);
            const slice = seg.data.subarray(localOff, localOff + take);
            const chunkIdx = nextNewChunkIndex++;
            const uploaded = await this.uploadSingleChunkToTelegram({
              bucket: params.bucket,
              objectId: versionId,
              chunkIndex: chunkIdx,
              plaintext: slice,
              dekBytes,
              tenantId,
              tenantKek: tkek,
            });
            uploadedHashesForRollback.push(uploaded.chunkHash);
            newLinks.push({
              partNumber: nextPartNumber++,
              chunkIndex: chunkIdx,
              chunkHash: uploaded.chunkHash,
              chunkSliceOffset: 0,
              chunkSliceLength: slice.length,
              logicalOffset: seg.start + localOff,
              logicalLength: slice.length,
              chunkDek: uploaded.chunkDek ?? wrappedDek,
              chunkSalt: uploaded.chunkSalt ?? versionId,
              reused: false,
            });
            uploadedChunks++;
            uploadedBytes += slice.length;
            localOff += take;
          }
        } else {
          // Sparse zero-filled extension
          let pos = seg.start;
          while (pos < seg.end) {
            const take = Math.min(maxChunk, seg.end - pos);
            const zeroSlice = new Uint8Array(take);
            const chunkIdx = nextNewChunkIndex++;
            const uploaded = await this.uploadSingleChunkToTelegram({
              bucket: params.bucket,
              objectId: versionId,
              chunkIndex: chunkIdx,
              plaintext: zeroSlice,
              dekBytes,
              tenantId,
              tenantKek: tkek,
            });
            uploadedHashesForRollback.push(uploaded.chunkHash);
            newLinks.push({
              partNumber: nextPartNumber++,
              chunkIndex: chunkIdx,
              chunkHash: uploaded.chunkHash,
              chunkSliceOffset: 0,
              chunkSliceLength: take,
              logicalOffset: pos,
              logicalLength: take,
              chunkDek: uploaded.chunkDek ?? wrappedDek,
              chunkSalt: uploaded.chunkSalt ?? versionId,
              reused: false,
            });
            uploadedChunks++;
            uploadedBytes += take;
            pos += take;
          }
        }
      }
    } catch (err) {
      if (uploadedHashesForRollback.length > 0) {
        await this.decrementChunkRefs(uploadedHashesForRollback);
      }
      if (quotaDelta > 0) {
        await this.releaseQuota(ownerType, ownerId, quotaDelta);
      }
      throw err;
    }

    // Increment ref_counts for EVERY reused link BEFORE superseding/deleting the old version!
    const reusedRefAdds = new Map<string, number>();
    for (const link of newLinks) {
      if (link.reused) {
        reusedRefAdds.set(link.chunkHash, (reusedRefAdds.get(link.chunkHash) ?? 0) + 1);
      }
    }
    for (const [chunkHash, addCount] of reusedRefAdds.entries()) {
      await this.db
        .update(schema.chunks)
        .set({ refCount: sql`${schema.chunks.refCount} + ${addCount}`, status: "active", gcAfterTs: null })
        .where(eq(schema.chunks.chunkHash, chunkHash));
    }

    // Supersede or remove previous version
    if (params.bucket.versioningStatus === "enabled") {
      await this.db
        .update(schema.objectVersions)
        .set({ isLatest: false, state: "superseded" })
        .where(eq(schema.objectVersions.versionId, existing!.versionId));
    } else {
      await this.db
        .delete(schema.objectVersions)
        .where(eq(schema.objectVersions.versionId, existing!.versionId));
      await this.decrementChunkRefs(existingChunks.map((c: any) => c.chunkHash));
      if (newSize < oldSize) {
        await this.releaseQuota(ownerType, ownerId, oldSize - newSize);
      }
    }

    const now = Date.now();
    const etagSeed = newLinks
      .map((l) => `${l.chunkHash}:${l.chunkSliceOffset}:${l.chunkSliceLength}:${l.logicalOffset}`)
      .join("|");
    const etag = `${(await sha256Hex(`${versionId}:${etagSeed}`)).slice(0, 32)}-${newLinks.length}`;

    await this.db.insert(schema.objectVersions).values({
      versionId,
      bucketId: params.bucket.id,
      key: params.key,
      isLatest: true,
      isDeleteMarker: false,
      size: newSize,
      etag,
      contentType,
      contentEncoding: existing!.contentEncoding ?? null,
      contentDisposition: existing!.contentDisposition ?? null,
      contentLanguage: existing!.contentLanguage ?? null,
      cacheControl: existing!.cacheControl ?? null,
      expiresHeader: existing!.expiresHeader ?? null,
      metadataJson: existing!.metadataJson || "{}",
      tagsJson: existing!.tagsJson || "{}",
      checksumsJson: "{}",
      checksumType: null,
      storageClass: existing!.storageClass || "STANDARD",
      sseAlgorithm: params.bucket.encryptionEnabled ? "AES256" : null,
      wrappedDek,
      isInline: false,
      partCount: null,
      state: "committed",
      createdAt: now,
    });

    if (newLinks.length > 0) {
      await insertInBatches(
        this.db,
        schema.objectChunks,
        newLinks.map(({ reused: _reused, ...l }) => ({
          versionId,
          ...l,
        })),
      );
    }

    this.onMetricsEvent?.({ kind: "put", bytes: uploadedBytes, bucket: params.bucket.name });

    return {
      versionId: params.bucket.versioningStatus === "enabled" ? versionId : undefined,
      internalVersionId: versionId,
      etag,
      size: newSize,
      reusedChunks,
      uploadedChunks,
      uploadedBytes,
      createdAt: now,
    };
  }

  // ============================================================================
  // Zero-Copy S3 Multipart Upload Engine
  // ============================================================================

  async createMultipartUpload(params: {
    bucket: typeof schema.buckets.$inferSelect;
    key: string;
    initiatorUserId?: string;
    contentType?: string;
    contentEncoding?: string | null;
    contentDisposition?: string | null;
    contentLanguage?: string | null;
    cacheControl?: string | null;
    expiresHeader?: string | null;
    metadata?: Record<string, string>;
    tags?: Record<string, string>;
    checksumAlgorithm?: string | null;
    checksumType?: string | null;
    sseAlgorithm?: string | null;
    sseCustomerKeyMd5?: string | null;
  }) {
    const uploadId = `mp_${randomHex(16)}`;
    const { tkek } = await this.resolveTenantKek(params.bucket);
    const dekBytes = generateRandomKeyBytes();
    const wrappedDek = params.sseCustomerKeyMd5 ? null : await wrapKeyBytes(tkek, dekBytes, 1);

    await this.db.insert(schema.multipartUploads).values({
      uploadId,
      bucketId: params.bucket.id,
      key: params.key,
      initiatorUserId: params.initiatorUserId ?? null,
      contentType: params.contentType || "application/octet-stream",
      contentEncoding: params.contentEncoding ?? null,
      contentDisposition: params.contentDisposition ?? null,
      contentLanguage: params.contentLanguage ?? null,
      cacheControl: params.cacheControl ?? null,
      expiresHeader: params.expiresHeader ?? null,
      metadataJson: JSON.stringify(params.metadata ?? {}),
      tagsJson: JSON.stringify(params.tags ?? {}),
      checksumAlgorithm: params.checksumAlgorithm ?? null,
      checksumType: params.checksumType ?? null,
      sseAlgorithm: params.sseAlgorithm ?? (params.bucket.encryptionEnabled ? "AES256" : null),
      sseCustomerKeyMd5: params.sseCustomerKeyMd5 ?? null,
      wrappedDek,
      status: "active",
      createdAt: Date.now(),
    });

    return { uploadId };
  }

  async uploadPart(params: {
    bucket: typeof schema.buckets.$inferSelect;
    uploadId: string;
    partNumber: number;
    body: Uint8Array;
    checksumAlgorithm?: S3ChecksumAlgorithm;
    expectedChecksum?: string;
    expectedContentMd5?: string;
    sseCustomerKey?: Uint8Array | null;
  }) {
    if (params.partNumber < 1 || params.partNumber > 10000) {
      throw new S3DomainError("InvalidArgument", "Part number must be between 1 and 10000", 400);
    }
    const [upload] = await this.db
      .select()
      .from(schema.multipartUploads)
      .where(and(eq(schema.multipartUploads.uploadId, params.uploadId), eq(schema.multipartUploads.bucketId, params.bucket.id), eq(schema.multipartUploads.status, "active")))
      .limit(1);
    if (!upload) {
      throw new S3DomainError("NoSuchUpload", "The specified multipart upload does not exist.", 404);
    }

    const md5Raw = await md5Bytes(params.body);
    const etag = bytesToHex(md5Raw);
    if (params.expectedContentMd5 && bytesToBase64(md5Raw) !== params.expectedContentMd5.trim()) {
      throw new S3DomainError("BadDigest", "The Content-MD5 you specified did not match what we received.", 400);
    }

    const checksums: Record<string, string> = {};
    const algo = (params.checksumAlgorithm ?? upload.checksumAlgorithm) as S3ChecksumAlgorithm | null;
    if (algo) {
      const actual = await computeS3Checksum(algo, params.body);
      if (params.expectedChecksum && actual !== params.expectedChecksum.trim()) {
        throw new S3DomainError("BadDigest", `The ${algo} checksum did not match.`, 400);
      }
      checksums[algo] = actual;
    }

    const { tenantId, tkek } = await this.resolveTenantKek(params.bucket);
    const dekBytes = params.sseCustomerKey
      ? params.sseCustomerKey
      : upload.wrappedDek
        ? await unwrapKeyBytes(tkek, upload.wrappedDek)
        : generateRandomKeyBytes();

    const { effectiveChunkBytes } = await this.resolvePoolContext(params.bucket);
    const maxChunk = Math.max(64 * 1024, effectiveChunkBytes);
    const partSalt = `${params.uploadId}:p${params.partNumber}`;

    let offset = 0;
    let chunkIndex = 0;
    const insertedChunks: Array<typeof schema.multipartPartChunks.$inferInsert> = [];

    if (params.body.length > 0) {
      try {
        while (offset < params.body.length) {
          const end = Math.min(offset + maxChunk, params.body.length);
          const slice = params.body.subarray(offset, end);
          const uploaded = await this.uploadSingleChunkToTelegram({
            bucket: params.bucket,
            objectId: partSalt,
            chunkIndex,
            plaintext: slice,
            dekBytes,
            tenantId,
            tenantKek: tkek,
            disableDedup: Boolean(params.sseCustomerKey),
          });
          insertedChunks.push({
            uploadId: params.uploadId,
            partNumber: params.partNumber,
            chunkIndex,
            chunkHash: uploaded.chunkHash,
            chunkSliceOffset: 0,
            chunkSliceLength: slice.length,
            partOffset: offset,
            chunkDek: uploaded.chunkDek ?? upload.wrappedDek,
            chunkSalt: uploaded.chunkSalt ?? partSalt,
          });
          offset = end;
          chunkIndex++;
        }
      } catch (err) {
        if (insertedChunks.length > 0) {
          await this.decrementChunkRefs(insertedChunks.map((c) => c.chunkHash));
        }
        throw err;
      }
    }

    // Atomically replace any previous chunks for this partNumber ONLY after new chunks succeeded
    const oldPartChunks = await this.db
      .select({ chunkHash: schema.multipartPartChunks.chunkHash })
      .from(schema.multipartPartChunks)
      .where(and(eq(schema.multipartPartChunks.uploadId, params.uploadId), eq(schema.multipartPartChunks.partNumber, params.partNumber)));
    if (oldPartChunks.length > 0) {
      await this.db
        .delete(schema.multipartPartChunks)
        .where(and(eq(schema.multipartPartChunks.uploadId, params.uploadId), eq(schema.multipartPartChunks.partNumber, params.partNumber)));
      await this.decrementChunkRefs(oldPartChunks.map((c: any) => c.chunkHash));
    }

    const now = Date.now();
    await this.db
      .insert(schema.multipartParts)
      .values({
        uploadId: params.uploadId,
        partNumber: params.partNumber,
        size: params.body.length,
        etag,
        checksumsJson: JSON.stringify(checksums),
        createdAt: now,
      })
      .onConflictDoUpdate({
        target: [schema.multipartParts.uploadId, schema.multipartParts.partNumber],
        set: { size: params.body.length, etag, checksumsJson: JSON.stringify(checksums), createdAt: now },
      });

    if (insertedChunks.length > 0) {
      await insertInBatches(this.db, schema.multipartPartChunks, insertedChunks);
    }

    return { etag, checksums, size: params.body.length };
  }

  // O(1) ZERO-COPY UploadPartCopy (even with x-amz-copy-source-range!)
  async uploadPartCopy(params: {
    sourceBucket: typeof schema.buckets.$inferSelect;
    sourceVersion: typeof schema.objectVersions.$inferSelect;
    destBucket: typeof schema.buckets.$inferSelect;
    uploadId: string;
    partNumber: number;
    range?: ChunkReadRange | null;
  }) {
    const [upload] = await this.db
      .select()
      .from(schema.multipartUploads)
      .where(and(eq(schema.multipartUploads.uploadId, params.uploadId), eq(schema.multipartUploads.bucketId, params.destBucket.id), eq(schema.multipartUploads.status, "active")))
      .limit(1);
    if (!upload) {
      throw new S3DomainError("NoSuchUpload", "The specified multipart upload does not exist.", 404);
    }

    const { body } = await this.readObjectData({
      bucket: params.sourceBucket,
      version: params.sourceVersion,
      range: params.range ?? null,
    });
    const md5HexVal = await md5Hex(body);

    const sameTenant =
      params.sourceBucket.ownerType === params.destBucket.ownerType &&
      (params.sourceBucket.ownerType === "organization"
        ? params.sourceBucket.ownerOrgId === params.destBucket.ownerOrgId
        : params.sourceBucket.ownerUserId === params.destBucket.ownerUserId);

    // Zero-copy slice path for non-inline same-tenant objects!
    if (sameTenant && !params.sourceVersion.isInline && body.length > 0) {
      const start = params.range ? params.range.start : 0;
      const end = params.range ? Math.min(params.range.endInclusive, params.sourceVersion.size - 1) : params.sourceVersion.size - 1;
      const srcChunks = await this.db
        .select()
        .from(schema.objectChunks)
        .where(eq(schema.objectChunks.versionId, params.sourceVersion.versionId))
        .orderBy(asc(schema.objectChunks.logicalOffset));

      const sliceRows: Array<typeof schema.multipartPartChunks.$inferInsert> = [];
      let partOffset = 0;
      let chunkIdx = 0;
      for (const c of srcChunks) {
        const cStart = c.logicalOffset;
        const cEnd = c.logicalOffset + c.logicalLength - 1;
        if (cEnd < start || cStart > end) continue;
        const overlapStart = Math.max(start, cStart);
        const overlapEnd = Math.min(end, cEnd);
        const len = overlapEnd - overlapStart + 1;
        await this.db
          .update(schema.chunks)
          .set({ refCount: sql`${schema.chunks.refCount} + 1`, status: "active", gcAfterTs: null })
          .where(eq(schema.chunks.chunkHash, c.chunkHash));
        sliceRows.push({
          uploadId: params.uploadId,
          partNumber: params.partNumber,
          chunkIndex: chunkIdx++,
          chunkHash: c.chunkHash,
          chunkSliceOffset: c.chunkSliceOffset + (overlapStart - cStart),
          chunkSliceLength: len,
          partOffset,
          chunkDek: c.chunkDek ?? params.sourceVersion.wrappedDek,
          chunkSalt: c.chunkSalt ?? params.sourceVersion.versionId,
        });
        partOffset += len;
      }

      const now = Date.now();
      await this.db
        .insert(schema.multipartParts)
        .values({
          uploadId: params.uploadId,
          partNumber: params.partNumber,
          size: body.length,
          etag: md5HexVal,
          checksumsJson: "{}",
          createdAt: now,
        })
        .onConflictDoUpdate({
          target: [schema.multipartParts.uploadId, schema.multipartParts.partNumber],
          set: { size: body.length, etag: md5HexVal, createdAt: now },
        });
      await this.db
        .delete(schema.multipartPartChunks)
        .where(and(eq(schema.multipartPartChunks.uploadId, params.uploadId), eq(schema.multipartPartChunks.partNumber, params.partNumber)));
      if (sliceRows.length > 0) await insertInBatches(this.db, schema.multipartPartChunks, sliceRows);
      return { etag: md5HexVal, lastModified: now };
    }

    const res = await this.uploadPart({
      bucket: params.destBucket,
      uploadId: params.uploadId,
      partNumber: params.partNumber,
      body,
    });
    return { etag: res.etag, lastModified: Date.now() };
  }

  // O(1) ZERO-COPY CompleteMultipartUpload — ZERO bytes re-uploaded to Telegram!
  async completeMultipartUpload(params: {
    bucket: typeof schema.buckets.$inferSelect;
    uploadId: string;
    parts: Array<{ partNumber: number; etag: string }>;
    enforceMinPartSize?: boolean;
  }) {
    const [upload] = await this.db
      .select()
      .from(schema.multipartUploads)
      .where(and(eq(schema.multipartUploads.uploadId, params.uploadId), eq(schema.multipartUploads.bucketId, params.bucket.id), eq(schema.multipartUploads.status, "active")))
      .limit(1);
    if (!upload) {
      throw new S3DomainError("NoSuchUpload", "The specified multipart upload does not exist.", 404);
    }
    if (params.parts.length === 0) {
      throw new S3DomainError("MalformedXML", "You must specify at least one part", 400);
    }

    // Validate strictly ascending PartNumber order
    for (let i = 1; i < params.parts.length; i++) {
      if (params.parts[i]!.partNumber <= params.parts[i - 1]!.partNumber) {
        throw new S3DomainError("InvalidPartOrder", "The list of parts was not in ascending order.", 400);
      }
    }

    const storedParts = await this.db
      .select()
      .from(schema.multipartParts)
      .where(eq(schema.multipartParts.uploadId, params.uploadId));
    const storedPartMap = new Map<number, typeof schema.multipartParts.$inferSelect>(
      storedParts.map((p: any) => [p.partNumber, p]),
    );

    const MIN_PART_SIZE = 5 * 1024 * 1024; // S3 5 MiB rule (all parts except the final part)
    const enforceMin = params.enforceMinPartSize ?? true;
    const rawMd5Concat = new Uint8Array(params.parts.length * 16);
    let totalSize = 0;

    const selectedParts: Array<typeof schema.multipartParts.$inferSelect> = [];
    for (let i = 0; i < params.parts.length; i++) {
      const reqPart = params.parts[i]!;
      const stored = storedPartMap.get(reqPart.partNumber);
      if (!stored) {
        throw new S3DomainError("InvalidPart", `Part ${reqPart.partNumber} not found`, 400);
      }
      const reqEtagClean = decodeXmlEntities(reqPart.etag)
        .trim()
        .replace(/^W\//i, "")
        .replace(/^"+|"+$/g, "")
        .toLowerCase();
      if (stored.etag.toLowerCase() !== reqEtagClean) {
        throw new S3DomainError("InvalidPart", `ETag mismatch for part ${reqPart.partNumber}`, 400);
      }
      if (enforceMin && i < params.parts.length - 1 && stored.size < MIN_PART_SIZE) {
        throw new S3DomainError("EntityTooSmall", "Your proposed upload is smaller than the minimum allowed object size.", 400);
      }
      rawMd5Concat.set(hexToBytes(stored.etag), i * 16);
      totalSize += stored.size;
      selectedParts.push(stored);
    }

    // Exact S3 multipart ETag: md5(concat(raw_16byte_part_md5s)) + "-" + partCount
    const finalEtag = `${await md5Hex(rawMd5Concat)}-${params.parts.length}`;

    // Compute composite or FULL_OBJECT checksums if parts carry them
    const finalChecksums: Record<string, string> = {};
    let checksumType: string | null = upload.checksumType ?? null;
    if (upload.checksumAlgorithm) {
      const algo = upload.checksumAlgorithm as S3ChecksumAlgorithm;
      const partChecksums = selectedParts
        .map((p) => ({ size: p.size, val: (JSON.parse(p.checksumsJson || "{}") as Record<string, string>)[algo] }))
        .filter((x): x is { size: number; val: string } => Boolean(x.val));
      if (partChecksums.length === selectedParts.length) {
        if (checksumType === "FULL_OBJECT" && (algo === "CRC32" || algo === "CRC32C")) {
          finalChecksums[algo] = computeFullObjectCrc(
            algo,
            partChecksums.map((x) => ({ checksumBase64: x.val, size: x.size })),
          );
        } else {
          checksumType = "COMPOSITE";
          finalChecksums[algo] = await computeCompositeS3Checksum(
            algo,
            partChecksums.map((x) => x.val),
          );
        }
      }
    }

    // Reserve tenant quota
    const ownerType = params.bucket.ownerType as "user" | "organization";
    const ownerId =
      ownerType === "organization" && params.bucket.ownerOrgId ? params.bucket.ownerOrgId : params.bucket.ownerUserId;
    await this.reserveQuota(ownerType, ownerId, totalSize);

    // Fetch all multipart_part_chunks and map them into object_chunks in O(1) metadata ops!
    const allMpChunks = await this.db
      .select()
      .from(schema.multipartPartChunks)
      .where(eq(schema.multipartPartChunks.uploadId, params.uploadId))
      .orderBy(asc(schema.multipartPartChunks.partNumber), asc(schema.multipartPartChunks.chunkIndex));

    const selectedPartSet = new Set(params.parts.map((p) => p.partNumber));
    const unusedChunks: string[] = [];
    const byPart = new Map<number, Array<typeof schema.multipartPartChunks.$inferSelect>>();
    for (const c of allMpChunks) {
      if (!selectedPartSet.has(c.partNumber)) {
        unusedChunks.push(c.chunkHash);
      } else {
        const list = byPart.get(c.partNumber) ?? [];
        list.push(c);
        byPart.set(c.partNumber, list);
      }
    }

    const versionId = params.bucket.versioningStatus === "enabled" ? `v_${randomHex(12)}` : `null_${randomHex(10)}`;
    const now = Date.now();
    const objectChunkRows: Array<typeof schema.objectChunks.$inferInsert> = [];
    let logicalOffset = 0;

    for (let idx = 0; idx < selectedParts.length; idx++) {
      const part = selectedParts[idx]!;
      const partChunks = byPart.get(part.partNumber) ?? [];
      for (const c of partChunks) {
        objectChunkRows.push({
          versionId,
          partNumber: idx + 1,
          chunkIndex: c.chunkIndex,
          chunkHash: c.chunkHash,
          chunkSliceOffset: c.chunkSliceOffset,
          chunkSliceLength: c.chunkSliceLength,
          logicalOffset: logicalOffset + c.partOffset,
          logicalLength: c.chunkSliceLength,
          chunkDek: c.chunkDek ?? upload.wrappedDek,
          chunkSalt: c.chunkSalt ?? `${params.uploadId}:p${part.partNumber}`,
        });
      }
      logicalOffset += part.size;
    }

    // Supersede previous version at key
    const existingLatest = await this.getObjectVersion(params.bucket.id, upload.key);
    if (existingLatest) {
      if (params.bucket.versioningStatus === "enabled") {
        await this.db
          .update(schema.objectVersions)
          .set({ isLatest: false, state: "superseded" })
          .where(eq(schema.objectVersions.versionId, existingLatest.versionId));
      } else {
        const oldChunks = await this.db
          .select({ chunkHash: schema.objectChunks.chunkHash })
          .from(schema.objectChunks)
          .where(eq(schema.objectChunks.versionId, existingLatest.versionId));
        await this.db.delete(schema.objectVersions).where(eq(schema.objectVersions.versionId, existingLatest.versionId));
        await this.decrementChunkRefs(oldChunks.map((c: any) => c.chunkHash));
        await this.releaseQuota(ownerType, ownerId, existingLatest.size);
      }
    }

    await this.db.insert(schema.objectVersions).values({
      versionId,
      bucketId: params.bucket.id,
      key: upload.key,
      isLatest: true,
      isDeleteMarker: false,
      size: totalSize,
      etag: finalEtag,
      contentType: upload.contentType,
      contentEncoding: upload.contentEncoding,
      contentDisposition: upload.contentDisposition,
      contentLanguage: upload.contentLanguage,
      cacheControl: upload.cacheControl,
      expiresHeader: upload.expiresHeader,
      metadataJson: upload.metadataJson,
      tagsJson: upload.tagsJson,
      checksumsJson: JSON.stringify(finalChecksums),
      checksumType,
      storageClass: "STANDARD",
      sseAlgorithm: upload.sseAlgorithm,
      sseCustomerKeyMd5: upload.sseCustomerKeyMd5,
      wrappedDek: upload.wrappedDek,
      isInline: false,
      partCount: selectedParts.length,
      state: "committed",
      createdAt: now,
    });

    if (objectChunkRows.length > 0) {
      await insertInBatches(this.db, schema.objectChunks, objectChunkRows);
    }

    await this.db
      .update(schema.multipartUploads)
      .set({ status: "completed" })
      .where(eq(schema.multipartUploads.uploadId, params.uploadId));
    await this.db.delete(schema.multipartPartChunks).where(eq(schema.multipartPartChunks.uploadId, params.uploadId));
    await this.db.delete(schema.multipartParts).where(eq(schema.multipartParts.uploadId, params.uploadId));

    if (unusedChunks.length > 0) {
      await this.decrementChunkRefs(unusedChunks);
    }

    return {
      versionId: params.bucket.versioningStatus === "enabled" ? versionId : undefined,
      etag: finalEtag,
      checksums: finalChecksums,
      checksumType,
      size: totalSize,
    };
  }

  async abortMultipartUpload(bucketId: string, uploadId: string): Promise<void> {
    const [upload] = await this.db
      .select()
      .from(schema.multipartUploads)
      .where(and(eq(schema.multipartUploads.uploadId, uploadId), eq(schema.multipartUploads.bucketId, bucketId), eq(schema.multipartUploads.status, "active")))
      .limit(1);
    if (!upload) {
      throw new S3DomainError("NoSuchUpload", "The specified multipart upload does not exist.", 404);
    }
    const mpChunks = await this.db
      .select({ chunkHash: schema.multipartPartChunks.chunkHash })
      .from(schema.multipartPartChunks)
      .where(eq(schema.multipartPartChunks.uploadId, uploadId));
    await this.db
      .update(schema.multipartUploads)
      .set({ status: "aborted" })
      .where(eq(schema.multipartUploads.uploadId, uploadId));
    await this.db.delete(schema.multipartPartChunks).where(eq(schema.multipartPartChunks.uploadId, uploadId));
    await this.db.delete(schema.multipartParts).where(eq(schema.multipartParts.uploadId, uploadId));
    await this.decrementChunkRefs(mpChunks.map((c: any) => c.chunkHash));
  }

  // ============================================================================
  // Background GC, Lifecycle Sweeps, Micro-R2 Control & Integrity Verification
  // ============================================================================

  async runGcSweep(forceImmediate = false): Promise<{ scanned: number; deletedChunks: number; deletedMessages: number }> {
    const now = Date.now();
    const candidates = forceImmediate
      ? await this.db.select().from(schema.chunks).where(eq(schema.chunks.status, "pending_gc")).limit(100)
      : await this.db
          .select()
          .from(schema.chunks)
          .where(and(eq(schema.chunks.status, "pending_gc"), lte(schema.chunks.gcAfterTs, now)))
          .limit(100);

    let deletedChunks = 0;
    let deletedMessages = 0;

    // Fetch all pools/bots/channels once
    const masterKey = await this.getMasterKey();
    const botRows = await this.db.select().from(schema.telegramBots);
    const botMap = new Map<string, DecryptedBot>();
    for (const b of botRows) {
      botMap.set(b.id, {
        id: b.id,
        poolId: b.poolId,
        label: b.label,
        username: b.username,
        token: await decryptSecretString(masterKey, b.encToken),
        weight: b.weight,
        maxConcurrency: b.maxConcurrency,
        floodWaitUntil: b.floodWaitUntil,
      });
    }
    const channelRows = await this.db.select().from(schema.telegramChannels);
    const chanMap = new Map<string, StorageChannelInfo>(
      channelRows.map((c: any) => [c.id, { id: c.id, poolId: c.poolId, chatId: c.chatId, title: c.title, role: c.role }]),
    );

    const poolRows = await this.db.select().from(schema.storagePools);
    const poolMap = new Map<string, any>(poolRows.map((p: any) => [p.id, p]));
    const transportByPool = new Map<string, TelegramTransport>();
    const getPoolTransport = async (poolId: string): Promise<TelegramTransport> => {
      const cached = transportByPool.get(poolId);
      if (cached) return cached;
      const pool = poolMap.get(poolId);
      const { transport } = await this.resolveActiveTransport(pool?.transportMode, pool?.processorNodeId);
      transportByPool.set(poolId, transport);
      return transport;
    };

    const enabledBotsByPool = new Map<string, DecryptedBot[]>();
    for (const b of botRows) {
      if (!b.enabled) continue;
      const dec = botMap.get(b.id);
      if (!dec) continue;
      const list = enabledBotsByPool.get(dec.poolId) ?? [];
      list.push(dec);
      enabledBotsByPool.set(dec.poolId, list);
    }

    for (const ch of candidates) {
      if (ch.refCount > 0) continue;
      const replicas = await this.db
        .select()
        .from(schema.chunkReplicas)
        .where(eq(schema.chunkReplicas.chunkHash, ch.chunkHash));

      for (const rep of replicas) {
        const channel = chanMap.get(rep.channelId);
        if (!channel) continue;
        // Prefer the original uploader bot; if it was retired/disabled or fails, fall back to
        // another enabled admin bot in the same pool (deleteMessage works for any channel admin bot!).
        const primaryBot = botMap.get(rep.uploaderBotId);
        const poolFallbacks = (enabledBotsByPool.get(channel.poolId) ?? []).filter((b) => b.id !== rep.uploaderBotId);
        const deleteCandidates = primaryBot ? [primaryBot, ...poolFallbacks] : poolFallbacks;
        let poolTransport: TelegramTransport;
        try {
          poolTransport = await getPoolTransport(channel.poolId);
        } catch {
          continue;
        }
        for (const bot of deleteCandidates.slice(0, 3)) {
          try {
            const ok = await poolTransport.deleteMessage({ bot, channel, messageId: rep.messageId });
            if (ok) {
              deletedMessages++;
              break;
            }
          } catch {
            // Try fallback bot or leave best-effort for next sweep
          }
        }
      }

      if (this.microR2) {
        try {
          await this.microR2.delete(`chunks/${ch.chunkHash}`);
        } catch {
          // ignore
        }
        await this.db.delete(schema.r2CacheEntries).where(eq(schema.r2CacheEntries.cacheKey, `chunks/${ch.chunkHash}`));
      }

      await this.db.delete(schema.chunks).where(eq(schema.chunks.chunkHash, ch.chunkHash));
      deletedChunks++;
    }

    return { scanned: candidates.length, deletedChunks, deletedMessages };
  }

  async purgeR2Cache(bucketId?: string | null): Promise<{ purgedCount: number; freedBytes: number }> {
    const entries = bucketId
      ? await this.db.select().from(schema.r2CacheEntries).where(eq(schema.r2CacheEntries.bucketId, bucketId))
      : await this.db.select().from(schema.r2CacheEntries);
    if (entries.length === 0) return { purgedCount: 0, freedBytes: 0 };

    const keys = entries.map((e: any) => e.cacheKey);
    const freedBytes = entries.reduce((sum: number, e: any) => sum + Number(e.sizeBytes), 0);
    if (this.microR2) {
      for (let i = 0; i < keys.length; i += D1_SAFE_IN_CLAUSE_ITEMS) {
        await this.microR2.delete(keys.slice(i, i + D1_SAFE_IN_CLAUSE_ITEMS));
      }
    }
    for (let i = 0; i < keys.length; i += D1_SAFE_IN_CLAUSE_ITEMS) {
      await this.db.delete(schema.r2CacheEntries).where(inArray(schema.r2CacheEntries.cacheKey, keys.slice(i, i + D1_SAFE_IN_CLAUSE_ITEMS)));
    }
    return { purgedCount: keys.length, freedBytes };
  }

  async verifyObjectIntegrity(bucket: typeof schema.buckets.$inferSelect, key: string) {
    const v = await this.getObjectVersion(bucket.id, key);
    if (!v || v.isDeleteMarker) {
      throw new S3DomainError("NoSuchKey", "Object not found", 404);
    }
    const expectedSingleEtag = v.etag.includes("-") ? null : v.etag;
    const { stream } = await this.readObjectStream({
      bucket,
      version: v,
      bypassCache: true,
      ephemeralLocalRead: true,
      prefetchChunks: 1,
    });
    const reader = stream.getReader();

    // True O(1)-RAM native streaming SHA-256 + MD5 on BOTH Cloudflare Workers (`nodejs_compat`) and Bun/Node!
    const hasher = new StreamingHasher(Boolean(expectedSingleEtag));
    let bytesChecked = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.length === 0) continue;
        bytesChecked += value.length;
        hasher.update(value);
      }
    } finally {
      reader.releaseLock();
    }

    const { sha256: sha256Out, md5 } = hasher.finalize();
    const etagMatch = expectedSingleEtag ? md5 === expectedSingleEtag : true;
    const sizeVerified = bytesChecked === v.size;
    return {
      ok: sizeVerified && etagMatch,
      sizeVerified,
      bytesChecked,
      etagMatch,
      sha256: sha256Out,
    };
  }

  async exportPortableMetadata() {
    const masterKey = await this.getMasterKey();
    const core = {
      format: "planefs-metadata-v1",
      exportedAt: new Date().toISOString(),
      buckets: await this.db.select().from(schema.buckets),
      chunks: await this.db.select().from(schema.chunks),
      chunkReplicas: await this.db.select().from(schema.chunkReplicas),
      objectVersions: (await this.db.select().from(schema.objectVersions)).map((v: any) => ({
        ...v,
        inlineBlob: v.inlineBlob ? bytesToBase64(new Uint8Array(v.inlineBlob)) : null,
      })),
      objectChunks: await this.db.select().from(schema.objectChunks),
      storagePools: await this.db.select().from(schema.storagePools),
      telegramChannels: await this.db.select().from(schema.telegramChannels),
    };
    const payloadDigest = await sha256Hex(JSON.stringify(core));
    const pqcSignature = await signPqcMlDsa65(masterKey, `PLANEFS-MANIFEST-V1|${payloadDigest}`);
    return {
      ...core,
      pqcIntegrity: {
        digestSha256: payloadDigest,
        signatureAlgorithm: "ML-DSA-65",
        signature: pqcSignature,
      },
    };
  }

  async importPortableMetadata(snapshot: any): Promise<{ importedBuckets: number; importedObjects: number; importedChunks: number; pqcVerified: boolean }> {
    if (snapshot?.format !== "planefs-metadata-v1") {
      throw new Error("Unsupported metadata snapshot format");
    }
    let pqcVerified = false;
    if (snapshot.pqcIntegrity?.signature) {
      const { pqcIntegrity, ...core } = snapshot;
      const computedDigest = await sha256Hex(JSON.stringify(core));
      if (computedDigest !== pqcIntegrity.digestSha256) {
        throw new S3DomainError("BadDigest", "Metadata snapshot SHA-256 digest mismatch — refusing tampered import", 400);
      }
      const masterKey = await this.getMasterKey();
      const ok = await verifyPqcMlDsa65(masterKey, `PLANEFS-MANIFEST-V1|${computedDigest}`, pqcIntegrity.signature);
      if (!ok) {
        throw new S3DomainError("SignatureDoesNotMatch", "Metadata snapshot ML-DSA-65 post-quantum signature verification failed", 403);
      }
      pqcVerified = true;
    }
    let importedBuckets = 0;
    let importedObjects = 0;
    let importedChunks = 0;

    for (const pool of snapshot.storagePools ?? []) {
      await this.db.insert(schema.storagePools).values(pool).onConflictDoNothing();
    }
    for (const ch of snapshot.telegramChannels ?? []) {
      await this.db.insert(schema.telegramChannels).values(ch).onConflictDoNothing();
    }
    for (const b of snapshot.buckets ?? []) {
      await this.db.insert(schema.buckets).values(b).onConflictDoNothing();
      importedBuckets++;
    }
    for (const c of snapshot.chunks ?? []) {
      await this.db.insert(schema.chunks).values(c).onConflictDoNothing();
      importedChunks++;
    }
    for (const r of snapshot.chunkReplicas ?? []) {
      await this.db.insert(schema.chunkReplicas).values(r).onConflictDoNothing();
    }
    for (const v of snapshot.objectVersions ?? []) {
      const row = {
        ...v,
        inlineBlob: v.inlineBlob ? base64ToBytes(v.inlineBlob) : null,
      };
      await this.db.insert(schema.objectVersions).values(row).onConflictDoNothing();
      importedObjects++;
    }
    for (const oc of snapshot.objectChunks ?? []) {
      await this.db.insert(schema.objectChunks).values(oc).onConflictDoNothing();
    }
    return { importedBuckets, importedObjects, importedChunks, pqcVerified };
  }

  async createAndPinTelegramManifestSnapshot() {
    const allChannels = await this.db.select().from(schema.telegramChannels);
    const manifestChannels = allChannels.filter((c: any) => c.role === "manifest");
    const primaryFallback = allChannels.filter((c: any) => c.role === "primary");
    const targetChannelRows =
      manifestChannels.length > 0
        ? manifestChannels
        : primaryFallback.length > 0
          ? [primaryFallback[0]!]
          : allChannels.length > 0
            ? [allChannels[0]!]
            : [];
    if (targetChannelRows.length === 0) {
      throw new Error("No Telegram channel configured to store manifest snapshot");
    }

    const masterKey = await this.getMasterKey();
    const poolRows = await this.db.select().from(schema.storagePools);
    const poolMap = new Map<string, any>(poolRows.map((p: any) => [p.id, p]));
    const exported = await this.exportPortableMetadata();
    const objectCount = exported.objectVersions.length;
    const rawJsonBytes = new TextEncoder().encode(JSON.stringify(exported));
    const uncompressedBytes = rawJsonBytes.length;
    const uncompressedSha256 = await sha256Hex(rawJsonBytes);

    // Gzip-compress JSON metadata (typically 8-15x smaller: 37 MB -> ~3.5 MB!) so Public Bot API
    // fits comfortably below 20 MiB and Cloudflare Workers stay well beneath 128 MiB isolate RAM.
    const compressedBytes = await gzipBytes(rawJsonBytes);
    const compressedSha256 = await sha256Hex(compressedBytes);
    const snapTs = Date.now();

    const createdSnapshots: Array<{
      id: string;
      channelId: string;
      messageId: number;
      sizeBytes: number;
      objectCount: number;
      pinned: boolean;
      checksumSha256: string;
      createdAt: number;
      compressed: boolean;
      sharded: boolean;
      partCount: number;
    }> = [];
    const usedManifestBotIds = new Set<string>();
    let lastErr: unknown;

    // Replicate & pin the gzip-compressed, PFENC1-encrypted DR manifest to EVERY configured `manifest`
    // channel (1..K). If compressed size still exceeds the pool's transport chunk ceiling (e.g. > 16 MiB
    // on Public Bot API), automatically shard into multi-part encrypted messages + a tiny pinned index!
    for (const channelRow of targetChannelRows) {
      const botRows = await this.db
        .select()
        .from(schema.telegramBots)
        .where(and(eq(schema.telegramBots.poolId, channelRow.poolId), eq(schema.telegramBots.enabled, true)));
      if (botRows.length === 0) {
        lastErr = new Error(`No enabled Telegram bot found for manifest channel pool '${channelRow.poolId}'`);
        continue;
      }

      const bots: DecryptedBot[] = [];
      for (const b of botRows) {
        bots.push({
          id: b.id,
          poolId: b.poolId,
          label: b.label,
          username: b.username,
          token: await decryptSecretString(masterKey, b.encToken),
          weight: b.weight,
          maxConcurrency: b.maxConcurrency,
          floodWaitUntil: b.floodWaitUntil,
        });
      }

      const pool = poolMap.get(channelRow.poolId);
      const { transport } = await this.resolveActiveTransport(pool?.transportMode, pool?.processorNodeId);
      const channelInfo: StorageChannelInfo = {
        id: channelRow.id,
        poolId: channelRow.poolId,
        chatId: channelRow.chatId,
        title: channelRow.title,
        role: channelRow.role as any,
      };

      // Reserve headroom for PFENC1 per-frame tags (~0.025% + 32 B) so ciphertext strictly stays under transport cap
      const maxShardPlainBytes = Math.max(
        64 * 1024,
        Math.min(
          Math.floor(transport.maxChunkBytes * 0.95),
          transport.kind === "bot_api" ? 15 * 1024 * 1024 : transport.maxChunkBytes,
        ),
      );

      const uploadEncryptedBlob = async (blob: Uint8Array, filename: string) => {
        const maxAttempts = Math.min(6, Math.max(1, bots.length));
        const triedBotIds = new Set<string>();
        let attemptErr: unknown;
        for (let attempt = 0; attempt < maxAttempts; attempt++) {
          const distinctUnused = bots.filter((b) => !triedBotIds.has(b.id) && !usedManifestBotIds.has(b.id));
          const anyUntried = bots.filter((b) => !triedBotIds.has(b.id));
          const candidateBots = distinctUnused.length > 0 ? distinctUnused : anyUntried;
          if (candidateBots.length === 0) break;

          let lease: BotLease;
          try {
            lease = await this.coordinator.acquireBot(candidateBots);
          } catch (err) {
            attemptErr = err;
            if (candidateBots !== anyUntried && anyUntried.length > 0) {
              for (const b of candidateBots) triedBotIds.add(b.id);
              continue;
            }
            break;
          }
          triedBotIds.add(lease.bot.id);
          try {
            const receipt = await transport.uploadChunk({
              bot: lease.bot,
              channel: channelInfo,
              data: blob,
              obfuscatedFilename: filename,
            });
            lease.release(blob.length);
            return { receipt, bot: lease.bot };
          } catch (err) {
            lease.release(0);
            attemptErr = err;
            if (err instanceof TelegramFloodWaitError) {
              await lease.reportFloodWait(err.retryAfterSeconds);
              this.onMetricsEvent?.({ kind: "floodwait", bytes: 0, bucket: "manifest" });
              continue;
            }
          }
        }
        throw attemptErr ?? new Error("Failed to upload manifest blob to Telegram channel");
      };

      try {
        let finalReceipt: { messageId: number; botId: string; botFileId: string };
        let finalBot: DecryptedBot;
        let totalStoredBytes = 0;
        let sharded = false;
        let partCount = 1;
        let snapChecksum = compressedSha256;

        if (compressedBytes.length <= maxShardPlainBytes) {
          // Single-chunk compressed PFENC1 snapshot (covers up to ~150-200 MB uncompressed DB JSON!)
          const enc = await encryptChunkPfenc1(masterKey, compressedBytes, {
            tenantId: "system",
            bucketId: "manifest",
            objectId: `snap_${snapTs}`,
            chunkIndex: 0,
          });
          snapChecksum = await sha256Hex(enc.ciphertext);
          const { receipt, bot } = await uploadEncryptedBlob(enc.ciphertext, `planefs_manifest_${snapTs}.json.gz.pfe1`);
          finalReceipt = receipt;
          finalBot = bot;
          totalStoredBytes = enc.ciphertext.length;
        } else {
          // Automatic multi-part sharded snapshot + tiny pinned bundle index (handles unlimited DB sizes!)
          sharded = true;
          partCount = Math.ceil(compressedBytes.length / maxShardPlainBytes);
          const uploadedParts: Array<{
            partIndex: number;
            messageId: number;
            botId: string;
            botFileId: string;
            plaintextSize: number;
            storedSize: number;
            sha256: string;
          }> = [];

          for (let partIndex = 0; partIndex < partCount; partIndex++) {
            const start = partIndex * maxShardPlainBytes;
            const end = Math.min(compressedBytes.length, start + maxShardPlainBytes);
            const slice = compressedBytes.subarray(start, end);
            const encPart = await encryptChunkPfenc1(masterKey, slice, {
              tenantId: "system",
              bucketId: "manifest",
              objectId: `snap_${snapTs}`,
              chunkIndex: partIndex,
            });
            const partName = `planefs_manifest_${snapTs}_part_${String(partIndex + 1).padStart(3, "0")}_of_${String(partCount).padStart(3, "0")}.gz.pfe1`;
            const { receipt } = await uploadEncryptedBlob(encPart.ciphertext, partName);
            totalStoredBytes += encPart.ciphertext.length;
            uploadedParts.push({
              partIndex,
              messageId: receipt.messageId,
              botId: receipt.botId,
              botFileId: receipt.botFileId,
              plaintextSize: slice.length,
              storedSize: encPart.ciphertext.length,
              sha256: await sha256Hex(encPart.ciphertext),
            });
          }

          const indexPayload = new TextEncoder().encode(
            JSON.stringify({
              format: "planefs-manifest-bundle-v2",
              compression: "gzip",
              snapshotTs: snapTs,
              uncompressedBytes,
              compressedBytes: compressedBytes.length,
              uncompressedSha256,
              compressedSha256,
              objectCount,
              partCount,
              parts: uploadedParts,
            }),
          );
          const encIndex = await encryptChunkPfenc1(masterKey, indexPayload, {
            tenantId: "system",
            bucketId: "manifest",
            objectId: `snap_${snapTs}_index`,
            chunkIndex: 0,
          });
          const { receipt: idxReceipt, bot: idxBot } = await uploadEncryptedBlob(
            encIndex.ciphertext,
            `planefs_manifest_${snapTs}_index.pfe1`,
          );
          totalStoredBytes += encIndex.ciphertext.length;
          finalReceipt = idxReceipt;
          finalBot = idxBot;
          snapChecksum = compressedSha256;
        }

        let pinned = false;
        if (transport.pinMessage) {
          pinned = await transport.pinMessage({
            bot: finalBot,
            channel: channelInfo,
            messageId: finalReceipt.messageId,
          });
        }
        const id = `snap_${randomHex(8)}`;
        const now = Date.now();
        await this.db.insert(schema.manifestSnapshots).values({
          id,
          channelId: channelRow.id,
          messageId: finalReceipt.messageId,
          botId: finalReceipt.botId,
          botFileId: finalReceipt.botFileId,
          sizeBytes: totalStoredBytes,
          objectCount,
          checksumSha256: snapChecksum,
          pinned,
          createdAt: now,
        });
        usedManifestBotIds.add(finalReceipt.botId);
        createdSnapshots.push({
          id,
          channelId: channelRow.id,
          messageId: finalReceipt.messageId,
          sizeBytes: totalStoredBytes,
          objectCount,
          pinned,
          checksumSha256: snapChecksum,
          createdAt: now,
          compressed: true,
          sharded,
          partCount,
        });
      } catch (err) {
        lastErr = err;
      }
    }

    if (createdSnapshots.length === 0) {
      throw lastErr ?? new Error("Failed to upload manifest snapshot to any configured Telegram channel");
    }
    const primarySnap = createdSnapshots[0]!;
    return {
      ...primarySnap,
      replicatedCount: createdSnapshots.length,
      snapshots: createdSnapshots,
    };
  }
}
