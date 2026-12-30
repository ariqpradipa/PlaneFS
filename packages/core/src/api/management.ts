// Internal PlaneFS Management REST API (/_planefs/api/v1/*) + Live SSE Telemetry Stream
// Authenticated via Better Auth sessions (cookie or CLI Bearer) OR @better-auth/api-key REST tokens.
// Uses disableCookieCache: true on sensitive mutations for immediate revocation & ban enforcement!

import {
  addProcessorNodeSchema,
  addTelegramBotSchema,
  addTelegramChannelSchema,
  CorsConfigError,
  createBucketSchema,
  createS3KeySchema,
  createScopedTokenSchema,
  createStorageMigrationSchema,
  createStoragePoolSchema,
  type DeploymentProfile,
  type GatewayCredentialKind,
  normalizeCorsRules,
  type ObjectDetailDTO,
  type OverviewMetricsDTO,
  type SystemStatusDTO,
  updateQuotaSchema,
  updateStoragePoolSchema,
  parseStoredCorsRules,
  updateSystemSettingsSchema,
} from "@planefs/contracts";
import { and, asc, desc, eq, gte, inArray, isNull, or, sql, type SQL } from "drizzle-orm";
import { Hono } from "hono";
import type { PlanefsAuth } from "../auth/create-auth.js";
import {
  type BucketOperationPermission,
  canManageWorkspace,
  hasPermission,
  isBucketAllowedByToken,
  isInstanceAdmin,
  isKeyPrefixAllowedByToken,
  listAuthorizedBuckets,
  type ResolvedPrincipal,
  resolveAuthorizedBucket,
  resolveRequestPrincipal,
} from "../auth/rbac.js";
import { createS3AccessKeyRecord } from "../auth/s3-keys.js";
import { randomHex } from "../crypto/hash.js";
import { getPqcPublicKeyFingerprints, PQC_SUITE_INFO } from "../crypto/pqc.js";
import {
  decryptSecretString,
  encryptSecretString,
  generateRandomKeyBytes,
  normalizeMasterKey,
  unwrapKeyBytes,
  wrapKeyBytes,
} from "../crypto/pfenc.js";
import { chunkForD1In, sqlContainsInsensitive, sqlPrefixMatch } from "../db/prefix-match.js";
import * as schema from "../db/schema.sqlite.js";
import { generatePresignedUrl } from "../s3/sigv4.js";
import {
  appendSignedAuditLog,
  resolvePublicRequestOrigin,
  validateOutboundUrlForSsrf,
  verifyAuditLogChain,
} from "../security/hardening.js";
import { detectMediaKind, isHlsPlaylistKey, resolveStreamingContentType, signStreamToken } from "../media/mime.js";
import { S3DomainError, type PlanefsStorageEngine } from "../storage/engine.js";
import { StorageMigrationManager } from "../storage/migrations.js";
import { BotApiTransport, logOutFromCloudBotApi } from "../telegram/bot-api.js";
import { RustEngineTransport } from "../telegram/engine-client.js";
import type { DecryptedBot, StorageChannelInfo } from "../telegram/types.js";
import {
  addOrInviteWorkspaceMember,
  buildWhoAmIDto,
  ControlPlaneError,
  copyObjectZeroCopy,
  createScopedToken,
  createWorkspace,
  getOrCreateTenantSignerKey,
  getWorkspaceDetail,
  listAdminUsersPaginated,
  listScopedAuditLogsPaginated,
  listScopedTokensPaginated,
  listWorkspaceMembersPaginated,
  listWorkspacesPaginated,
  patchObjectRangesZeroCopy,
  readObjectInline,
  removeWorkspaceMember,
  renamePrefixZeroCopy,
  revokeScopedToken,
  setAdminUserBanned,
  setAdminUserRole,
  setScopedTokenEnabled,
  updateWorkspaceMemberRole,
  uploadObjectInline,
} from "./control-plane.js";
import {
  createGatewayCredential,
  createIscsiLun,
  createIscsiSnapshot,
  createNfsExport,
  deleteIscsiLun,
  deleteIscsiSnapshot,
  deleteNfsExport,
  type GatewayControlPlaneDeps,
  getGatewaySummary,
  getGatewaySyncBundle,
  handleIscsiLease,
  listGatewayCredentialsPaginated,
  listIscsiLunsPaginated,
  listIscsiSnapshotsPaginated,
  listNfsExportsPaginated,
  revokeGatewayCredential,
  updateGatewayCredential,
  updateIscsiLun,
  updateNfsExport,
} from "./gateways.js";
import { buildPaginationMeta, paginateArray, parsePaginationParams } from "./pagination.js";

export interface LiveTelemetryBucketPoint {
  bucket: string;
  telegramEgressBytes: number;
  r2CacheEgressBytes: number;
  ingressBytes: number;
  s3Ops: number;
}

export interface LiveTelemetryTracker {
  recordEngineEvent: (ev: {
    kind: "put" | "get" | "delete" | "cache_hit" | "telegram_hit" | "floodwait";
    bytes: number;
    bucket?: string;
  }) => void;
  recordS3Op: () => void;
  getSixBucketSeries: (nowMs?: number) => LiveTelemetryBucketPoint[];
  getCacheHitRatio: () => number | null;
}

export function createLiveTelemetryTracker(): LiveTelemetryTracker {
  interface HourSlot {
    ingressBytes: number;
    telegramEgressBytes: number;
    r2CacheEgressBytes: number;
    s3Ops: number;
    cacheHits: number;
    telegramHits: number;
  }

  const HOUR_MS = 3_600_000;
  const slots = new Map<number, HourSlot>();

  const getSlot = (nowMs = Date.now()): HourSlot => {
    const key = Math.floor(nowMs / HOUR_MS);
    let slot = slots.get(key);
    if (!slot) {
      slot = {
        ingressBytes: 0,
        telegramEgressBytes: 0,
        r2CacheEgressBytes: 0,
        s3Ops: 0,
        cacheHits: 0,
        telegramHits: 0,
      };
      slots.set(key, slot);
      // Prune slots older than 48h to keep memory strictly bounded
      const minKey = key - 48;
      for (const k of slots.keys()) {
        if (k < minKey) slots.delete(k);
      }
    }
    return slot;
  };

  return {
    recordEngineEvent(ev) {
      const slot = getSlot();
      const bytes = Math.max(0, Number(ev.bytes || 0));
      if (ev.kind === "put") {
        slot.ingressBytes += bytes;
        slot.s3Ops += 1;
      } else if (ev.kind === "get") {
        slot.s3Ops += 1;
      } else if (ev.kind === "delete") {
        slot.s3Ops += 1;
      } else if (ev.kind === "cache_hit") {
        slot.r2CacheEgressBytes += bytes;
        slot.cacheHits += 1;
      } else if (ev.kind === "telegram_hit") {
        slot.telegramEgressBytes += bytes;
        slot.telegramHits += 1;
      }
    },
    recordS3Op() {
      const slot = getSlot();
      slot.s3Ops += 1;
    },
    getSixBucketSeries(nowMs = Date.now()): LiveTelemetryBucketPoint[] {
      const curHour = Math.floor(nowMs / HOUR_MS);
      return Array.from({ length: 6 }, (_, idx) => {
        const label = idx === 5 ? "Now" : `${(5 - idx) * 4}h ago`;
        const endHour = curHour - (5 - idx) * 4;
        const startHour = endHour - 3;
        let ingressBytes = 0;
        let telegramEgressBytes = 0;
        let r2CacheEgressBytes = 0;
        let s3Ops = 0;
        for (let h = startHour; h <= endHour; h++) {
          const s = slots.get(h);
          if (!s) continue;
          ingressBytes += s.ingressBytes;
          telegramEgressBytes += s.telegramEgressBytes;
          r2CacheEgressBytes += s.r2CacheEgressBytes;
          s3Ops += s.s3Ops;
        }
        return {
          bucket: label,
          telegramEgressBytes,
          r2CacheEgressBytes,
          ingressBytes,
          s3Ops,
        };
      });
    },
    getCacheHitRatio(): number | null {
      const curHour = Math.floor(Date.now() / HOUR_MS);
      let hits = 0;
      let misses = 0;
      for (let h = curHour - 23; h <= curHour; h++) {
        const s = slots.get(h);
        if (!s) continue;
        hits += s.cacheHits;
        misses += s.telegramHits;
      }
      const total = hits + misses;
      if (total === 0) return null;
      return Number((hits / total).toFixed(2));
    },
  };
}

export interface ManagementApiDeps {
  db: any;
  auth: PlanefsAuth;
  engine: PlanefsStorageEngine;
  migrations?: StorageMigrationManager;
  masterEncryptionKey: string;
  baseURL: string;
  s3Region: string;
  deploymentProfile: DeploymentProfile;
  capabilities: SystemStatusDTO["capabilities"];
  telemetry?: LiveTelemetryTracker;
  onEvent?: (event: { type: string; payload: Record<string, unknown> }) => void;
}

type AuthPrincipal = ResolvedPrincipal;

export function createManagementApi(deps: ManagementApiDeps) {
  const api = new Hono();
  const db = deps.db;
  const migrations = deps.migrations ?? new StorageMigrationManager(deps.engine);
  const cpDeps = {
    db,
    auth: deps.auth,
    engine: deps.engine,
    masterEncryptionKey: deps.masterEncryptionKey,
    baseURL: deps.baseURL,
  };
  const gwDeps: GatewayControlPlaneDeps = {
    db,
    engine: deps.engine,
    masterEncryptionKey: deps.masterEncryptionKey,
    baseURL: deps.baseURL,
    deploymentProfile: deps.deploymentProfile,
    capabilities: deps.capabilities,
  };

  async function requireAuth(req: Request, disableCookieCache = false): Promise<AuthPrincipal | null> {
    return await resolveRequestPrincipal({ req, db, auth: deps.auth, disableCookieCache });
  }

  function requireAdminPerm(principal: AuthPrincipal | null, perm: Parameters<typeof hasPermission>[1]): principal is AuthPrincipal {
    return Boolean(principal && isInstanceAdmin(principal) && hasPermission(principal, perm));
  }

  const masterKeyPromise = normalizeMasterKey(deps.masterEncryptionKey);

  async function logAudit(
    actor: AuthPrincipal | null,
    action: string,
    target: string,
    status: "ok" | "warn" | "error" = "ok",
    details?: Record<string, unknown>,
  ) {
    try {
      const masterKey = await masterKeyPromise;
      await appendSignedAuditLog({
        db,
        masterKey,
        actorUserId: actor?.userId ?? null,
        actorEmail: actor?.email ?? "system",
        organizationId: actor?.activeOrganizationId ?? null,
        action,
        target,
        status,
        details,
      });
    } catch {
      // non-fatal
    }
  }

  async function getOrCreateInternalSignerKey(
    principal: AuthPrincipal,
    bucket: typeof schema.buckets.$inferSelect,
  ): Promise<{ accessKeyId: string; secretAccessKey: string }> {
    return await getOrCreateTenantSignerKey(cpDeps, principal, bucket);
  }

  async function assertBucketAccess(
    principal: AuthPrincipal,
    bucketName: string,
    requiredPermission: BucketOperationPermission = "buckets:read",
    objectKey?: string,
  ) {
    const res = await resolveAuthorizedBucket({
      db,
      principal,
      bucketName,
      requiredPermission,
      objectKey,
    });
    if (!res.ok) {
      if (res.status === 403) {
        throw new ControlPlaneError(res.reason, 403, "FORBIDDEN");
      }
      return null;
    }
    return res.bucket;
  }

  // ==========================================================================
  // 0. CALLER INTROSPECTION, OPENAPI DISCOVERY & SCOPED MCP/API TOKENS
  // ==========================================================================
  api.get("/whoami", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(buildWhoAmIDto(principal));
  });

  api.get("/openapi.json", (c) => {
    const origin = resolvePublicRequestOrigin(c.req.raw, deps.baseURL);
    return c.json({
      openapi: "3.1.0",
      info: {
        title: "PlaneFS Enterprise Management & MCP Control Plane API",
        version: "0.6.2",
        description:
          "Zero-trust, three-tier RBAC (instance_admin, workspace_admin, member) Management REST API and Streamable HTTP MCP Server for PlaneFS S3-compatible Telegram storage.",
      },
      servers: [{ url: `${origin}/_planefs/api/v1` }],
      "x-planefs-mcp": {
        endpoint: `${origin}/_planefs/mcp`,
        protocolVersions: ["2025-03-26", "2024-11-05"],
        authHeaders: ["Authorization: Bearer pfs_mcp_<token>", "x-api-key: pfs_mcp_<token>"],
        tiers: ["instance_admin", "workspace_admin", "member"],
      },
      "x-planefs-webdav": {
        endpoint: `${origin}/_planefs/dav/`,
        rfcCompliance: ["RFC 4918 Class 2", "RFC 4331", "RFC 5397", "RFC 8144"],
        authMethods: [
          "HTTP Basic (pfs_dav_* gateway credential)",
          "HTTP Basic (PFSA* S3 access key)",
          "Authorization: Bearer pfs_mcp_* / pfs_mgmt_*",
        ],
      },
      paths: {
        "/whoami": { get: { summary: "Inspect authenticated identity, tier, workspace roles, and effective permissions" } },
        "/system/status": { get: { summary: "System deployment status, capabilities, and PQC security posture" } },
        "/overview": { get: { summary: "Storage metrics, bot pool health, R2 micro-cache ratio, and recent events" } },
        "/tokens": { get: { summary: "List scoped MCP & Management API tokens" }, post: { summary: "Mint a scoped MCP or API token" } },
        "/tokens/{id}": { patch: { summary: "Enable or disable a scoped token" }, delete: { summary: "Revoke a scoped token" } },
        "/workspaces": { get: { summary: "List accessible workspaces" }, post: { summary: "Create a workspace" } },
        "/workspaces/{orgId}": { get: { summary: "Get workspace details, buckets, and quota" } },
        "/workspaces/{orgId}/members": { get: { summary: "List workspace members" }, post: { summary: "Add or invite workspace member" } },
        "/workspaces/{orgId}/members/{memberId}": { patch: { summary: "Update member role" }, delete: { summary: "Remove workspace member" } },
        "/workspaces/{orgId}/audit-logs": { get: { summary: "List workspace-scoped ML-DSA-65 signed audit logs" } },
        "/buckets": { get: { summary: "List accessible buckets" }, post: { summary: "Create bucket" } },
        "/buckets/{name}": { patch: { summary: "Update bucket settings/policy" }, delete: { summary: "Delete bucket" } },
        "/buckets/{name}/cors": {
          get: { summary: "Read bucket CORS rules" },
          put: { summary: "Replace bucket CORS rules (validated, AWS S3 CORSRules shape)" },
          delete: { summary: "Remove bucket CORS rules" },
        },
        "/buckets/{name}/objects": { get: { summary: "List objects/folders" }, delete: { summary: "Delete objects" } },
        "/buckets/{name}/object-detail": { get: { summary: "Inspect object metadata & Telegram chunk map" } },
        "/buckets/{name}/object-content": { get: { summary: "Read inline object content" }, put: { summary: "Upload inline object content" } },
        "/buckets/{name}/object-copy": { post: { summary: "Zero-copy copy object" } },
        "/buckets/{name}/prefix-rename": { post: { summary: "Instant O(1) metadata-only folder/prefix rename & move" } },
        "/buckets/{name}/object-patch": { post: { summary: "Zero-download chunk-spliced partial byte-range update, append & truncate" } },
        "/buckets/{name}/object-verify": { post: { summary: "Verify object cryptographic integrity" } },
        "/buckets/{name}/folder": { post: { summary: "Create zero-byte folder marker" } },
        "/buckets/{name}/object-meta": { patch: { summary: "Update custom object metadata, tags, or Content-Type" } },
        "/objects/presign": { post: { summary: "Create SigV4 presigned GET/PUT URL" } },
        "/objects/stream-url": { post: { summary: "Create signed media stream, thumbnail & download URLs" } },
        "/uploads/initiate": { post: { summary: "Initiate multi-GB multipart upload with dynamic >156 GiB part scaling" } },
        "/uploads/presign-parts": { post: { summary: "Batch-presign SigV4 URLs for multipart upload parts" } },
        "/uploads/complete": { post: { summary: "Complete multipart upload in O(1) zero-copy metadata operation" } },
        "/uploads/abort": { post: { summary: "Abort multipart upload and release staged parts" } },
        "/telegram/pools": {
          get: { summary: "List Telegram storage pools, per-pool transport bindings, effective chunk sizes, bots, channels, and DR snapshots" },
          post: { summary: "Instance Admin: create an additional Telegram storage pool (e.g. dual-pool Public Bot API 16 MiB + Local Bot API 64 MiB)" },
        },
        "/telegram/pools/{id}": {
          patch: { summary: "Instance Admin: update storage pool name, processorNodeId ('auto' | 'direct' | nodeId), transportMode, or chunkSizeBytes" },
          delete: { summary: "Instance Admin: delete an empty/unused storage pool (blocks if live chunk replicas exist, active migration references it, or it is the only pool)" },
        },
        "/migrations/plan": { post: { summary: "Instance Admin: dry-run pre-flight planner for re-chunking, cross-pool migration, replication repair, or integrity scrub" } },
        "/migrations": {
          get: { summary: "Instance Admin: list storage migration & re-chunking jobs (paginated)" },
          post: { summary: "Instance Admin: create and queue a resumable storage migration / re-chunking / replication repair / scrub job" },
        },
        "/migrations/{id}": {
          get: { summary: "Instance Admin: get detailed progress and counters for a storage migration job" },
          delete: { summary: "Instance Admin: delete a finished, paused, or cancelled storage migration job record" },
        },
        "/migrations/{id}/items": { get: { summary: "Instance Admin: list per-object migration item statuses, verified SHA-256 digests, and errors (paginated)" } },
        "/migrations/{id}/step": { post: { summary: "Instance Admin: execute a bounded batch of pending items for a migration job" } },
        "/migrations/{id}/pause": { post: { summary: "Instance Admin: pause a queued or running migration job" } },
        "/migrations/{id}/resume": { post: { summary: "Instance Admin: resume a paused migration job" } },
        "/migrations/{id}/cancel": { post: { summary: "Instance Admin: cancel a migration job cleanly without corrupting any objects" } },
        "/migrations/{id}/retry-failed": { post: { summary: "Instance Admin: re-queue all failed items of a migration job for retry" } },
        "/telegram/bots/test": { post: { summary: "Probe a Telegram bot token against the active transport" } },
        "/telegram/bots/logout-cloud": { post: { summary: "Instance Admin: call Telegram Cloud Bot API logOut and clear stale cached file_paths for Local Bot API migration" } },
        "/telegram/bots": { post: { summary: "Instance Admin: add and encrypt a Telegram bot token into a storage pool" } },
        "/telegram/bots/{id}": {
          patch: { summary: "Instance Admin: update bot label, enabled flag, weight, or concurrency" },
          delete: { summary: "Instance Admin: remove a Telegram bot" },
        },
        "/telegram/bots/{id}/probe": {
          post: { summary: "Instance Admin: run live getMe health probe on an enrolled Telegram bot against its pool transport" },
        },
        "/telegram/channels": { post: { summary: "Instance Admin: register a Telegram storage or manifest channel" } },
        "/telegram/channels/{id}": {
          patch: { summary: "Instance Admin: update a Telegram channel's title or role (primary/replica/manifest)" },
          delete: { summary: "Instance Admin: remove a Telegram channel (blocks with 409 if live chunk replicas exist unless ?force=true)" },
        },
        "/telegram/channels/{id}/probe": { post: { summary: "Instance Admin: run 5-step end-to-end upload/download/SHA-256/delete probe on a Telegram channel" } },
        "/telegram/snapshot": { post: { summary: "Instance Admin: create and pin an ML-DSA-65 signed DR metadata snapshot in the manifest channel" } },
        "/s3-keys": { get: { summary: "List S3 keys" }, post: { summary: "Create scoped S3 key" } },
        "/s3-keys/{accessKeyId}": { patch: { summary: "Enable or disable an S3 access key" }, delete: { summary: "Revoke an S3 access key" } },
        "/admin/users": { get: { summary: "Instance Admin: list users" } },
        "/admin/users/{id}/role": { patch: { summary: "Instance Admin: set user role" } },
        "/admin/users/{id}/ban": { post: { summary: "Instance Admin: ban user with immediate key cascade" } },
        "/admin/users/{id}/unban": { post: { summary: "Instance Admin: unban user" } },
        "/admin/invitations": { get: { summary: "Instance Admin: list user invitations" }, post: { summary: "Instance Admin: invite a user by email" } },
        "/admin/invitations/{id}": { delete: { summary: "Instance Admin: revoke an invitation" } },
        "/admin/settings": { get: { summary: "Instance Admin: get global settings" }, patch: { summary: "Instance Admin: update global settings" } },
        "/admin/quotas": { get: { summary: "Instance Admin: list tenant quotas" }, put: { summary: "Instance Admin: set tenant quota" } },
        "/admin/processor-nodes": { get: { summary: "Instance Admin: list Rust processor and Local Bot API nodes" }, post: { summary: "Instance Admin: add processor or Local Bot API node (SSRF-guarded)" } },
        "/admin/processor-nodes/{id}/probe": { post: { summary: "Instance Admin: probe a Rust processor node or Local Bot API server" } },
        "/admin/processor-nodes/{id}": { delete: { summary: "Instance Admin: delete a processor or Local Bot API node" } },
        "/admin/r2/purge": { post: { summary: "Instance Admin: purge ephemeral R2 micro-cache entries" } },
        "/admin/jobs/gc": { post: { summary: "Instance Admin: run deferred garbage collection sweep" } },
        "/admin/audit-logs": { get: { summary: "Instance Admin: list global signed audit logs" } },
        "/admin/audit-logs/verify": { get: { summary: "Instance Admin: cryptographically verify ML-DSA-65 audit hash chain" } },
        "/admin/export-meta": { get: { summary: "Instance Admin: export portable metadata snapshot" } },
        "/admin/import-meta": { post: { summary: "Instance Admin: import portable metadata snapshot" } },
        "/admin/rotate-kek": { post: { summary: "Instance Admin: rotate PQC ML-KEM-768 KEK across all wrapped secrets" } },
        "/events": { get: { summary: "Server-Sent Events (SSE) live connection and heartbeat stream" } },
        "/gateways/summary": { get: { summary: "Deployment-profile-aware availability matrix and counts for FUSE, native WebDAV, NFSv4.1, SMB3, and iSCSI gateways" } },
        "/gateways/credentials": {
          get: { summary: "List scoped gateway credentials (WebDAV Basic, SMB3 NT-hash, iSCSI Mutual CHAP, NFS mTLS)" },
          post: { summary: "Create a gateway credential (returns one-time secret(s); wraps WebDAV verifier / NT hash / Mutual CHAP JSON with pfk2)" },
        },
        "/gateways/credentials/{id}": {
          patch: { summary: "Update gateway credential enabled, readOnly, or allowedCidrs" },
          delete: { summary: "Soft-revoke gateway credential" },
        },
        "/gateways/sync-bundle": { get: { summary: "Instance Admin: fetch daemon sync bundle with live-ban-filtered decrypted SMB NT hashes, NFS exports, and iSCSI LUNs + Mutual CHAP" } },
        "/gateways/nfs/exports": {
          get: { summary: "List NFSv4.1 exports" },
          post: { summary: "Create an NFSv4.1 export bound to a bucket and prefix" },
        },
        "/gateways/nfs/exports/{id}": {
          patch: { summary: "Update NFSv4.1 export settings" },
          delete: { summary: "Delete NFSv4.1 export" },
        },
        "/gateways/iscsi/luns": {
          get: { summary: "List iSCSI block LUNs and WAL telemetry" },
          post: { summary: "Create an iSCSI block LUN (auto-generates RFC 7143 IQN, enforces >= 16 MiB and NVMe WAL on RW LUNs)" },
        },
        "/gateways/iscsi/luns/{id}": {
          patch: { summary: "Update iSCSI LUN settings" },
          delete: { summary: "Delete iSCSI LUN and its snapshots" },
        },
        "/gateways/iscsi/luns/{id}/snapshots": {
          get: { summary: "List O(1) CoW snapshots for an iSCSI LUN" },
          post: { summary: "Create an O(1) CoW snapshot and atomically increment LUN generation" },
          delete: { summary: "Delete an iSCSI snapshot by snapshotId" },
        },
        "/gateways/iscsi/luns/{id}/snapshots/{snapId}": {
          delete: { summary: "Delete an iSCSI snapshot" },
        },
        "/gateways/iscsi/luns/{id}/lease": {
          post: { summary: "Acquire, renew, or release an exclusive single-writer iSCSI LUN lease (409 on RW conflict)" },
        },
      },
    });
  });

  api.get("/tokens", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const kindParam = c.req.query("kind");
    const kind = kindParam === "mcp" || kindParam === "api" ? kindParam : undefined;
    const orgId = c.req.query("organizationId") || undefined;
    const search = c.req.query("search") || undefined;
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    const res = await listScopedTokensPaginated(cpDeps, principal, {
      kind,
      organizationId: orgId,
      search,
      page: pg.page,
      pageSize: pg.pageSize,
    });
    return c.json(res);
  });

  api.post("/tokens", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const parsed = createScopedTokenSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid token payload" }, 400);
    }
    const origin = resolvePublicRequestOrigin(c.req.raw, deps.baseURL);
    const res = await createScopedToken(cpDeps, principal, parsed.data, origin);
    return c.json(res, 201);
  });

  api.patch("/tokens/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { enabled?: boolean };
    if (typeof body.enabled !== "boolean") {
      return c.json({ error: "Boolean 'enabled' field required" }, 400);
    }
    return c.json(await setScopedTokenEnabled(cpDeps, principal, c.req.param("id"), body.enabled));
  });

  api.delete("/tokens/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await revokeScopedToken(cpDeps, principal, c.req.param("id")));
  });

  // ==========================================================================
  // 0.5 INSTANCE ADMIN USER MANAGEMENT & WORKSPACE MANAGEMENT REST ENDPOINTS
  // ==========================================================================
  api.get("/admin/users", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    const res = await listAdminUsersPaginated(cpDeps, principal, {
      search: c.req.query("search") ?? undefined,
      page: pg.page,
      pageSize: pg.pageSize,
    });
    return c.json(res);
  });

  api.patch("/admin/users/:id/role", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { role?: string };
    if (body.role !== "admin" && body.role !== "user") {
      return c.json({ error: "Role must be 'admin' or 'user'" }, 400);
    }
    return c.json(await setAdminUserRole(cpDeps, principal, c.req.param("id"), body.role));
  });

  api.post("/admin/users/:id/ban", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { reason?: string };
    return c.json(await setAdminUserBanned(cpDeps, principal, c.req.param("id"), true, body.reason));
  });

  api.post("/admin/users/:id/unban", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await setAdminUserBanned(cpDeps, principal, c.req.param("id"), false));
  });

  api.get("/workspaces", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    return c.json(
      await listWorkspacesPaginated(cpDeps, principal, {
        search: c.req.query("search") ?? undefined,
        page: pg.page,
        pageSize: pg.pageSize,
      }),
    );
  });

  api.post("/workspaces", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { name?: string; slug?: string };
    if (!body.name?.trim()) return c.json({ error: "Workspace name is required" }, 400);
    const ws = await createWorkspace(cpDeps, principal, { name: body.name, slug: body.slug });
    return c.json(ws, 201);
  });

  api.get("/workspaces/:orgId", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await getWorkspaceDetail(cpDeps, principal, c.req.param("orgId")));
  });

  api.get("/workspaces/:orgId/members", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    return c.json(
      await listWorkspaceMembersPaginated(cpDeps, principal, c.req.param("orgId"), {
        search: c.req.query("search") ?? undefined,
        page: pg.page,
        pageSize: pg.pageSize,
      }),
    );
  });

  api.post("/workspaces/:orgId/members", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { email?: string; role?: string };
    if (!body.email?.trim()) return c.json({ error: "Member email is required" }, 400);
    const res = await addOrInviteWorkspaceMember(cpDeps, principal, c.req.param("orgId"), {
      email: body.email,
      role: body.role || "uploader",
    });
    return c.json(res, 201);
  });

  api.patch("/workspaces/:orgId/members/:memberId", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { role?: string };
    if (!body.role?.trim()) return c.json({ error: "Role is required" }, 400);
    return c.json(
      await updateWorkspaceMemberRole(cpDeps, principal, c.req.param("orgId"), c.req.param("memberId"), body.role),
    );
  });

  api.delete("/workspaces/:orgId/members/:memberId", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await removeWorkspaceMember(cpDeps, principal, c.req.param("orgId"), c.req.param("memberId")));
  });

  api.get("/workspaces/:orgId/audit-logs", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 50, maxPageSize: 200 });
    const rawStatus = c.req.query("status");
    const status = rawStatus === "ok" || rawStatus === "warn" || rawStatus === "error" ? rawStatus : undefined;
    const res = await listScopedAuditLogsPaginated(cpDeps, principal, {
      organizationId: c.req.param("orgId"),
      status,
      action: c.req.query("action") ?? undefined,
      search: c.req.query("search") ?? undefined,
      page: pg.page,
      pageSize: pg.pageSize,
    });
    return c.json(res);
  });

  // ==========================================================================
  // 1. PUBLIC SYSTEM STATUS (Drives First-Run Setup Wizard & Runtime Telemetry)
  // ==========================================================================
  api.get("/system/status", async (c) => {
    const settings = await deps.engine.getSystemSettings();
    const [uCount] = await db.select({ total: sql<number>`COUNT(*)` }).from(schema.user);
    const hasUsers = Number(uCount?.total ?? 0) > 0;
    const activeProcessors = await db
      .select()
      .from(schema.processorNodes)
      .where(eq(schema.processorNodes.enabled, true));
    const masterKey = await masterKeyPromise;
    const pqcFp = await getPqcPublicKeyFingerprints(masterKey);

    const status: SystemStatusDTO = {
      initialized: Boolean(settings.setupCompleted && hasUsers),
      deploymentProfile:
        deps.deploymentProfile === "cloudflare-free" && activeProcessors.length > 0
          ? "cloudflare-free-vps"
          : deps.deploymentProfile,
      registrationMode: settings.registrationMode as any,
      capabilities: {
        ...deps.capabilities,
        hasExternalProcessor: deps.capabilities.hasExternalProcessor || activeProcessors.length > 0,
      },
      version: "0.6.2",
      s3Endpoint: settings.s3PublicEndpoint || deps.baseURL,
      region: deps.s3Region,
      securityPosture: {
        pqcReady: PQC_SUITE_INFO.pqcReady,
        kemAlgorithm: PQC_SUITE_INFO.kemAlgorithm,
        signatureAlgorithm: PQC_SUITE_INFO.signatureAlgorithm,
        bulkCipher: PQC_SUITE_INFO.bulkCipher,
        kdfAlgorithm: PQC_SUITE_INFO.kdfAlgorithm,
        transportPqc: PQC_SUITE_INFO.transportPqc,
        defaultObjectEncryption: Boolean(settings.defaultEncryptionEnabled),
        auditChainEnabled: true,
        ssrfProtectionEnabled: true,
        csrfProtectionEnabled: true,
        kemPublicKeyFingerprint: pqcFp.kemPublicKeySha256.slice(0, 24),
        dsaPublicKeyFingerprint: pqcFp.dsaPublicKeySha256.slice(0, 24),
      },
    };
    return c.json(status);
  });

  // ==========================================================================
  // 2. FIRST-RUN SETUP WIZARD COMPLETION
  // ==========================================================================
  api.post("/setup/complete", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "system:write")) {
      return c.json({ error: "Super Admin authentication required" }, 403);
    }
    const body = (await c.req.json().catch(() => ({}))) as {
      registrationMode?: "invite_only" | "closed" | "open" | "sso_only";
      botTokens?: string[];
      primaryChatId?: string;
      primaryChannelTitle?: string;
      replicaChatId?: string;
      manifestChatId?: string;
      r2CacheEnabled?: boolean;
      r2CacheCapBytes?: number;
      firstBucketName?: string;
      useDemoMemoryPool?: boolean;
    };

    const now = Date.now();
    const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);

    // Ensure default storage pool exists
    let [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.isDefault, true)).limit(1);
    if (!pool) {
      const poolId = "pool_system_default";
      const transportMode =
        body.useDemoMemoryPool || deps.capabilities.transportMode === "memory" ? "memory" : "bot_api";
      await db
        .insert(schema.storagePools)
        .values({
          id: poolId,
          name: "System Storage Pool",
          scope: "system",
          isDefault: true,
          transportMode,
          chunkSizeBytes: 16 * 1024 * 1024,
          createdAt: now,
        })
        .onConflictDoNothing();
      [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, poolId)).limit(1);
    }

    // Add provided bot tokens (or seed demo bot in memory mode)
    const tokens = (body.botTokens ?? [])
      .map((t) => t.trim().replace(/^bot(?=\d+:)/i, ""))
      .filter(Boolean);
    if (tokens.length > 0 && pool) {
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i]!;
        const probe = await deps.engine.defaultTransport.testBot(tok);
        const encToken = await encryptSecretString(masterKey, tok, 1);
        const hint = `${tok.slice(0, 6)}...${tok.slice(-4)}`;
        await db.insert(schema.telegramBots).values({
          id: `bot_${randomHex(8)}`,
          poolId: pool.id,
          label: `Storage Bot #${i + 1}`,
          username: probe.username ?? `bot_${i + 1}`,
          telegramBotId: probe.botId ?? null,
          encToken,
          tokenHint: hint,
          enabled: true,
          weight: 10,
          maxConcurrency: 4,
          lastHealthStatus: probe.ok ? "healthy" : "error",
          lastHealthCheckAt: now,
          createdAt: now,
        });
      }
    } else if (pool && deps.capabilities.transportMode === "memory") {
      await db
        .insert(schema.telegramBots)
        .values({
          id: "bot_demo_primary",
          poolId: pool.id,
          label: "Demo Storage Bot #1",
          username: "planefs_demo_bot",
          telegramBotId: "100001",
          encToken: await encryptSecretString(masterKey, "100001:DEMO_BOT_TOKEN_PLANEFS", 1),
          tokenHint: "100001:...LEFS",
          enabled: true,
          weight: 10,
          maxConcurrency: 8,
          lastHealthStatus: "healthy",
          lastHealthCheckAt: now,
          createdAt: now,
        })
        .onConflictDoNothing();
    }

    // Add channels
    if (pool) {
      const primaryChat = body.primaryChatId?.trim() || (deps.capabilities.transportMode === "memory" ? "-1001000000001" : "");
      if (primaryChat) {
        await db
          .insert(schema.telegramChannels)
          .values({
            id: `ch_${randomHex(8)}`,
            poolId: pool.id,
            chatId: primaryChat,
            title: body.primaryChannelTitle?.trim() || "Primary Storage Channel",
            role: "primary",
            lastVerifiedAt: now,
            createdAt: now,
          })
          .onConflictDoNothing();
      }
      if (body.replicaChatId?.trim()) {
        await db.insert(schema.telegramChannels).values({
          id: `ch_${randomHex(8)}`,
          poolId: pool.id,
          chatId: body.replicaChatId.trim(),
          title: "Replica Channel",
          role: "replica",
          createdAt: now,
        });
      }
      if (body.manifestChatId?.trim()) {
        await db.insert(schema.telegramChannels).values({
          id: `ch_${randomHex(8)}`,
          poolId: pool.id,
          chatId: body.manifestChatId.trim(),
          title: "Encrypted Manifest Backup Channel",
          role: "manifest",
          createdAt: now,
        });
      }
    }

    // Create optional first bucket
    let createdBucketName: string | null = null;
    if (body.firstBucketName?.trim()) {
      const parsedB = createBucketSchema.safeParse({ name: body.firstBucketName.trim().toLowerCase() });
      if (parsedB.success) {
        const [exists] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, parsedB.data.name)).limit(1);
        if (!exists) {
          await db.insert(schema.buckets).values({
            id: `bkt_${randomHex(10)}`,
            name: parsedB.data.name,
            region: deps.s3Region,
            ownerType: "user",
            ownerUserId: principal.userId,
            storagePoolId: pool?.id ?? null,
            encryptionEnabled: true,
            inlineThresholdBytes: 16384,
            createdAt: now,
          });
          createdBucketName = parsedB.data.name;
        }
      }
    }

    // Create initial user S3 key for easy CLI onboarding
    const initialKey = await createS3AccessKeyRecord({
      db,
      masterEncryptionKey: deps.masterEncryptionKey,
      userId: principal.userId,
      ownerType: "user",
      label: "Initial Admin S3 Key",
      scopes: [{ bucket: "*", prefix: "*", actions: ["read", "write", "delete", "list", "admin"] }],
    });

    await db
      .update(schema.systemSettings)
      .set({
        setupCompleted: true,
        registrationMode: body.registrationMode ?? "invite_only",
        r2CacheEnabled: Boolean(body.r2CacheEnabled && deps.capabilities.hasR2),
        ...(body.r2CacheCapBytes !== undefined ? { r2CacheCapBytes: body.r2CacheCapBytes } : {}),
        updatedAt: now,
      })
      .where(eq(schema.systemSettings.id, 1));

    await logAudit(principal, "setup:completed", "system", "ok", {
      registrationMode: body.registrationMode ?? "invite_only",
      firstBucket: createdBucketName,
    });

    return c.json({
      ok: true,
      bucket: createdBucketName,
      initialS3Key: {
        accessKeyId: initialKey.accessKeyId,
        secretAccessKey: initialKey.secretAccessKey,
      },
    });
  });

  // ==========================================================================
  // 3. OVERVIEW DASHBOARD TELEMETRY
  // ==========================================================================
  api.get("/overview", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);

    const settings = await deps.engine.getSystemSettings();
    const visibleBuckets = await listAuthorizedBuckets(db, principal);

    const bucketIds: string[] = visibleBuckets.map((b: any) => b.id);
    let accTotalObjects = 0;
    let accTotalLogicalBytes = 0;
    for (const batch of chunkForD1In(bucketIds)) {
      const [row] = await db
        .select({
          totalObjects: sql<number>`COUNT(*)`,
          totalLogicalBytes: sql<number>`COALESCE(SUM(${schema.objectVersions.size}), 0)`,
        })
        .from(schema.objectVersions)
        .where(
          and(
            inArray(schema.objectVersions.bucketId, batch),
            eq(schema.objectVersions.isLatest, true),
            eq(schema.objectVersions.isDeleteMarker, false),
          ),
        );
      accTotalObjects += Number(row?.totalObjects ?? 0);
      accTotalLogicalBytes += Number(row?.totalLogicalBytes ?? 0);
    }
    const objStats = [{ totalObjects: accTotalObjects, totalLogicalBytes: accTotalLogicalBytes }];

    const [chunkStats] = await db
      .select({
        totalChunks: sql<number>`COUNT(*)`,
        totalTelegramBytes: sql<number>`COALESCE(SUM(${schema.chunks.storedSize}), 0)`,
      })
      .from(schema.chunks)
      .where(eq(schema.chunks.status, "active"));

    const [r2Stats] = await db
      .select({
        totalBytes: sql<number>`COALESCE(SUM(${schema.r2CacheEntries.sizeBytes}), 0)`,
        totalHits: sql<number>`COALESCE(SUM(${schema.r2CacheEntries.hitCount}), 0)`,
      })
      .from(schema.r2CacheEntries);

    const botRows = await db.select().from(schema.telegramBots);
    const now = Date.now();
    const botPool = botRows.map((b: any) => {
      const memStats = deps.engine.coordinator.getBotStats(b.id);
      const fwUntil = Math.max(Number(b.floodWaitUntil || 0), memStats.floodWaitUntil);
      const fwRem = fwUntil > now ? Math.ceil((fwUntil - now) / 1000) : 0;
      const status = !b.enabled ? "disabled" : fwRem > 0 ? "floodwait" : b.lastHealthStatus === "error" ? "error" : "healthy";
      return {
        id: b.id,
        username: b.username,
        label: b.label,
        status: status as "healthy" | "floodwait" | "disabled" | "error",
        floodWaitRemainingSec: fwRem,
        requestsLastMinute: memStats.requestsLastMinute,
        totalBytesTransferred: Number(b.totalBytesTransferred || 0),
      };
    });

    const nodeRows = isInstanceAdmin(principal) ? await db.select().from(schema.processorNodes) : [];
    const auditRows = isInstanceAdmin(principal)
      ? await db.select().from(schema.auditLogs).orderBy(desc(schema.auditLogs.createdAt)).limit(15)
      : principal.activeOrganizationId && canManageWorkspace(principal, principal.activeOrganizationId)
        ? await db
            .select()
            .from(schema.auditLogs)
            .where(eq(schema.auditLogs.organizationId, principal.activeOrganizationId))
            .orderBy(desc(schema.auditLogs.createdAt))
            .limit(15)
        : await db
            .select()
            .from(schema.auditLogs)
            .where(eq(schema.auditLogs.actorUserId, principal.userId))
            .orderBy(desc(schema.auditLogs.createdAt))
            .limit(15);

    const ownerType = principal.activeOrganizationId ? "organization" : "user";
    const ownerId = principal.activeOrganizationId ?? principal.userId;
    const [quotaRow] = await db
      .select()
      .from(schema.tenantQuotas)
      .where(and(eq(schema.tenantQuotas.ownerType, ownerType), eq(schema.tenantQuotas.ownerId, ownerId)))
      .limit(1);

    const totalTelegramBytes = Number(chunkStats?.totalTelegramBytes ?? 0);
    const totalLogicalBytes = Number(objStats[0]?.totalLogicalBytes ?? 0);
    const r2CacheBytes = Number(r2Stats?.totalBytes ?? 0);
    const effectiveTelegram = Math.max(totalTelegramBytes, totalLogicalBytes);
    const telegramToR2Ratio = r2CacheBytes > 0 ? Number((effectiveTelegram / r2CacheBytes).toFixed(1)) : effectiveTelegram > 0 ? 999 : 0;

    // Build 100% REAL 6-bucket (24h x 4h) time series from live telemetry + persisted DB activity.
    // Never fabricate synthetic multipliers or count auth/setup events as S3 API operations!
    const FOUR_HOURS_MS = 4 * 3_600_000;
    const windowStart = now - 6 * FOUR_HOURS_MS;
    const liveSeries =
      deps.telemetry?.getSixBucketSeries(now) ??
      Array.from({ length: 6 }, (_, idx) => ({
        bucket: idx === 5 ? "Now" : `${(5 - idx) * 4}h ago`,
        telegramEgressBytes: 0,
        r2CacheEgressBytes: 0,
        ingressBytes: 0,
        s3Ops: 0,
      }));

    const dbIngressByBucket = [0, 0, 0, 0, 0, 0];
    const dbOpsByBucket = [0, 0, 0, 0, 0, 0];

    const bucketIdxForTs = (ts: number): number => {
      if (ts < windowStart) return -1;
      return Math.max(0, Math.min(5, Math.floor((ts - windowStart) / FOUR_HOURS_MS)));
    };

    for (const batch of chunkForD1In(bucketIds)) {
      const recentObjects = await db
        .select({
          size: schema.objectVersions.size,
          createdAt: schema.objectVersions.createdAt,
        })
        .from(schema.objectVersions)
        .where(
          and(
            inArray(schema.objectVersions.bucketId, batch),
            eq(schema.objectVersions.isDeleteMarker, false),
            gte(schema.objectVersions.createdAt, windowStart),
          ),
        );
      for (const obj of recentObjects) {
        const bIdx = bucketIdxForTs(Number(obj.createdAt ?? 0));
        if (bIdx >= 0) {
          dbIngressByBucket[bIdx]! += Number(obj.size ?? 0);
          dbOpsByBucket[bIdx]! += 1;
        }
      }
    }

    const recentStorageAudit = isInstanceAdmin(principal)
      ? await db
          .select({ action: schema.auditLogs.action, createdAt: schema.auditLogs.createdAt })
          .from(schema.auditLogs)
          .where(gte(schema.auditLogs.createdAt, windowStart))
          .limit(500)
      : principal.activeOrganizationId && canManageWorkspace(principal, principal.activeOrganizationId)
        ? await db
            .select({ action: schema.auditLogs.action, createdAt: schema.auditLogs.createdAt })
            .from(schema.auditLogs)
            .where(
              and(
                eq(schema.auditLogs.organizationId, principal.activeOrganizationId),
                gte(schema.auditLogs.createdAt, windowStart),
              ),
            )
            .limit(500)
        : await db
            .select({ action: schema.auditLogs.action, createdAt: schema.auditLogs.createdAt })
            .from(schema.auditLogs)
            .where(
              and(
                eq(schema.auditLogs.actorUserId, principal.userId),
                gte(schema.auditLogs.createdAt, windowStart),
              ),
            )
            .limit(500);

    for (const ev of recentStorageAudit) {
      const action = String(ev.action ?? "");
      if (
        action.startsWith("s3:") ||
        action.startsWith("object:") ||
        action.startsWith("prefix:") ||
        action.startsWith("webdav:")
      ) {
        const bIdx = bucketIdxForTs(Number(ev.createdAt ?? 0));
        if (bIdx >= 0) {
          dbOpsByBucket[bIdx]! += 1;
        }
      }
    }

    const trafficSeries = liveSeries.map((pt, idx) => ({
      bucket: pt.bucket,
      telegramEgressBytes: pt.telegramEgressBytes,
      r2CacheEgressBytes: pt.r2CacheEgressBytes,
      ingressBytes: Math.max(pt.ingressBytes, dbIngressByBucket[idx]!),
      s3Ops: Math.max(pt.s3Ops, dbOpsByBucket[idx]!),
    }));

    const liveHitRatio = deps.telemetry?.getCacheHitRatio() ?? null;
    const totalPersistedHits = Number(r2Stats?.totalHits ?? 0);
    const totalActiveChunks = Number(chunkStats?.totalChunks ?? 0);
    const r2CacheHitRatio =
      liveHitRatio !== null
        ? liveHitRatio
        : totalPersistedHits > 0 && totalActiveChunks > 0
          ? Number(Math.min(1, totalPersistedHits / (totalPersistedHits + totalActiveChunks)).toFixed(2))
          : 0;

    const dto: OverviewMetricsDTO = {
      totalTelegramBytes: effectiveTelegram,
      totalLogicalBytes,
      totalObjects: Number(objStats[0]?.totalObjects ?? 0),
      totalChunks: totalActiveChunks,
      totalBuckets: visibleBuckets.length,
      r2CacheBytes,
      r2CacheCapBytes: Number(settings.r2CacheCapBytes ?? 0),
      r2CacheHitRatio,
      telegramToR2Ratio,
      botsTotal: botPool.length,
      botsHealthy: botPool.filter((b: any) => b.status === "healthy").length,
      botsInFloodWait: botPool.filter((b: any) => b.status === "floodwait").length,
      processorNodesTotal: nodeRows.length,
      processorNodesHealthy: nodeRows.filter((n: any) => n.enabled && n.lastStatus === "healthy").length,
      trafficSeries,
      botPool,
      recentEvents: auditRows.map((a: any) => ({
        id: a.id,
        action: a.action,
        actor: a.actorEmail ?? "system",
        target: a.target,
        status: a.status as any,
        createdAt: new Date(a.createdAt).toISOString(),
        details: a.detailsJson ?? undefined,
      })),
      ...(quotaRow
        ? {
            quota: {
              usedTelegramBytes: Number(quotaRow.usedTelegramBytes),
              maxTelegramBytes: Number(quotaRow.maxTelegramBytes),
              usedR2CacheBytes: Number(quotaRow.usedR2CacheBytes),
              maxR2CacheBytes: Number(quotaRow.maxR2CacheBytes),
              usedBuckets: visibleBuckets.length,
              maxBuckets: Number(quotaRow.maxBuckets),
            },
          }
        : {}),
    };

    return c.json(dto);
  });

  // ==========================================================================
  // 4. BUCKETS & OBJECT EXPLORER + TELEGRAM CHUNK MAP INSPECTOR
  // ==========================================================================
  api.get("/buckets", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!hasPermission(principal, "buckets:read")) return c.json({ error: "Forbidden: missing buckets:read" }, 403);

    const search = (c.req.query("search") ?? "").trim().toLowerCase();
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });

    const allRows =
      principal.activeOrganizationId || principal.tokenPolicy?.organizationId
        ? await listAuthorizedBuckets(db, principal)
        : isInstanceAdmin(principal)
          ? (await db.select().from(schema.buckets).orderBy(asc(schema.buckets.name))).filter((b: any) =>
              isBucketAllowedByToken(principal, b.name),
            )
          : principal.authMethod === "session"
            ? await db
                .select()
                .from(schema.buckets)
                .where(and(eq(schema.buckets.ownerType, "user"), eq(schema.buckets.ownerUserId, principal.userId)))
                .orderBy(asc(schema.buckets.name))
            : await listAuthorizedBuckets(db, principal);

    const filteredRows = search
      ? allRows.filter((b: any) => String(b.name ?? "").toLowerCase().includes(search))
      : allRows;

    const { items: pageRows, pagination } = paginateArray(filteredRows, pg.page, pg.pageSize);
    const pageBucketIds = pageRows.map((b: any) => b.id);

    const objStatsMap = new Map<string, { objectCount: number; totalBytes: number }>();
    const r2StatsMap = new Map<string, number>();

    for (const batch of chunkForD1In(pageBucketIds)) {
      const [objRows, r2Rows] = await Promise.all([
        db
          .select({
            bucketId: schema.objectVersions.bucketId,
            objectCount: sql<number>`COUNT(*)`,
            totalBytes: sql<number>`COALESCE(SUM(${schema.objectVersions.size}), 0)`,
          })
          .from(schema.objectVersions)
          .where(
            and(
              inArray(schema.objectVersions.bucketId, batch),
              eq(schema.objectVersions.isLatest, true),
              eq(schema.objectVersions.isDeleteMarker, false),
            ),
          )
          .groupBy(schema.objectVersions.bucketId),
        db
          .select({
            bucketId: schema.r2CacheEntries.bucketId,
            cachedBytes: sql<number>`COALESCE(SUM(${schema.r2CacheEntries.sizeBytes}), 0)`,
          })
          .from(schema.r2CacheEntries)
          .where(inArray(schema.r2CacheEntries.bucketId, batch))
          .groupBy(schema.r2CacheEntries.bucketId),
      ]);
      for (const s of objRows) {
        objStatsMap.set(s.bucketId, {
          objectCount: Number(s.objectCount ?? 0),
          totalBytes: Number(s.totalBytes ?? 0),
        });
      }
      for (const r of r2Rows) {
        if (r.bucketId) r2StatsMap.set(r.bucketId, Number(r.cachedBytes ?? 0));
      }
    }

    const enriched = pageRows.map((b: any) => {
      const stats = objStatsMap.get(b.id);
      return {
        ...b,
        objectCount: stats?.objectCount ?? 0,
        totalBytes: stats?.totalBytes ?? 0,
        r2CachedBytes: r2StatsMap.get(b.id) ?? 0,
      };
    });
    return c.json({ buckets: enriched, pagination });
  });

  api.post("/buckets", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!hasPermission(principal, "buckets:write") || principal.readOnly) {
      return c.json({ error: "Forbidden: missing buckets:write permission" }, 403);
    }

    const parsed = createBucketSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid bucket payload" }, 400);
    }

    const d = parsed.data;
    if (!isBucketAllowedByToken(principal, d.name)) {
      return c.json({ error: `Token scope does not authorize creating bucket '${d.name}'` }, 403);
    }
    const [exists] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, d.name)).limit(1);
    if (exists) return c.json({ error: `Bucket '${d.name}' already exists` }, 409);

    const pinnedOrgId = principal.tokenPolicy?.organizationId ?? null;
    const requestedOrgId = d.organizationId ?? principal.activeOrganizationId;
    const ownerType = pinnedOrgId ? "organization" : principal.activeOrganizationId ? "organization" : d.ownerType;
    const ownerOrgId = ownerType === "organization" ? (pinnedOrgId ?? requestedOrgId) : null;

    if (ownerType === "organization") {
      if (!ownerOrgId || !canManageWorkspace(principal, ownerOrgId)) {
        return c.json({ error: "Forbidden: workspace admin permission required to create a workspace bucket" }, 403);
      }
    }

    const id = `bkt_${randomHex(10)}`;
    const now = Date.now();
    await db.insert(schema.buckets).values({
      id,
      name: d.name,
      region: deps.s3Region,
      ownerType,
      ownerUserId: principal.userId,
      ownerOrgId,
      teamId: d.teamId ?? principal.activeTeamId ?? null,
      storagePoolId: d.storagePoolId ?? null,
      versioningStatus: d.versioning,
      encryptionEnabled: d.encryptionEnabled,
      dedupEnabled: d.dedupEnabled,
      inlineThresholdBytes: d.inlineThresholdBytes,
      replicationFactor: d.replicationFactor,
      createdAt: now,
    });

    await logAudit(principal, "bucket:create", d.name, "ok");
    return c.json({ id, name: d.name, createdAt: now }, 201);
  });

  api.patch("/buckets/:name", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "buckets:policy");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);

    const body = (await c.req.json().catch(() => ({}))) as Record<string, any>;
    const updates: Record<string, any> = {};
    if (body.versioningStatus) updates.versioningStatus = body.versioningStatus;
    if (typeof body.encryptionEnabled === "boolean") updates.encryptionEnabled = body.encryptionEnabled;
    if (typeof body.dedupEnabled === "boolean") updates.dedupEnabled = body.dedupEnabled;
    if (typeof body.inlineThresholdBytes === "number") updates.inlineThresholdBytes = body.inlineThresholdBytes;
    if (typeof body.replicationFactor === "number") updates.replicationFactor = body.replicationFactor;
    if (body.corsJson !== undefined) {
      // Same validation as PUT /buckets/:name/cors and S3 PutBucketCors: never store unchecked rules.
      if (body.corsJson === null || body.corsJson === "") {
        updates.corsJson = null;
      } else {
        try {
          const raw = typeof body.corsJson === "string" ? JSON.parse(body.corsJson) : body.corsJson;
          updates.corsJson = JSON.stringify(normalizeCorsRules(raw));
        } catch (err) {
          return c.json({ error: err instanceof CorsConfigError ? err.message : "corsJson must be valid CORS rules JSON" }, 400);
        }
      }
    }
    if (body.policyJson !== undefined) updates.policyJson = body.policyJson;
    if (body.lifecycleJson !== undefined) updates.lifecycleJson = body.lifecycleJson;

    await db.update(schema.buckets).set(updates).where(eq(schema.buckets.id, bucket.id));
    await logAudit(principal, "bucket:update", bucket.name, "ok", updates);
    return c.json({ ok: true });
  });

  // Bucket CORS rules (same storage as S3 Get/Put/DeleteBucketCors). Reading needs buckets:read,
  // changing them needs buckets:policy, like the other bucket policies.
  api.get("/buckets/:name/cors", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "buckets:read");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    const rules = parseStoredCorsRules(bucket.corsJson);
    return c.json({ bucket: bucket.name, configured: Boolean(rules?.length), rules: rules ?? [] });
  });

  api.put("/buckets/:name/cors", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "buckets:policy");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    const body = (await c.req.json().catch(() => null)) as unknown;
    let rules;
    try {
      rules = normalizeCorsRules(body);
    } catch (err) {
      return c.json({ error: err instanceof CorsConfigError ? err.message : "Invalid CORS configuration" }, 400);
    }
    await db.update(schema.buckets).set({ corsJson: JSON.stringify(rules) }).where(eq(schema.buckets.id, bucket.id));
    await logAudit(principal, "bucket:cors:put", bucket.name, "ok", {
      rules: rules.length,
      origins: Array.from(new Set(rules.flatMap((r) => r.AllowedOrigins))).slice(0, 20),
    });
    return c.json({ bucket: bucket.name, configured: true, rules });
  });

  api.delete("/buckets/:name/cors", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "buckets:policy");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    await db.update(schema.buckets).set({ corsJson: null }).where(eq(schema.buckets.id, bucket.id));
    await logAudit(principal, "bucket:cors:delete", bucket.name, "ok");
    return c.json({ bucket: bucket.name, configured: false, rules: [] });
  });

  api.delete("/buckets/:name", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "buckets:delete");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);

    const force = c.req.query("force") === "true";
    const objs = await db.select().from(schema.objectVersions).where(eq(schema.objectVersions.bucketId, bucket.id));
    if (objs.length > 0 && !force) {
      return c.json({ error: "Bucket is not empty. Delete all objects first or pass force=true." }, 409);
    }
    if (force) {
      for (const o of objs) {
        await deps.engine.deleteObject({ bucket, key: o.key, versionId: o.versionId, bypassGovernanceRetention: true });
      }
    }
    await db.delete(schema.buckets).where(eq(schema.buckets.id, bucket.id));
    await logAudit(principal, "bucket:delete", bucket.name, "warn", { force });
    return c.json({ ok: true });
  });

  api.get("/buckets/:name/objects", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "objects:read");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);

    const prefix = c.req.query("prefix") ?? "";
    const delimiter = c.req.query("delimiter") ?? "/";
    const search = (c.req.query("search") ?? "").trim();
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 200, maxPageSize: 500 });

    const conds: SQL[] = [
      eq(schema.objectVersions.bucketId, bucket.id),
      eq(schema.objectVersions.isLatest, true),
      eq(schema.objectVersions.isDeleteMarker, false),
    ];
    if (prefix) conds.push(sqlPrefixMatch(schema.objectVersions.key, prefix));
    if (search) conds.push(sqlContainsInsensitive(schema.objectVersions.key, search));

    // Project only lightweight metadata columns (never pull inline_blob binary data into listings!)
    const rows = await db
      .select({
        key: schema.objectVersions.key,
        versionId: schema.objectVersions.versionId,
        size: schema.objectVersions.size,
        etag: schema.objectVersions.etag,
        contentType: schema.objectVersions.contentType,
        createdAt: schema.objectVersions.createdAt,
        isInline: schema.objectVersions.isInline,
        sseAlgorithm: schema.objectVersions.sseAlgorithm,
      })
      .from(schema.objectVersions)
      .where(and(...conds))
      .orderBy(asc(schema.objectVersions.key));

    const folderSet = new Set<string>();
    const matchedRows: typeof rows = [];

    for (const row of rows) {
      if (prefix && !row.key.startsWith(prefix)) continue;
      if (!isKeyPrefixAllowedByToken(principal, row.key)) continue;
      const rest = row.key.slice(prefix.length);
      if (delimiter && !search) {
        const dIdx = rest.indexOf(delimiter);
        if (dIdx >= 0) {
          const folderPrefix = prefix + rest.slice(0, dIdx + delimiter.length);
          folderSet.add(folderPrefix);
          continue;
        }
      }
      if (row.key === prefix && row.size === 0 && row.key.endsWith("/")) continue;
      matchedRows.push(row);
    }

    const sortedFolders = Array.from(folderSet)
      .sort()
      .map((p) => ({
        prefix: p,
        name: p.slice(prefix.length).replace(/\/$/, ""),
      }));

    // Deterministic pagination over combined [folders..., objects...] so every page is strictly bounded.
    const totalEntries = sortedFolders.length + matchedRows.length;
    const pagination = buildPaginationMeta(totalEntries, pg.page, pg.pageSize);
    const startIdx = (pagination.page - 1) * pagination.pageSize;
    const endIdx = startIdx + pagination.pageSize;

    const pageFolders = sortedFolders.slice(
      Math.min(startIdx, sortedFolders.length),
      Math.min(endIdx, sortedFolders.length),
    );
    const objStart = Math.max(0, startIdx - sortedFolders.length);
    const objEnd = Math.max(0, endIdx - sortedFolders.length);
    const pageRows = matchedRows.slice(objStart, objEnd);

    // Batch-fetch chunk counts and hot-cache hashes ONLY for non-inline objects on the current page,
    // strictly chunked to <= 50 bound parameters per query to stay beneath Cloudflare D1's 100-param cap!
    const nonInlineIds: string[] = pageRows.filter((r: any) => !r.isInline).map((r: any) => r.versionId);
    const chunkLinksByVersion = new Map<string, string[]>();
    const hotHashes = new Set<string>();

    if (nonInlineIds.length > 0) {
      const uniqueHashes = new Set<string>();
      for (const versionBatch of chunkForD1In(nonInlineIds)) {
        const chunkLinks = await db
          .select({
            versionId: schema.objectChunks.versionId,
            chunkHash: schema.objectChunks.chunkHash,
          })
          .from(schema.objectChunks)
          .where(inArray(schema.objectChunks.versionId, versionBatch));

        for (const cl of chunkLinks) {
          let arr = chunkLinksByVersion.get(cl.versionId);
          if (!arr) {
            arr = [];
            chunkLinksByVersion.set(cl.versionId, arr);
          }
          arr.push(cl.chunkHash);
          uniqueHashes.add(cl.chunkHash);
        }
      }

      if (uniqueHashes.size > 0) {
        for (const slice of chunkForD1In(Array.from(uniqueHashes))) {
          const r2Rows = await db
            .select({ chunkHash: schema.r2CacheEntries.chunkHash })
            .from(schema.r2CacheEntries)
            .where(and(eq(schema.r2CacheEntries.bucketId, bucket.id), inArray(schema.r2CacheEntries.chunkHash, slice)));
          for (const r of r2Rows) {
            if (r.chunkHash) hotHashes.add(r.chunkHash);
          }
        }
      }
    }

    const objects = pageRows.map((row: any) => {
      const rest = row.key.slice(prefix.length);
      const hashes = row.isInline ? [] : (chunkLinksByVersion.get(row.versionId) ?? []);
      return {
        key: row.key,
        name: rest || row.key,
        versionId: row.versionId,
        size: row.size,
        etag: row.etag,
        contentType: row.contentType,
        lastModified: new Date(row.createdAt).toISOString(),
        isInline: Boolean(row.isInline),
        isHotInR2: hashes.some((h) => hotHashes.has(h)),
        chunkCount: row.isInline ? 0 : hashes.length,
        encrypted: Boolean(row.sseAlgorithm || bucket.encryptionEnabled),
      };
    });

    return c.json({
      bucket: bucket.name,
      prefix,
      folders: pageFolders,
      objects,
      totalFolders: sortedFolders.length,
      totalObjects: matchedRows.length,
      pagination,
    });
  });

  api.get("/buckets/:name/object-detail", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const key = c.req.query("key");
    if (!key) return c.json({ error: "Missing key query parameter" }, 400);
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "objects:read", key);
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);

    const version = await deps.engine.getObjectVersion(bucket.id, key, c.req.query("versionId"));
    if (!version) return c.json({ error: "Object not found" }, 404);

    const allVersions = await db
      .select()
      .from(schema.objectVersions)
      .where(and(eq(schema.objectVersions.bucketId, bucket.id), eq(schema.objectVersions.key, key)))
      .orderBy(desc(schema.objectVersions.createdAt));

    const chunkLinks = await db
      .select({
        link: schema.objectChunks,
        chunk: schema.chunks,
      })
      .from(schema.objectChunks)
      .innerJoin(schema.chunks, eq(schema.objectChunks.chunkHash, schema.chunks.chunkHash))
      .where(eq(schema.objectChunks.versionId, version.versionId))
      .orderBy(asc(schema.objectChunks.logicalOffset));

    const r2Rows = await db.select().from(schema.r2CacheEntries).where(eq(schema.r2CacheEntries.bucketId, bucket.id));
    const hotSet = new Set(r2Rows.map((r: any) => r.chunkHash).filter(Boolean));
    const channelRows = await db.select().from(schema.telegramChannels);
    const channelMap = new Map<string, any>(channelRows.map((ch: any) => [ch.id, ch]));
    const botRows = await db.select().from(schema.telegramBots);
    const botMap = new Map<string, any>(botRows.map((b: any) => [b.id, b]));

    const chunkEntries = [];
    for (const row of chunkLinks) {
      const reps = await db
        .select()
        .from(schema.chunkReplicas)
        .where(eq(schema.chunkReplicas.chunkHash, row.chunk.chunkHash));
      chunkEntries.push({
        partNumber: row.link.partNumber,
        chunkIndex: row.link.chunkIndex,
        chunkHash: row.chunk.chunkHash,
        logicalOffset: row.link.logicalOffset,
        logicalLength: row.link.logicalLength,
        plaintextSize: row.chunk.plaintextSize,
        storedSize: row.chunk.storedSize,
        cipherSpec: row.chunk.cipherSpec,
        isHotInR2: hotSet.has(row.chunk.chunkHash),
        replicas: reps.map((r: any) => ({
          id: r.id,
          channelId: r.channelId,
          channelTitle: channelMap.get(r.channelId)?.title ?? r.channelId,
          channelRole: channelMap.get(r.channelId)?.role ?? "primary",
          messageId: r.messageId,
          botId: r.uploaderBotId,
          botUsername: botMap.get(r.uploaderBotId)?.username ?? r.uploaderBotId,
          fileUniqueId: r.fileUniqueId,
        })),
      });
    }

    const dto: ObjectDetailDTO = {
      bucket: bucket.name,
      key: version.key,
      versionId: version.versionId,
      size: version.size,
      etag: version.etag,
      contentType: version.contentType,
      lastModified: new Date(version.createdAt).toISOString(),
      isInline: Boolean(version.isInline),
      isHotInR2: chunkEntries.some((ce) => ce.isHotInR2),
      encryptionAlgorithm: version.sseAlgorithm,
      metadata: JSON.parse(version.metadataJson || "{}"),
      tags: JSON.parse(version.tagsJson || "{}"),
      checksums: JSON.parse(version.checksumsJson || "{}"),
      chunks: chunkEntries,
      versions: allVersions.map((v: any) => ({
        versionId: v.versionId,
        size: v.size,
        etag: v.etag,
        isLatest: Boolean(v.isLatest),
        isDeleteMarker: Boolean(v.isDeleteMarker),
        createdAt: new Date(v.createdAt).toISOString(),
      })),
    };
    return c.json(dto);
  });

  api.put("/buckets/:name/object-content", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as {
      key?: string;
      content?: string;
      encoding?: "utf8" | "base64";
      contentType?: string;
      metadata?: Record<string, string>;
      tags?: Record<string, string>;
    };
    if (!body.key || typeof body.content !== "string") {
      return c.json({ error: "Both 'key' and string 'content' are required" }, 400);
    }
    const res = await uploadObjectInline(cpDeps, principal, {
      bucket: c.req.param("name"),
      key: body.key,
      content: body.content,
      encoding: body.encoding,
      contentType: body.contentType,
      metadata: body.metadata,
      tags: body.tags,
    });
    return c.json(res, 201);
  });

  api.get("/buckets/:name/object-content", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const key = c.req.query("key");
    if (!key) return c.json({ error: "Missing key query parameter" }, 400);
    const enc = c.req.query("encoding");
    const maxBytes = c.req.query("maxBytes") ? Number(c.req.query("maxBytes")) : undefined;
    const res = await readObjectInline(cpDeps, principal, {
      bucket: c.req.param("name"),
      key,
      encoding: enc === "base64" || enc === "utf8" ? enc : undefined,
      maxBytes,
    });
    return c.json(res);
  });

  api.post("/buckets/:name/object-copy", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as {
      sourceKey?: string;
      destBucket?: string;
      destKey?: string;
    };
    if (!body.sourceKey || !body.destKey) {
      return c.json({ error: "'sourceKey' and 'destKey' are required" }, 400);
    }
    const res = await copyObjectZeroCopy(cpDeps, principal, {
      sourceBucket: c.req.param("name"),
      sourceKey: body.sourceKey,
      destBucket: body.destBucket || c.req.param("name"),
      destKey: body.destKey,
    });
    return c.json(res, 201);
  });

  api.post("/buckets/:name/prefix-rename", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as {
      sourcePrefix?: string;
      destPrefix?: string;
      overwrite?: boolean;
    };
    if (!body.sourcePrefix || !body.destPrefix) {
      return c.json({ error: "'sourcePrefix' and 'destPrefix' are required" }, 400);
    }
    const res = await renamePrefixZeroCopy(cpDeps, principal, {
      bucket: c.req.param("name"),
      sourcePrefix: body.sourcePrefix,
      destPrefix: body.destPrefix,
      overwrite: body.overwrite,
    });
    return c.json(res, 200);
  });

  api.post("/buckets/:name/object-patch", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as {
      key?: string;
      newSize?: number;
      patches?: Array<{ offset: number; dataBase64: string }>;
      contentType?: string;
    };
    if (!body.key || typeof body.newSize !== "number") {
      return c.json({ error: "'key' and numeric 'newSize' are required" }, 400);
    }
    const res = await patchObjectRangesZeroCopy(cpDeps, principal, {
      bucket: c.req.param("name"),
      key: body.key,
      newSize: body.newSize,
      patches: Array.isArray(body.patches) ? body.patches : [],
      contentType: body.contentType,
    });
    return c.json(res, 200);
  });

  api.post("/buckets/:name/object-verify", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { key } = (await c.req.json()) as { key: string };
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "objects:read", key);
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    const result = await deps.engine.verifyObjectIntegrity(bucket, key);
    return c.json(result);
  });

  api.post("/buckets/:name/folder", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { prefix } = (await c.req.json()) as { prefix: string };
    const clean = prefix.replace(/^\/+/, "").replace(/\/?$/, "/");
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "objects:write", clean);
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    await deps.engine.putObject({
      bucket,
      key: clean,
      body: new Uint8Array(0),
      contentType: "application/x-directory",
    });
    return c.json({ ok: true, prefix: clean }, 201);
  });

  api.patch("/buckets/:name/object-meta", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { key, metadata, tags, contentType } = (await c.req.json()) as {
      key: string;
      metadata?: Record<string, string>;
      tags?: Record<string, string>;
      contentType?: string;
    };
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "objects:write", key);
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    const v = await deps.engine.getObjectVersion(bucket.id, key);
    if (!v) return c.json({ error: "Object not found" }, 404);
    await db
      .update(schema.objectVersions)
      .set({
        ...(metadata ? { metadataJson: JSON.stringify(metadata) } : {}),
        ...(tags ? { tagsJson: JSON.stringify(tags) } : {}),
        ...(contentType ? { contentType } : {}),
      })
      .where(eq(schema.objectVersions.versionId, v.versionId));
    return c.json({ ok: true });
  });

  api.delete("/buckets/:name/objects", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { keys } = (await c.req.json()) as { keys: string[] };
    const bucket = await assertBucketAccess(principal, c.req.param("name"), "objects:delete");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    for (const k of keys ?? []) {
      if (!isKeyPrefixAllowedByToken(principal, k)) {
        return c.json({ error: `Token scope does not authorize deleting key '${k}'` }, 403);
      }
    }
    let deleted = 0;
    for (const k of keys ?? []) {
      await deps.engine.deleteObject({ bucket, key: k });
      deleted++;
    }
    await logAudit(principal, "object:delete_batch", `${bucket.name} (${deleted} keys)`, "ok");
    return c.json({ ok: true, deleted });
  });

  // ==========================================================================
  // 5. PRESIGNED URLS & BROWSER RESUMABLE MULTIPART UPLOAD PIPELINE
  // ==========================================================================
  api.post("/objects/presign", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json()) as {
      bucket: string;
      key: string;
      method?: "GET" | "PUT";
      expiresSeconds?: number;
      downloadFilename?: string;
      inline?: boolean;
    };
    const isPut = (body.method ?? "GET").toUpperCase() === "PUT";
    const bucket = await assertBucketAccess(
      principal,
      body.bucket,
      isPut ? "objects:write" : "objects:presign",
      body.key,
    );
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    if (isPut && !hasPermission(principal, "objects:presign")) {
      return c.json({ error: "Forbidden: missing objects:presign permission" }, 403);
    }

    const signer = await getOrCreateInternalSignerKey(principal, bucket);
    const queryParams: Record<string, string> = {};
    if (body.downloadFilename) {
      const disp = body.inline ? "inline" : "attachment";
      queryParams["response-content-disposition"] = `${disp}; filename="${body.downloadFilename.replace(/"/g, "")}"`;
    }
    const reqOrigin = resolvePublicRequestOrigin(c.req.raw, deps.baseURL);
    const url = await generatePresignedUrl({
      method: body.method ?? "GET",
      baseUrl: reqOrigin,
      bucket: bucket.name,
      key: body.key,
      accessKeyId: signer.accessKeyId,
      secretAccessKey: signer.secretAccessKey,
      region: deps.s3Region,
      expiresSeconds: body.expiresSeconds ?? 3600,
      queryParams,
    });
    return c.json({ url, expiresSeconds: body.expiresSeconds ?? 3600 });
  });

  // High-Speed Media Streaming URL Minting (works in Console player, Safari, VLC, MPV, IINA, Infuse, Kodi, HLS.js!)
  api.post("/objects/stream-url", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json()) as {
      bucket: string;
      key: string;
      expiresSeconds?: number;
      expiresInSeconds?: number;
      scopeToFolder?: boolean;
    };
    const bucket = await assertBucketAccess(principal, body.bucket, "objects:stream", body.key);
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    const version = await deps.engine.getObjectVersion(bucket.id, body.key);
    if (!version || version.isDeleteMarker) return c.json({ error: "Object not found" }, 404);

    const contentType = resolveStreamingContentType(body.key, version.contentType);
    const mediaKind = detectMediaKind(body.key, contentType);
    const isHls = isHlsPlaylistKey(body.key, contentType);
    const isDash = body.key.toLowerCase().endsWith(".mpd");
    // Auto-scope HLS/DASH manifests to their parent directory prefix so relative segments & subtitles work seamlessly!
    const shouldScopeFolder = body.scopeToFolder ?? (isHls || isDash);
    const slashIdx = body.key.lastIndexOf("/");
    const keyOrPrefix =
      shouldScopeFolder && slashIdx >= 0 ? body.key.slice(0, slashIdx + 1) : body.key;

    const expiresSeconds = Math.max(
      60,
      Math.min(7 * 86400, Number(body.expiresSeconds ?? body.expiresInSeconds ?? 21600)),
    ); // default 6h (full movie!)
    const masterKey = await masterKeyPromise;
    const token = await signStreamToken({
      masterKey,
      bucket: bucket.name,
      keyOrPrefix,
      userId: principal.userId,
      expiresSeconds,
    });

    const reqOrigin = resolvePublicRequestOrigin(c.req.raw, deps.baseURL);
    const encodedKey = body.key
      .split("/")
      .map((s) => encodeURIComponent(s))
      .join("/");
    const streamUrl = `${reqOrigin}/_planefs/stream/${encodeURIComponent(bucket.name)}/${encodedKey}?token=${encodeURIComponent(token)}`;
    const thumbnailUrl = `${streamUrl}&thumb=1`;
    const downloadUrl = `${streamUrl}&download=1`;
    const expiresAt = new Date(Date.now() + expiresSeconds * 1000).toISOString();

    return c.json({
      streamUrl,
      thumbnailUrl,
      downloadUrl,
      mediaKind,
      contentType,
      etag: version.etag,
      size: version.size,
      isHls,
      isDash,
      folderScoped: keyOrPrefix.endsWith("/"),
      expiresSeconds,
      expiresAt,
      vlcCommand: `vlc "${streamUrl}"`,
      mpvCommand: `mpv "${streamUrl}"`,
    });
  });

  api.post("/uploads/initiate", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { bucket: bucketName, key, contentType, size } = (await c.req.json()) as {
      bucket: string;
      key: string;
      contentType?: string;
      size: number;
    };
    const bucket = await assertBucketAccess(principal, bucketName, "objects:write", key);
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);

    // Small single-shot files (<= partSize) upload in 1 PUT; larger files use S3 Multipart.
    // Dynamically scale partSize above 16 MiB when `size` would otherwise exceed S3's 10,000-part limit (>156 GiB)!
    const SIXTEEN_MIB = 16 * 1024 * 1024;
    const S3_MAX_PARTS = 10_000;
    let poolChunkBytes = deps.capabilities.recommendedPartSizeBytes || SIXTEEN_MIB;
    try {
      const ctx = await deps.engine.resolvePoolContext(bucket);
      poolChunkBytes = Math.min(64 * 1024 * 1024, Math.max(SIXTEEN_MIB, ctx.effectiveChunkBytes));
    } catch {
      // Fallback cleanly to capability default if pool is not initialized yet
    }
    const maxSingleReq = deps.capabilities.maxSingleRequestBytes || 100 * 1024 * 1024;
    // Align max part cap to a 16 MiB boundary safely beneath maxSingleRequestBytes (e.g. 96 MiB on CF 100 MiB, 512 MiB on VPS)
    const maxPartCap = Math.max(
      SIXTEEN_MIB,
      Math.min(512 * 1024 * 1024, Math.floor(maxSingleReq / SIXTEEN_MIB) * SIXTEEN_MIB),
    );
    let partSize = Math.min(maxPartCap, Math.max(SIXTEEN_MIB, poolChunkBytes));
    if (size > partSize * S3_MAX_PARTS) {
      const minRequired = Math.ceil(size / S3_MAX_PARTS);
      const aligned = Math.ceil(minRequired / SIXTEEN_MIB) * SIXTEEN_MIB;
      if (aligned > maxPartCap) {
        const maxSupportedGb = Math.floor((maxPartCap * S3_MAX_PARTS) / (1024 * 1024 * 1024));
        return c.json(
          {
            error: `Object size exceeds maximum single-upload capacity (${maxSupportedGb} GiB at ${Math.round(maxPartCap / (1024 * 1024))} MiB/part x 10,000 S3 parts). Raise PLANEFS_MAX_BODY_BYTES or split the archive.`,
          },
          413,
        );
      }
      partSize = aligned;
    }

    if (size <= partSize) {
      const signer = await getOrCreateInternalSignerKey(principal, bucket);
      const reqOrigin = resolvePublicRequestOrigin(c.req.raw, deps.baseURL);
      const putUrl = await generatePresignedUrl({
        method: "PUT",
        baseUrl: reqOrigin,
        bucket: bucket.name,
        key,
        accessKeyId: signer.accessKeyId,
        secretAccessKey: signer.secretAccessKey,
        region: deps.s3Region,
        expiresSeconds: 3600,
      });
      return c.json({ mode: "single", putUrl, partSize, concurrency: 3 });
    }

    const { uploadId } = await deps.engine.createMultipartUpload({
      bucket,
      key,
      initiatorUserId: principal.userId,
      contentType: contentType || "application/octet-stream",
    });
    return c.json({ mode: "multipart", uploadId, partSize, concurrency: 3 });
  });

  api.post("/uploads/presign-parts", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { bucket: bucketName, key, uploadId, partNumbers } = (await c.req.json()) as {
      bucket: string;
      key: string;
      uploadId: string;
      partNumbers: number[];
    };
    const bucket = await assertBucketAccess(principal, bucketName, "objects:write", key);
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    const signer = await getOrCreateInternalSignerKey(principal, bucket);
    const reqOrigin = resolvePublicRequestOrigin(c.req.raw, deps.baseURL);

    const urls: Record<number, string> = {};
    for (const pn of partNumbers) {
      urls[pn] = await generatePresignedUrl({
        method: "PUT",
        baseUrl: reqOrigin,
        bucket: bucket.name,
        key,
        accessKeyId: signer.accessKeyId,
        secretAccessKey: signer.secretAccessKey,
        region: deps.s3Region,
        expiresSeconds: 3600,
        queryParams: { partNumber: String(pn), uploadId },
      });
    }
    return c.json({ urls });
  });

  api.post("/uploads/complete", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { bucket: bucketName, uploadId, parts } = (await c.req.json()) as {
      bucket: string;
      uploadId: string;
      parts: Array<{ partNumber: number; etag: string }>;
    };
    const bucket = await assertBucketAccess(principal, bucketName, "objects:write");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    const res = await deps.engine.completeMultipartUpload({ bucket, uploadId, parts, enforceMinPartSize: false });
    await logAudit(principal, "object:multipart_complete", `${bucket.name} (${uploadId})`, "ok", { size: res.size });
    return c.json(res);
  });

  api.post("/uploads/abort", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { bucket: bucketName, uploadId } = (await c.req.json()) as { bucket: string; uploadId: string };
    const bucket = await assertBucketAccess(principal, bucketName, "objects:write");
    if (!bucket) return c.json({ error: "Bucket not found" }, 404);
    await deps.engine.abortMultipartUpload(bucket.id, uploadId);
    return c.json({ ok: true });
  });

  // ==========================================================================
  // 6. TELEGRAM STORAGE ENGINE CONSOLE (Pools, Bots, Channels, Snapshots)
  // ==========================================================================
  api.get("/telegram/pools", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);

    const pools =
      isInstanceAdmin(principal) && hasPermission(principal, "telegram:read")
        ? await db.select().from(schema.storagePools)
        : principal.activeOrganizationId
          ? await db
              .select()
              .from(schema.storagePools)
              .where(eq(schema.storagePools.organizationId, principal.activeOrganizationId))
          : await db.select().from(schema.storagePools).where(eq(schema.storagePools.scope, "system"));

    const bots = await db.select().from(schema.telegramBots);
    const channels = await db.select().from(schema.telegramChannels);
    const snapshots = await db.select().from(schema.manifestSnapshots).orderBy(desc(schema.manifestSnapshots.createdAt)).limit(20);

    const hydratedPools = [];
    for (const p of pools as any[]) {
      let effectiveChunkSizeBytes = p.chunkSizeBytes;
      let transportMaxChunkBytes = deps.engine.defaultTransport.maxChunkBytes;
      let transportKind: string = deps.engine.defaultTransport.kind;
      let resolvedNodeId: string | null = null;
      let transportError: string | null = null;
      try {
        const resolved = await deps.engine.resolveActiveTransport(p.transportMode, p.processorNodeId);
        effectiveChunkSizeBytes = deps.engine.resolveEffectiveChunkBytes(
          p.chunkSizeBytes,
          resolved.transport,
          resolved.hasActiveNode,
        );
        transportMaxChunkBytes = resolved.transport.maxChunkBytes;
        transportKind = resolved.transport.kind;
        resolvedNodeId = resolved.resolvedNodeId;
      } catch (err) {
        transportError = err instanceof Error ? err.message : String(err);
      }

      hydratedPools.push({
        ...p,
        processorNodeId: p.processorNodeId ?? null,
        resolvedNodeId,
        transportError,
        effectiveChunkSizeBytes,
        transportMaxChunkBytes,
        transportKind,
        bots: bots
          .filter((b: any) => b.poolId === p.id)
          .map((b: any) => ({
            id: b.id,
            poolId: b.poolId,
            label: b.label,
            username: b.username,
            tokenHint: b.tokenHint,
            enabled: b.enabled,
            weight: b.weight,
            maxConcurrency: b.maxConcurrency,
            floodWaitUntil: b.floodWaitUntil,
            totalBytesTransferred: b.totalBytesTransferred,
            lastHealthStatus: b.lastHealthStatus,
            lastHealthCheckAt: b.lastHealthCheckAt,
          })),
        channels: channels.filter((ch: any) => ch.poolId === p.id),
      });
    }

    return c.json({
      pools: hydratedPools,
      snapshots,
    });
  });

  api.post("/telegram/pools", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const parsed = createStoragePoolSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid storage pool" }, 400);

    const d = parsed.data;
    const normalizedNodeId =
      d.processorNodeId === "auto" || d.processorNodeId === "" ? null : (d.processorNodeId ?? null);

    // Validate pinned processor node exists if specified (other than "direct")
    if (normalizedNodeId && normalizedNodeId !== "direct") {
      const [node] = await db
        .select({ id: schema.processorNodes.id })
        .from(schema.processorNodes)
        .where(eq(schema.processorNodes.id, normalizedNodeId))
        .limit(1);
      if (!node) return c.json({ error: `Processor node '${normalizedNodeId}' not found` }, 404);
    }

    const id = `pool_${randomHex(8)}`;
    const now = Date.now();
    if (d.isDefault) {
      await db.update(schema.storagePools).set({ isDefault: false });
    }
    await db.insert(schema.storagePools).values({
      id,
      name: d.name,
      scope: d.scope,
      organizationId: d.scope === "organization" ? (d.organizationId ?? principal.activeOrganizationId ?? null) : null,
      isDefault: d.isDefault,
      transportMode: d.transportMode,
      processorNodeId: normalizedNodeId,
      chunkSizeBytes: d.chunkSizeBytes,
      createdAt: now,
    });

    const { transport, hasActiveNode, resolvedNodeId } = await deps.engine.resolveActiveTransport(
      d.transportMode,
      normalizedNodeId,
    );
    const effectiveChunkSizeBytes = deps.engine.resolveEffectiveChunkBytes(d.chunkSizeBytes, transport, hasActiveNode);
    await logAudit(principal, "telegram:create_pool", d.name, "ok", {
      poolId: id,
      transportMode: d.transportMode,
      processorNodeId: normalizedNodeId,
      chunkSizeBytes: d.chunkSizeBytes,
      effectiveChunkSizeBytes,
    });

    return c.json(
      {
        id,
        name: d.name,
        scope: d.scope,
        isDefault: d.isDefault,
        transportMode: d.transportMode,
        processorNodeId: normalizedNodeId,
        resolvedNodeId,
        chunkSizeBytes: d.chunkSizeBytes,
        effectiveChunkSizeBytes,
        transportMaxChunkBytes: transport.maxChunkBytes,
        transportKind: transport.kind,
        createdAt: now,
      },
      201,
    );
  });

  api.patch("/telegram/pools/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const parsed = updateStoragePoolSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid pool update" }, 400);

    const poolId = c.req.param("id");
    const [existing] = await db
      .select()
      .from(schema.storagePools)
      .where(eq(schema.storagePools.id, poolId))
      .limit(1);
    if (!existing) return c.json({ error: "Storage pool not found" }, 404);

    const nextName = parsed.data.name?.trim() || existing.name;
    const nextChunkSizeBytes =
      typeof parsed.data.chunkSizeBytes === "number" ? parsed.data.chunkSizeBytes : existing.chunkSizeBytes;
    const nextTransportMode = parsed.data.transportMode ?? existing.transportMode;
    const nextProcessorNodeId =
      parsed.data.processorNodeId === undefined
        ? (existing.processorNodeId ?? null)
        : parsed.data.processorNodeId === null || parsed.data.processorNodeId === "auto"
          ? null
          : parsed.data.processorNodeId;

    if (nextProcessorNodeId && nextProcessorNodeId !== "direct") {
      const [node] = await db
        .select({ id: schema.processorNodes.id })
        .from(schema.processorNodes)
        .where(eq(schema.processorNodes.id, nextProcessorNodeId))
        .limit(1);
      if (!node) return c.json({ error: `Processor node '${nextProcessorNodeId}' not found` }, 404);
    }

    if (parsed.data.isDefault === true) {
      await db.update(schema.storagePools).set({ isDefault: false });
    }

    await db
      .update(schema.storagePools)
      .set({
        name: nextName,
        transportMode: nextTransportMode,
        processorNodeId: nextProcessorNodeId,
        chunkSizeBytes: nextChunkSizeBytes,
        ...(typeof parsed.data.isDefault === "boolean" ? { isDefault: parsed.data.isDefault } : {}),
      })
      .where(eq(schema.storagePools.id, poolId));

    const { transport: activeTransport, hasActiveNode, resolvedNodeId } = await deps.engine.resolveActiveTransport(
      nextTransportMode,
      nextProcessorNodeId,
    );
    const effectiveChunkSizeBytes = deps.engine.resolveEffectiveChunkBytes(
      nextChunkSizeBytes,
      activeTransport,
      hasActiveNode,
    );
    await logAudit(principal, "telegram:update_pool", nextName, "ok", {
      poolId,
      transportMode: nextTransportMode,
      processorNodeId: nextProcessorNodeId,
      chunkSizeBytes: nextChunkSizeBytes,
      effectiveChunkSizeBytes,
      transportMaxChunkBytes: activeTransport.maxChunkBytes,
    });
    return c.json({
      ok: true,
      id: poolId,
      name: nextName,
      transportMode: nextTransportMode,
      processorNodeId: nextProcessorNodeId,
      resolvedNodeId,
      chunkSizeBytes: nextChunkSizeBytes,
      effectiveChunkSizeBytes,
      transportMaxChunkBytes: activeTransport.maxChunkBytes,
      transportKind: activeTransport.kind,
    });
  });

  api.delete("/telegram/pools/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);

    const poolId = c.req.param("id");
    const [existing] = await db
      .select()
      .from(schema.storagePools)
      .where(eq(schema.storagePools.id, poolId))
      .limit(1);
    if (!existing) return c.json({ error: "Storage pool not found" }, 404);

    // 1. Refuse deleting the final storage pool
    const allPools = await db.select({ id: schema.storagePools.id }).from(schema.storagePools);
    if (allPools.length <= 1) {
      return c.json({ error: "Cannot delete the only remaining storage pool." }, 400);
    }

    // 2. Refuse deleting if any active/paused migration job references this pool
    const activeMigs = await db
      .select({ id: schema.storageMigrationJobs.id })
      .from(schema.storageMigrationJobs)
      .where(
        and(
          inArray(schema.storageMigrationJobs.status, ["queued", "running", "paused"]),
          or(
            eq(schema.storageMigrationJobs.sourcePoolId, poolId),
            eq(schema.storageMigrationJobs.targetPoolId, poolId),
          ),
        ),
      )
      .limit(1);
    if (activeMigs.length > 0) {
      return c.json(
        {
          error: `Cannot delete storage pool '${existing.name}' while migration job '${activeMigs[0]!.id}' is active or paused.`,
        },
        409,
      );
    }

    // 3. Refuse deleting if any channel in this pool still holds live Telegram chunk replicas
    const poolChannels = await db
      .select({ id: schema.telegramChannels.id })
      .from(schema.telegramChannels)
      .where(eq(schema.telegramChannels.poolId, poolId));
    if (poolChannels.length > 0) {
      const chanIds: string[] = poolChannels.map((ch: any) => String(ch.id));
      let liveReplicas = 0;
      for (const chanBatch of chunkForD1In<string>(chanIds)) {
        const [repCountRow] = await db
          .select({ total: sql<number>`COUNT(*)` })
          .from(schema.chunkReplicas)
          .where(inArray(schema.chunkReplicas.channelId, chanBatch));
        liveReplicas += Number(repCountRow?.total ?? 0);
      }
      if (liveReplicas > 0) {
        return c.json(
          {
            error: `Cannot delete storage pool '${existing.name}': ${liveReplicas} chunk replica(s) are still stored in its channels. Migrate objects to another pool and run GC cleanup first.`,
          },
          409,
        );
      }
    }

    // 4. Detach any empty buckets/orgs referencing this pool & promote another pool if this was default
    await db
      .update(schema.buckets)
      .set({ storagePoolId: null })
      .where(eq(schema.buckets.storagePoolId, poolId));
    await db
      .update(schema.organization)
      .set({ defaultStoragePoolId: null })
      .where(eq(schema.organization.defaultStoragePoolId, poolId));

    const wasDefault = Boolean(existing.isDefault);
    await db.delete(schema.storagePools).where(eq(schema.storagePools.id, poolId));

    let promotedDefaultPoolId: string | null = null;
    if (wasDefault) {
      const [fallback] = await db
        .select({ id: schema.storagePools.id })
        .from(schema.storagePools)
        .orderBy(asc(schema.storagePools.createdAt))
        .limit(1);
      if (fallback) {
        await db
          .update(schema.storagePools)
          .set({ isDefault: true })
          .where(eq(schema.storagePools.id, fallback.id));
        promotedDefaultPoolId = fallback.id;
      }
    }

    await logAudit(principal, "telegram:delete_pool", existing.name, "warn", {
      poolId,
      wasDefault,
      promotedDefaultPoolId,
    });
    return c.json({ ok: true, id: poolId, promotedDefaultPoolId });
  });

  api.post("/telegram/bots/logout-cloud", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { botIds?: string[]; poolId?: string };
    const filterIds = Array.isArray(body.botIds) && body.botIds.length > 0 ? new Set(body.botIds) : null;
    const filterPoolId = typeof body.poolId === "string" && body.poolId.trim() ? body.poolId.trim() : null;

    const allBots = await db.select().from(schema.telegramBots);
    const targetBots = allBots.filter((b: any) => {
      if (filterIds) return filterIds.has(b.id);
      if (filterPoolId) return b.poolId === filterPoolId && Boolean(b.enabled);
      return Boolean(b.enabled);
    });
    if (targetBots.length === 0) {
      return c.json({ ok: true, migratedCount: 0, results: [] });
    }

    const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
    const results: Array<{ botId: string; username: string; ok: boolean; detail: string }> = [];
    const loggedOutBotIds: string[] = [];

    for (const bot of targetBots) {
      const token = await decryptSecretString(masterKey, bot.encToken);
      const res = await logOutFromCloudBotApi(token);
      results.push({
        botId: bot.id,
        username: bot.username,
        ok: res.ok,
        detail: res.detail,
      });
      if (res.ok) {
        loggedOutBotIds.push(bot.id);
      }
    }

    // Clear stale Telegram Cloud file_path cache entries so downloads resolve fresh paths on the Local Bot API Server
    for (const botBatch of chunkForD1In(loggedOutBotIds)) {
      await db
        .update(schema.chunkReplicas)
        .set({ cachedFilePath: null, filePathExpiresAt: null })
        .where(inArray(schema.chunkReplicas.uploaderBotId, botBatch));
    }

    const allOk = results.every((r) => r.ok);
    await logAudit(
      principal,
      "telegram:bots_logout_cloud",
      `${loggedOutBotIds.length}/${results.length} bot(s)`,
      allOk ? "ok" : "warn",
      {
        results: results.map((r) => ({ botId: r.botId, username: r.username, ok: r.ok })),
      },
    );
    return c.json({
      ok: allOk,
      migratedCount: loggedOutBotIds.length,
      results,
    });
  });

  api.post("/telegram/bots/test", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const { token, poolId } = (await c.req.json()) as { token: string; poolId?: string };
    const cleanToken = (token ?? "").trim().replace(/^bot(?=\d+:)/i, "");
    let transport = (await deps.engine.resolveActiveTransport()).transport;
    if (poolId) {
      const [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, poolId)).limit(1);
      if (pool) {
        transport = (await deps.engine.resolveActiveTransport(pool.transportMode, pool.processorNodeId)).transport;
      }
    }
    const result = await transport.testBot(cleanToken);
    return c.json(result);
  });

  api.post("/telegram/bots", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const parsed = addTelegramBotSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid bot payload" }, 400);

    const d = parsed.data;
    const cleanToken = d.token.trim().replace(/^bot(?=\d+:)/i, "");
    const [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, d.poolId)).limit(1);
    const { transport } = await deps.engine.resolveActiveTransport(pool?.transportMode, pool?.processorNodeId);
    const probe = await transport.testBot(cleanToken);
    const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
    const encToken = await encryptSecretString(masterKey, cleanToken, 1);
    const id = `bot_${randomHex(8)}`;
    const now = Date.now();
    await db.insert(schema.telegramBots).values({
      id,
      poolId: d.poolId,
      label: d.label || probe.username || "Telegram Bot",
      username: probe.username ?? "unknown_bot",
      telegramBotId: probe.botId ?? null,
      encToken,
      tokenHint: `${cleanToken.slice(0, 6)}...${cleanToken.slice(-4)}`,
      enabled: true,
      weight: d.weight,
      maxConcurrency: d.maxConcurrency,
      lastHealthStatus: probe.ok ? "healthy" : "error",
      lastHealthCheckAt: now,
      createdAt: now,
    });
    await logAudit(principal, "telegram:add_bot", probe.username ?? id, "ok");
    return c.json({ id, probe }, 201);
  });

  api.patch("/telegram/bots/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const body = (await c.req.json().catch(() => ({}))) as {
      label?: string;
      enabled?: boolean;
      weight?: number;
      maxConcurrency?: number;
    };
    const botId = c.req.param("id");
    const patch: Record<string, unknown> = {};
    if (typeof body.label === "string" && body.label.trim().length > 0) {
      patch.label = body.label.trim().slice(0, 100);
    }
    if (typeof body.enabled === "boolean") patch.enabled = body.enabled;
    if (typeof body.weight === "number" && Number.isFinite(body.weight)) {
      patch.weight = Math.max(1, Math.min(100, Math.floor(body.weight)));
    }
    if (typeof body.maxConcurrency === "number" && Number.isFinite(body.maxConcurrency)) {
      patch.maxConcurrency = Math.max(1, Math.min(16, Math.floor(body.maxConcurrency)));
    }
    if (Object.keys(patch).length > 0) {
      await db.update(schema.telegramBots).set(patch).where(eq(schema.telegramBots.id, botId));
    }
    await logAudit(principal, "telegram:update_bot", botId, "ok", patch);
    return c.json({ ok: true });
  });

  api.post("/telegram/bots/:id/probe", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const botId = c.req.param("id");
    const [botRow] = await db.select().from(schema.telegramBots).where(eq(schema.telegramBots.id, botId)).limit(1);
    if (!botRow) return c.json({ error: "Telegram bot not found" }, 404);
    const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
    const rawToken = await decryptSecretString(masterKey, botRow.encToken);
    const [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, botRow.poolId)).limit(1);
    const { transport } = await deps.engine.resolveActiveTransport(pool?.transportMode, pool?.processorNodeId);
    const probe = await transport.testBot(rawToken);
    const now = Date.now();
    await db
      .update(schema.telegramBots)
      .set({
        lastHealthStatus: probe.ok ? "healthy" : "error",
        lastHealthCheckAt: now,
        ...(probe.username ? { username: probe.username } : {}),
      })
      .where(eq(schema.telegramBots.id, botId));
    return c.json(probe);
  });

  api.delete("/telegram/bots/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    await db.delete(schema.telegramBots).where(eq(schema.telegramBots.id, c.req.param("id")));
    await logAudit(principal, "telegram:remove_bot", c.req.param("id"), "warn");
    return c.json({ ok: true });
  });

  api.post("/telegram/channels", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const parsed = addTelegramChannelSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid channel" }, 400);
    const d = parsed.data;
    const id = `ch_${randomHex(8)}`;
    await db.insert(schema.telegramChannels).values({
      id,
      poolId: d.poolId,
      chatId: d.chatId,
      title: d.title,
      role: d.role,
      createdAt: Date.now(),
    });
    await logAudit(principal, "telegram:add_channel", `${d.title} (${d.chatId})`, "ok");
    return c.json({ id }, 201);
  });

  api.patch("/telegram/channels/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const chId = c.req.param("id");
    const [existing] = await db.select().from(schema.telegramChannels).where(eq(schema.telegramChannels.id, chId)).limit(1);
    if (!existing) return c.json({ error: "Channel not found" }, 404);
    const body = (await c.req.json().catch(() => ({}))) as {
      title?: string;
      role?: "primary" | "replica" | "manifest";
    };
    const patch: Record<string, unknown> = {};
    if (typeof body.title === "string" && body.title.trim().length > 0) {
      patch.title = body.title.trim().slice(0, 160);
    }
    if (body.role === "primary" || body.role === "replica" || body.role === "manifest") {
      patch.role = body.role;
    }
    if (Object.keys(patch).length > 0) {
      await db.update(schema.telegramChannels).set(patch).where(eq(schema.telegramChannels.id, chId));
    }
    await logAudit(principal, "telegram:update_channel", existing.title, "ok", { channelId: chId, ...patch });
    return c.json({ ok: true });
  });

  api.post("/telegram/channels/:id/probe", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const [ch] = await db.select().from(schema.telegramChannels).where(eq(schema.telegramChannels.id, c.req.param("id"))).limit(1);
    if (!ch) return c.json({ error: "Channel not found" }, 404);
    const [botRow] = await db
      .select()
      .from(schema.telegramBots)
      .where(and(eq(schema.telegramBots.poolId, ch.poolId), eq(schema.telegramBots.enabled, true)))
      .limit(1);
    if (!botRow) return c.json({ error: "No enabled bot in this pool" }, 400);
    const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
    const bot: DecryptedBot = {
      id: botRow.id,
      poolId: botRow.poolId,
      label: botRow.label,
      username: botRow.username,
      token: await decryptSecretString(masterKey, botRow.encToken),
      weight: botRow.weight,
      maxConcurrency: botRow.maxConcurrency,
      floodWaitUntil: botRow.floodWaitUntil,
    };
    const channel: StorageChannelInfo = {
      id: ch.id,
      poolId: ch.poolId,
      chatId: ch.chatId,
      title: ch.title,
      role: ch.role as any,
    };
    const [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, ch.poolId)).limit(1);
    const { transport } = await deps.engine.resolveActiveTransport(pool?.transportMode, pool?.processorNodeId);
    const res = await transport.probeChannel(bot, channel);
    if (res.ok) {
      await db.update(schema.telegramChannels).set({ lastVerifiedAt: Date.now() }).where(eq(schema.telegramChannels.id, ch.id));
    }
    return c.json(res);
  });

  api.delete("/telegram/channels/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const chId = c.req.param("id");
    const force = c.req.query("force") === "true" || c.req.query("force") === "1";
    const [existing] = await db.select().from(schema.telegramChannels).where(eq(schema.telegramChannels.id, chId)).limit(1);
    if (!existing) return c.json({ error: "Channel not found" }, 404);
    if (!force) {
      const [repRow] = await db
        .select({ total: sql<number>`COUNT(*)` })
        .from(schema.chunkReplicas)
        .where(eq(schema.chunkReplicas.channelId, chId));
      const liveReplicas = Number(repRow?.total ?? 0);
      if (liveReplicas > 0) {
        return c.json(
          {
            error: `Cannot remove channel '${existing.title}': ${liveReplicas} live chunk replica(s) are stored here. Migrate objects to another pool or run GC cleanup first.`,
          },
          409,
        );
      }
    }
    await db.delete(schema.telegramChannels).where(eq(schema.telegramChannels.id, chId));
    await logAudit(principal, "telegram:remove_channel", `${existing.title} (${existing.chatId})`, "warn", {
      channelId: chId,
      force,
    });
    return c.json({ ok: true });
  });

  api.post("/telegram/snapshot", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const snap = await deps.engine.createAndPinTelegramManifestSnapshot();
    await logAudit(principal, "telegram:manifest_snapshot", `msg #${snap.messageId}`, "ok", snap);
    return c.json(snap, 201);
  });

  api.get("/telegram/snapshots", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 20, maxPageSize: 200 });
    const [countRow] = await db.select({ total: sql<number>`COUNT(*)` }).from(schema.manifestSnapshots);
    const total = Number(countRow?.total ?? 0);
    const snapshots = await db
      .select()
      .from(schema.manifestSnapshots)
      .orderBy(desc(schema.manifestSnapshots.createdAt))
      .limit(pg.pageSize)
      .offset(pg.offset);
    return c.json({ snapshots, pagination: buildPaginationMeta(total, pg.page, pg.pageSize) });
  });

  // ==========================================================================
  // 7. S3 ACCESS KEYS (Envelope-Encrypted SigV4 Keys linked to Better Auth)
  // ==========================================================================
  api.get("/s3-keys", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!hasPermission(principal, "s3keys:read")) return c.json({ error: "Forbidden: missing s3keys:read" }, 403);

    const search = (c.req.query("search") ?? "").trim();
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });

    const conds: SQL[] = [
      isNull(schema.s3AccessKeys.revokedAt),
      sql`substr(COALESCE(${schema.s3AccessKeys.label}, ''), 1, 10) != '__planefs_'`,
    ];
    if (principal.activeOrganizationId) {
      conds.push(eq(schema.s3AccessKeys.organizationId, principal.activeOrganizationId));
    } else {
      conds.push(eq(schema.s3AccessKeys.userId, principal.userId));
    }
    if (search) {
      conds.push(
        or(
          sqlContainsInsensitive(schema.s3AccessKeys.label, search),
          sqlContainsInsensitive(schema.s3AccessKeys.accessKeyId, search),
        )!,
      );
    }

    const whereClause = and(...conds);
    const [countRow] = await db.select({ total: sql<number>`COUNT(*)` }).from(schema.s3AccessKeys).where(whereClause);
    const total = Number(countRow?.total ?? 0);

    const rows = await db
      .select()
      .from(schema.s3AccessKeys)
      .where(whereClause)
      .orderBy(desc(schema.s3AccessKeys.createdAt))
      .limit(pg.pageSize)
      .offset(pg.offset);

    return c.json({
      keys: rows.map((k: any) => ({
        accessKeyId: k.accessKeyId,
        label: k.label,
        ownerType: k.ownerType,
        organizationId: k.organizationId,
        scopes: JSON.parse(k.scopesJson || "[]"),
        enabled: Boolean(k.enabled),
        suspendedByBan: Boolean(k.suspendedByBan),
        expiresAt: k.expiresAt,
        lastUsedAt: k.lastUsedAt,
        createdAt: k.createdAt,
      })),
      pagination: buildPaginationMeta(total, pg.page, pg.pageSize),
    });
  });

  api.post("/s3-keys", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!hasPermission(principal, "s3keys:manage") || principal.readOnly) {
      return c.json({ error: "Forbidden: missing s3keys:manage permission" }, 403);
    }
    const parsed = createS3KeySchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid key request" }, 400);

    const d = parsed.data;
    const pinnedOrg = principal.tokenPolicy?.organizationId ?? null;
    const ownerType = pinnedOrg ? "organization" : principal.activeOrganizationId && d.ownerType === "organization" ? "organization" : "user";
    const orgId = ownerType === "organization" ? (pinnedOrg ?? d.organizationId ?? principal.activeOrganizationId) : null;
    if (ownerType === "organization" && (!orgId || !canManageWorkspace(principal, orgId))) {
      return c.json({ error: "Forbidden: workspace admin required for organization S3 keys" }, 403);
    }
    const created = await createS3AccessKeyRecord({
      db,
      masterEncryptionKey: deps.masterEncryptionKey,
      userId: principal.userId,
      ownerType,
      organizationId: orgId,
      label: d.label,
      scopes: d.scopes,
      expiresAt: d.expiresAt ?? null,
    });
    await logAudit(principal, "iam:create_s3_key", created.accessKeyId, "ok", { label: d.label, ownerType });
    return c.json(created, 201);
  });

  api.patch("/s3-keys/:accessKeyId", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!hasPermission(principal, "s3keys:manage") || principal.readOnly) {
      return c.json({ error: "Forbidden: missing s3keys:manage" }, 403);
    }
    const { enabled } = (await c.req.json()) as { enabled: boolean };
    await db
      .update(schema.s3AccessKeys)
      .set({ enabled })
      .where(and(eq(schema.s3AccessKeys.accessKeyId, c.req.param("accessKeyId")), eq(schema.s3AccessKeys.userId, principal.userId)));
    return c.json({ ok: true });
  });

  api.delete("/s3-keys/:accessKeyId", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!hasPermission(principal, "s3keys:manage") || principal.readOnly) {
      return c.json({ error: "Forbidden: missing s3keys:manage" }, 403);
    }
    const keyId = c.req.param("accessKeyId");
    const [existingKey] = await db.select().from(schema.s3AccessKeys).where(eq(schema.s3AccessKeys.accessKeyId, keyId)).limit(1);
    if (!existingKey) return c.json({ error: "S3 key not found" }, 404);
    const allowed =
      isInstanceAdmin(principal) ||
      existingKey.userId === principal.userId ||
      (existingKey.organizationId && canManageWorkspace(principal, existingKey.organizationId));
    if (!allowed) return c.json({ error: "Forbidden" }, 403);
    await db
      .update(schema.s3AccessKeys)
      .set({ revokedAt: Date.now(), enabled: false })
      .where(eq(schema.s3AccessKeys.accessKeyId, keyId));
    await logAudit(principal, "iam:revoke_s3_key", keyId, "warn");
    return c.json({ ok: true });
  });

  // ==========================================================================
  // 7.5 MULTI-PROTOCOL GATEWAYS (FUSE, NFSv4.1, SMB3, iSCSI)
  // ==========================================================================
  api.get("/gateways/summary", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await getGatewaySummary(gwDeps, principal));
  });

  api.get("/gateways/credentials", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const kindParam = c.req.query("kind");
    const kind: GatewayCredentialKind | undefined =
      kindParam === "webdav" || kindParam === "smb" || kindParam === "iscsi_chap" || kindParam === "nfs_mtls"
        ? kindParam
        : undefined;
    const includeRevoked = c.req.query("includeRevoked") === "true";
    const search = c.req.query("search") || undefined;
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    return c.json(
      await listGatewayCredentialsPaginated(gwDeps, principal, {
        kind,
        includeRevoked,
        search,
        page: pg.page,
        pageSize: pg.pageSize,
      }),
    );
  });

  api.post("/gateways/credentials", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const res = await createGatewayCredential(gwDeps, principal, body);
    return c.json(res, 201);
  });

  api.patch("/gateways/credentials/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    return c.json(await updateGatewayCredential(gwDeps, principal, c.req.param("id"), body));
  });

  api.delete("/gateways/credentials/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await revokeGatewayCredential(gwDeps, principal, c.req.param("id")));
  });

  api.get("/gateways/sync-bundle", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await getGatewaySyncBundle(gwDeps, principal));
  });

  api.get("/gateways/nfs/exports", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    return c.json(
      await listNfsExportsPaginated(gwDeps, principal, {
        search: c.req.query("search") || undefined,
        page: pg.page,
        pageSize: pg.pageSize,
      }),
    );
  });

  api.post("/gateways/nfs/exports", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const res = await createNfsExport(gwDeps, principal, body);
    return c.json(res, 201);
  });

  api.patch("/gateways/nfs/exports/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    return c.json(await updateNfsExport(gwDeps, principal, c.req.param("id"), body));
  });

  api.delete("/gateways/nfs/exports/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await deleteNfsExport(gwDeps, principal, c.req.param("id")));
  });

  api.get("/gateways/iscsi/luns", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    return c.json(
      await listIscsiLunsPaginated(gwDeps, principal, {
        search: c.req.query("search") || undefined,
        page: pg.page,
        pageSize: pg.pageSize,
      }),
    );
  });

  api.post("/gateways/iscsi/luns", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const res = await createIscsiLun(gwDeps, principal, body);
    return c.json(res, 201);
  });

  api.patch("/gateways/iscsi/luns/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    return c.json(await updateIscsiLun(gwDeps, principal, c.req.param("id"), body));
  });

  api.delete("/gateways/iscsi/luns/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await deleteIscsiLun(gwDeps, principal, c.req.param("id")));
  });

  api.get("/gateways/iscsi/luns/:id/snapshots", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    return c.json(
      await listIscsiSnapshotsPaginated(gwDeps, principal, c.req.param("id"), {
        page: pg.page,
        pageSize: pg.pageSize,
      }),
    );
  });

  api.post("/gateways/iscsi/luns/:id/snapshots", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const res = await createIscsiSnapshot(gwDeps, principal, c.req.param("id"), body);
    return c.json(res, 201);
  });

  api.delete("/gateways/iscsi/luns/:id/snapshots/:snapId", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    return c.json(await deleteIscsiSnapshot(gwDeps, principal, c.req.param("id"), c.req.param("snapId")));
  });

  api.delete("/gateways/iscsi/luns/:id/snapshots", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { snapshotId?: string };
    const snapId = body.snapshotId || c.req.query("snapshotId") || "";
    if (!snapId) return c.json({ error: "snapshotId is required" }, 400);
    return c.json(await deleteIscsiSnapshot(gwDeps, principal, c.req.param("id"), snapId));
  });

  api.post("/gateways/iscsi/luns/:id/lease", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    return c.json(await handleIscsiLease(gwDeps, principal, c.req.param("id"), body));
  });

  // ==========================================================================
  // 8. SUPER ADMIN, INFRASTRUCTURE, VPS PROCESSOR NODES, R2 CACHE & DR
  // ==========================================================================
  api.get("/admin/settings", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!requireAdminPerm(principal, "system:read")) return c.json({ error: "Forbidden" }, 403);
    return c.json({ settings: await deps.engine.getSystemSettings() });
  });

  api.patch("/admin/settings", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "system:write")) return c.json({ error: "Forbidden" }, 403);
    const parsed = updateSystemSettingsSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid settings" }, 400);
    await db
      .update(schema.systemSettings)
      .set({ ...parsed.data, updatedAt: Date.now() })
      .where(eq(schema.systemSettings.id, 1));
    await logAudit(principal, "admin:update_settings", "system_settings", "ok", parsed.data as any);
    return c.json({ settings: await deps.engine.getSystemSettings() });
  });

  api.get("/admin/invitations", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!requireAdminPerm(principal, "users:read")) return c.json({ error: "Forbidden" }, 403);
    const search = (c.req.query("search") ?? "").trim();
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    const whereClause = search ? sqlContainsInsensitive(schema.systemInvitations.email, search) : undefined;

    const [countRow] = whereClause
      ? await db.select({ total: sql<number>`COUNT(*)` }).from(schema.systemInvitations).where(whereClause)
      : await db.select({ total: sql<number>`COUNT(*)` }).from(schema.systemInvitations);
    const total = Number(countRow?.total ?? 0);

    const rows = whereClause
      ? await db
          .select()
          .from(schema.systemInvitations)
          .where(whereClause)
          .orderBy(desc(schema.systemInvitations.createdAt))
          .limit(pg.pageSize)
          .offset(pg.offset)
      : await db
          .select()
          .from(schema.systemInvitations)
          .orderBy(desc(schema.systemInvitations.createdAt))
          .limit(pg.pageSize)
          .offset(pg.offset);
    return c.json({ invitations: rows, pagination: buildPaginationMeta(total, pg.page, pg.pageSize) });
  });

  api.post("/admin/invitations", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "users:manage")) return c.json({ error: "Forbidden" }, 403);
    const { email, role, expiresDays } = (await c.req.json()) as { email: string; role?: string; expiresDays?: number };
    const id = `inv_${randomHex(8)}`;
    const now = Date.now();
    await db.insert(schema.systemInvitations).values({
      id,
      email: email.trim().toLowerCase(),
      role: role === "admin" ? "admin" : "user",
      invitedByUserId: principal.userId,
      expiresAt: now + (expiresDays ?? 7) * 24 * 60 * 60 * 1000,
      createdAt: now,
    });
    await logAudit(principal, "admin:invite_user", email.toLowerCase(), "ok");
    return c.json({ id, email: email.toLowerCase() }, 201);
  });

  api.delete("/admin/invitations/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "users:manage")) return c.json({ error: "Forbidden" }, 403);
    await db.delete(schema.systemInvitations).where(eq(schema.systemInvitations.id, c.req.param("id")));
    return c.json({ ok: true });
  });

  api.get("/admin/quotas", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!requireAdminPerm(principal, "system:read")) return c.json({ error: "Forbidden" }, 403);
    const search = (c.req.query("search") ?? "").trim();
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    const whereClause = search
      ? or(
          sqlContainsInsensitive(schema.tenantQuotas.ownerId, search),
          sqlContainsInsensitive(schema.tenantQuotas.ownerType, search),
        )
      : undefined;

    const [countRow] = whereClause
      ? await db.select({ total: sql<number>`COUNT(*)` }).from(schema.tenantQuotas).where(whereClause)
      : await db.select({ total: sql<number>`COUNT(*)` }).from(schema.tenantQuotas);
    const total = Number(countRow?.total ?? 0);

    const quotas = whereClause
      ? await db
          .select()
          .from(schema.tenantQuotas)
          .where(whereClause)
          .orderBy(desc(schema.tenantQuotas.usedTelegramBytes))
          .limit(pg.pageSize)
          .offset(pg.offset)
      : await db
          .select()
          .from(schema.tenantQuotas)
          .orderBy(desc(schema.tenantQuotas.usedTelegramBytes))
          .limit(pg.pageSize)
          .offset(pg.offset);
    return c.json({ quotas, pagination: buildPaginationMeta(total, pg.page, pg.pageSize) });
  });

  api.put("/admin/quotas", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "system:write")) return c.json({ error: "Forbidden" }, 403);
    const parsed = updateQuotaSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid quota" }, 400);
    const d = parsed.data;
    const now = Date.now();
    await db
      .insert(schema.tenantQuotas)
      .values({
        id: `quota_${d.ownerType[0]}_${d.ownerId}`,
        ownerType: d.ownerType,
        ownerId: d.ownerId,
        maxTelegramBytes: d.maxTelegramBytes,
        maxR2CacheBytes: d.maxR2CacheBytes,
        maxBuckets: d.maxBuckets,
        maxDailyEgressBytes: d.maxDailyEgressBytes,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: [schema.tenantQuotas.ownerType, schema.tenantQuotas.ownerId],
        set: {
          maxTelegramBytes: d.maxTelegramBytes,
          maxR2CacheBytes: d.maxR2CacheBytes,
          maxBuckets: d.maxBuckets,
          maxDailyEgressBytes: d.maxDailyEgressBytes,
          updatedAt: now,
        },
      });
    await logAudit(principal, "admin:update_quota", `${d.ownerType}:${d.ownerId}`, "ok");
    return c.json({ ok: true });
  });

  api.get("/admin/processor-nodes", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!requireAdminPerm(principal, "infra:read")) return c.json({ error: "Forbidden" }, 403);
    const search = (c.req.query("search") ?? "").trim();
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 100, maxPageSize: 200 });
    const whereClause = search
      ? or(
          sqlContainsInsensitive(schema.processorNodes.name, search),
          sqlContainsInsensitive(schema.processorNodes.baseUrl, search),
          sqlContainsInsensitive(schema.processorNodes.kind, search),
        )
      : undefined;

    const [countRow] = whereClause
      ? await db.select({ total: sql<number>`COUNT(*)` }).from(schema.processorNodes).where(whereClause)
      : await db.select({ total: sql<number>`COUNT(*)` }).from(schema.processorNodes);
    const total = Number(countRow?.total ?? 0);

    const rows = whereClause
      ? await db
          .select()
          .from(schema.processorNodes)
          .where(whereClause)
          .orderBy(asc(schema.processorNodes.priority))
          .limit(pg.pageSize)
          .offset(pg.offset)
      : await db
          .select()
          .from(schema.processorNodes)
          .orderBy(asc(schema.processorNodes.priority))
          .limit(pg.pageSize)
          .offset(pg.offset);
    return c.json({
      nodes: rows.map((n: any) => ({
        id: n.id,
        name: n.name,
        kind: n.kind,
        baseUrl: n.baseUrl,
        enabled: Boolean(n.enabled),
        supportsMtproto: Boolean(n.supportsMtproto),
        supportsThumbnails: Boolean(n.supportsThumbnails),
        maxChunkBytes: n.maxChunkBytes,
        priority: n.priority,
        lastStatus: n.lastStatus,
        lastLatencyMs: n.lastLatencyMs,
        lastCheckedAt: n.lastCheckedAt,
        hasCfAccessAuth: Boolean(n.encCfAccessId),
      })),
      jwksUrl: `${resolvePublicRequestOrigin(c.req.raw, deps.baseURL)}/_planefs/api/auth/jwks`,
      pagination: buildPaginationMeta(total, pg.page, pg.pageSize),
    });
  });

  api.post("/admin/processor-nodes", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "infra:manage")) return c.json({ error: "Forbidden" }, 403);
    const parsed = addProcessorNodeSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid processor node" }, 400);
    const d = parsed.data;
    const ssrfCheck = validateOutboundUrlForSsrf(d.baseUrl);
    if (!ssrfCheck.ok) {
      await logAudit(principal, "security:ssrf_blocked", d.baseUrl, "warn", { reason: ssrfCheck.reason });
      return c.json({ error: `SSRF guard rejected processor URL: ${ssrfCheck.reason}` }, 400);
    }
    const masterKey = await masterKeyPromise;
    const id = `node_${randomHex(8)}`;
    const now = Date.now();
    await db.insert(schema.processorNodes).values({
      id,
      name: d.name,
      kind: d.kind,
      baseUrl: ssrfCheck.normalizedUrl,
      encCfAccessId: d.cfAccessClientId ? await encryptSecretString(masterKey, d.cfAccessClientId, 1) : null,
      encCfAccessSecret: d.cfAccessClientSecret ? await encryptSecretString(masterKey, d.cfAccessClientSecret, 1) : null,
      enabled: true,
      supportsMtproto: d.supportsMtproto,
      supportsThumbnails: d.supportsThumbnails,
      maxChunkBytes: d.maxChunkBytes,
      priority: d.priority,
      lastStatus: "unknown",
      createdAt: now,
    });
    await logAudit(principal, "infra:add_processor_node", `${d.name} (${d.kind})`, "ok");
    return c.json({ id }, 201);
  });

  api.post("/admin/processor-nodes/:id/probe", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "infra:manage")) return c.json({ error: "Forbidden" }, 403);
    const [node] = await db.select().from(schema.processorNodes).where(eq(schema.processorNodes.id, c.req.param("id"))).limit(1);
    if (!node) return c.json({ error: "Processor node not found" }, 404);
    const ssrfCheck = validateOutboundUrlForSsrf(node.baseUrl);
    if (!ssrfCheck.ok) {
      await logAudit(principal, "security:ssrf_blocked", node.baseUrl, "warn", { reason: ssrfCheck.reason });
      return c.json({ error: `SSRF guard rejected processor URL: ${ssrfCheck.reason}` }, 400);
    }
    const masterKey = await masterKeyPromise;
    const health =
      node.kind === "local-bot-api"
        ? await new BotApiTransport({
            apiBaseUrl: ssrfCheck.normalizedUrl,
            isLocalBotApi: true,
            maxChunkBytes: node.maxChunkBytes,
          }).checkHealth()
        : await new RustEngineTransport({
            baseUrl: ssrfCheck.normalizedUrl,
            getAuthToken: () => deps.engine.getEngineAuthToken(),
            cfAccessClientId: node.encCfAccessId ? await decryptSecretString(masterKey, node.encCfAccessId) : null,
            cfAccessClientSecret: node.encCfAccessSecret ? await decryptSecretString(masterKey, node.encCfAccessSecret) : null,
            maxChunkBytes: node.maxChunkBytes,
          }).checkHealth();
    await db
      .update(schema.processorNodes)
      .set({
        lastStatus: health.ok ? "healthy" : "error",
        lastLatencyMs: health.latencyMs,
        lastCheckedAt: Date.now(),
      })
      .where(eq(schema.processorNodes.id, node.id));
    await logAudit(principal, "infra:probe_processor_node", node.name, health.ok ? "ok" : "warn", {
      latencyMs: health.latencyMs,
    });
    return c.json(health);
  });

  api.delete("/admin/processor-nodes/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "infra:manage")) return c.json({ error: "Forbidden" }, 403);
    const nodeId = c.req.param("id");
    await db.delete(schema.processorNodes).where(eq(schema.processorNodes.id, nodeId));
    await logAudit(principal, "infra:delete_processor_node", nodeId, "ok");
    return c.json({ ok: true });
  });

  api.post("/admin/r2/purge", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "infra:manage")) return c.json({ error: "Forbidden" }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { bucketId?: string };
    const result = await deps.engine.purgeR2Cache(body.bucketId ?? null);
    await logAudit(principal, "cache:r2_purge", body.bucketId ?? "all", "ok", result);
    return c.json(result);
  });

  api.post("/admin/jobs/gc", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "infra:manage")) return c.json({ error: "Forbidden" }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { forceImmediate?: boolean };
    const res = await deps.engine.runGcSweep(Boolean(body.forceImmediate));
    await logAudit(principal, "jobs:gc_sweep", "chunks", "ok", res);
    return c.json(res);
  });

  api.get("/admin/audit-logs", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!requireAdminPerm(principal, "audit:read")) return c.json({ error: "Forbidden" }, 403);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 50, maxPageSize: 200 });
    const rawStatus = c.req.query("status");
    const status = rawStatus === "ok" || rawStatus === "warn" || rawStatus === "error" ? rawStatus : undefined;
    const action = (c.req.query("action") ?? "").trim();
    const search = (c.req.query("search") ?? "").trim();

    const conds: SQL[] = [];
    if (status) conds.push(eq(schema.auditLogs.status, status));
    if (action) conds.push(sqlContainsInsensitive(schema.auditLogs.action, action));
    if (search) {
      conds.push(
        or(
          sqlContainsInsensitive(schema.auditLogs.action, search),
          sqlContainsInsensitive(schema.auditLogs.actorEmail, search),
          sqlContainsInsensitive(schema.auditLogs.target, search),
        )!,
      );
    }

    const whereClause = conds.length > 0 ? and(...conds) : undefined;
    const [countRow] = whereClause
      ? await db.select({ total: sql<number>`COUNT(*)` }).from(schema.auditLogs).where(whereClause)
      : await db.select({ total: sql<number>`COUNT(*)` }).from(schema.auditLogs);
    const total = Number(countRow?.total ?? 0);

    const rows = whereClause
      ? await db
          .select()
          .from(schema.auditLogs)
          .where(whereClause)
          .orderBy(desc(schema.auditLogs.createdAt))
          .limit(pg.pageSize)
          .offset(pg.offset)
      : await db
          .select()
          .from(schema.auditLogs)
          .orderBy(desc(schema.auditLogs.createdAt))
          .limit(pg.pageSize)
          .offset(pg.offset);
    return c.json({ logs: rows, pagination: buildPaginationMeta(total, pg.page, pg.pageSize) });
  });

  api.get("/admin/audit-logs/verify", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "audit:read")) return c.json({ error: "Forbidden" }, 403);
    const limit = Math.min(500, Math.max(1, Number(c.req.query("limit") ?? "200")));
    const masterKey = await masterKeyPromise;
    const verification = await verifyAuditLogChain({ db, masterKey, limit });
    return c.json(verification);
  });

  api.get("/admin/export-meta", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "security:manage")) return c.json({ error: "Forbidden" }, 403);
    const snapshot = await deps.engine.exportPortableMetadata();
    await logAudit(principal, "dr:export_metadata", "all", "ok", { buckets: snapshot.buckets.length });
    return c.json(snapshot);
  });

  api.post("/admin/import-meta", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "security:manage")) return c.json({ error: "Forbidden" }, 403);
    const payload = await c.req.json();
    const res = await deps.engine.importPortableMetadata(payload);
    await logAudit(principal, "dr:import_metadata", "all", "ok", res);
    return c.json(res);
  });

  api.post("/admin/rotate-kek", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!requireAdminPerm(principal, "security:manage")) return c.json({ error: "Forbidden" }, 403);
    const settings = await deps.engine.getSystemSettings();
    const nextVer = Number(settings.kekVersion ?? 1) + 1;
    const masterKey = await masterKeyPromise;

    // Crypto-agile re-wrapping: transparently upgrades every pfk1 or older pfk2 secret envelope
    // into a fresh NIST FIPS 203 ML-KEM-768 + AES-256-GCM hybrid `pfk2` envelope at nextVer
    // with ZERO Telegram chunk re-uploads and ZERO downtime!
    let rotated = 0;

    const users = await db.select().from(schema.user);
    for (const u of users) {
      const tkek = u.wrappedTkek ? await unwrapKeyBytes(masterKey, u.wrappedTkek) : generateRandomKeyBytes();
      await db
        .update(schema.user)
        .set({ wrappedTkek: await wrapKeyBytes(masterKey, tkek, nextVer) })
        .where(eq(schema.user.id, u.id));
      rotated++;
    }

    const orgs = await db.select().from(schema.organization);
    for (const org of orgs) {
      const tkek = org.wrappedTkek ? await unwrapKeyBytes(masterKey, org.wrappedTkek) : generateRandomKeyBytes();
      await db
        .update(schema.organization)
        .set({ wrappedTkek: await wrapKeyBytes(masterKey, tkek, nextVer) })
        .where(eq(schema.organization.id, org.id));
      rotated++;
    }

    const bots = await db.select().from(schema.telegramBots);
    for (const bot of bots) {
      const token = await decryptSecretString(masterKey, bot.encToken);
      await db
        .update(schema.telegramBots)
        .set({ encToken: await encryptSecretString(masterKey, token, nextVer) })
        .where(eq(schema.telegramBots.id, bot.id));
      rotated++;
    }

    const s3Keys = await db.select().from(schema.s3AccessKeys);
    for (const keyRow of s3Keys) {
      const secret = await decryptSecretString(masterKey, keyRow.encSecretKey);
      await db
        .update(schema.s3AccessKeys)
        .set({ encSecretKey: await encryptSecretString(masterKey, secret, nextVer) })
        .where(eq(schema.s3AccessKeys.accessKeyId, keyRow.accessKeyId));
      rotated++;
    }

    const procNodes = await db.select().from(schema.processorNodes);
    for (const node of procNodes) {
      if (node.encCfAccessId || node.encCfAccessSecret) {
        const nextId = node.encCfAccessId
          ? await encryptSecretString(masterKey, await decryptSecretString(masterKey, node.encCfAccessId), nextVer)
          : null;
        const nextSec = node.encCfAccessSecret
          ? await encryptSecretString(masterKey, await decryptSecretString(masterKey, node.encCfAccessSecret), nextVer)
          : null;
        await db
          .update(schema.processorNodes)
          .set({ encCfAccessId: nextId, encCfAccessSecret: nextSec })
          .where(eq(schema.processorNodes.id, node.id));
        rotated++;
      }
    }

    const gwCreds = await db.select().from(schema.gatewayCredentials);
    for (const cred of gwCreds) {
      if (cred.encSecretMaterial) {
        const plainMaterial = await decryptSecretString(masterKey, cred.encSecretMaterial);
        await db
          .update(schema.gatewayCredentials)
          .set({ encSecretMaterial: await encryptSecretString(masterKey, plainMaterial, nextVer) })
          .where(eq(schema.gatewayCredentials.id, cred.id));
        rotated++;
      }
    }

    await db
      .update(schema.systemSettings)
      .set({ kekVersion: nextVer, updatedAt: Date.now() })
      .where(eq(schema.systemSettings.id, 1));
    await logAudit(principal, "security:rotate_kek_pqc", `v${nextVer}`, "ok", {
      rotated,
      envelopeScheme: "pfk2:mlkem768-aes256gcm",
    });
    return c.json({ ok: true, kekVersion: nextVer, rotated, envelopeScheme: "pfk2:mlkem768-aes256gcm" });
  });

  // ==========================================================================
  // 8B. STORAGE MIGRATIONS, RE-CHUNKING, REPLICATION REPAIR & INTEGRITY SCRUB
  // ==========================================================================
  api.post("/migrations/plan", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:read")) return c.json({ error: "Forbidden" }, 403);
    const parsed = createStorageMigrationSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid migration plan payload" }, 400);
    const plan = await migrations.planMigration(parsed.data);
    return c.json({ plan });
  });

  api.get("/migrations", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:read")) return c.json({ error: "Forbidden" }, 403);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 20, maxPageSize: 100 });
    const res = await migrations.listJobs({
      page: pg.page,
      pageSize: pg.pageSize,
      status: c.req.query("status") ?? undefined,
      kind: c.req.query("kind") ?? undefined,
      bucket: c.req.query("bucket") ?? undefined,
      search: c.req.query("search") ?? undefined,
    });
    return c.json(res);
  });

  api.post("/migrations", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const parsed = createStorageMigrationSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid migration job payload" }, 400);
    const { job, plan } = await migrations.createJob(parsed.data, {
      userId: principal.userId,
      organizationId: principal.activeOrganizationId,
    });
    await logAudit(principal, "storage:migration_create", `${job.kind} ${job.bucketName}/${job.prefix}`, "ok", {
      jobId: job.id,
      eligibleObjects: job.totalObjects,
      targetPoolId: job.targetPoolId,
      targetChunkBytes: job.targetChunkBytes,
      gcMode: job.gcMode,
    });
    return c.json({ job, plan }, 201);
  });

  api.get("/migrations/:id", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:read")) return c.json({ error: "Forbidden" }, 403);
    const job = await migrations.getJob(c.req.param("id"));
    if (!job) return c.json({ error: "Migration job not found" }, 404);
    return c.json({ job });
  });

  api.get("/migrations/:id/items", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:read")) return c.json({ error: "Forbidden" }, 403);
    const job = await migrations.getJob(c.req.param("id"));
    if (!job) return c.json({ error: "Migration job not found" }, 404);
    const pg = parsePaginationParams((k) => c.req.query(k), { defaultPageSize: 25, maxPageSize: 200 });
    const res = await migrations.listJobItems(job.id, {
      page: pg.page,
      pageSize: pg.pageSize,
      status: c.req.query("status") ?? undefined,
      search: c.req.query("search") ?? undefined,
    });
    return c.json(res);
  });

  api.post("/migrations/:id/step", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { maxItems?: number };
    const maxItems = typeof body.maxItems === "number" && Number.isFinite(body.maxItems) ? body.maxItems : 5;
    const res = await migrations.stepJob(c.req.param("id"), maxItems);
    return c.json(res);
  });

  api.post("/migrations/:id/pause", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const job = await migrations.pauseJob(c.req.param("id"));
    await logAudit(principal, "storage:migration_pause", job.id, "ok");
    return c.json({ job });
  });

  api.post("/migrations/:id/resume", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const job = await migrations.resumeJob(c.req.param("id"));
    await logAudit(principal, "storage:migration_resume", job.id, "ok");
    return c.json({ job });
  });

  api.post("/migrations/:id/cancel", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const job = await migrations.cancelJob(c.req.param("id"));
    await logAudit(principal, "storage:migration_cancel", job.id, "warn");
    return c.json({ job });
  });

  api.post("/migrations/:id/retry-failed", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const job = await migrations.retryFailedItems(c.req.param("id"));
    await logAudit(principal, "storage:migration_retry", job.id, "ok");
    return c.json({ job });
  });

  api.delete("/migrations/:id", async (c) => {
    const principal = await requireAuth(c.req.raw, true);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);
    if (!requireAdminPerm(principal, "telegram:manage")) return c.json({ error: "Forbidden" }, 403);
    const jobId = c.req.param("id");
    await migrations.deleteJob(jobId);
    await logAudit(principal, "storage:migration_delete", jobId, "ok");
    return c.json({ ok: true });
  });

  // ==========================================================================
  // 9. REAL-TIME SSE STREAM (/_planefs/api/v1/events)
  // ==========================================================================
  api.get("/events", async (c) => {
    const principal = await requireAuth(c.req.raw);
    if (!principal) return c.json({ error: "Unauthorized" }, 401);

    const enc = new TextEncoder();
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(enc.encode(`event: connected\ndata: ${JSON.stringify({ ts: Date.now(), user: principal.email })}\n\n`));
        const timer = setInterval(() => {
          try {
            controller.enqueue(enc.encode(`event: heartbeat\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`));
          } catch {
            clearInterval(timer);
          }
        }, 15_000);
        c.req.raw.signal?.addEventListener("abort", () => {
          clearInterval(timer);
          try {
            controller.close();
          } catch {
            // ignore
          }
        });
      },
    });

    return new Response(stream, {
      headers: {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      },
    });
  });

  api.onError((err, c) => {
    if (err instanceof ControlPlaneError) {
      return c.json({ error: err.message, code: err.code }, err.status as any);
    }
    if (err instanceof S3DomainError) {
      return c.json({ error: err.message, code: err.code }, err.status as any);
    }
    console.error("[PlaneFS Management API Error]", err);
    return c.json({ error: err.message || "Internal Server Error" }, 500);
  });

  return api;
}
