// Enterprise Zero-Trust Streamable HTTP MCP Server (/_planefs/mcp)
// Implements Model Context Protocol (2025-03-26 & 2024-11-05) over pure Web Standards (Cloudflare Workers Free/Paid + Bun Docker).
// Three-Tier Dynamic RBAC:
//   - instance_admin: full instance management (users, workspaces, settings, quotas, Telegram pools/bots/channels, Rust processors, PQC KEK rotation, GC/R2, audit chain, buckets/objects)
//   - workspace_admin: strictly pinned to their workspace (workspace members/invitations, workspace buckets/policies, workspace objects, workspace S3 keys & MCP tokens, workspace audit logs)
//   - member: file/media operations within authorized buckets/prefixes (upload, read, list, metadata, copy, delete if permitted, presigned GET/PUT URLs, streaming/thumbnail URLs, integrity verify)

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
  normalizeCorsRules,
  type SystemStatusDTO,
  type PlanefsScopePermission,
  updateQuotaSchema,
  updateStoragePoolSchema,
  updateSystemSettingsSchema,
} from "@planefs/contracts";
import { and, asc, desc, eq, inArray, isNull, or, sql } from "drizzle-orm";
import { Hono } from "hono";
import type { PlanefsAuth } from "../auth/create-auth.js";
import {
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
import { chunkForD1In, sqlPrefixMatch } from "../db/prefix-match.js";
import * as schema from "../db/schema.sqlite.js";
import { resolvePublicRequestOrigin } from "../security/hardening.js";
import {
  addOrInviteWorkspaceMember,
  buildWhoAmIDto,
  type ControlPlaneDeps,
  ControlPlaneError,
  copyObjectZeroCopy,
  createScopedToken,
  createWorkspace,
  getOrCreateTenantSignerKey,
  getWorkspaceDetail,
  listAdminUsers,
  listScopedAuditLogs,
  listScopedTokens,
  listWorkspaceMembers,
  listWorkspaces,
  readObjectInline,
  removeWorkspaceMember,
  renamePrefixZeroCopy,
  revokeScopedToken,
  setAdminUserBanned,
  setAdminUserRole,
  updateWorkspaceMemberRole,
  uploadObjectInline,
} from "../api/control-plane.js";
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
  listGatewayCredentials,
  listIscsiLuns,
  listIscsiSnapshots,
  listNfsExports,
  revokeGatewayCredential,
  updateIscsiLun,
  updateNfsExport,
} from "../api/gateways.js";
import { detectMediaKind, isHlsPlaylistKey, resolveStreamingContentType, signStreamToken } from "../media/mime.js";
import { generatePresignedUrl } from "../s3/sigv4.js";
import {
  appendSignedAuditLog,
  isTrustedCsrfOrigin,
  validateOutboundUrlForSsrf,
  verifyAuditLogChain,
} from "../security/hardening.js";
import { S3DomainError, type PlanefsStorageEngine } from "../storage/engine.js";
import { StorageMigrationManager } from "../storage/migrations.js";
import { BotApiTransport, logOutFromCloudBotApi } from "../telegram/bot-api.js";
import { RustEngineTransport } from "../telegram/engine-client.js";
import type { DecryptedBot, StorageChannelInfo } from "../telegram/types.js";

export interface McpServerDeps {
  db: any;
  auth: PlanefsAuth;
  engine: PlanefsStorageEngine;
  migrations?: StorageMigrationManager;
  masterEncryptionKey: string;
  baseURL: string;
  s3Region: string;
  deploymentProfile: DeploymentProfile;
  capabilities: SystemStatusDTO["capabilities"];
}

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

interface McpToolContext {
  principal: ResolvedPrincipal;
  origin: string;
}

interface McpToolDef {
  name: string;
  description: string;
  minTier: "member" | "workspace_admin" | "instance_admin";
  requiredPermissions: PlanefsScopePermission[];
  mutating?: boolean;
  destructive?: boolean;
  idempotent?: boolean;
  inputSchema: Record<string, unknown>;
  execute: (args: Record<string, any>, ctx: McpToolContext) => Promise<unknown>;
}

const SUPPORTED_MCP_VERSIONS = ["2025-03-26", "2024-11-05"] as const;

function applyMcpCorsHeaders(h: Headers, req: Request) {
  const origin = req.headers.get("origin");
  if (origin) {
    h.set("Access-Control-Allow-Origin", origin);
    h.set("Access-Control-Allow-Credentials", "true");
    h.set("Vary", "Origin");
  }
  h.set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  h.set(
    "Access-Control-Allow-Headers",
    "Authorization, Content-Type, Accept, x-api-key, x-planefs-workspace, Mcp-Session-Id, Mcp-Protocol-Version",
  );
  h.set("Access-Control-Expose-Headers", "Mcp-Session-Id, Mcp-Protocol-Version");
}

function isToolPermitted(tool: McpToolDef, principal: ResolvedPrincipal): boolean {
  if (tool.minTier === "instance_admin" && !isInstanceAdmin(principal)) {
    return false;
  }
  if (tool.minTier === "workspace_admin" && !isInstanceAdmin(principal) && principal.effectiveTier !== "workspace_admin") {
    return false;
  }
  if (tool.mutating && principal.readOnly) {
    return false;
  }
  return tool.requiredPermissions.every((p) => principal.permissions.has(p));
}

function redactArgsForAudit(args: Record<string, unknown>): Record<string, unknown> {
  const safe: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    const lk = k.toLowerCase();
    if (lk.includes("token") || lk.includes("secret") || lk.includes("password") || lk === "content") {
      safe[k] = "[REDACTED]";
    } else if (typeof v === "string" && v.length > 200) {
      safe[k] = `${v.slice(0, 120)}...[truncated]`;
    } else {
      safe[k] = v;
    }
  }
  return safe;
}

export function createPlanefsMcpRouter(deps: McpServerDeps) {
  const router = new Hono();
  const db = deps.db;
  const migrations = deps.migrations ?? new StorageMigrationManager(deps.engine);
  const masterKeyPromise = normalizeMasterKey(deps.masterEncryptionKey);
  const cpDeps: ControlPlaneDeps = {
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

  async function writeMcpAudit(
    principal: ResolvedPrincipal,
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
        actorUserId: principal.userId,
        actorEmail: principal.email,
        organizationId: principal.activeOrganizationId,
        action,
        target,
        status,
        details: {
          via: "mcp",
          effectiveTier: principal.effectiveTier,
          tokenId: principal.tokenId,
          ...(details ?? {}),
        },
      });
    } catch {
      // non-fatal
    }
  }

  async function getOrCreateSignerKey(
    principal: ResolvedPrincipal,
    bucket: typeof schema.buckets.$inferSelect,
  ): Promise<{ accessKeyId: string; secretAccessKey: string }> {
    return await getOrCreateTenantSignerKey(cpDeps, principal, bucket);
  }

  function resolveWorkspaceTargetId(principal: ResolvedPrincipal, requestedOrgId?: string): string {
    const pinned = principal.tokenPolicy?.organizationId ?? null;
    if (pinned) {
      if (requestedOrgId && requestedOrgId !== pinned) {
        throw new ControlPlaneError("Token is locked to a different workspace", 403, "FORBIDDEN");
      }
      return pinned;
    }
    const target = requestedOrgId?.trim() || principal.activeOrganizationId;
    if (!target) {
      throw new ControlPlaneError("organizationId is required when no workspace is pinned", 400, "MISSING_WORKSPACE");
    }
    return target;
  }

  // ==========================================================================
  // FULL SCOPED MCP TOOL CATALOG (35 Enterprise Tools Across 3 Access Tiers)
  // ==========================================================================
  const tools: McpToolDef[] = [
    // --- MEMBER TIER TOOLS ---
    {
      name: "planefs_whoami",
      description:
        "Inspect the authenticated user identity, effective access tier (instance_admin, workspace_admin, member), active workspace scope, bucket/prefix restrictions, and granted permissions.",
      minTier: "member",
      requiredPermissions: [],
      idempotent: true,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async (_args, { principal }) => buildWhoAmIDto(principal),
    },
    {
      name: "planefs_list_buckets",
      description: "List all S3-compatible PlaneFS buckets accessible in the caller's current scope with object counts and sizes.",
      minTier: "member",
      requiredPermissions: ["buckets:read"],
      idempotent: true,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async (_args, { principal }) => {
        const rows = await listAuthorizedBuckets(db, principal);
        const result = [];
        for (const b of rows) {
          const [stats] = await db
            .select({
              objectCount: sql<number>`COUNT(*)`,
              totalBytes: sql<number>`COALESCE(SUM(${schema.objectVersions.size}), 0)`,
            })
            .from(schema.objectVersions)
            .where(
              and(
                eq(schema.objectVersions.bucketId, b.id),
                eq(schema.objectVersions.isLatest, true),
                eq(schema.objectVersions.isDeleteMarker, false),
              ),
            );
          result.push({
            name: b.name,
            region: b.region,
            ownerType: b.ownerType,
            ownerOrgId: b.ownerOrgId,
            versioningStatus: b.versioningStatus,
            encryptionEnabled: Boolean(b.encryptionEnabled),
            dedupEnabled: Boolean(b.dedupEnabled),
            replicationFactor: b.replicationFactor,
            objectCount: Number(stats?.objectCount ?? 0),
            totalBytes: Number(stats?.totalBytes ?? 0),
          });
        }
        return { buckets: result, count: result.length };
      },
    },
    {
      name: "planefs_list_objects",
      description: "List folders and objects inside a bucket with optional prefix and search query filtering.",
      minTier: "member",
      requiredPermissions: ["objects:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["bucket"],
        properties: {
          bucket: { type: "string", description: "Target bucket name" },
          prefix: { type: "string", description: "Optional key prefix filter (e.g. 'photos/2026/')" },
          search: { type: "string", description: "Optional case-insensitive substring filter" },
          limit: { type: "integer", minimum: 1, maximum: 500, default: 100 },
        },
      },
      execute: async (args, { principal }) => {
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "objects:read",
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        const prefix = String(args.prefix ?? "");
        const search = String(args.search ?? "").toLowerCase();
        const limit = Math.min(500, Math.max(1, Number(args.limit ?? 100)));

        const rows = await db
          .select()
          .from(schema.objectVersions)
          .where(
            and(
              eq(schema.objectVersions.bucketId, authz.bucket.id),
              eq(schema.objectVersions.isLatest, true),
              eq(schema.objectVersions.isDeleteMarker, false),
              ...(prefix ? [sqlPrefixMatch(schema.objectVersions.key, prefix)] : []),
            ),
          )
          .orderBy(asc(schema.objectVersions.key));

        const objects = [];
        for (const r of rows) {
          if (prefix && !r.key.startsWith(prefix)) continue;
          if (!isKeyPrefixAllowedByToken(principal, r.key)) continue;
          if (search && !r.key.toLowerCase().includes(search)) continue;
          objects.push({
            key: r.key,
            size: r.size,
            etag: r.etag,
            contentType: resolveStreamingContentType(r.key, r.contentType),
            mediaKind: detectMediaKind(r.key, r.contentType),
            versionId: r.versionId,
            isInline: Boolean(r.isInline),
            lastModified: new Date(r.createdAt).toISOString(),
          });
          if (objects.length >= limit) break;
        }
        return { bucket: authz.bucket.name, prefix, count: objects.length, objects };
      },
    },
    {
      name: "planefs_get_object_info",
      description: "Inspect detailed object metadata, tags, checksums, versions, encryption state, and Telegram chunk count.",
      minTier: "member",
      requiredPermissions: ["objects:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "key"],
        properties: {
          bucket: { type: "string" },
          key: { type: "string" },
          versionId: { type: "string" },
        },
      },
      execute: async (args, { principal }) => {
        const key = String(args.key ?? "");
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "objects:read",
          objectKey: key,
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        const v = await deps.engine.getObjectVersion(authz.bucket.id, key, args.versionId ? String(args.versionId) : null);
        if (!v || v.isDeleteMarker) throw new ControlPlaneError("Object not found", 404, "NOT_FOUND");
        const chunks = await db.select().from(schema.objectChunks).where(eq(schema.objectChunks.versionId, v.versionId));
        return {
          bucket: authz.bucket.name,
          key: v.key,
          versionId: v.versionId,
          size: v.size,
          etag: v.etag,
          contentType: resolveStreamingContentType(v.key, v.contentType),
          mediaKind: detectMediaKind(v.key, v.contentType),
          encrypted: Boolean(v.sseAlgorithm || authz.bucket.encryptionEnabled),
          isInline: Boolean(v.isInline),
          chunkCount: chunks.length,
          metadata: JSON.parse(v.metadataJson || "{}"),
          tags: JSON.parse(v.tagsJson || "{}"),
          checksums: JSON.parse(v.checksumsJson || "{}"),
          lastModified: new Date(v.createdAt).toISOString(),
        };
      },
    },
    {
      name: "planefs_read_object",
      description:
        "Read an object's content (UTF-8 text or base64 binary, up to 2 MiB inline). For larger files, use planefs_create_presigned_url or planefs_create_stream_url.",
      minTier: "member",
      requiredPermissions: ["objects:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "key"],
        properties: {
          bucket: { type: "string" },
          key: { type: "string" },
          encoding: { type: "string", enum: ["utf8", "base64"] },
          maxBytes: { type: "integer", minimum: 1, maximum: 2097152 },
        },
      },
      execute: async (args, { principal }) =>
        await readObjectInline(cpDeps, principal, {
          bucket: String(args.bucket ?? ""),
          key: String(args.key ?? ""),
          encoding: args.encoding === "base64" || args.encoding === "utf8" ? args.encoding : undefined,
          maxBytes: args.maxBytes ? Number(args.maxBytes) : undefined,
        }),
    },
    {
      name: "planefs_upload_object",
      description:
        "Upload a file (UTF-8 text or base64 binary, up to 4 MiB inline) encrypted directly into Telegram storage. For files > 4 MiB, call planefs_create_presigned_url with method='PUT'.",
      minTier: "member",
      requiredPermissions: ["objects:write"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "key", "content"],
        properties: {
          bucket: { type: "string" },
          key: { type: "string", description: "Destination object key (e.g. 'docs/report.md' or 'images/logo.png')" },
          content: { type: "string", description: "UTF-8 text or base64-encoded binary content" },
          encoding: { type: "string", enum: ["utf8", "base64"], default: "utf8" },
          contentType: { type: "string", description: "Optional explicit MIME type (auto-inferred from extension if omitted)" },
          metadata: { type: "object", additionalProperties: { type: "string" } },
          tags: { type: "object", additionalProperties: { type: "string" } },
        },
      },
      execute: async (args, { principal }) =>
        await uploadObjectInline(cpDeps, principal, {
          bucket: String(args.bucket ?? ""),
          key: String(args.key ?? ""),
          content: String(args.content ?? ""),
          encoding: args.encoding === "base64" ? "base64" : "utf8",
          contentType: args.contentType ? String(args.contentType) : undefined,
          metadata: args.metadata && typeof args.metadata === "object" ? args.metadata : undefined,
          tags: args.tags && typeof args.tags === "object" ? args.tags : undefined,
        }),
    },
    {
      name: "planefs_create_folder",
      description: "Create a folder prefix marker inside a bucket.",
      minTier: "member",
      requiredPermissions: ["objects:write"],
      mutating: true,
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "prefix"],
        properties: {
          bucket: { type: "string" },
          prefix: { type: "string" },
        },
      },
      execute: async (args, { principal }) => {
        const clean = String(args.prefix ?? "").replace(/^\/+/, "").replace(/\/?$/, "/");
        if (!clean || clean === "/") throw new ControlPlaneError("Valid folder prefix required", 400);
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "objects:write",
          objectKey: clean,
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        await deps.engine.putObject({
          bucket: authz.bucket,
          key: clean,
          body: new Uint8Array(0),
          contentType: "application/x-directory",
        });
        return { ok: true, bucket: authz.bucket.name, prefix: clean };
      },
    },
    {
      name: "planefs_copy_object",
      description: "Perform an O(1) zero-copy object copy without re-uploading any bytes to Telegram.",
      minTier: "member",
      requiredPermissions: ["objects:read", "objects:write"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["sourceBucket", "sourceKey", "destKey"],
        properties: {
          sourceBucket: { type: "string" },
          sourceKey: { type: "string" },
          destBucket: { type: "string", description: "Defaults to sourceBucket" },
          destKey: { type: "string" },
        },
      },
      execute: async (args, { principal }) =>
        await copyObjectZeroCopy(cpDeps, principal, {
          sourceBucket: String(args.sourceBucket ?? ""),
          sourceKey: String(args.sourceKey ?? ""),
          destBucket: String(args.destBucket ?? args.sourceBucket ?? ""),
          destKey: String(args.destKey ?? ""),
        }),
    },
    {
      name: "planefs_rename_folder",
      description: "Perform an instant O(1) metadata-only rename or move of an entire folder/prefix without transferring bytes on Telegram.",
      minTier: "member",
      requiredPermissions: ["objects:read", "objects:write", "objects:delete"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "sourcePrefix", "destPrefix"],
        properties: {
          bucket: { type: "string" },
          sourcePrefix: { type: "string", description: "Source folder prefix (e.g. 'movies/')" },
          destPrefix: { type: "string", description: "Destination folder prefix (e.g. 'archive/movies/')" },
          overwrite: { type: "boolean", description: "Overwrite existing destination keys (default: true)" },
        },
      },
      execute: async (args, { principal }) =>
        await renamePrefixZeroCopy(cpDeps, principal, {
          bucket: String(args.bucket ?? ""),
          sourcePrefix: String(args.sourcePrefix ?? ""),
          destPrefix: String(args.destPrefix ?? ""),
          overwrite: typeof args.overwrite === "boolean" ? args.overwrite : true,
        }),
    },
    {
      name: "planefs_update_object_metadata",
      description: "Update custom x-amz-meta-* metadata, object tags, or Content-Type on an existing object.",
      minTier: "member",
      requiredPermissions: ["objects:write"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "key"],
        properties: {
          bucket: { type: "string" },
          key: { type: "string" },
          contentType: { type: "string" },
          metadata: { type: "object", additionalProperties: { type: "string" } },
          tags: { type: "object", additionalProperties: { type: "string" } },
        },
      },
      execute: async (args, { principal }) => {
        const key = String(args.key ?? "");
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "objects:write",
          objectKey: key,
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        const v = await deps.engine.getObjectVersion(authz.bucket.id, key);
        if (!v || v.isDeleteMarker) throw new ControlPlaneError("Object not found", 404, "NOT_FOUND");
        await db
          .update(schema.objectVersions)
          .set({
            ...(args.metadata ? { metadataJson: JSON.stringify(args.metadata) } : {}),
            ...(args.tags ? { tagsJson: JSON.stringify(args.tags) } : {}),
            ...(args.contentType ? { contentType: String(args.contentType) } : {}),
          })
          .where(eq(schema.objectVersions.versionId, v.versionId));
        return { ok: true, bucket: authz.bucket.name, key };
      },
    },
    {
      name: "planefs_delete_objects",
      description: "Delete one or more objects inside a bucket (respects Object Lock WORM and versioning delete markers).",
      minTier: "member",
      requiredPermissions: ["objects:delete"],
      mutating: true,
      destructive: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "keys"],
        properties: {
          bucket: { type: "string" },
          keys: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 100 },
        },
      },
      execute: async (args, { principal }) => {
        const keys = Array.isArray(args.keys) ? args.keys.map(String) : [];
        if (keys.length === 0) throw new ControlPlaneError("At least one key is required", 400);
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "objects:delete",
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        for (const k of keys) {
          if (!isKeyPrefixAllowedByToken(principal, k)) {
            throw new ControlPlaneError(`Token scope does not authorize deleting '${k}'`, 403, "FORBIDDEN");
          }
        }
        for (const k of keys) {
          await deps.engine.deleteObject({ bucket: authz.bucket, key: k });
        }
        return { ok: true, bucket: authz.bucket.name, deleted: keys.length };
      },
    },
    {
      name: "planefs_verify_object_integrity",
      description: "Stream and cryptographically verify an object's encrypted Telegram chunks and ETag/SHA-256 checksum.",
      minTier: "member",
      requiredPermissions: ["objects:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "key"],
        properties: {
          bucket: { type: "string" },
          key: { type: "string" },
        },
      },
      execute: async (args, { principal }) => {
        const key = String(args.key ?? "");
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "objects:read",
          objectKey: key,
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        return await deps.engine.verifyObjectIntegrity(authz.bucket, key);
      },
    },
    {
      name: "planefs_create_presigned_url",
      description:
        "Generate an AWS SigV4 presigned S3 URL for direct GET download or PUT upload (ideal for sharing files or uploading multi-GB files directly to S3).",
      minTier: "member",
      requiredPermissions: ["objects:presign"],
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "key"],
        properties: {
          bucket: { type: "string" },
          key: { type: "string" },
          method: { type: "string", enum: ["GET", "PUT"], default: "GET" },
          expiresSeconds: { type: "integer", minimum: 60, maximum: 604800, default: 3600 },
          downloadFilename: { type: "string" },
          inline: { type: "boolean", default: false },
        },
      },
      execute: async (args, { principal, origin }) => {
        const key = String(args.key ?? "");
        const method = String(args.method ?? "GET").toUpperCase() === "PUT" ? "PUT" : "GET";
        if (method === "PUT" && (principal.readOnly || !hasPermission(principal, "objects:write"))) {
          throw new ControlPlaneError("Creating PUT presigned URLs requires 'objects:write' permission", 403, "FORBIDDEN");
        }
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: method === "PUT" ? "objects:write" : "objects:presign",
          objectKey: key,
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");

        const expiresSeconds = Math.max(60, Math.min(604800, Number(args.expiresSeconds ?? 3600)));
        const signer = await getOrCreateSignerKey(principal, authz.bucket);
        const queryParams: Record<string, string> = {};
        if (args.downloadFilename) {
          const disp = args.inline ? "inline" : "attachment";
          queryParams["response-content-disposition"] = `${disp}; filename="${String(args.downloadFilename).replace(/"/g, "")}"`;
        }
        const url = await generatePresignedUrl({
          method,
          baseUrl: origin,
          bucket: authz.bucket.name,
          key,
          accessKeyId: signer.accessKeyId,
          secretAccessKey: signer.secretAccessKey,
          region: deps.s3Region,
          expiresSeconds,
          queryParams,
        });
        return {
          url,
          method,
          bucket: authz.bucket.name,
          key,
          expiresSeconds,
          expiresAt: new Date(Date.now() + expiresSeconds * 1000).toISOString(),
        };
      },
    },
    {
      name: "planefs_create_stream_url",
      description:
        "Create a signed high-speed streaming URL, thumbnail URL, download URL, and VLC/MPV commands for video, audio, images, HLS/DASH, PDFs, or 3D models.",
      minTier: "member",
      requiredPermissions: ["objects:stream"],
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["bucket", "key"],
        properties: {
          bucket: { type: "string" },
          key: { type: "string" },
          expiresSeconds: { type: "integer", minimum: 60, maximum: 604800, default: 21600 },
          scopeToFolder: { type: "boolean" },
        },
      },
      execute: async (args, { principal, origin }) => {
        const key = String(args.key ?? "");
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "objects:stream",
          objectKey: key,
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        const version = await deps.engine.getObjectVersion(authz.bucket.id, key);
        if (!version || version.isDeleteMarker) throw new ControlPlaneError("Object not found", 404, "NOT_FOUND");

        const contentType = resolveStreamingContentType(key, version.contentType);
        const mediaKind = detectMediaKind(key, contentType);
        const isHls = isHlsPlaylistKey(key, contentType);
        const isDash = key.toLowerCase().endsWith(".mpd");
        const shouldScopeFolder = typeof args.scopeToFolder === "boolean" ? args.scopeToFolder : isHls || isDash;
        const slashIdx = key.lastIndexOf("/");
        const keyOrPrefix = shouldScopeFolder && slashIdx >= 0 ? key.slice(0, slashIdx + 1) : key;
        const expiresSeconds = Math.max(60, Math.min(604800, Number(args.expiresSeconds ?? 21600)));
        const token = await signStreamToken({
          masterKey: await masterKeyPromise,
          bucket: authz.bucket.name,
          keyOrPrefix,
          userId: principal.userId,
          expiresSeconds,
        });
        const encodedKey = key.split("/").map((s) => encodeURIComponent(s)).join("/");
        const streamUrl = `${origin}/_planefs/stream/${encodeURIComponent(authz.bucket.name)}/${encodedKey}?token=${encodeURIComponent(token)}`;
        return {
          streamUrl,
          thumbnailUrl: `${streamUrl}&thumb=1`,
          downloadUrl: `${streamUrl}&download=1`,
          mediaKind,
          contentType,
          size: version.size,
          etag: version.etag,
          isHls,
          isDash,
          expiresSeconds,
          expiresAt: new Date(Date.now() + expiresSeconds * 1000).toISOString(),
          vlcCommand: `vlc "${streamUrl}"`,
          mpvCommand: `mpv "${streamUrl}"`,
        };
      },
    },
    {
      name: "planefs_list_s3_keys",
      description: "List S3 access keys owned by the caller or active workspace (never returns secrets).",
      minTier: "member",
      requiredPermissions: ["s3keys:read"],
      idempotent: true,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async (_args, { principal }) => {
        const rows = principal.activeOrganizationId
          ? await db
              .select()
              .from(schema.s3AccessKeys)
              .where(and(eq(schema.s3AccessKeys.organizationId, principal.activeOrganizationId), isNull(schema.s3AccessKeys.revokedAt)))
              .orderBy(desc(schema.s3AccessKeys.createdAt))
          : await db
              .select()
              .from(schema.s3AccessKeys)
              .where(and(eq(schema.s3AccessKeys.userId, principal.userId), isNull(schema.s3AccessKeys.revokedAt)))
              .orderBy(desc(schema.s3AccessKeys.createdAt));
        return {
          keys: rows
            .filter((k: any) => !String(k.label || "").startsWith("__planefs_"))
            .map((k: any) => ({
              accessKeyId: k.accessKeyId,
              label: k.label,
              ownerType: k.ownerType,
              organizationId: k.organizationId,
              scopes: JSON.parse(k.scopesJson || "[]"),
              enabled: Boolean(k.enabled),
              suspendedByBan: Boolean(k.suspendedByBan),
              createdAt: new Date(k.createdAt).toISOString(),
            })),
        };
      },
    },
    {
      name: "planefs_create_s3_key",
      description: "Mint a new scoped AWS SigV4 S3 access key pair (secret is shown once).",
      minTier: "member",
      requiredPermissions: ["s3keys:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["label"],
        properties: {
          label: { type: "string" },
          ownerType: { type: "string", enum: ["user", "organization"], default: "user" },
          organizationId: { type: "string" },
          scopes: {
            type: "array",
            items: {
              type: "object",
              required: ["bucket", "actions"],
              properties: {
                bucket: { type: "string" },
                prefix: { type: "string" },
                actions: { type: "array", items: { type: "string", enum: ["read", "write", "delete", "list", "admin"] } },
              },
            },
          },
        },
      },
      execute: async (args, { principal }) => {
        const parsed = createS3KeySchema.safeParse(args);
        if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid S3 key request", 400);
        const d = parsed.data;
        const pinnedOrg = principal.tokenPolicy?.organizationId ?? null;
        const ownerType = pinnedOrg ? "organization" : principal.activeOrganizationId && d.ownerType === "organization" ? "organization" : "user";
        const orgId = ownerType === "organization" ? (pinnedOrg ?? d.organizationId ?? principal.activeOrganizationId) : null;
        if (ownerType === "organization" && (!orgId || !canManageWorkspace(principal, orgId))) {
          throw new ControlPlaneError("Workspace Admin role required to create organization S3 keys", 403, "FORBIDDEN");
        }
        return await createS3AccessKeyRecord({
          db,
          masterEncryptionKey: deps.masterEncryptionKey,
          userId: principal.userId,
          ownerType,
          organizationId: orgId,
          label: d.label,
          scopes: d.scopes,
          expiresAt: d.expiresAt ?? null,
        });
      },
    },
    {
      name: "planefs_revoke_s3_key",
      description: "Immediately revoke an S3 access key.",
      minTier: "member",
      requiredPermissions: ["s3keys:manage"],
      mutating: true,
      destructive: true,
      inputSchema: {
        type: "object",
        required: ["accessKeyId"],
        properties: { accessKeyId: { type: "string" } },
      },
      execute: async (args, { principal }) => {
        const keyId = String(args.accessKeyId ?? "");
        const [row] = await db.select().from(schema.s3AccessKeys).where(eq(schema.s3AccessKeys.accessKeyId, keyId)).limit(1);
        if (!row) throw new ControlPlaneError("S3 key not found", 404, "NOT_FOUND");
        const allowed =
          isInstanceAdmin(principal) ||
          row.userId === principal.userId ||
          (row.organizationId && canManageWorkspace(principal, row.organizationId));
        if (!allowed) throw new ControlPlaneError("Forbidden", 403, "FORBIDDEN");
        await db.update(schema.s3AccessKeys).set({ revokedAt: Date.now(), enabled: false }).where(eq(schema.s3AccessKeys.accessKeyId, keyId));
        return { ok: true, accessKeyId: keyId };
      },
    },

    // --- WORKSPACE ADMIN TIER TOOLS ---
    {
      name: "planefs_create_bucket",
      description: "Create a new encrypted S3-compatible bucket (automatically scoped to active workspace when workspace_admin).",
      minTier: "workspace_admin",
      requiredPermissions: ["buckets:write"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["name"],
        properties: {
          name: { type: "string", description: "DNS-compliant lowercase S3 bucket name (3-63 chars)" },
          organizationId: { type: "string" },
          versioning: { type: "string", enum: ["disabled", "enabled", "suspended"], default: "disabled" },
          encryptionEnabled: { type: "boolean", default: true },
          dedupEnabled: { type: "boolean", default: false },
          replicationFactor: { type: "integer", minimum: 1, maximum: 3, default: 1 },
        },
      },
      execute: async (args, { principal }) => {
        const parsed = createBucketSchema.safeParse(args);
        if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid bucket payload", 400);
        const d = parsed.data;
        if (!isBucketAllowedByToken(principal, d.name)) {
          throw new ControlPlaneError(`Token scope does not permit bucket '${d.name}'`, 403, "FORBIDDEN");
        }
        const [exists] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, d.name)).limit(1);
        if (exists) throw new ControlPlaneError(`Bucket '${d.name}' already exists`, 409, "CONFLICT");

        const pinnedOrg = principal.tokenPolicy?.organizationId ?? null;
        const orgId = pinnedOrg ?? d.organizationId ?? principal.activeOrganizationId;
        const ownerType = orgId ? "organization" : "user";
        if (ownerType === "organization" && (!orgId || !canManageWorkspace(principal, orgId))) {
          throw new ControlPlaneError("Workspace Admin permission required to create workspace bucket", 403, "FORBIDDEN");
        }

        const id = `bkt_${randomHex(10)}`;
        const now = Date.now();
        await db.insert(schema.buckets).values({
          id,
          name: d.name,
          region: deps.s3Region,
          ownerType,
          ownerUserId: principal.userId,
          ownerOrgId: orgId ?? null,
          versioningStatus: d.versioning,
          encryptionEnabled: d.encryptionEnabled,
          dedupEnabled: d.dedupEnabled,
          inlineThresholdBytes: d.inlineThresholdBytes,
          replicationFactor: d.replicationFactor,
          createdAt: now,
        });
        return { id, name: d.name, ownerType, ownerOrgId: orgId ?? null, createdAt: new Date(now).toISOString() };
      },
    },
    {
      name: "planefs_update_bucket",
      description: "Update bucket settings (versioning, encryption, deduplication, replication factor, CORS JSON, or bucket policy JSON).",
      minTier: "workspace_admin",
      requiredPermissions: ["buckets:policy"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["bucket"],
        properties: {
          bucket: { type: "string" },
          versioningStatus: { type: "string", enum: ["disabled", "enabled", "suspended"] },
          encryptionEnabled: { type: "boolean" },
          dedupEnabled: { type: "boolean" },
          replicationFactor: { type: "integer", minimum: 1, maximum: 3 },
          corsJson: { type: ["string", "null"] },
          policyJson: { type: ["string", "null"] },
        },
      },
      execute: async (args, { principal }) => {
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "buckets:policy",
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        const updates: Record<string, unknown> = {};
        if (args.versioningStatus) updates.versioningStatus = args.versioningStatus;
        if (typeof args.encryptionEnabled === "boolean") updates.encryptionEnabled = args.encryptionEnabled;
        if (typeof args.dedupEnabled === "boolean") updates.dedupEnabled = args.dedupEnabled;
        if (typeof args.replicationFactor === "number") updates.replicationFactor = args.replicationFactor;
        if (args.corsJson !== undefined) {
          if (args.corsJson === null || args.corsJson === "") {
            updates.corsJson = null;
          } else {
            try {
              const raw = typeof args.corsJson === "string" ? JSON.parse(args.corsJson) : args.corsJson;
              updates.corsJson = JSON.stringify(normalizeCorsRules(raw));
            } catch (err) {
              throw new ControlPlaneError(
                err instanceof CorsConfigError ? err.message : "corsJson must be valid CORS rules JSON",
                400,
                "INVALID_CORS",
              );
            }
          }
        }
        if (args.policyJson !== undefined) updates.policyJson = args.policyJson;
        await db.update(schema.buckets).set(updates).where(eq(schema.buckets.id, authz.bucket.id));
        return { ok: true, bucket: authz.bucket.name, updated: Object.keys(updates) };
      },
    },
    {
      name: "planefs_delete_bucket",
      description: "Delete a bucket (empty by default, or set force=true to delete all objects first).",
      minTier: "workspace_admin",
      requiredPermissions: ["buckets:delete"],
      mutating: true,
      destructive: true,
      inputSchema: {
        type: "object",
        required: ["bucket"],
        properties: {
          bucket: { type: "string" },
          force: { type: "boolean", default: false },
        },
      },
      execute: async (args, { principal }) => {
        const authz = await resolveAuthorizedBucket({
          db,
          principal,
          bucketName: String(args.bucket ?? ""),
          requiredPermission: "buckets:delete",
        });
        if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, "FORBIDDEN");
        const force = Boolean(args.force);
        const objs = await db.select().from(schema.objectVersions).where(eq(schema.objectVersions.bucketId, authz.bucket.id));
        if (objs.length > 0 && !force) {
          throw new ControlPlaneError("Bucket is not empty. Pass force=true to delete objects first.", 409, "BUCKET_NOT_EMPTY");
        }
        if (force) {
          for (const o of objs) {
            await deps.engine.deleteObject({ bucket: authz.bucket, key: o.key, versionId: o.versionId, bypassGovernanceRetention: true });
          }
        }
        await db.delete(schema.buckets).where(eq(schema.buckets.id, authz.bucket.id));
        return { ok: true, bucket: authz.bucket.name, force };
      },
    },
    {
      name: "planefs_list_workspaces",
      description: "List workspaces visible in the caller's scope (all workspaces for instance_admin, pinned workspace for workspace_admin).",
      minTier: "member",
      requiredPermissions: ["workspaces:read"],
      idempotent: true,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async (_args, { principal }) => ({ workspaces: await listWorkspaces(cpDeps, principal) }),
    },
    {
      name: "planefs_get_workspace",
      description: "Inspect a workspace's buckets, member count, and storage quota utilization.",
      minTier: "member",
      requiredPermissions: ["workspaces:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        properties: { organizationId: { type: "string", description: "Workspace ID (optional when token is workspace-pinned)" } },
      },
      execute: async (args, { principal }) =>
        await getWorkspaceDetail(cpDeps, principal, resolveWorkspaceTargetId(principal, args.organizationId ? String(args.organizationId) : undefined)),
    },
    {
      name: "planefs_list_workspace_members",
      description: "List members and pending invitations in a workspace.",
      minTier: "workspace_admin",
      requiredPermissions: ["workspaces:members"],
      idempotent: true,
      inputSchema: {
        type: "object",
        properties: { organizationId: { type: "string" } },
      },
      execute: async (args, { principal }) =>
        await listWorkspaceMembers(cpDeps, principal, resolveWorkspaceTargetId(principal, args.organizationId ? String(args.organizationId) : undefined)),
    },
    {
      name: "planefs_manage_workspace_member",
      description: "Add/invite a member, update a member's role (owner/admin/uploader/readonly), or remove a member within a workspace.",
      minTier: "workspace_admin",
      requiredPermissions: ["workspaces:members"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          organizationId: { type: "string" },
          action: { type: "string", enum: ["add_or_invite", "update_role", "remove"] },
          email: { type: "string", description: "Required for add_or_invite" },
          memberId: { type: "string", description: "Required for update_role and remove" },
          role: { type: "string", enum: ["owner", "admin", "uploader", "readonly"] },
        },
      },
      execute: async (args, { principal }) => {
        const orgId = resolveWorkspaceTargetId(principal, args.organizationId ? String(args.organizationId) : undefined);
        const action = String(args.action ?? "");
        if (action === "add_or_invite") {
          return await addOrInviteWorkspaceMember(cpDeps, principal, orgId, {
            email: String(args.email ?? ""),
            role: String(args.role ?? "uploader"),
          });
        }
        if (action === "update_role") {
          return await updateWorkspaceMemberRole(cpDeps, principal, orgId, String(args.memberId ?? ""), String(args.role ?? ""));
        }
        if (action === "remove") {
          return await removeWorkspaceMember(cpDeps, principal, orgId, String(args.memberId ?? ""));
        }
        throw new ControlPlaneError(`Unknown action '${action}'`, 400);
      },
    },
    {
      name: "planefs_list_audit_logs",
      description: "Read ML-DSA-65 signed tamper-evident audit logs (scoped to workspace for workspace_admin, or global for instance_admin).",
      minTier: "workspace_admin",
      requiredPermissions: ["audit:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        properties: {
          organizationId: { type: "string" },
          limit: { type: "integer", minimum: 1, maximum: 200, default: 50 },
        },
      },
      execute: async (args, { principal }) => {
        const orgId = principal.tokenPolicy?.organizationId ?? (args.organizationId ? String(args.organizationId) : null);
        const logs = await listScopedAuditLogs(cpDeps, principal, {
          organizationId: orgId,
          limit: Number(args.limit ?? 50),
        });
        return { count: logs.length, logs };
      },
    },
    {
      name: "planefs_list_tokens",
      description: "List scoped MCP & Management API tokens visible to the caller (never returns secrets).",
      minTier: "workspace_admin",
      requiredPermissions: ["mcp:manage"],
      idempotent: true,
      inputSchema: {
        type: "object",
        properties: {
          kind: { type: "string", enum: ["mcp", "api"] },
          organizationId: { type: "string" },
        },
      },
      execute: async (args, { principal }) => ({
        tokens: await listScopedTokens(cpDeps, principal, {
          kind: args.kind === "mcp" || args.kind === "api" ? args.kind : undefined,
          organizationId: args.organizationId ? String(args.organizationId) : undefined,
        }),
      }),
    },
    {
      name: "planefs_create_token",
      description: "Mint a child scoped MCP or Management API token (strictly clamped at or below caller's tier, workspace, and permissions).",
      minTier: "workspace_admin",
      requiredPermissions: ["mcp:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["name"],
        properties: {
          name: { type: "string" },
          kind: { type: "string", enum: ["mcp", "api"], default: "mcp" },
          tier: { type: "string", enum: ["instance_admin", "workspace_admin", "member"], default: "member" },
          organizationId: { type: "string" },
          allowedBuckets: { type: "array", items: { type: "string" } },
          allowedPrefixes: { type: "array", items: { type: "string" } },
          permissions: { type: "array", items: { type: "string" } },
          readOnly: { type: "boolean", default: false },
          expiresInSeconds: { type: "integer", minimum: 60 },
        },
      },
      execute: async (args, { principal, origin }) => {
        const parsed = createScopedTokenSchema.safeParse(args);
        if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid token payload", 400);
        return await createScopedToken(cpDeps, principal, parsed.data, origin);
      },
    },
    {
      name: "planefs_revoke_token",
      description: "Immediately revoke a scoped MCP or Management API token.",
      minTier: "workspace_admin",
      requiredPermissions: ["mcp:manage"],
      mutating: true,
      destructive: true,
      inputSchema: {
        type: "object",
        required: ["tokenId"],
        properties: { tokenId: { type: "string" } },
      },
      execute: async (args, { principal }) => await revokeScopedToken(cpDeps, principal, String(args.tokenId ?? "")),
    },

    // --- MULTI-PROTOCOL GATEWAY TOOLS (FUSE, WebDAV, NFSv4.1, SMB3, iSCSI) ---
    {
      name: "planefs_get_gateway_summary",
      description:
        "Inspect deployment-profile-aware availability matrix (FUSE, native WebDAV, NFSv4.1, SMB3, iSCSI) and scoped counts of credentials, NFS exports, iSCSI LUNs, and CoW snapshots.",
      minTier: "member",
      requiredPermissions: ["gateway:read"],
      idempotent: true,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async (_args, { principal }) => await getGatewaySummary(gwDeps, principal),
    },
    {
      name: "planefs_list_gateway_credentials",
      description:
        "Workspace Admin+: list scoped WebDAV, SMB3, iSCSI Mutual CHAP, and NFS mTLS gateway credentials (never exposes wrapped secrets or NT hashes).",
      minTier: "workspace_admin",
      requiredPermissions: ["gateway:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        properties: {
          kind: { type: "string", enum: ["webdav", "smb", "iscsi_chap", "nfs_mtls"] },
          includeRevoked: { type: "boolean", default: false },
        },
      },
      execute: async (args, { principal }) => ({
        credentials: await listGatewayCredentials(gwDeps, principal, {
          kind:
            args.kind === "webdav" || args.kind === "smb" || args.kind === "iscsi_chap" || args.kind === "nfs_mtls"
              ? args.kind
              : undefined,
          includeRevoked: Boolean(args.includeRevoked),
        }),
      }),
    },
    {
      name: "planefs_create_gateway_credential",
      description:
        "Workspace Admin+: create a scoped WebDAV (pfk2-wrapped verifier), SMB3 (pfk2-wrapped NT hash), iSCSI Mutual CHAP, or NFS mTLS gateway credential bound to an authorized bucket.",
      minTier: "workspace_admin",
      requiredPermissions: ["gateway:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["kind", "label", "bucket"],
        properties: {
          kind: { type: "string", enum: ["webdav", "smb", "iscsi_chap", "nfs_mtls"] },
          label: { type: "string" },
          username: { type: "string" },
          bucket: { type: "string" },
          prefix: { type: "string", default: "/" },
          readOnly: { type: "boolean", default: false },
          allowedCidrs: { type: "array", items: { type: "string" } },
          certFingerprintSha256: { type: "string", description: "Required 64-char hex SHA-256 fingerprint for kind='nfs_mtls'" },
          organizationId: { type: "string" },
          expiresAt: { type: "integer" },
        },
      },
      execute: async (args, { principal }) => await createGatewayCredential(gwDeps, principal, args),
    },
    {
      name: "planefs_revoke_gateway_credential",
      description: "Workspace Admin+: soft-revoke a gateway credential immediately (stripped from daemon sync bundles).",
      minTier: "workspace_admin",
      requiredPermissions: ["gateway:manage"],
      mutating: true,
      destructive: true,
      inputSchema: {
        type: "object",
        required: ["credentialId"],
        properties: { credentialId: { type: "string" } },
      },
      execute: async (args, { principal }) =>
        await revokeGatewayCredential(gwDeps, principal, String(args.credentialId ?? args.id ?? "")),
    },
    {
      name: "planefs_manage_nfs_exports",
      description: "Workspace Admin+: list, create, update, or delete NFSv4.1 exports strictly scoped to your workspace.",
      minTier: "workspace_admin",
      requiredPermissions: ["gateway:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: ["list", "create", "update", "delete"] },
          exportId: { type: "string", description: "Required for update and delete" },
          name: { type: "string" },
          exportPath: { type: "string", description: "Must start with '/'" },
          bucket: { type: "string" },
          prefix: { type: "string", default: "/" },
          readOnly: { type: "boolean" },
          allowedCidrs: { type: "array", items: { type: "string" } },
          squashMode: { type: "string", enum: ["all_squash", "root_squash", "no_root_squash"] },
          requireTls: { type: "boolean" },
          portmapCompat: { type: "boolean" },
          enabled: { type: "boolean" },
          organizationId: { type: "string" },
        },
      },
      execute: async (args, { principal }) => {
        const action = String(args.action ?? "");
        if (action === "list") {
          return { exports: await listNfsExports(gwDeps, principal) };
        }
        if (action === "create") {
          return await createNfsExport(gwDeps, principal, args);
        }
        if (action === "update") {
          return await updateNfsExport(gwDeps, principal, String(args.exportId ?? args.id ?? ""), args);
        }
        if (action === "delete") {
          return await deleteNfsExport(gwDeps, principal, String(args.exportId ?? args.id ?? ""));
        }
        throw new ControlPlaneError(`Unknown NFS export action '${action}'`, 400);
      },
    },
    {
      name: "planefs_manage_iscsi_luns",
      description:
        "Workspace Admin+: list, create, update, delete, or take O(1) CoW snapshots on iSCSI block LUNs strictly scoped to your workspace.",
      minTier: "workspace_admin",
      requiredPermissions: ["gateway:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: ["list", "create", "update", "delete", "snapshot", "list_snapshots", "delete_snapshot"] },
          lunId: { type: "string", description: "Required for update, delete, snapshot, list_snapshots, delete_snapshot" },
          snapshotId: { type: "string", description: "Required for delete_snapshot" },
          name: { type: "string" },
          iqn: { type: "string" },
          lunNumber: { type: "integer", minimum: 0, maximum: 255 },
          bucket: { type: "string" },
          prefix: { type: "string", default: "/" },
          sizeBytes: { type: "integer", minimum: 16777216 },
          logicalBlockSize: { type: "integer", enum: [512, 4096] },
          slabSizeBytes: { type: "integer" },
          readOnly: { type: "boolean" },
          walRequired: { type: "boolean" },
          allowedInitiatorIqns: { type: "array", items: { type: "string" } },
          allowedCidrs: { type: "array", items: { type: "string" } },
          enabled: { type: "boolean" },
          organizationId: { type: "string" },
        },
      },
      execute: async (args, { principal }) => {
        const action = String(args.action ?? "");
        if (action === "list") {
          return { luns: await listIscsiLuns(gwDeps, principal) };
        }
        if (action === "create") {
          return await createIscsiLun(gwDeps, principal, args);
        }
        if (action === "update") {
          return await updateIscsiLun(gwDeps, principal, String(args.lunId ?? args.id ?? ""), args);
        }
        if (action === "delete") {
          return await deleteIscsiLun(gwDeps, principal, String(args.lunId ?? args.id ?? ""));
        }
        if (action === "snapshot") {
          return await createIscsiSnapshot(gwDeps, principal, String(args.lunId ?? args.id ?? ""), {
            ...(args.name ? { name: String(args.name) } : {}),
          });
        }
        if (action === "list_snapshots") {
          return { snapshots: await listIscsiSnapshots(gwDeps, principal, String(args.lunId ?? args.id ?? "")) };
        }
        if (action === "delete_snapshot") {
          return await deleteIscsiSnapshot(
            gwDeps,
            principal,
            String(args.lunId ?? args.id ?? ""),
            String(args.snapshotId ?? ""),
          );
        }
        throw new ControlPlaneError(`Unknown iSCSI LUN action '${action}'`, 400);
      },
    },

    // --- INSTANCE ADMIN TIER TOOLS (STRICTLY instance_admin ONLY!) ---
    {
      name: "planefs_get_system_status",
      description: "Instance Admin: inspect deployment profile, capabilities, PQC ML-KEM-768/ML-DSA-65 security posture, settings, and global counts.",
      minTier: "instance_admin",
      requiredPermissions: ["system:read"],
      idempotent: true,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async () => {
        const settings = await deps.engine.getSystemSettings();
        const masterKey = await masterKeyPromise;
        const pqcFp = await getPqcPublicKeyFingerprints(masterKey);
        const [uCount] = await db.select({ total: sql<number>`COUNT(*)` }).from(schema.user);
        const [oCount] = await db.select({ total: sql<number>`COUNT(*)` }).from(schema.organization);
        const [bCount] = await db.select({ total: sql<number>`COUNT(*)` }).from(schema.buckets);
        return {
          deploymentProfile: deps.deploymentProfile,
          capabilities: deps.capabilities,
          settings,
          counts: {
            users: Number(uCount?.total ?? 0),
            workspaces: Number(oCount?.total ?? 0),
            buckets: Number(bCount?.total ?? 0),
          },
          securityPosture: {
            ...PQC_SUITE_INFO,
            kemPublicKeyFingerprint: pqcFp.kemPublicKeySha256.slice(0, 24),
            dsaPublicKeyFingerprint: pqcFp.dsaPublicKeySha256.slice(0, 24),
          },
        };
      },
    },
    {
      name: "planefs_update_system_settings",
      description: "Instance Admin: update global instance settings (registrationMode, R2 micro-cache cap, default encryption, etc.).",
      minTier: "instance_admin",
      requiredPermissions: ["system:write"],
      mutating: true,
      inputSchema: {
        type: "object",
        properties: {
          registrationMode: { type: "string", enum: ["invite_only", "closed", "open", "sso_only"] },
          r2CacheEnabled: { type: "boolean" },
          r2CacheCapBytes: { type: "integer", minimum: 0 },
          defaultEncryptionEnabled: { type: "boolean" },
          allowByoOrgPools: { type: "boolean" },
          s3PublicEndpoint: { type: ["string", "null"] },
        },
      },
      execute: async (args) => {
        const parsed = updateSystemSettingsSchema.safeParse(args);
        if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid settings", 400);
        await db.update(schema.systemSettings).set({ ...parsed.data, updatedAt: Date.now() }).where(eq(schema.systemSettings.id, 1));
        return { settings: await deps.engine.getSystemSettings() };
      },
    },
    {
      name: "planefs_create_workspace",
      description: "Instance Admin: create a new organization workspace with isolated per-tenant TKEK and quota.",
      minTier: "instance_admin",
      requiredPermissions: ["workspaces:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["name"],
        properties: {
          name: { type: "string" },
          slug: { type: "string" },
        },
      },
      execute: async (args, { principal }) =>
        await createWorkspace(cpDeps, principal, {
          name: String(args.name ?? ""),
          slug: args.slug ? String(args.slug) : undefined,
        }),
    },
    {
      name: "planefs_list_users",
      description: "Instance Admin: list all registered users, roles, ban status, workspace counts, and Telegram storage usage.",
      minTier: "instance_admin",
      requiredPermissions: ["users:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        properties: { search: { type: "string" } },
      },
      execute: async (args, { principal }) => ({
        users: await listAdminUsers(cpDeps, principal, args.search ? String(args.search) : undefined),
      }),
    },
    {
      name: "planefs_manage_user",
      description:
        "Instance Admin: invite a new user email, promote/demote role (admin/user), ban user (instant session/S3/MCP key cascade), or unban user.",
      minTier: "instance_admin",
      requiredPermissions: ["users:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: ["invite", "set_role", "ban", "unban"] },
          userId: { type: "string", description: "Required for set_role, ban, unban" },
          email: { type: "string", description: "Required for invite" },
          role: { type: "string", enum: ["admin", "user"] },
          reason: { type: "string" },
          expiresDays: { type: "integer", minimum: 1, maximum: 90 },
        },
      },
      execute: async (args, { principal }) => {
        const action = String(args.action ?? "");
        if (action === "invite") {
          const email = String(args.email ?? "").trim().toLowerCase();
          if (!email) throw new ControlPlaneError("Email is required for invite", 400);
          const id = `inv_${randomHex(8)}`;
          const now = Date.now();
          await db.insert(schema.systemInvitations).values({
            id,
            email,
            role: args.role === "admin" ? "admin" : "user",
            invitedByUserId: principal.userId,
            expiresAt: now + Number(args.expiresDays ?? 7) * 24 * 60 * 60 * 1000,
            createdAt: now,
          });
          return { ok: true, id, email, role: args.role === "admin" ? "admin" : "user" };
        }
        if (action === "set_role") {
          const role = args.role === "admin" ? "admin" : args.role === "user" ? "user" : null;
          if (!role) throw new ControlPlaneError("Role must be 'admin' or 'user'", 400);
          return await setAdminUserRole(cpDeps, principal, String(args.userId ?? ""), role);
        }
        if (action === "ban") {
          return await setAdminUserBanned(cpDeps, principal, String(args.userId ?? ""), true, args.reason ? String(args.reason) : undefined);
        }
        if (action === "unban") {
          return await setAdminUserBanned(cpDeps, principal, String(args.userId ?? ""), false);
        }
        throw new ControlPlaneError(`Unknown user action '${action}'`, 400);
      },
    },
    {
      name: "planefs_manage_quotas",
      description: "Instance Admin: list all tenant quotas or set storage/R2/bucket/egress limits for a user or workspace.",
      minTier: "instance_admin",
      requiredPermissions: ["system:write"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: ["list", "set"] },
          ownerType: { type: "string", enum: ["user", "organization"] },
          ownerId: { type: "string" },
          maxTelegramBytes: { type: "integer", minimum: 0 },
          maxR2CacheBytes: { type: "integer", minimum: 0 },
          maxBuckets: { type: "integer", minimum: 0 },
          maxDailyEgressBytes: { type: "integer", minimum: 0 },
        },
      },
      execute: async (args) => {
        if (args.action === "list") {
          return { quotas: await db.select().from(schema.tenantQuotas) };
        }
        const parsed = updateQuotaSchema.safeParse(args);
        if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid quota", 400);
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
        return { ok: true, ownerType: d.ownerType, ownerId: d.ownerId };
      },
    },
    {
      name: "planefs_list_telegram_pools",
      description:
        "Instance Admin: inspect Telegram storage pools (including active transport and effective chunk size), bots (hints/health/FloodWait, never raw tokens), channels, and DR manifest snapshots.",
      minTier: "instance_admin",
      requiredPermissions: ["telegram:read"],
      idempotent: true,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async () => {
        const pools = await db.select().from(schema.storagePools);
        const bots = await db.select().from(schema.telegramBots);
        const channels = await db.select().from(schema.telegramChannels);
        const snapshots = await db.select().from(schema.manifestSnapshots).orderBy(desc(schema.manifestSnapshots.createdAt)).limit(10);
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
                label: b.label,
                username: b.username,
                tokenHint: b.tokenHint,
                enabled: Boolean(b.enabled),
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
        return {
          pools: hydratedPools,
          snapshots,
        };
      },
    },
    {
      name: "planefs_manage_telegram_pool",
      description:
        "Instance Admin: create or update storage pools (name, processorNodeId='auto'|'direct'|nodeId, chunkSizeBytes), add/toggle/delete Telegram bots or channels, probe a channel via the pool's transport, log bots out of Telegram Cloud Bot API, or pin a DR manifest snapshot.",
      minTier: "instance_admin",
      requiredPermissions: ["telegram:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: {
            type: "string",
            enum: [
              "create_pool",
              "update_pool",
              "delete_pool",
              "add_bot",
              "toggle_bot",
              "delete_bot",
              "logout_cloud",
              "add_channel",
              "probe_channel",
              "delete_channel",
              "pin_snapshot",
            ],
          },
          poolId: { type: "string" },
          name: { type: "string", description: "Pool display name (for create_pool / update_pool)" },
          transportMode: {
            type: "string",
            enum: ["bot_api", "public_bot_api", "local_bot_api", "mtproto_engine", "memory"],
            description: "Optional transport mode for create_pool / update_pool",
          },
          processorNodeId: {
            type: ["string", "null"],
            description: "Per-pool transport binding: null/'auto' (inherit active node), 'direct' (Public Bot API 16 MiB), or a specific processor node ID",
          },
          isDefault: { type: "boolean", description: "Mark pool as default (for create_pool / update_pool)" },
          chunkSizeBytes: {
            type: "integer",
            minimum: 0,
            description: "Target chunk size in bytes for create_pool / update_pool (0 = Auto, or 64 KiB–512 MiB; clamped to pool transport cap)",
          },
          botId: { type: "string" },
          botIds: {
            type: "array",
            items: { type: "string" },
            description: "Optional list of bot IDs to log out from api.telegram.org (defaults to all enabled bots)",
          },
          channelId: { type: "string" },
          token: { type: "string" },
          label: { type: "string" },
          weight: { type: "integer", minimum: 1 },
          maxConcurrency: { type: "integer", minimum: 1 },
          enabled: { type: "boolean" },
          chatId: { type: "string" },
          title: { type: "string" },
          role: { type: "string", enum: ["primary", "replica", "manifest"] },
        },
      },
      execute: async (args, { principal }) => {
        const action = String(args.action ?? "");
        const masterKey = await masterKeyPromise;
        if (action === "create_pool") {
          const parsed = createStoragePoolSchema.safeParse(args);
          if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid pool payload", 400);
          const d = parsed.data;
          const normalizedNodeId =
            d.processorNodeId === "auto" || d.processorNodeId === "" ? null : (d.processorNodeId ?? null);
          if (normalizedNodeId && normalizedNodeId !== "direct") {
            const [node] = await db
              .select({ id: schema.processorNodes.id })
              .from(schema.processorNodes)
              .where(eq(schema.processorNodes.id, normalizedNodeId))
              .limit(1);
            if (!node) throw new ControlPlaneError(`Processor node '${normalizedNodeId}' not found`, 404);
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
          await writeMcpAudit(principal, "telegram:create_pool", d.name, "ok", {
            poolId: id,
            processorNodeId: normalizedNodeId,
            effectiveChunkSizeBytes,
          });
          return {
            ok: true,
            id,
            name: d.name,
            processorNodeId: normalizedNodeId,
            resolvedNodeId,
            chunkSizeBytes: d.chunkSizeBytes,
            effectiveChunkSizeBytes,
            transportMaxChunkBytes: transport.maxChunkBytes,
            transportKind: transport.kind,
          };
        }
        if (action === "update_pool") {
          const poolId = String(args.poolId ?? "").trim();
          if (!poolId) throw new ControlPlaneError("poolId is required for update_pool", 400);
          const parsed = updateStoragePoolSchema.safeParse({
            ...(args.name !== undefined ? { name: args.name } : {}),
            ...(args.transportMode !== undefined ? { transportMode: args.transportMode } : {}),
            ...(args.processorNodeId !== undefined ? { processorNodeId: args.processorNodeId } : {}),
            ...(args.chunkSizeBytes !== undefined ? { chunkSizeBytes: args.chunkSizeBytes } : {}),
            ...(args.isDefault !== undefined ? { isDefault: args.isDefault } : {}),
          });
          if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid pool update", 400);
          const [existing] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, poolId)).limit(1);
          if (!existing) throw new ControlPlaneError("Storage pool not found", 404);
          const nextName = parsed.data.name?.trim() || existing.name;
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
            if (!node) throw new ControlPlaneError(`Processor node '${nextProcessorNodeId}' not found`, 404);
          }
          const nextChunkSizeBytes =
            typeof parsed.data.chunkSizeBytes === "number" ? parsed.data.chunkSizeBytes : existing.chunkSizeBytes;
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
          await writeMcpAudit(principal, "telegram:update_pool", nextName, "ok", {
            poolId,
            processorNodeId: nextProcessorNodeId,
            chunkSizeBytes: nextChunkSizeBytes,
            effectiveChunkSizeBytes,
            transportMaxChunkBytes: activeTransport.maxChunkBytes,
          });
          return {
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
          };
        }
        if (action === "delete_pool") {
          const poolId = String(args.poolId ?? "").trim();
          if (!poolId) throw new ControlPlaneError("poolId is required for delete_pool", 400);
          const [existing] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, poolId)).limit(1);
          if (!existing) throw new ControlPlaneError("Storage pool not found", 404);

          const allPools = await db.select({ id: schema.storagePools.id }).from(schema.storagePools);
          if (allPools.length <= 1) {
            throw new ControlPlaneError("Cannot delete the only remaining storage pool.", 400);
          }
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
            throw new ControlPlaneError(
              `Cannot delete storage pool '${existing.name}' while migration job '${activeMigs[0]!.id}' is active or paused.`,
              409,
            );
          }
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
              throw new ControlPlaneError(
                `Cannot delete storage pool '${existing.name}': ${liveReplicas} chunk replica(s) are still stored in its channels. Migrate objects and run GC cleanup first.`,
                409,
              );
            }
          }
          await db.update(schema.buckets).set({ storagePoolId: null }).where(eq(schema.buckets.storagePoolId, poolId));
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
              await db.update(schema.storagePools).set({ isDefault: true }).where(eq(schema.storagePools.id, fallback.id));
              promotedDefaultPoolId = fallback.id;
            }
          }
          await writeMcpAudit(principal, "telegram:delete_pool", existing.name, "warn", {
            poolId,
            wasDefault,
            promotedDefaultPoolId,
          });
          return { ok: true, id: poolId, promotedDefaultPoolId };
        }
        if (action === "add_bot") {
          const parsed = addTelegramBotSchema.safeParse(args);
          if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid bot payload", 400);
          const d = parsed.data;
          const cleanToken = d.token.trim().replace(/^bot(?=\d+:)/i, "");
          const [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, d.poolId)).limit(1);
          const { transport } = await deps.engine.resolveActiveTransport(pool?.transportMode, pool?.processorNodeId);
          const probe = await transport.testBot(cleanToken);
          const id = `bot_${randomHex(8)}`;
          const now = Date.now();
          await db.insert(schema.telegramBots).values({
            id,
            poolId: d.poolId,
            label: d.label || probe.username || "Telegram Bot",
            username: probe.username ?? "unknown_bot",
            telegramBotId: probe.botId ?? null,
            encToken: await encryptSecretString(masterKey, cleanToken, 1),
            tokenHint: `${cleanToken.slice(0, 6)}...${cleanToken.slice(-4)}`,
            enabled: true,
            weight: d.weight,
            maxConcurrency: d.maxConcurrency,
            lastHealthStatus: probe.ok ? "healthy" : "error",
            lastHealthCheckAt: now,
            createdAt: now,
          });
          return { id, probe };
        }
        if (action === "toggle_bot") {
          await db.update(schema.telegramBots).set({ enabled: Boolean(args.enabled) }).where(eq(schema.telegramBots.id, String(args.botId ?? "")));
          return { ok: true };
        }
        if (action === "delete_bot") {
          await db.delete(schema.telegramBots).where(eq(schema.telegramBots.id, String(args.botId ?? "")));
          return { ok: true };
        }
        if (action === "logout_cloud") {
          const filterIds =
            Array.isArray(args.botIds) && args.botIds.length > 0 ? new Set(args.botIds.map(String)) : null;
          const allBots = await db.select().from(schema.telegramBots);
          const targetBots = allBots.filter((b: any) => (filterIds ? filterIds.has(b.id) : Boolean(b.enabled)));
          if (targetBots.length === 0) {
            return { ok: true, migratedCount: 0, results: [] };
          }
          const results: Array<{ botId: string; username: string; ok: boolean; detail: string }> = [];
          const loggedOutBotIds: string[] = [];
          for (const bot of targetBots) {
            const token = await decryptSecretString(masterKey, bot.encToken);
            const res = await logOutFromCloudBotApi(token);
            results.push({ botId: bot.id, username: bot.username, ok: res.ok, detail: res.detail });
            if (res.ok) loggedOutBotIds.push(bot.id);
          }
          for (const botBatch of chunkForD1In(loggedOutBotIds)) {
            await db
              .update(schema.chunkReplicas)
              .set({ cachedFilePath: null, filePathExpiresAt: null })
              .where(inArray(schema.chunkReplicas.uploaderBotId, botBatch));
          }
          const allOk = results.every((r) => r.ok);
          await writeMcpAudit(principal, "telegram:bots_logout_cloud", `${loggedOutBotIds.length}/${results.length} bot(s)`, allOk ? "ok" : "warn", {
            results: results.map((r) => ({ botId: r.botId, username: r.username, ok: r.ok })),
          });
          return { ok: allOk, migratedCount: loggedOutBotIds.length, results };
        }
        if (action === "add_channel") {
          const parsed = addTelegramChannelSchema.safeParse(args);
          if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid channel", 400);
          const d = parsed.data;
          const id = `ch_${randomHex(8)}`;
          await db.insert(schema.telegramChannels).values({ id, poolId: d.poolId, chatId: d.chatId, title: d.title, role: d.role, createdAt: Date.now() });
          return { id };
        }
        if (action === "probe_channel") {
          const [ch] = await db.select().from(schema.telegramChannels).where(eq(schema.telegramChannels.id, String(args.channelId ?? ""))).limit(1);
          if (!ch) throw new ControlPlaneError("Channel not found", 404);
          const [botRow] = await db
            .select()
            .from(schema.telegramBots)
            .where(and(eq(schema.telegramBots.poolId, ch.poolId), eq(schema.telegramBots.enabled, true)))
            .limit(1);
          if (!botRow) throw new ControlPlaneError("No enabled bot in pool", 400);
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
          const channel: StorageChannelInfo = { id: ch.id, poolId: ch.poolId, chatId: ch.chatId, title: ch.title, role: ch.role as any };
          const [pool] = await db.select().from(schema.storagePools).where(eq(schema.storagePools.id, ch.poolId)).limit(1);
          const { transport } = await deps.engine.resolveActiveTransport(pool?.transportMode, pool?.processorNodeId);
          const res = await transport.probeChannel(bot, channel);
          if (res.ok) {
            await db.update(schema.telegramChannels).set({ lastVerifiedAt: Date.now() }).where(eq(schema.telegramChannels.id, ch.id));
          }
          return res;
        }
        if (action === "delete_channel") {
          await db.delete(schema.telegramChannels).where(eq(schema.telegramChannels.id, String(args.channelId ?? "")));
          return { ok: true };
        }
        if (action === "pin_snapshot") {
          return await deps.engine.createAndPinTelegramManifestSnapshot();
        }
        throw new ControlPlaneError(`Unknown telegram pool action '${action}'`, 400);
      },
    },
    {
      name: "planefs_manage_processor_nodes",
      description:
        "Instance Admin: list, add (with SSRF guard & optional CF Access credentials), probe (supports both planefs-engine JWT and local-bot-api endpoints), or delete processor nodes.",
      minTier: "instance_admin",
      requiredPermissions: ["infra:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: ["list", "add", "probe", "delete"] },
          nodeId: { type: "string" },
          name: { type: "string" },
          kind: { type: "string", enum: ["vps", "cloudflare-container", "local-bot-api", "docker-sidecar"] },
          baseUrl: { type: "string" },
          maxChunkBytes: { type: "integer", minimum: 1048576 },
          priority: { type: "integer", minimum: 1 },
          supportsMtproto: { type: "boolean" },
          supportsThumbnails: { type: "boolean" },
          cfAccessClientId: { type: "string" },
          cfAccessClientSecret: { type: "string" },
        },
      },
      execute: async (args) => {
        const action = String(args.action ?? "");
        const masterKey = await masterKeyPromise;
        if (action === "list") {
          const rows = await db.select().from(schema.processorNodes).orderBy(asc(schema.processorNodes.priority));
          return {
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
          };
        }
        if (action === "add") {
          const parsed = addProcessorNodeSchema.safeParse(args);
          if (!parsed.success) throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid processor node", 400);
          const ssrf = validateOutboundUrlForSsrf(parsed.data.baseUrl);
          if (!ssrf.ok) throw new ControlPlaneError(`SSRF guard rejected processor URL: ${ssrf.reason}`, 400, "SSRF_BLOCKED");
          const id = `node_${randomHex(8)}`;
          await db.insert(schema.processorNodes).values({
            id,
            name: parsed.data.name,
            kind: parsed.data.kind,
            baseUrl: ssrf.normalizedUrl,
            encCfAccessId: parsed.data.cfAccessClientId
              ? await encryptSecretString(masterKey, parsed.data.cfAccessClientId, 1)
              : null,
            encCfAccessSecret: parsed.data.cfAccessClientSecret
              ? await encryptSecretString(masterKey, parsed.data.cfAccessClientSecret, 1)
              : null,
            enabled: true,
            supportsMtproto: parsed.data.supportsMtproto,
            supportsThumbnails: parsed.data.supportsThumbnails,
            maxChunkBytes: parsed.data.maxChunkBytes,
            priority: parsed.data.priority,
            lastStatus: "unknown",
            createdAt: Date.now(),
          });
          return { id, baseUrl: ssrf.normalizedUrl, kind: parsed.data.kind, maxChunkBytes: parsed.data.maxChunkBytes };
        }
        if (action === "probe") {
          const [node] = await db.select().from(schema.processorNodes).where(eq(schema.processorNodes.id, String(args.nodeId ?? ""))).limit(1);
          if (!node) throw new ControlPlaneError("Processor node not found", 404);
          const ssrf = validateOutboundUrlForSsrf(node.baseUrl);
          if (!ssrf.ok) throw new ControlPlaneError(`SSRF guard rejected URL: ${ssrf.reason}`, 400, "SSRF_BLOCKED");
          const health =
            node.kind === "local-bot-api"
              ? await new BotApiTransport({
                  apiBaseUrl: ssrf.normalizedUrl,
                  isLocalBotApi: true,
                  maxChunkBytes: node.maxChunkBytes,
                }).checkHealth()
              : await new RustEngineTransport({
                  baseUrl: ssrf.normalizedUrl,
                  getAuthToken: () => deps.engine.getEngineAuthToken(),
                  cfAccessClientId: node.encCfAccessId ? await decryptSecretString(masterKey, node.encCfAccessId) : null,
                  cfAccessClientSecret: node.encCfAccessSecret ? await decryptSecretString(masterKey, node.encCfAccessSecret) : null,
                  maxChunkBytes: node.maxChunkBytes,
                }).checkHealth();
          await db
            .update(schema.processorNodes)
            .set({ lastStatus: health.ok ? "healthy" : "error", lastLatencyMs: health.latencyMs, lastCheckedAt: Date.now() })
            .where(eq(schema.processorNodes.id, node.id));
          return health;
        }
        if (action === "delete") {
          await db.delete(schema.processorNodes).where(eq(schema.processorNodes.id, String(args.nodeId ?? "")));
          return { ok: true };
        }
        throw new ControlPlaneError(`Unknown processor action '${action}'`, 400);
      },
    },
    {
      name: "planefs_run_maintenance",
      description:
        "Instance Admin: run garbage collection sweep (gc_sweep), purge R2 micro-cache (r2_purge), verify ML-DSA-65 signed audit chain (verify_audit_chain), or rotate PQC ML-KEM-768 KEK (rotate_kek).",
      minTier: "instance_admin",
      requiredPermissions: ["security:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: ["gc_sweep", "r2_purge", "verify_audit_chain", "rotate_kek"] },
          forceImmediate: { type: "boolean", default: false },
          bucketId: { type: "string" },
        },
      },
      execute: async (args) => {
        const action = String(args.action ?? "");
        const masterKey = await masterKeyPromise;
        if (action === "gc_sweep") {
          return await deps.engine.runGcSweep(Boolean(args.forceImmediate));
        }
        if (action === "r2_purge") {
          return await deps.engine.purgeR2Cache(args.bucketId ? String(args.bucketId) : null);
        }
        if (action === "verify_audit_chain") {
          return await verifyAuditLogChain({ db, masterKey, limit: 250 });
        }
        if (action === "rotate_kek") {
          const settings = await deps.engine.getSystemSettings();
          const nextVer = Number(settings.kekVersion ?? 1) + 1;
          let rotated = 0;
          for (const u of await db.select().from(schema.user)) {
            const tkek = u.wrappedTkek ? await unwrapKeyBytes(masterKey, u.wrappedTkek) : generateRandomKeyBytes();
            await db.update(schema.user).set({ wrappedTkek: await wrapKeyBytes(masterKey, tkek, nextVer) }).where(eq(schema.user.id, u.id));
            rotated++;
          }
          for (const org of await db.select().from(schema.organization)) {
            const tkek = org.wrappedTkek ? await unwrapKeyBytes(masterKey, org.wrappedTkek) : generateRandomKeyBytes();
            await db.update(schema.organization).set({ wrappedTkek: await wrapKeyBytes(masterKey, tkek, nextVer) }).where(eq(schema.organization.id, org.id));
            rotated++;
          }
          for (const bot of await db.select().from(schema.telegramBots)) {
            const token = await decryptSecretString(masterKey, bot.encToken);
            await db
              .update(schema.telegramBots)
              .set({ encToken: await encryptSecretString(masterKey, token, nextVer) })
              .where(eq(schema.telegramBots.id, bot.id));
            rotated++;
          }
          for (const keyRow of await db.select().from(schema.s3AccessKeys)) {
            const secret = await decryptSecretString(masterKey, keyRow.encSecretKey);
            await db
              .update(schema.s3AccessKeys)
              .set({ encSecretKey: await encryptSecretString(masterKey, secret, nextVer) })
              .where(eq(schema.s3AccessKeys.accessKeyId, keyRow.accessKeyId));
            rotated++;
          }
          for (const node of await db.select().from(schema.processorNodes)) {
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
          for (const cred of await db.select().from(schema.gatewayCredentials)) {
            if (cred.encSecretMaterial) {
              const plainMaterial = await decryptSecretString(masterKey, cred.encSecretMaterial);
              await db
                .update(schema.gatewayCredentials)
                .set({ encSecretMaterial: await encryptSecretString(masterKey, plainMaterial, nextVer) })
                .where(eq(schema.gatewayCredentials.id, cred.id));
              rotated++;
            }
          }
          await db.update(schema.systemSettings).set({ kekVersion: nextVer, updatedAt: Date.now() }).where(eq(schema.systemSettings.id, 1));
          return { ok: true, kekVersion: nextVer, rotated, envelopeScheme: "pfk2:mlkem768-aes256gcm" };
        }
        throw new ControlPlaneError(`Unknown maintenance action '${action}'`, 400);
      },
    },
    {
      name: "planefs_plan_storage_migration",
      description:
        "Instance Admin (dry-run): inspect a bucket/prefix and preview exact eligible objects, already-compliant skips, before/after chunk counts, and transport compatibility checks for rechunk, pool_migrate, replicate_repair, or verify_scrub.",
      minTier: "instance_admin",
      requiredPermissions: ["telegram:read"],
      idempotent: true,
      inputSchema: {
        type: "object",
        required: ["kind", "bucket"],
        properties: {
          kind: { type: "string", enum: ["rechunk", "pool_migrate", "replicate_repair", "verify_scrub"] },
          bucket: { type: "string" },
          prefix: { type: "string" },
          targetPoolId: { type: "string" },
          targetChunkBytes: { type: "integer", minimum: 65536 },
          targetReplicationFactor: { type: "integer", minimum: 1, maximum: 3 },
          pruneExcessReplicas: { type: "boolean" },
          includeNonLatestVersions: { type: "boolean" },
          verifyAfterWrite: { type: "boolean" },
          switchBucketPoolOnComplete: { type: "boolean" },
          gcMode: { type: "string", enum: ["deferred", "immediate"] },
        },
      },
      execute: async (args) => {
        const parsed = createStorageMigrationSchema.safeParse(args);
        if (!parsed.success) {
          throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid migration plan arguments", 400);
        }
        return await migrations.planMigration(parsed.data);
      },
    },
    {
      name: "planefs_manage_storage_migrations",
      description:
        "Instance Admin: create, list, inspect, step, pause, resume, cancel, retry failed items, or delete resumable storage migration / re-chunking / cross-pool migration / replication repair / integrity scrub jobs.",
      minTier: "instance_admin",
      requiredPermissions: ["telegram:manage"],
      mutating: true,
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: {
            type: "string",
            enum: ["list", "get", "items", "create", "step", "pause", "resume", "cancel", "retry_failed", "delete"],
          },
          jobId: { type: "string" },
          kind: { type: "string", enum: ["rechunk", "pool_migrate", "replicate_repair", "verify_scrub"] },
          bucket: { type: "string" },
          prefix: { type: "string" },
          targetPoolId: { type: "string" },
          targetChunkBytes: { type: "integer", minimum: 65536 },
          targetReplicationFactor: { type: "integer", minimum: 1, maximum: 3 },
          pruneExcessReplicas: { type: "boolean" },
          includeNonLatestVersions: { type: "boolean" },
          verifyAfterWrite: { type: "boolean" },
          switchBucketPoolOnComplete: { type: "boolean" },
          gcMode: { type: "string", enum: ["deferred", "immediate"] },
          concurrency: { type: "integer", minimum: 1, maximum: 8 },
          maxItems: { type: "integer", minimum: 1, maximum: 50 },
          status: { type: "string" },
          search: { type: "string" },
          page: { type: "integer", minimum: 1 },
          pageSize: { type: "integer", minimum: 1, maximum: 100 },
        },
      },
      execute: async (args, { principal }) => {
        const action = String(args.action ?? "");
        if (action === "list") {
          return await migrations.listJobs({
            page: args.page ? Number(args.page) : 1,
            pageSize: args.pageSize ? Number(args.pageSize) : 20,
            status: args.status ? String(args.status) : undefined,
            kind: args.kind ? String(args.kind) : undefined,
            bucket: args.bucket ? String(args.bucket) : undefined,
            search: args.search ? String(args.search) : undefined,
          });
        }
        if (action === "get") {
          const job = await migrations.getJob(String(args.jobId ?? ""));
          if (!job) throw new ControlPlaneError("Migration job not found", 404, "NOT_FOUND");
          return { job };
        }
        if (action === "items") {
          const jobId = String(args.jobId ?? "");
          const job = await migrations.getJob(jobId);
          if (!job) throw new ControlPlaneError("Migration job not found", 404, "NOT_FOUND");
          return await migrations.listJobItems(jobId, {
            page: args.page ? Number(args.page) : 1,
            pageSize: args.pageSize ? Number(args.pageSize) : 25,
            status: args.status ? String(args.status) : undefined,
            search: args.search ? String(args.search) : undefined,
          });
        }
        if (action === "create") {
          const parsed = createStorageMigrationSchema.safeParse(args);
          if (!parsed.success) {
            throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid migration payload", 400);
          }
          const res = await migrations.createJob(parsed.data, {
            userId: principal.userId,
            organizationId: principal.activeOrganizationId,
          });
          await writeMcpAudit(principal, "storage:migration_create", `${res.job.kind} ${res.job.bucketName}`, "ok", {
            jobId: res.job.id,
            eligibleObjects: res.job.totalObjects,
          });
          return res;
        }
        if (action === "step") {
          return await migrations.stepJob(String(args.jobId ?? ""), args.maxItems ? Number(args.maxItems) : 5);
        }
        if (action === "pause") {
          const job = await migrations.pauseJob(String(args.jobId ?? ""));
          await writeMcpAudit(principal, "storage:migration_pause", job.id, "ok");
          return { job };
        }
        if (action === "resume") {
          const job = await migrations.resumeJob(String(args.jobId ?? ""));
          await writeMcpAudit(principal, "storage:migration_resume", job.id, "ok");
          return { job };
        }
        if (action === "cancel") {
          const job = await migrations.cancelJob(String(args.jobId ?? ""));
          await writeMcpAudit(principal, "storage:migration_cancel", job.id, "warn");
          return { job };
        }
        if (action === "retry_failed") {
          const job = await migrations.retryFailedItems(String(args.jobId ?? ""));
          await writeMcpAudit(principal, "storage:migration_retry", job.id, "ok");
          return { job };
        }
        if (action === "delete") {
          const jobId = String(args.jobId ?? "");
          await migrations.deleteJob(jobId);
          await writeMcpAudit(principal, "storage:migration_delete", jobId, "ok");
          return { ok: true };
        }
        throw new ControlPlaneError(`Unknown migration action '${action}'`, 400);
      },
    },
  ];

  const toolMap = new Map(tools.map((t) => [t.name, t]));

  async function handleJsonRpc(rpc: JsonRpcRequest, principal: ResolvedPrincipal, origin: string): Promise<JsonRpcResponse | null> {
    const id = rpc.id === undefined ? null : rpc.id;
    const isNotification = rpc.id === undefined;

    if (rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
      return { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
    }

    if (rpc.method === "notifications/initialized" || rpc.method === "notifications/cancelled") {
      return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
    }

    if (rpc.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (rpc.method === "initialize") {
      const reqVer = typeof rpc.params?.protocolVersion === "string" ? rpc.params.protocolVersion : "2025-03-26";
      const negotiated = (SUPPORTED_MCP_VERSIONS as readonly string[]).includes(reqVer) ? reqVer : "2025-03-26";
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: negotiated,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: {
            name: "planefs-mcp",
            version: "0.6.2",
          },
          instructions:
            `Authenticated to PlaneFS as ${principal.email} with effective tier '${principal.effectiveTier}'` +
            (principal.activeOrganizationId ? ` (scoped to workspace ${principal.activeOrganizationId})` : "") +
            (principal.readOnly ? " [READ-ONLY]" : "") +
            `. Only tools permitted by your live role and token scope are exposed.`,
        },
      };
    }

    if (rpc.method === "tools/list") {
      const visible = tools
        .filter((t) => isToolPermitted(t, principal))
        .map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
          annotations: {
            readOnlyHint: !t.mutating,
            destructiveHint: Boolean(t.destructive),
            idempotentHint: Boolean(t.idempotent),
            openWorldHint: false,
          },
        }));
      return { jsonrpc: "2.0", id, result: { tools: visible } };
    }

    if (rpc.method === "tools/call") {
      const toolName = typeof rpc.params?.name === "string" ? rpc.params.name : "";
      const toolArgs = (rpc.params?.arguments && typeof rpc.params.arguments === "object"
        ? rpc.params.arguments
        : {}) as Record<string, any>;

      const tool = toolMap.get(toolName);
      if (!tool) {
        return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown MCP tool '${toolName}'` } };
      }
      if (!isToolPermitted(tool, principal)) {
        await writeMcpAudit(principal, "mcp:access_denied", toolName, "warn", {
          requiredTier: tool.minTier,
          requiredPermissions: tool.requiredPermissions,
        });
        return {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32003,
            message: `Forbidden: tool '${toolName}' is outside your active '${principal.effectiveTier}' scope or permissions`,
          },
        };
      }

      try {
        const output = await tool.execute(toolArgs, { principal, origin });
        if (tool.mutating) {
          await writeMcpAudit(principal, `mcp:${tool.name}`, String(toolArgs.bucket ?? toolArgs.organizationId ?? toolArgs.name ?? "system"), "ok", {
            args: redactArgsForAudit(toolArgs),
          });
        }
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
            structuredContent: output,
            isError: false,
          },
        };
      } catch (err) {
        if (err instanceof ControlPlaneError && err.status === 403) {
          await writeMcpAudit(principal, "mcp:access_denied", toolName, "warn", {
            reason: err.message,
            args: redactArgsForAudit(toolArgs),
          });
          return { jsonrpc: "2.0", id, error: { code: -32003, message: `Forbidden: ${err.message}` } };
        }
        const msg =
          err instanceof ControlPlaneError || err instanceof S3DomainError
            ? err.message
            : err instanceof Error
              ? err.message
              : "Tool execution failed";
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ error: msg }) }],
            isError: true,
          },
        };
      }
    }

    if (rpc.method === "resources/list") {
      const resources: Array<{ uri: string; name: string; description: string; mimeType: string }> = [
        {
          uri: "planefs://whoami",
          name: "Caller Identity & Scope",
          description: "Live identity, access tier, workspace memberships, and effective permissions",
          mimeType: "application/json",
        },
      ];
      if (hasPermission(principal, "buckets:read")) {
        resources.push({
          uri: "planefs://buckets",
          name: "Accessible Buckets",
          description: "Buckets authorized in the caller's active scope",
          mimeType: "application/json",
        });
      }
      if (hasPermission(principal, "workspaces:read")) {
        resources.push({
          uri: "planefs://workspaces",
          name: "Accessible Workspaces",
          description: "Organizations/workspaces accessible to this principal",
          mimeType: "application/json",
        });
      }
      if (isInstanceAdmin(principal) && hasPermission(principal, "system:read")) {
        resources.push({
          uri: "planefs://system/status",
          name: "Instance System & PQC Status",
          description: "Global deployment capabilities, settings, and NIST PQC security posture",
          mimeType: "application/json",
        });
      }
      return { jsonrpc: "2.0", id, result: { resources } };
    }

    if (rpc.method === "resources/read") {
      const uri = typeof rpc.params?.uri === "string" ? rpc.params.uri : "";
      let data: unknown;
      if (uri === "planefs://whoami") {
        data = buildWhoAmIDto(principal);
      } else if (uri === "planefs://buckets") {
        if (!hasPermission(principal, "buckets:read")) {
          return { jsonrpc: "2.0", id, error: { code: -32003, message: "Forbidden: missing buckets:read" } };
        }
        data = await listAuthorizedBuckets(db, principal);
      } else if (uri === "planefs://workspaces") {
        data = await listWorkspaces(cpDeps, principal);
      } else if (uri === "planefs://system/status") {
        if (!isInstanceAdmin(principal) || !hasPermission(principal, "system:read")) {
          return { jsonrpc: "2.0", id, error: { code: -32003, message: "Forbidden: instance_admin required" } };
        }
        data = await toolMap.get("planefs_get_system_status")!.execute({}, { principal, origin });
      } else {
        return { jsonrpc: "2.0", id, error: { code: -32002, message: `Resource not found: ${uri}` } };
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data, null, 2) }],
        },
      };
    }

    if (rpc.method === "prompts/list") {
      const prompts: Array<{ name: string; description: string; arguments?: Array<{ name: string; required?: boolean; description: string }> }> = [
        {
          name: "share_media_workflow",
          description: "Generate signed streaming, thumbnail, and presigned download links for a media file",
          arguments: [
            { name: "bucket", required: true, description: "Bucket containing the media file" },
            { name: "key", required: true, description: "Object key of the video, audio, or image" },
          ],
        },
      ];
      if (principal.effectiveTier === "workspace_admin" || isInstanceAdmin(principal)) {
        prompts.push({
          name: "workspace_audit_summary",
          description: "Review workspace members, storage buckets, quotas, and recent ML-DSA-65 signed audit logs",
        });
      }
      if (isInstanceAdmin(principal)) {
        prompts.push({
          name: "instance_health_report",
          description: "Inspect PlaneFS instance posture, Telegram bot pool health, processor nodes, and verify the PQC audit chain",
        });
      }
      return { jsonrpc: "2.0", id, result: { prompts } };
    }

    if (rpc.method === "prompts/get") {
      const name = typeof rpc.params?.name === "string" ? rpc.params.name : "";
      const pArgs = (rpc.params?.arguments ?? {}) as Record<string, string>;
      if (name === "share_media_workflow") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            description: "Share media workflow",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Inspect '${pArgs.bucket || "<bucket>"}/${pArgs.key || "<key>"}' using planefs_get_object_info, then generate both a streaming URL (planefs_create_stream_url) and an S3 presigned download URL (planefs_create_presigned_url).`,
                },
              },
            ],
          },
        };
      }
      if (name === "workspace_audit_summary" && (principal.effectiveTier === "workspace_admin" || isInstanceAdmin(principal))) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            description: "Workspace security & storage audit",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: "Call planefs_get_workspace, planefs_list_workspace_members, planefs_list_buckets, and planefs_list_audit_logs to summarize workspace health, access roles, and recent activity.",
                },
              },
            ],
          },
        };
      }
      if (name === "instance_health_report" && isInstanceAdmin(principal)) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            description: "Instance-wide health & PQC audit report",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: "Call planefs_get_system_status, planefs_list_telegram_pools, planefs_list_users, and planefs_run_maintenance(action='verify_audit_chain') to compile an executive health & security report.",
                },
              },
            ],
          },
        };
      }
      return { jsonrpc: "2.0", id, error: { code: -32602, message: `Prompt '${name}' not found or not permitted` } };
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${rpc.method}` } };
  }

  // CORS Preflight
  router.options("/", (c) => {
    const h = new Headers();
    applyMcpCorsHeaders(h, c.req.raw);
    h.set("Access-Control-Max-Age", "86400");
    return new Response(null, { status: 204, headers: h });
  });

  // Discovery / Health on GET /_planefs/mcp
  router.get("/", async (c) => {
    const principal = await resolveRequestPrincipal({ req: c.req.raw, db, auth: deps.auth, disableCookieCache: true });
    const h = new Headers({ "content-type": "application/json", "cache-control": "no-store, private" });
    applyMcpCorsHeaders(h, c.req.raw);
    if (!principal) {
      h.set("www-authenticate", 'Bearer realm="PlaneFS MCP"');
      return new Response(
        JSON.stringify({ error: "Authentication required. Send Authorization: Bearer pfs_mcp_<token> or x-api-key header." }),
        { status: 401, headers: h },
      );
    }
    const availableTools = tools.filter((t) => isToolPermitted(t, principal)).map((t) => t.name);
    return new Response(
      JSON.stringify({
        ok: true,
        server: "planefs-mcp",
        version: "0.6.2",
        transport: "streamable-http",
        protocolVersions: SUPPORTED_MCP_VERSIONS,
        principal: {
          email: principal.email,
          effectiveTier: principal.effectiveTier,
          activeOrganizationId: principal.activeOrganizationId,
          readOnly: principal.readOnly,
        },
        availableToolCount: availableTools.length,
        availableTools,
      }),
      { status: 200, headers: h },
    );
  });

  // Stateless Session Close (per Streamable HTTP MCP spec)
  router.delete("/", (c) => {
    const h = new Headers();
    applyMcpCorsHeaders(h, c.req.raw);
    return new Response(null, { status: 204, headers: h });
  });

  // Main Streamable HTTP JSON-RPC 2.0 Handler (POST /_planefs/mcp)
  router.post("/", async (c) => {
    const req = c.req.raw;
    const h = new Headers({
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store, private",
      "mcp-protocol-version": "2025-03-26",
    });
    applyMcpCorsHeaders(h, req);

    // Anti-CSRF / DNS-rebinding check for browser cookie sessions (stateless Bearer / x-api-key allowed!)
    if (!isTrustedCsrfOrigin(req, deps.baseURL)) {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32003, message: "CSRF origin validation failed" } }),
        { status: 403, headers: h },
      );
    }

    const principal = await resolveRequestPrincipal({ req, db, auth: deps.auth, disableCookieCache: true });
    if (!principal) {
      h.set("www-authenticate", 'Bearer realm="PlaneFS MCP"');
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32001, message: "Unauthorized: valid PlaneFS MCP token (Authorization: Bearer pfs_mcp_...) required" },
        }),
        { status: 401, headers: h },
      );
    }

    let payload: unknown;
    try {
      payload = await req.json();
    } catch {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }),
        { status: 400, headers: h },
      );
    }

    const origin = resolvePublicRequestOrigin(req, deps.baseURL);

    if (Array.isArray(payload)) {
      if (payload.length === 0 || payload.length > 25) {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC batch size (1-25)" } }),
          { status: 400, headers: h },
        );
      }
      const responses: JsonRpcResponse[] = [];
      for (const item of payload) {
        const res = await handleJsonRpc(item as JsonRpcRequest, principal, origin);
        if (res) responses.push(res);
      }
      if (responses.length === 0) {
        return new Response(null, { status: 202, headers: h });
      }
      return new Response(JSON.stringify(responses), { status: 200, headers: h });
    }

    const singleRes = await handleJsonRpc(payload as JsonRpcRequest, principal, origin);
    if (!singleRes) {
      return new Response(null, { status: 202, headers: h });
    }
    return new Response(JSON.stringify(singleRes), { status: 200, headers: h });
  });

  return router;
}
