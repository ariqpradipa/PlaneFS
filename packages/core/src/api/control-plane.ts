// Shared Zero-Trust Control Plane Operations (Scoped Tokens, Users, Workspaces, Direct Object Helpers)
// Used identically by BOTH the Management REST API (/_planefs/api/v1/*) AND the Scoped MCP Server (/_planefs/mcp)
// so RBAC enforcement, validation, and ML-DSA-65 signed audit logging never drift.

import {
  type AdminUserDTO,
  type CreateScopedTokenInput,
  type PaginationMetaDTO,
  type ScopedTokenDTO,
  type ScopedTokenPolicy,
  type WhoAmIDTO,
  type WorkspaceMemberDTO,
  type WorkspaceSummaryDTO,
} from "@planefs/contracts";
import { and, asc, desc, eq, inArray, isNull, or, sql, type SQL } from "drizzle-orm";
import type { PlanefsAuth } from "../auth/create-auth.js";
import {
  canManageWorkspace,
  canReadWorkspace,
  getOrgRoleForPrincipal,
  hasPermission,
  isInstanceAdmin,
  parseStoredTokenPolicy,
  type ResolvedPrincipal,
  resolveAuthorizedBucket,
  validateAndClampTokenPolicy,
} from "../auth/rbac.js";
import { createS3AccessKeyRecord, resolveS3Credential } from "../auth/s3-keys.js";
import { base64ToBytes, bytesToBase64, randomHex } from "../crypto/hash.js";
import { generateRandomKeyBytes, normalizeMasterKey, wrapKeyBytes } from "../crypto/pfenc.js";
import { chunkForD1In, sqlContainsInsensitive } from "../db/prefix-match.js";
import * as schema from "../db/schema.sqlite.js";
import { resolveStreamingContentType } from "../media/mime.js";
import { appendSignedAuditLog } from "../security/hardening.js";
import { S3DomainError, type PlanefsStorageEngine } from "../storage/engine.js";
import { buildPaginationMeta, paginateArray } from "./pagination.js";

export interface ControlPlaneDeps {
  db: any;
  auth: PlanefsAuth;
  engine: PlanefsStorageEngine;
  masterEncryptionKey: string;
  baseURL: string;
}

export class ControlPlaneError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(message: string, status = 400, code = "BAD_REQUEST") {
    super(message);
    this.name = "ControlPlaneError";
    this.status = status;
    this.code = code;
  }
}

export const MAX_INLINE_UPLOAD_BYTES = 4 * 1024 * 1024; // 4 MiB cap for inline API/MCP upload (larger files use S3 Presigned PUT!)
export const MAX_INLINE_READ_BYTES = 2 * 1024 * 1024; // 2 MiB cap for inline API/MCP read (larger files use S3 Presigned GET / Stream URL!)

function toIso(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  if (typeof val === "number") return new Date(val).toISOString();
  if (typeof val === "string") return val;
  return new Date().toISOString();
}

export function buildWhoAmIDto(principal: ResolvedPrincipal): WhoAmIDTO {
  return {
    userId: principal.userId,
    email: principal.email,
    name: principal.name,
    instanceRole: principal.instanceRole,
    effectiveTier: principal.effectiveTier,
    activeOrganizationId: principal.activeOrganizationId,
    activeOrganizationRole: principal.activeOrganizationRole,
    authMethod: principal.authMethod,
    tokenId: principal.tokenId,
    readOnly: principal.readOnly,
    allowedBuckets: principal.allowedBuckets,
    allowedPrefixes: principal.allowedPrefixes,
    permissions: Array.from(principal.permissions).sort(),
    workspaces: principal.memberships.map((m) => ({
      id: m.organizationId,
      name: m.organizationName,
      slug: m.organizationSlug,
      role: m.role,
    })),
  };
}

export function buildMcpClientConfig(origin: string, token: string, serverName = "planefs") {
  const mcpUrl = `${origin.replace(/\/$/, "")}/_planefs/mcp`;
  return {
    mcpUrl,
    mcpServers: {
      [serverName]: {
        url: mcpUrl,
        headers: {
          Authorization: `Bearer ${token}`,
        },
      },
    },
  };
}

/**
 * Returns a tenant-aligned internal S3 SigV4 signer key for presigned URL generation.
 * Matches the target bucket's tenant ownership (`user` vs `organization`) so workspace members
 * and workspace admins can mint working presigned GET/PUT URLs for workspace buckets!
 */
export async function getOrCreateTenantSignerKey(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  bucket: typeof schema.buckets.$inferSelect,
): Promise<{ accessKeyId: string; secretAccessKey: string }> {
  const isOrgBucket = bucket.ownerType === "organization" && Boolean(bucket.ownerOrgId);
  const ownerType: "user" | "organization" = isOrgBucket ? "organization" : "user";
  const organizationId = isOrgBucket ? bucket.ownerOrgId! : null;
  const label = isOrgBucket ? `__planefs_org_signer_${organizationId}__` : "__planefs_console_signer__";

  const existing = await deps.db
    .select()
    .from(schema.s3AccessKeys)
    .where(
      and(
        eq(schema.s3AccessKeys.userId, principal.userId),
        eq(schema.s3AccessKeys.label, label),
        isNull(schema.s3AccessKeys.revokedAt),
      ),
    )
    .limit(1);

  if (existing.length > 0) {
    const resolved = await resolveS3Credential({
      db: deps.db,
      masterEncryptionKey: deps.masterEncryptionKey,
      accessKeyId: existing[0]!.accessKeyId,
    });
    if (resolved) return { accessKeyId: resolved.accessKeyId, secretAccessKey: resolved.secretAccessKey };
  }

  const created = await createS3AccessKeyRecord({
    db: deps.db,
    masterEncryptionKey: deps.masterEncryptionKey,
    userId: principal.userId,
    ownerType,
    organizationId,
    label,
    scopes: [{ bucket: "*", prefix: "*", actions: ["read", "write", "delete", "list", "admin"] }],
  });
  return { accessKeyId: created.accessKeyId, secretAccessKey: created.secretAccessKey };
}

async function audit(
  deps: ControlPlaneDeps,
  actor: ResolvedPrincipal | null,
  action: string,
  target: string,
  status: "ok" | "warn" | "error" = "ok",
  details?: Record<string, unknown>,
  organizationIdOverride?: string | null,
) {
  try {
    const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
    await appendSignedAuditLog({
      db: deps.db,
      masterKey,
      actorUserId: actor?.userId ?? null,
      actorEmail: actor?.email ?? "system",
      organizationId: organizationIdOverride !== undefined ? organizationIdOverride : (actor?.activeOrganizationId ?? null),
      action,
      target,
      status,
      details: {
        ...(actor?.tokenId ? { tokenId: actor.tokenId, authMethod: actor.authMethod } : {}),
        ...(details ?? {}),
      },
    });
  } catch {
    // non-fatal
  }
}

// ============================================================================
// 1. SCOPED MCP & MANAGEMENT API TOKENS
// ============================================================================

function mapApiKeyRowToDto(row: any): ScopedTokenDTO {
  const parsed = parseStoredTokenPolicy(row.metadata, row.prefix);
  const fallbackKind: "mcp" | "api" = row.prefix === "pfs_mcp_" ? "mcp" : "api";
  return {
    id: row.id,
    name: row.name || "Untitled Token",
    prefix: row.prefix || (fallbackKind === "mcp" ? "pfs_mcp_" : "pfs_mgmt_"),
    start: row.start || "",
    kind: parsed?.kind ?? fallbackKind,
    tier: parsed?.tier ?? "member",
    organizationId: parsed?.organizationId ?? null,
    allowedBuckets: parsed?.allowedBuckets ?? [],
    allowedPrefixes: parsed?.allowedPrefixes ?? [],
    permissions: parsed?.permissions ?? [],
    readOnly: Boolean(parsed?.readOnly),
    enabled: row.enabled !== false,
    ownerUserId: row.referenceId,
    expiresAt: row.expiresAt ? toIso(row.expiresAt) : null,
    lastUsedAt: row.lastRequest ? toIso(row.lastRequest) : null,
    createdAt: toIso(row.createdAt),
  };
}

export async function listScopedTokens(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  filter?: { kind?: "mcp" | "api"; organizationId?: string; search?: string },
): Promise<ScopedTokenDTO[]> {
  let rows: any[];
  if (isInstanceAdmin(principal) && !filter?.organizationId) {
    rows = await deps.db.select().from(schema.apikey).orderBy(desc(schema.apikey.createdAt));
  } else if (principal.tokenPolicy?.organizationId || filter?.organizationId) {
    const orgId = principal.tokenPolicy?.organizationId ?? filter?.organizationId!;
    if (!canManageWorkspace(principal, orgId)) {
      // Non-admin workspace member only sees their own keys
      rows = await deps.db
        .select()
        .from(schema.apikey)
        .where(eq(schema.apikey.referenceId, principal.userId))
        .orderBy(desc(schema.apikey.createdAt));
    } else {
      const all = await deps.db.select().from(schema.apikey).orderBy(desc(schema.apikey.createdAt));
      rows = all.filter((r: any) => {
        const pol = parseStoredTokenPolicy(r.metadata, r.prefix);
        return pol?.organizationId === orgId || r.referenceId === principal.userId;
      });
    }
  } else {
    rows = await deps.db
      .select()
      .from(schema.apikey)
      .where(eq(schema.apikey.referenceId, principal.userId))
      .orderBy(desc(schema.apikey.createdAt));
  }

  let mapped = rows.map(mapApiKeyRowToDto);
  if (filter?.kind) mapped = mapped.filter((t) => t.kind === filter.kind);
  if (filter?.organizationId) mapped = mapped.filter((t) => t.organizationId === filter.organizationId);
  const q = (filter?.search ?? "").trim().toLowerCase();
  if (q) {
    mapped = mapped.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.start.toLowerCase().includes(q) ||
        t.tier.toLowerCase().includes(q) ||
        t.kind.toLowerCase().includes(q),
    );
  }
  return mapped;
}

export async function listScopedTokensPaginated(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  filter?: { kind?: "mcp" | "api"; organizationId?: string; search?: string; page?: number; pageSize?: number },
): Promise<{ tokens: ScopedTokenDTO[]; pagination: PaginationMetaDTO }> {
  const all = await listScopedTokens(deps, principal, filter);
  const { items, pagination } = paginateArray(all, filter?.page ?? 1, filter?.pageSize ?? 100);
  return { tokens: items, pagination };
}

export async function createScopedToken(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  input: CreateScopedTokenInput,
  origin?: string,
): Promise<{
  token: ScopedTokenDTO;
  secret: string;
  mcpConfig?: ReturnType<typeof buildMcpClientConfig>;
}> {
  // Check caller can mint tokens (sessions always can within their own role ceiling; tokens need `mcp:manage` or instance_admin)
  if (principal.tokenPolicy && !hasPermission(principal, "mcp:manage")) {
    throw new ControlPlaneError("Active token does not have 'mcp:manage' permission to mint child tokens", 403, "FORBIDDEN");
  }

  const clamped = validateAndClampTokenPolicy({
    caller: principal,
    kind: input.kind,
    tier: input.tier,
    organizationId: input.organizationId ?? null,
    allowedBuckets: input.allowedBuckets,
    allowedPrefixes: input.allowedPrefixes,
    permissions: input.permissions,
    readOnly: input.readOnly,
  });

  if (!clamped.ok) {
    await audit(deps, principal, "security:token_escalation_blocked", input.name, "warn", {
      requestedTier: input.tier,
      requestedOrgId: input.organizationId ?? null,
      reason: clamped.error,
    });
    throw new ControlPlaneError(clamped.error, 403, "SCOPE_ESCALATION_DENIED");
  }

  const prefix = clamped.policy.kind === "mcp" ? "pfs_mcp_" : "pfs_mgmt_";
  // Internal gateway/daemon & instance_admin Management API tokens (e.g. PLANEFS_GATEWAY_TOKEN for
  // FUSE3/SMB/NFS/iSCSI sync & metadata bursts) must not be throttled by the per-minute API key bucket.
  const isGatewayAdminApiToken = clamped.policy.kind === "api" && clamped.policy.tier === "instance_admin";
  const created = await (deps.auth.api as any).createApiKey({
    body: {
      userId: principal.userId,
      name: input.name.trim(),
      prefix,
      expiresIn: input.expiresInSeconds ?? null,
      metadata: { planefsScope: clamped.policy },
      ...(isGatewayAdminApiToken ? { rateLimitEnabled: false } : {}),
    },
  });

  if (!created?.key || !created?.id) {
    throw new ControlPlaneError("Failed to create scoped token", 500, "TOKEN_CREATE_FAILED");
  }

  await audit(
    deps,
    principal,
    clamped.policy.kind === "mcp" ? "mcp:token_created" : "api:token_created",
    `${input.name.trim()} (${clamped.policy.tier})`,
    "ok",
    {
      tokenId: created.id,
      tier: clamped.policy.tier,
      organizationId: clamped.policy.organizationId ?? null,
      readOnly: clamped.policy.readOnly,
      allowedBuckets: clamped.policy.allowedBuckets ?? null,
      allowedPrefixes: clamped.policy.allowedPrefixes ?? null,
      permissionCount: clamped.policy.permissions.length,
    },
    clamped.policy.organizationId ?? null,
  );

  const dto = mapApiKeyRowToDto({
    ...created,
    referenceId: principal.userId,
    metadata: { planefsScope: clamped.policy },
  });

  return {
    token: dto,
    secret: created.key as string,
    ...(clamped.policy.kind === "mcp"
      ? { mcpConfig: buildMcpClientConfig(origin || deps.baseURL, created.key as string) }
      : {}),
  };
}

async function assertCanManageTokenRow(deps: ControlPlaneDeps, principal: ResolvedPrincipal, tokenId: string) {
  if (principal.readOnly) {
    throw new ControlPlaneError("Read-only token cannot modify or revoke tokens", 403, "FORBIDDEN");
  }
  const [row] = await deps.db.select().from(schema.apikey).where(eq(schema.apikey.id, tokenId)).limit(1);
  if (!row) throw new ControlPlaneError("Token not found", 404, "NOT_FOUND");
  if (isInstanceAdmin(principal)) return row;

  const pol = parseStoredTokenPolicy(row.metadata, row.prefix);
  if (pol?.organizationId && canManageWorkspace(principal, pol.organizationId)) {
    return row;
  }
  if (row.referenceId === principal.userId) {
    if (principal.tokenPolicy && !hasPermission(principal, "mcp:manage")) {
      throw new ControlPlaneError("Active token does not have 'mcp:manage' permission", 403, "FORBIDDEN");
    }
    return row;
  }
  throw new ControlPlaneError("Forbidden: cannot manage another user's token", 403, "FORBIDDEN");
}

export async function setScopedTokenEnabled(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  tokenId: string,
  enabled: boolean,
): Promise<{ ok: true }> {
  const row = await assertCanManageTokenRow(deps, principal, tokenId);
  await deps.db.update(schema.apikey).set({ enabled, updatedAt: new Date() }).where(eq(schema.apikey.id, row.id));
  await audit(deps, principal, "mcp:token_toggled", row.name || row.id, "ok", { tokenId: row.id, enabled });
  return { ok: true };
}

export async function revokeScopedToken(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  tokenId: string,
): Promise<{ ok: true }> {
  const row = await assertCanManageTokenRow(deps, principal, tokenId);
  await deps.db.delete(schema.apikey).where(eq(schema.apikey.id, row.id));
  await audit(deps, principal, "mcp:token_revoked", row.name || row.id, "warn", { tokenId: row.id });
  return { ok: true };
}

// ============================================================================
// 2. INSTANCE ADMIN USER MANAGEMENT
// ============================================================================

export async function listAdminUsersPaginated(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  opts?: { search?: string; page?: number; pageSize?: number },
): Promise<{ users: AdminUserDTO[]; pagination: PaginationMetaDTO }> {
  if (!isInstanceAdmin(principal) || !hasPermission(principal, "users:read")) {
    throw new ControlPlaneError("Instance Super Admin permission 'users:read' required", 403, "FORBIDDEN");
  }
  const q = (opts?.search ?? "").trim();
  const page = Math.max(1, opts?.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, opts?.pageSize ?? 50));
  const offset = (page - 1) * pageSize;

  const whereClause: SQL | undefined = q
    ? or(sqlContainsInsensitive(schema.user.email, q), sqlContainsInsensitive(schema.user.name, q))
    : undefined;

  const [countRow] = whereClause
    ? await deps.db.select({ total: sql<number>`COUNT(*)` }).from(schema.user).where(whereClause)
    : await deps.db.select({ total: sql<number>`COUNT(*)` }).from(schema.user);
  const total = Number(countRow?.total ?? 0);

  const users = whereClause
    ? await deps.db
        .select()
        .from(schema.user)
        .where(whereClause)
        .orderBy(desc(schema.user.createdAt))
        .limit(pageSize)
        .offset(offset)
    : await deps.db
        .select()
        .from(schema.user)
        .orderBy(desc(schema.user.createdAt))
        .limit(pageSize)
        .offset(offset);

  const userIds: string[] = users.map((u: any) => u.id);
  const memberCounts = new Map<string, number>();
  const bucketCounts = new Map<string, number>();
  const quotaByUser = new Map<string, number>();

  for (const batch of chunkForD1In(userIds)) {
    const [mRows, bRows, qRows] = await Promise.all([
      deps.db
        .select({ userId: schema.member.userId, cnt: sql<number>`COUNT(*)` })
        .from(schema.member)
        .where(inArray(schema.member.userId, batch))
        .groupBy(schema.member.userId),
      deps.db
        .select({ ownerUserId: schema.buckets.ownerUserId, cnt: sql<number>`COUNT(*)` })
        .from(schema.buckets)
        .where(and(eq(schema.buckets.ownerType, "user"), inArray(schema.buckets.ownerUserId, batch)))
        .groupBy(schema.buckets.ownerUserId),
      deps.db
        .select({ ownerId: schema.tenantQuotas.ownerId, used: schema.tenantQuotas.usedTelegramBytes })
        .from(schema.tenantQuotas)
        .where(and(eq(schema.tenantQuotas.ownerType, "user"), inArray(schema.tenantQuotas.ownerId, batch))),
    ]);
    for (const r of mRows) memberCounts.set(r.userId, Number(r.cnt ?? 0));
    for (const r of bRows) bucketCounts.set(r.ownerUserId, Number(r.cnt ?? 0));
    for (const r of qRows) quotaByUser.set(r.ownerId, Number(r.used ?? 0));
  }

  return {
    users: users.map((u: any) => ({
      id: u.id,
      name: u.name,
      email: u.email,
      role: u.role ?? "user",
      banned: Boolean(u.banned),
      banReason: u.banReason ?? null,
      emailVerified: Boolean(u.emailVerified),
      twoFactorEnabled: Boolean(u.twoFactorEnabled),
      workspaceCount: memberCounts.get(u.id) ?? 0,
      bucketCount: bucketCounts.get(u.id) ?? 0,
      usedTelegramBytes: quotaByUser.get(u.id) ?? 0,
      createdAt: toIso(u.createdAt),
    })),
    pagination: buildPaginationMeta(total, page, pageSize),
  };
}

export async function listAdminUsers(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  search?: string,
): Promise<AdminUserDTO[]> {
  const { users } = await listAdminUsersPaginated(deps, principal, { search, page: 1, pageSize: 200 });
  return users;
}

export async function setAdminUserRole(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  targetUserId: string,
  role: "admin" | "user",
): Promise<{ ok: true; userId: string; role: "admin" | "user" }> {
  if (!isInstanceAdmin(principal) || !hasPermission(principal, "users:manage")) {
    throw new ControlPlaneError("Instance Super Admin permission 'users:manage' required", 403, "FORBIDDEN");
  }
  const [target] = await deps.db.select().from(schema.user).where(eq(schema.user.id, targetUserId)).limit(1);
  if (!target) throw new ControlPlaneError("User not found", 404, "NOT_FOUND");

  if (target.role === "admin" && role !== "admin") {
    const admins = await deps.db.select().from(schema.user).where(eq(schema.user.role, "admin"));
    if (admins.length <= 1) {
      throw new ControlPlaneError("Cannot demote the last Instance Super Admin", 409, "LAST_ADMIN");
    }
  }

  await deps.db.update(schema.user).set({ role, updatedAt: new Date() }).where(eq(schema.user.id, target.id));
  await audit(deps, principal, "admin:set_user_role", target.email, "warn", { targetUserId: target.id, role });
  return { ok: true, userId: target.id, role };
}

export async function setAdminUserBanned(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  targetUserId: string,
  banned: boolean,
  banReason?: string,
): Promise<{ ok: true; userId: string; banned: boolean }> {
  if (!isInstanceAdmin(principal) || !hasPermission(principal, "users:manage")) {
    throw new ControlPlaneError("Instance Super Admin permission 'users:manage' required", 403, "FORBIDDEN");
  }
  if (targetUserId === principal.userId && banned) {
    throw new ControlPlaneError("Cannot ban your own active admin account", 400, "SELF_BAN_FORBIDDEN");
  }
  const [target] = await deps.db.select().from(schema.user).where(eq(schema.user.id, targetUserId)).limit(1);
  if (!target) throw new ControlPlaneError("User not found", 404, "NOT_FOUND");

  await deps.db
    .update(schema.user)
    .set({
      banned,
      banReason: banned ? (banReason?.trim() || "Banned by administrator") : null,
      updatedAt: new Date(),
    })
    .where(eq(schema.user.id, target.id));

  if (banned) {
    // Immediate zero-trust cascade: delete active sessions + suspend personal S3 keys + gateway credentials + disable API/MCP keys!
    await deps.db.delete(schema.session).where(eq(schema.session.userId, target.id));
    await deps.db
      .update(schema.s3AccessKeys)
      .set({ suspendedByBan: true })
      .where(and(eq(schema.s3AccessKeys.ownerType, "user"), eq(schema.s3AccessKeys.userId, target.id)));
    await deps.db
      .update(schema.gatewayCredentials)
      .set({ suspendedByBan: true })
      .where(eq(schema.gatewayCredentials.userId, target.id));
    await deps.db.update(schema.apikey).set({ enabled: false }).where(eq(schema.apikey.referenceId, target.id));
  } else {
    await deps.db
      .update(schema.s3AccessKeys)
      .set({ suspendedByBan: false })
      .where(
        and(
          eq(schema.s3AccessKeys.ownerType, "user"),
          eq(schema.s3AccessKeys.userId, target.id),
          eq(schema.s3AccessKeys.suspendedByBan, true),
        ),
      );
    await deps.db
      .update(schema.gatewayCredentials)
      .set({ suspendedByBan: false })
      .where(
        and(
          eq(schema.gatewayCredentials.userId, target.id),
          eq(schema.gatewayCredentials.suspendedByBan, true),
        ),
      );
  }

  await audit(deps, principal, banned ? "admin:ban_user" : "admin:unban_user", target.email, banned ? "warn" : "ok", {
    targetUserId: target.id,
    banReason: banReason ?? null,
  });
  return { ok: true, userId: target.id, banned };
}

// ============================================================================
// 3. WORKSPACE (ORGANIZATION) & MEMBER MANAGEMENT
// ============================================================================

export async function listWorkspacesPaginated(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  opts?: { search?: string; page?: number; pageSize?: number },
): Promise<{ workspaces: WorkspaceSummaryDTO[]; pagination: PaginationMetaDTO }> {
  if (!hasPermission(principal, "workspaces:read")) {
    throw new ControlPlaneError("Permission 'workspaces:read' required", 403, "FORBIDDEN");
  }

  const q = (opts?.search ?? "").trim();
  const page = Math.max(1, opts?.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, opts?.pageSize ?? 50));
  const offset = (page - 1) * pageSize;

  const conds: SQL[] = [];
  let membershipFilterSet: Set<string> | null = null;
  if (principal.tokenPolicy?.organizationId) {
    conds.push(eq(schema.organization.id, principal.tokenPolicy.organizationId));
  } else if (!isInstanceAdmin(principal)) {
    const ids = principal.memberships.map((m) => m.organizationId);
    if (ids.length === 0) {
      return { workspaces: [], pagination: buildPaginationMeta(0, page, pageSize) };
    }
    if (ids.length <= 50) {
      conds.push(inArray(schema.organization.id, ids));
    } else {
      // Strictly stay beneath D1's 100-parameter IN(...) cap when a user belongs to > 50 orgs
      membershipFilterSet = new Set(ids);
    }
  }
  if (q) {
    conds.push(or(sqlContainsInsensitive(schema.organization.name, q), sqlContainsInsensitive(schema.organization.slug, q))!);
  }

  const whereClause = conds.length > 0 ? and(...conds) : undefined;
  let total: number;
  let orgs: any[];
  if (membershipFilterSet) {
    const allMatching = whereClause
      ? await deps.db.select().from(schema.organization).where(whereClause).orderBy(asc(schema.organization.name))
      : await deps.db.select().from(schema.organization).orderBy(asc(schema.organization.name));
    const filtered = allMatching.filter((o: any) => membershipFilterSet!.has(o.id));
    total = filtered.length;
    orgs = filtered.slice(offset, offset + pageSize);
  } else {
    const [countRow] = whereClause
      ? await deps.db.select({ total: sql<number>`COUNT(*)` }).from(schema.organization).where(whereClause)
      : await deps.db.select({ total: sql<number>`COUNT(*)` }).from(schema.organization);
    total = Number(countRow?.total ?? 0);

    orgs = whereClause
      ? await deps.db
          .select()
          .from(schema.organization)
          .where(whereClause)
          .orderBy(asc(schema.organization.name))
          .limit(pageSize)
          .offset(offset)
      : await deps.db
          .select()
          .from(schema.organization)
          .orderBy(asc(schema.organization.name))
          .limit(pageSize)
          .offset(offset);
  }

  const orgIds: string[] = orgs.map((o: any) => o.id);
  const memberCounts = new Map<string, number>();
  const bucketCounts = new Map<string, number>();
  const quotaMap = new Map<string, any>();

  for (const batch of chunkForD1In(orgIds)) {
    const [mRows, bRows, qRows] = await Promise.all([
      deps.db
        .select({ organizationId: schema.member.organizationId, cnt: sql<number>`COUNT(*)` })
        .from(schema.member)
        .where(inArray(schema.member.organizationId, batch))
        .groupBy(schema.member.organizationId),
      deps.db
        .select({ ownerOrgId: schema.buckets.ownerOrgId, cnt: sql<number>`COUNT(*)` })
        .from(schema.buckets)
        .where(and(eq(schema.buckets.ownerType, "organization"), inArray(schema.buckets.ownerOrgId, batch)))
        .groupBy(schema.buckets.ownerOrgId),
      deps.db
        .select()
        .from(schema.tenantQuotas)
        .where(and(eq(schema.tenantQuotas.ownerType, "organization"), inArray(schema.tenantQuotas.ownerId, batch))),
    ]);
    for (const r of mRows) memberCounts.set(r.organizationId, Number(r.cnt ?? 0));
    for (const r of bRows) if (r.ownerOrgId) bucketCounts.set(r.ownerOrgId, Number(r.cnt ?? 0));
    for (const r of qRows) quotaMap.set(r.ownerId, r);
  }

  return {
    workspaces: orgs.map((org: any) => {
      const qt = quotaMap.get(org.id);
      return {
        id: org.id,
        name: org.name,
        slug: org.slug,
        logo: org.logo ?? null,
        myRole: getOrgRoleForPrincipal(principal, org.id),
        memberCount: memberCounts.get(org.id) ?? 0,
        bucketCount: bucketCounts.get(org.id) ?? 0,
        usedTelegramBytes: Number(qt?.usedTelegramBytes ?? 0),
        maxTelegramBytes: Number(qt?.maxTelegramBytes ?? 100 * 1024 * 1024 * 1024),
        createdAt: toIso(org.createdAt),
      };
    }),
    pagination: buildPaginationMeta(total, page, pageSize),
  };
}

export async function listWorkspaces(deps: ControlPlaneDeps, principal: ResolvedPrincipal): Promise<WorkspaceSummaryDTO[]> {
  const { workspaces } = await listWorkspacesPaginated(deps, principal, { page: 1, pageSize: 200 });
  return workspaces;
}

export async function createWorkspace(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  input: { name: string; slug?: string },
): Promise<WorkspaceSummaryDTO> {
  if (principal.tokenPolicy?.organizationId) {
    throw new ControlPlaneError("Workspace-pinned token cannot create new workspaces", 403, "FORBIDDEN");
  }
  if (!hasPermission(principal, "workspaces:manage")) {
    throw new ControlPlaneError("Permission 'workspaces:manage' required to create a workspace", 403, "FORBIDDEN");
  }

  const name = input.name.trim();
  if (name.length < 2 || name.length > 80) {
    throw new ControlPlaneError("Workspace name must be 2–80 characters", 400, "INVALID_NAME");
  }
  const slug = (input.slug?.trim() || name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")).slice(0, 60);
  if (!/^[a-z0-9][a-z0-9-]*[a-z0-9]$/.test(slug) && slug.length < 2) {
    throw new ControlPlaneError("Workspace slug must be lowercase alphanumeric with hyphens", 400, "INVALID_SLUG");
  }

  const [existing] = await deps.db.select().from(schema.organization).where(eq(schema.organization.slug, slug)).limit(1);
  if (existing) throw new ControlPlaneError(`Workspace slug '${slug}' already exists`, 409, "CONFLICT");

  const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
  const wrappedTkek = await wrapKeyBytes(masterKey, generateRandomKeyBytes(), 1);
  const orgId = `org_${randomHex(10)}`;
  const now = new Date();
  const nowMs = now.getTime();

  await deps.db.insert(schema.organization).values({
    id: orgId,
    name,
    slug,
    createdAt: now,
    wrappedTkek,
  });

  await deps.db.insert(schema.member).values({
    id: `mem_${randomHex(10)}`,
    organizationId: orgId,
    userId: principal.userId,
    role: "owner",
    createdAt: now,
  });

  await deps.db
    .insert(schema.tenantQuotas)
    .values({
      id: `quota_o_${orgId}`,
      ownerType: "organization",
      ownerId: orgId,
      updatedAt: nowMs,
    })
    .onConflictDoNothing();

  await audit(deps, principal, "workspace:create", `${name} (${slug})`, "ok", { organizationId: orgId }, orgId);

  return {
    id: orgId,
    name,
    slug,
    logo: null,
    myRole: "owner",
    memberCount: 1,
    bucketCount: 0,
    usedTelegramBytes: 0,
    maxTelegramBytes: 100 * 1024 * 1024 * 1024,
    createdAt: now.toISOString(),
  };
}

export async function getWorkspaceDetail(deps: ControlPlaneDeps, principal: ResolvedPrincipal, organizationId: string) {
  if (!canReadWorkspace(principal, organizationId)) {
    throw new ControlPlaneError("Forbidden: no access to this workspace", 403, "FORBIDDEN");
  }
  const [org] = await deps.db.select().from(schema.organization).where(eq(schema.organization.id, organizationId)).limit(1);
  if (!org) throw new ControlPlaneError("Workspace not found", 404, "NOT_FOUND");

  const members = await deps.db.select().from(schema.member).where(eq(schema.member.organizationId, organizationId));
  const orgBuckets = await deps.db
    .select()
    .from(schema.buckets)
    .where(and(eq(schema.buckets.ownerType, "organization"), eq(schema.buckets.ownerOrgId, organizationId)));
  const [quota] = await deps.db
    .select()
    .from(schema.tenantQuotas)
    .where(and(eq(schema.tenantQuotas.ownerType, "organization"), eq(schema.tenantQuotas.ownerId, organizationId)))
    .limit(1);

  return {
    id: org.id,
    name: org.name,
    slug: org.slug,
    logo: org.logo ?? null,
    myRole: getOrgRoleForPrincipal(principal, org.id),
    memberCount: members.length,
    bucketCount: orgBuckets.length,
    buckets: orgBuckets.map((b: any) => ({
      id: b.id,
      name: b.name,
      versioningStatus: b.versioningStatus,
      encryptionEnabled: Boolean(b.encryptionEnabled),
      replicationFactor: b.replicationFactor,
    })),
    quota: quota
      ? {
          usedTelegramBytes: Number(quota.usedTelegramBytes),
          maxTelegramBytes: Number(quota.maxTelegramBytes),
          usedR2CacheBytes: Number(quota.usedR2CacheBytes),
          maxR2CacheBytes: Number(quota.maxR2CacheBytes),
          maxBuckets: Number(quota.maxBuckets),
        }
      : null,
    createdAt: toIso(org.createdAt),
  };
}

export async function listWorkspaceMembersPaginated(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  organizationId: string,
  opts?: { search?: string; page?: number; pageSize?: number },
): Promise<{ members: WorkspaceMemberDTO[]; invitations: any[]; pagination: PaginationMetaDTO }> {
  if (!canReadWorkspace(principal, organizationId)) {
    throw new ControlPlaneError("Forbidden: no access to this workspace", 403, "FORBIDDEN");
  }
  const q = (opts?.search ?? "").trim();
  const page = Math.max(1, opts?.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, opts?.pageSize ?? 50));
  const offset = (page - 1) * pageSize;

  const conds: SQL[] = [eq(schema.member.organizationId, organizationId)];
  if (q) {
    conds.push(or(sqlContainsInsensitive(schema.user.email, q), sqlContainsInsensitive(schema.user.name, q))!);
  }
  const whereClause = and(...conds);

  const [countRow] = await deps.db
    .select({ total: sql<number>`COUNT(*)` })
    .from(schema.member)
    .innerJoin(schema.user, eq(schema.member.userId, schema.user.id))
    .where(whereClause);
  const total = Number(countRow?.total ?? 0);

  const rows = await deps.db
    .select({
      id: schema.member.id,
      userId: schema.member.userId,
      role: schema.member.role,
      createdAt: schema.member.createdAt,
      email: schema.user.email,
      name: schema.user.name,
      banned: schema.user.banned,
    })
    .from(schema.member)
    .innerJoin(schema.user, eq(schema.member.userId, schema.user.id))
    .where(whereClause)
    .orderBy(asc(schema.member.createdAt))
    .limit(pageSize)
    .offset(offset);

  const invitations = canManageWorkspace(principal, organizationId)
    ? await deps.db
        .select()
        .from(schema.invitation)
        .where(and(eq(schema.invitation.organizationId, organizationId), eq(schema.invitation.status, "pending")))
        .orderBy(desc(schema.invitation.createdAt))
        .limit(100)
    : [];

  return {
    members: rows.map((r: any) => ({
      id: r.id,
      userId: r.userId,
      email: r.email,
      name: r.name,
      role: r.role,
      banned: Boolean(r.banned),
      createdAt: toIso(r.createdAt),
    })),
    invitations: invitations.map((inv: any) => ({
      id: inv.id,
      email: inv.email,
      role: inv.role ?? "uploader",
      status: inv.status,
      expiresAt: toIso(inv.expiresAt),
      createdAt: toIso(inv.createdAt),
    })),
    pagination: buildPaginationMeta(total, page, pageSize),
  };
}

export async function listWorkspaceMembers(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  organizationId: string,
): Promise<{ members: WorkspaceMemberDTO[]; invitations: any[] }> {
  const { members, invitations } = await listWorkspaceMembersPaginated(deps, principal, organizationId, {
    page: 1,
    pageSize: 200,
  });
  return { members, invitations };
}

const VALID_WORKSPACE_ROLES = new Set(["owner", "admin", "uploader", "member", "readonly"]);

export async function addOrInviteWorkspaceMember(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  organizationId: string,
  input: { email: string; role: string },
): Promise<{ status: "added" | "invited"; id: string; email: string; role: string }> {
  if (!canManageWorkspace(principal, organizationId) || !hasPermission(principal, "workspaces:members")) {
    throw new ControlPlaneError("Workspace Admin permission 'workspaces:members' required", 403, "FORBIDDEN");
  }
  const email = input.email.trim().toLowerCase();
  const role = input.role.trim().toLowerCase();
  if (!VALID_WORKSPACE_ROLES.has(role)) {
    throw new ControlPlaneError(`Invalid workspace role '${role}' (allowed: owner, admin, uploader, readonly)`, 400, "INVALID_ROLE");
  }

  // Only an existing workspace `owner` or `instance_admin` can grant the `owner` role!
  const callerOrgRole = getOrgRoleForPrincipal(principal, organizationId);
  if (role === "owner" && !isInstanceAdmin(principal) && callerOrgRole !== "owner") {
    throw new ControlPlaneError("Only a workspace owner or Instance Super Admin can assign the 'owner' role", 403, "FORBIDDEN");
  }

  const [existingUser] = await deps.db.select().from(schema.user).where(eq(schema.user.email, email)).limit(1);
  const now = new Date();
  if (existingUser) {
    const [existingMember] = await deps.db
      .select()
      .from(schema.member)
      .where(and(eq(schema.member.organizationId, organizationId), eq(schema.member.userId, existingUser.id)))
      .limit(1);
    if (existingMember) {
      throw new ControlPlaneError(`User '${email}' is already a member of this workspace`, 409, "ALREADY_MEMBER");
    }
    const id = `mem_${randomHex(10)}`;
    await deps.db.insert(schema.member).values({
      id,
      organizationId,
      userId: existingUser.id,
      role,
      createdAt: now,
    });
    await audit(deps, principal, "workspace:member_added", `${email} (${role})`, "ok", { organizationId, memberId: id }, organizationId);
    return { status: "added", id, email, role };
  }

  const invId = `oinv_${randomHex(10)}`;
  await deps.db.insert(schema.invitation).values({
    id: invId,
    organizationId,
    email,
    role,
    status: "pending",
    expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    createdAt: now,
    inviterId: principal.userId,
  });
  await audit(deps, principal, "workspace:member_invited", `${email} (${role})`, "ok", { organizationId, invitationId: invId }, organizationId);
  return { status: "invited", id: invId, email, role };
}

export async function updateWorkspaceMemberRole(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  organizationId: string,
  memberId: string,
  newRoleRaw: string,
): Promise<{ ok: true; memberId: string; role: string }> {
  if (!canManageWorkspace(principal, organizationId) || !hasPermission(principal, "workspaces:members")) {
    throw new ControlPlaneError("Workspace Admin permission 'workspaces:members' required", 403, "FORBIDDEN");
  }
  const newRole = newRoleRaw.trim().toLowerCase();
  if (!VALID_WORKSPACE_ROLES.has(newRole)) {
    throw new ControlPlaneError(`Invalid workspace role '${newRole}'`, 400, "INVALID_ROLE");
  }

  const [target] = await deps.db
    .select()
    .from(schema.member)
    .where(and(eq(schema.member.id, memberId), eq(schema.member.organizationId, organizationId)))
    .limit(1);
  if (!target) throw new ControlPlaneError("Workspace member not found", 404, "NOT_FOUND");

  const callerOrgRole = getOrgRoleForPrincipal(principal, organizationId);
  if (!isInstanceAdmin(principal) && callerOrgRole !== "owner") {
    if (target.role === "owner" || newRole === "owner") {
      throw new ControlPlaneError("Only a workspace owner or Instance Super Admin can modify owner roles", 403, "FORBIDDEN");
    }
  }

  if (target.role === "owner" && newRole !== "owner") {
    const owners = await deps.db
      .select()
      .from(schema.member)
      .where(and(eq(schema.member.organizationId, organizationId), eq(schema.member.role, "owner")));
    if (owners.length <= 1) {
      throw new ControlPlaneError("Cannot demote the last workspace owner", 409, "LAST_OWNER");
    }
  }

  await deps.db.update(schema.member).set({ role: newRole }).where(eq(schema.member.id, target.id));
  await audit(deps, principal, "workspace:member_role_updated", `${target.userId} -> ${newRole}`, "ok", { organizationId, memberId }, organizationId);
  return { ok: true, memberId, role: newRole };
}

export async function removeWorkspaceMember(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  organizationId: string,
  memberId: string,
): Promise<{ ok: true }> {
  if (!canManageWorkspace(principal, organizationId) || !hasPermission(principal, "workspaces:members")) {
    throw new ControlPlaneError("Workspace Admin permission 'workspaces:members' required", 403, "FORBIDDEN");
  }
  const [target] = await deps.db
    .select()
    .from(schema.member)
    .where(and(eq(schema.member.id, memberId), eq(schema.member.organizationId, organizationId)))
    .limit(1);
  if (!target) throw new ControlPlaneError("Workspace member not found", 404, "NOT_FOUND");

  const callerOrgRole = getOrgRoleForPrincipal(principal, organizationId);
  if (!isInstanceAdmin(principal) && callerOrgRole !== "owner" && target.role === "owner") {
    throw new ControlPlaneError("Only a workspace owner or Instance Super Admin can remove an owner", 403, "FORBIDDEN");
  }

  if (target.role === "owner") {
    const owners = await deps.db
      .select()
      .from(schema.member)
      .where(and(eq(schema.member.organizationId, organizationId), eq(schema.member.role, "owner")));
    if (owners.length <= 1) {
      throw new ControlPlaneError("Cannot remove the last workspace owner", 409, "LAST_OWNER");
    }
  }

  await deps.db.delete(schema.member).where(eq(schema.member.id, target.id));
  await audit(deps, principal, "workspace:member_removed", target.userId, "warn", { organizationId, memberId }, organizationId);
  return { ok: true };
}

export async function listScopedAuditLogsPaginated(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  params?: {
    organizationId?: string | null;
    status?: "ok" | "warn" | "error";
    action?: string;
    search?: string;
    page?: number;
    pageSize?: number;
  },
): Promise<{ logs: any[]; pagination: PaginationMetaDTO }> {
  if (!hasPermission(principal, "audit:read")) {
    throw new ControlPlaneError("Permission 'audit:read' required", 403, "FORBIDDEN");
  }
  const page = Math.max(1, params?.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, params?.pageSize ?? 50));
  const offset = (page - 1) * pageSize;

  const conds: SQL[] = [];
  if (principal.tokenPolicy?.organizationId) {
    conds.push(eq(schema.auditLogs.organizationId, principal.tokenPolicy.organizationId));
  } else if (params?.organizationId) {
    if (!canManageWorkspace(principal, params.organizationId)) {
      throw new ControlPlaneError("Forbidden: cannot view audit logs for this workspace", 403, "FORBIDDEN");
    }
    conds.push(eq(schema.auditLogs.organizationId, params.organizationId));
  } else if (!isInstanceAdmin(principal)) {
    throw new ControlPlaneError("Instance Super Admin required for global audit logs; pass organizationId for workspace logs", 403, "FORBIDDEN");
  }

  if (params?.status) {
    conds.push(eq(schema.auditLogs.status, params.status));
  }
  if (params?.action?.trim()) {
    conds.push(sqlContainsInsensitive(schema.auditLogs.action, params.action.trim()));
  }
  if (params?.search?.trim()) {
    const q = params.search.trim();
    conds.push(
      or(
        sqlContainsInsensitive(schema.auditLogs.action, q),
        sqlContainsInsensitive(schema.auditLogs.actorEmail, q),
        sqlContainsInsensitive(schema.auditLogs.target, q),
      )!,
    );
  }

  const whereClause = conds.length > 0 ? and(...conds) : undefined;
  const [countRow] = whereClause
    ? await deps.db.select({ total: sql<number>`COUNT(*)` }).from(schema.auditLogs).where(whereClause)
    : await deps.db.select({ total: sql<number>`COUNT(*)` }).from(schema.auditLogs);
  const total = Number(countRow?.total ?? 0);

  const logs = whereClause
    ? await deps.db
        .select()
        .from(schema.auditLogs)
        .where(whereClause)
        .orderBy(desc(schema.auditLogs.createdAt))
        .limit(pageSize)
        .offset(offset)
    : await deps.db
        .select()
        .from(schema.auditLogs)
        .orderBy(desc(schema.auditLogs.createdAt))
        .limit(pageSize)
        .offset(offset);

  return {
    logs,
    pagination: buildPaginationMeta(total, page, pageSize),
  };
}

export async function listScopedAuditLogs(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  params?: { organizationId?: string | null; limit?: number },
) {
  const { logs } = await listScopedAuditLogsPaginated(deps, principal, {
    organizationId: params?.organizationId,
    page: 1,
    pageSize: Math.min(200, Math.max(1, params?.limit ?? 100)),
  });
  return logs;
}

// ============================================================================
// 4. DIRECT OBJECT UPLOAD / READ / ZERO-COPY COPY HELPERS (API + MCP!)
// ============================================================================

export async function uploadObjectInline(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  input: {
    bucket: string;
    key: string;
    content: string;
    encoding?: "utf8" | "base64";
    contentType?: string;
    metadata?: Record<string, string>;
    tags?: Record<string, string>;
  },
) {
  const cleanKey = input.key.replace(/^\/+/, "");
  if (!cleanKey) throw new ControlPlaneError("Object key is required", 400, "INVALID_KEY");

  const authz = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.bucket,
    requiredPermission: "objects:write",
    objectKey: cleanKey,
  });
  if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, authz.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  const bytes =
    input.encoding === "base64" ? base64ToBytes(input.content) : new TextEncoder().encode(input.content);

  if (bytes.length > MAX_INLINE_UPLOAD_BYTES) {
    throw new ControlPlaneError(
      `Inline upload exceeds ${MAX_INLINE_UPLOAD_BYTES} bytes (${bytes.length} bytes). Use create_presigned_url (method: "PUT") for large files!`,
      413,
      "PAYLOAD_TOO_LARGE",
    );
  }

  const contentType = resolveStreamingContentType(cleanKey, input.contentType);
  const putRes = await deps.engine.putObject({
    bucket: authz.bucket,
    key: cleanKey,
    body: bytes,
    contentType,
    metadata: input.metadata,
    tags: input.tags,
  });

  await audit(
    deps,
    principal,
    "object:upload_inline",
    `${authz.bucket.name}/${cleanKey}`,
    "ok",
    { size: bytes.length, contentType },
    authz.bucket.ownerOrgId ?? null,
  );

  return {
    bucket: authz.bucket.name,
    key: cleanKey,
    size: bytes.length,
    etag: putRes.etag,
    versionId: putRes.versionId ?? putRes.internalVersionId,
    contentType,
    isInline: putRes.isInline,
  };
}

export async function readObjectInline(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  input: {
    bucket: string;
    key: string;
    encoding?: "utf8" | "base64";
    maxBytes?: number;
  },
) {
  const cleanKey = input.key.replace(/^\/+/, "");
  const authz = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.bucket,
    requiredPermission: "objects:read",
    objectKey: cleanKey,
  });
  if (!authz.ok) throw new ControlPlaneError(authz.reason, authz.status, authz.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  const version = await deps.engine.getObjectVersion(authz.bucket.id, cleanKey);
  if (!version || version.isDeleteMarker) {
    throw new ControlPlaneError("Object not found", 404, "NOT_FOUND");
  }

  const limit = Math.min(MAX_INLINE_READ_BYTES, Math.max(1, input.maxBytes ?? MAX_INLINE_READ_BYTES));
  const truncated = version.size > limit;
  const readRes = await deps.engine.readObjectData({
    bucket: authz.bucket,
    version,
    range: version.size > 0 && truncated ? { start: 0, endInclusive: limit - 1 } : null,
  });

  const contentType = resolveStreamingContentType(cleanKey, version.contentType);
  const isTextLike =
    contentType.startsWith("text/") ||
    contentType.includes("json") ||
    contentType.includes("xml") ||
    contentType.includes("mpegurl") ||
    contentType.includes("javascript") ||
    contentType.includes("svg");
  const chosenEncoding: "utf8" | "base64" = input.encoding ?? (isTextLike ? "utf8" : "base64");

  return {
    bucket: authz.bucket.name,
    key: cleanKey,
    size: version.size,
    bytesReturned: readRes.body.length,
    truncated,
    etag: version.etag,
    contentType,
    encoding: chosenEncoding,
    content: chosenEncoding === "base64" ? bytesToBase64(readRes.body) : new TextDecoder().decode(readRes.body),
  };
}

export async function copyObjectZeroCopy(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  input: {
    sourceBucket: string;
    sourceKey: string;
    destBucket: string;
    destKey: string;
  },
) {
  const srcKey = input.sourceKey.replace(/^\/+/, "");
  const dstKey = input.destKey.replace(/^\/+/, "");

  const srcAuth = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.sourceBucket,
    requiredPermission: "objects:read",
    objectKey: srcKey,
  });
  if (!srcAuth.ok) throw new ControlPlaneError(srcAuth.reason, srcAuth.status, srcAuth.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  const dstAuth = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.destBucket,
    requiredPermission: "objects:write",
    objectKey: dstKey,
  });
  if (!dstAuth.ok) throw new ControlPlaneError(dstAuth.reason, dstAuth.status, dstAuth.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  const srcVersion = await deps.engine.getObjectVersion(srcAuth.bucket.id, srcKey);
  if (!srcVersion || srcVersion.isDeleteMarker) {
    throw new ControlPlaneError("Source object not found", 404, "NOT_FOUND");
  }

  try {
    const copied = await deps.engine.copyObject({
      sourceBucket: srcAuth.bucket,
      sourceVersion: srcVersion,
      destBucket: dstAuth.bucket,
      destKey: dstKey,
      metadataDirective: "COPY",
      taggingDirective: "COPY",
    });

    await audit(
      deps,
      principal,
      "object:copy",
      `${srcAuth.bucket.name}/${srcKey} -> ${dstAuth.bucket.name}/${dstKey}`,
      "ok",
      { size: srcVersion.size },
      dstAuth.bucket.ownerOrgId ?? null,
    );

    return {
      sourceBucket: srcAuth.bucket.name,
      sourceKey: srcKey,
      destBucket: dstAuth.bucket.name,
      destKey: dstKey,
      etag: copied.etag,
      versionId: copied.versionId,
      size: srcVersion.size,
    };
  } catch (err) {
    if (err instanceof S3DomainError) {
      throw new ControlPlaneError(err.message, err.status, err.code);
    }
    throw err;
  }
}

export async function renamePrefixZeroCopy(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  input: {
    bucket: string;
    sourcePrefix: string;
    destPrefix: string;
    overwrite?: boolean;
  },
) {
  const srcPrefix = input.sourcePrefix.replace(/^\/+/, "").replace(/\/?$/, "/");
  const dstPrefix = input.destPrefix.replace(/^\/+/, "").replace(/\/?$/, "/");

  const srcRead = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.bucket,
    requiredPermission: "objects:read",
    objectKey: srcPrefix,
  });
  if (!srcRead.ok) throw new ControlPlaneError(srcRead.reason, srcRead.status, srcRead.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  const srcDel = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.bucket,
    requiredPermission: "objects:delete",
    objectKey: srcPrefix,
  });
  if (!srcDel.ok) throw new ControlPlaneError(srcDel.reason, srcDel.status, srcDel.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  const dstWrite = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.bucket,
    requiredPermission: "objects:write",
    objectKey: dstPrefix,
  });
  if (!dstWrite.ok) throw new ControlPlaneError(dstWrite.reason, dstWrite.status, dstWrite.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  try {
    const res = await deps.engine.renamePrefix({
      bucket: srcRead.bucket,
      sourcePrefix: srcPrefix,
      destPrefix: dstPrefix,
      overwrite: input.overwrite ?? true,
    });

    await audit(
      deps,
      principal,
      "prefix:rename",
      `${srcRead.bucket.name}/${res.sourcePrefix} -> ${res.destPrefix}`,
      "ok",
      { movedCount: res.movedCount, totalBytes: res.totalBytes },
      srcRead.bucket.ownerOrgId ?? null,
    );

    return {
      bucket: srcRead.bucket.name,
      ...res,
    };
  } catch (err) {
    if (err instanceof S3DomainError) {
      throw new ControlPlaneError(err.message, err.status, err.code);
    }
    throw err;
  }
}

export async function patchObjectRangesZeroCopy(
  deps: ControlPlaneDeps,
  principal: ResolvedPrincipal,
  input: {
    bucket: string;
    key: string;
    newSize: number;
    patches: Array<{ offset: number; dataBase64: string }>;
    contentType?: string;
  },
) {
  const cleanKey = input.key.replace(/^\/+/, "");
  if (!cleanKey) {
    throw new ControlPlaneError("'key' is required", 400, "INVALID_ARGUMENT");
  }
  const auth = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName: input.bucket,
    requiredPermission: "objects:write",
    objectKey: cleanKey,
  });
  if (!auth.ok) throw new ControlPlaneError(auth.reason, auth.status, auth.status === 404 ? "NOT_FOUND" : "FORBIDDEN");

  const MAX_PATCH_BATCH_BYTES = 32 * 1024 * 1024; // 32 MiB decoded per HTTP patch request
  let totalDecoded = 0;
  const decodedPatches: Array<{ offset: number; data: Uint8Array }> = [];
  for (const p of input.patches ?? []) {
    const bytes = p.dataBase64 ? base64ToBytes(p.dataBase64) : new Uint8Array(0);
    totalDecoded += bytes.length;
    if (totalDecoded > MAX_PATCH_BATCH_BYTES) {
      throw new ControlPlaneError(
        `Total patch payload exceeds ${MAX_PATCH_BATCH_BYTES} bytes per request; split into smaller batches.`,
        413,
        "PAYLOAD_TOO_LARGE",
      );
    }
    decodedPatches.push({ offset: Number(p.offset), data: bytes });
  }

  try {
    const res = await deps.engine.patchObjectRanges({
      bucket: auth.bucket,
      key: cleanKey,
      newSize: Number(input.newSize),
      patches: decodedPatches,
      contentType: input.contentType,
    });

    await audit(
      deps,
      principal,
      "object:patch",
      `${auth.bucket.name}/${cleanKey}`,
      "ok",
      {
        size: res.size,
        reusedChunks: res.reusedChunks,
        uploadedChunks: res.uploadedChunks,
        uploadedBytes: res.uploadedBytes,
      },
      auth.bucket.ownerOrgId ?? null,
    );

    return {
      bucket: auth.bucket.name,
      key: cleanKey,
      ...res,
    };
  } catch (err) {
    if (err instanceof S3DomainError) {
      throw new ControlPlaneError(err.message, err.status, err.code);
    }
    throw err;
  }
}
