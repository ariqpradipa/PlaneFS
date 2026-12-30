// Multi-Protocol Gateway Control Plane (FUSE, WebDAV, NFSv3+TLS, SMB3, iSCSI)
// Shared identically across BOTH Management REST API (/_planefs/api/v1/gateways/*)
// AND Streamable HTTP MCP Server (/_planefs/mcp) so RBAC, workspace isolation,
// pfk2 PQC secret wrapping, live Better Auth ban checks, and ML-DSA-65 signed audit logs never drift.

import {
  type CreateGatewayCredentialInput,
  createGatewayCredentialSchema,
  type CreateIscsiLunInput,
  createIscsiLunSchema,
  type CreateIscsiSnapshotInput,
  createIscsiSnapshotSchema,
  type CreateNfsExportInput,
  createNfsExportSchema,
  type DeploymentProfile,
  type GatewayCredentialDTO,
  type GatewayCredentialKind,
  type GatewayProtocolAvailabilityDTO,
  type GatewaySummaryDTO,
  type GatewaySyncBundleDTO,
  type GatewaySyncIscsiChapDTO,
  type GatewaySyncNfsMtlsClientDTO,
  type GatewaySyncSmbUserDTO,
  type IscsiLeaseRequestInput,
  iscsiLeaseRequestSchema,
  type IscsiLunDTO,
  type IscsiLunTelemetryDTO,
  iscsiLunTelemetrySchema,
  type IscsiSnapshotDTO,
  MIN_ISCSI_LUN_SIZE_BYTES,
  type NfsExportDTO,
  type PaginationMetaDTO,
  type SystemStatusDTO,
  type UpdateGatewayCredentialInput,
  updateGatewayCredentialSchema,
  type UpdateIscsiLunInput,
  updateIscsiLunSchema,
  type UpdateNfsExportInput,
  updateNfsExportSchema,
} from "@planefs/contracts";
import { and, asc, desc, eq, inArray, isNull, or, sql, type SQL } from "drizzle-orm";
import {
  canManageWorkspace,
  canReadWorkspace,
  hasPermission,
  isInstanceAdmin,
  type ResolvedPrincipal,
  resolveAuthorizedBucket,
} from "../auth/rbac.js";
import { randomBytes, randomHex, sha256Hex } from "../crypto/hash.js";
import { computeNtHashHex } from "../crypto/ntlm.js";
import { decryptSecretString, encryptSecretString, normalizeMasterKey } from "../crypto/pfenc.js";
import { chunkForD1In, sqlContainsInsensitive } from "../db/prefix-match.js";
import * as schema from "../db/schema.sqlite.js";
import { appendSignedAuditLog } from "../security/hardening.js";
import type { PlanefsStorageEngine } from "../storage/engine.js";
import { ControlPlaneError } from "./control-plane.js";
import { buildPaginationMeta } from "./pagination.js";

export interface GatewayControlPlaneDeps {
  db: any;
  engine: PlanefsStorageEngine;
  masterEncryptionKey: string;
  baseURL: string;
  deploymentProfile: DeploymentProfile;
  capabilities: SystemStatusDTO["capabilities"];
}

// 64-character URL/CLI/SMB/CHAP-safe alphabet (power of 2 -> unbiased 6 bits per byte via byte & 63)
const SECRET_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_@+=!#";

export function generateHighEntropySecret(length: number): string {
  const buf = randomBytes(length);
  let out = "";
  for (let i = 0; i < length; i++) {
    out += SECRET_ALPHABET[buf[i]! & 63]!;
  }
  return out;
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6(ip: string): boolean {
  if (!ip.includes(":")) return false;
  if (ip.includes(":::")) return false;
  const halves = ip.split("::");
  if (halves.length > 2) return false;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const hexGroup = /^[0-9a-fA-F]{1,4}$/;
  for (const g of left) {
    if (!hexGroup.test(g)) return false;
  }
  for (const g of right) {
    if (!hexGroup.test(g)) return false;
  }
  if (halves.length === 1) {
    return left.length === 8;
  }
  return left.length + right.length < 8;
}

export function isValidCidr(raw: string): boolean {
  const cidr = raw.trim();
  const slashIdx = cidr.indexOf("/");
  if (slashIdx <= 0 || slashIdx !== cidr.lastIndexOf("/")) return false;
  const ip = cidr.slice(0, slashIdx);
  const maskStr = cidr.slice(slashIdx + 1);
  if (!/^\d{1,3}$/.test(maskStr)) return false;
  const mask = Number(maskStr);
  if (isValidIpv4(ip)) {
    return mask >= 0 && mask <= 32;
  }
  if (isValidIpv6(ip)) {
    return mask >= 0 && mask <= 128;
  }
  return false;
}

export function validateCidrList(cidrs: string[]): string[] {
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const raw of cidrs) {
    const trimmed = raw.trim();
    if (!isValidCidr(trimmed)) {
      throw new ControlPlaneError(
        `Invalid CIDR '${raw}' (expected valid IPv4/IPv6 CIDR such as 10.0.0.0/24 or fd00::/64)`,
        400,
        "INVALID_CIDR",
      );
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      normalized.push(trimmed);
    }
  }
  return normalized;
}

function validatePrefix(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new ControlPlaneError("Prefix must be non-empty (use '/' for bucket root)", 400, "INVALID_PREFIX");
  }
  if (trimmed.length > 512) {
    throw new ControlPlaneError("Prefix must be at most 512 characters", 400, "INVALID_PREFIX");
  }
  if (trimmed.includes("\0") || trimmed.includes("\\") || /(^|\/)\.\.(\/|$)/.test(trimmed)) {
    throw new ControlPlaneError("Invalid prefix: path traversal or control characters are not allowed", 400, "INVALID_PREFIX");
  }
  return trimmed;
}

function validateExportPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/")) {
    throw new ControlPlaneError("NFS exportPath must start with '/'", 400, "INVALID_EXPORT_PATH");
  }
  if (
    trimmed.includes("\0") ||
    trimmed.includes("\\") ||
    /\s/.test(trimmed) ||
    trimmed.includes("//") ||
    /(^|\/)\.\.(\/|$)/.test(trimmed)
  ) {
    throw new ControlPlaneError(
      "Invalid NFS exportPath: must not contain whitespace, '//', backslashes, or '..'",
      400,
      "INVALID_EXPORT_PATH",
    );
  }
  const normalized = trimmed.length > 1 && trimmed.endsWith("/") ? trimmed.slice(0, -1) : trimmed;
  if (!/^\/[a-zA-Z0-9._/-]*$/.test(normalized)) {
    throw new ControlPlaneError("Invalid NFS exportPath characters", 400, "INVALID_EXPORT_PATH");
  }
  return normalized;
}

function slugifyIqnSegment(raw: string, fallback = "lun"): string {
  const slug = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 40);
  return slug || fallback;
}

function toIso(ts: number | Date | string): string {
  if (ts instanceof Date) return ts.toISOString();
  if (typeof ts === "number") return new Date(ts).toISOString();
  return ts;
}

function parseJsonStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

function parseTelemetry(raw: string | null | undefined, sizeBytes: number, slabSizeBytes: number): IscsiLunTelemetryDTO {
  const defaultSlabs = Math.max(1, Math.ceil(sizeBytes / Math.max(1, slabSizeBytes)));
  try {
    const parsed = raw ? JSON.parse(raw) : {};
    const valid = iscsiLunTelemetrySchema.safeParse(parsed);
    if (valid.success) {
      return {
        ...valid.data,
        totalSlabs: valid.data.totalSlabs || defaultSlabs,
      };
    }
  } catch {
    // fallback
  }
  return {
    dirtyBytes: 0,
    walUtilizationPct: 0,
    flushLagSecs: 0,
    liveBlocks: 0,
    totalSlabs: defaultSlabs,
  };
}

function isUserCurrentlyBanned(u: { banned?: boolean | null; banExpires?: number | Date | null } | null | undefined): boolean {
  if (!u || !u.banned) return false;
  if (u.banExpires) {
    const expMs = u.banExpires instanceof Date ? u.banExpires.getTime() : Number(u.banExpires);
    if (!Number.isNaN(expMs) && expMs < Date.now()) return false;
  }
  return true;
}

function mapCredentialRow(row: typeof schema.gatewayCredentials.$inferSelect): GatewayCredentialDTO {
  return {
    id: row.id,
    kind: row.kind as GatewayCredentialKind,
    label: row.label,
    username: row.username,
    bucket: row.bucket,
    prefix: row.prefix,
    readOnly: Boolean(row.readOnly),
    enabled: Boolean(row.enabled),
    allowedCidrs: parseJsonStringArray(row.allowedCidrsJson),
    ownerType: (row.ownerType === "organization" ? "organization" : "user") as "user" | "organization",
    userId: row.userId,
    organizationId: row.organizationId ?? null,
    certFingerprintSha256: row.certFingerprintSha256 ?? null,
    createdAt: toIso(row.createdAt),
    expiresAt: row.expiresAt ? toIso(row.expiresAt) : null,
    revokedAt: row.revokedAt ? toIso(row.revokedAt) : null,
  };
}

function mapNfsExportRow(row: typeof schema.nfsExports.$inferSelect): NfsExportDTO {
  return {
    id: row.id,
    name: row.name,
    exportPath: row.exportPath,
    bucket: row.bucket,
    prefix: row.prefix,
    readOnly: Boolean(row.readOnly),
    allowedCidrs: parseJsonStringArray(row.allowedCidrsJson),
    squashMode: row.squashMode as NfsExportDTO["squashMode"],
    requireTls: Boolean(row.requireTls),
    portmapCompat: Boolean(row.portmapCompat),
    enabled: Boolean(row.enabled),
    ownerType: (row.ownerType === "organization" ? "organization" : "user") as "user" | "organization",
    organizationId: row.organizationId ?? null,
    createdAt: toIso(row.createdAt),
    updatedAt: toIso(row.updatedAt),
  };
}

function mapIscsiLunRow(row: typeof schema.iscsiLuns.$inferSelect): IscsiLunDTO {
  return {
    id: row.id,
    name: row.name,
    iqn: row.iqn,
    lunNumber: Number(row.lunNumber),
    bucket: row.bucket,
    prefix: row.prefix,
    sizeBytes: Number(row.sizeBytes),
    logicalBlockSize: Number(row.logicalBlockSize),
    slabSizeBytes: Number(row.slabSizeBytes),
    readOnly: Boolean(row.readOnly),
    walRequired: Boolean(row.walRequired),
    allowedInitiatorIqns: parseJsonStringArray(row.allowedInitiatorIqnsJson),
    allowedCidrs: parseJsonStringArray(row.allowedCidrsJson),
    activeInitiatorIqn: row.activeInitiatorIqn ?? null,
    activeLeaseExpiresAt: row.activeLeaseExpiresAt ? toIso(row.activeLeaseExpiresAt) : null,
    generation: Number(row.generation),
    enabled: Boolean(row.enabled),
    ownerType: (row.ownerType === "organization" ? "organization" : "user") as "user" | "organization",
    organizationId: row.organizationId ?? null,
    telemetry: parseTelemetry(row.telemetryJson, Number(row.sizeBytes), Number(row.slabSizeBytes)),
    createdAt: toIso(row.createdAt),
    updatedAt: toIso(row.updatedAt),
  };
}

function mapIscsiSnapshotRow(row: typeof schema.iscsiSnapshots.$inferSelect): IscsiSnapshotDTO {
  return {
    id: row.id,
    lunId: row.lunId,
    name: row.name,
    generation: Number(row.generation),
    sizeBytes: Number(row.sizeBytes),
    createdAt: toIso(row.createdAt),
  };
}

async function auditGateway(
  deps: GatewayControlPlaneDeps,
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

/**
 * Validates that the target bucket exists, is authorized for the principal, and aligns
 * `ownerType` + `organizationId` without allowing cross-workspace escape.
 */
async function resolveBucketAndGatewayScope(params: {
  deps: GatewayControlPlaneDeps;
  principal: ResolvedPrincipal;
  bucketName: string;
  requestedOrgId?: string | null;
}): Promise<{
  bucket: typeof schema.buckets.$inferSelect;
  ownerType: "user" | "organization";
  organizationId: string | null;
}> {
  const { deps, principal, bucketName, requestedOrgId } = params;
  const pinnedOrg = principal.tokenPolicy?.organizationId ?? null;
  if (pinnedOrg && requestedOrgId && requestedOrgId !== pinnedOrg) {
    throw new ControlPlaneError("Token is locked to a different workspace", 403, "FORBIDDEN");
  }

  const bucketAuth = await resolveAuthorizedBucket({
    db: deps.db,
    principal,
    bucketName,
    requiredPermission: "buckets:read",
  });
  if (!bucketAuth.ok) {
    throw new ControlPlaneError(bucketAuth.reason, bucketAuth.status, bucketAuth.status === 404 ? "NOT_FOUND" : "FORBIDDEN");
  }
  const bucket = bucketAuth.bucket;

  if (bucket.ownerType === "organization" && bucket.ownerOrgId) {
    const explicitOrg = pinnedOrg ?? requestedOrgId ?? null;
    if (explicitOrg && explicitOrg !== bucket.ownerOrgId) {
      throw new ControlPlaneError("Target bucket does not belong to the specified workspace", 403, "FORBIDDEN");
    }
    if (!canManageWorkspace(principal, bucket.ownerOrgId)) {
      throw new ControlPlaneError(
        "Workspace Admin role required to manage gateway resources for this workspace",
        403,
        "FORBIDDEN",
      );
    }
    return {
      bucket,
      ownerType: "organization",
      organizationId: bucket.ownerOrgId,
    };
  }

  // Personal bucket
  if (pinnedOrg || requestedOrgId) {
    throw new ControlPlaneError("Target bucket is personal and does not belong to the specified workspace", 403, "FORBIDDEN");
  }
  if (!isInstanceAdmin(principal) && bucket.ownerUserId !== principal.userId) {
    throw new ControlPlaneError("Forbidden: cannot bind gateway resource to another user's bucket", 403, "FORBIDDEN");
  }
  return {
    bucket,
    ownerType: "user",
    organizationId: null,
  };
}

function assertGatewayRowAccess(
  principal: ResolvedPrincipal,
  row: { ownerType: string; userId: string; organizationId: string | null },
  mode: "read" | "manage",
): void {
  const requiredPerm = mode === "manage" ? "gateway:manage" : "gateway:read";
  if (mode === "manage" && principal.readOnly) {
    throw new ControlPlaneError("Token is strictly read-only", 403, "FORBIDDEN");
  }
  if (!hasPermission(principal, requiredPerm)) {
    throw new ControlPlaneError(`Missing required permission '${requiredPerm}'`, 403, "FORBIDDEN");
  }

  if (principal.tokenPolicy?.organizationId) {
    if (row.ownerType !== "organization" || row.organizationId !== principal.tokenPolicy.organizationId) {
      throw new ControlPlaneError("Token is locked to a different workspace", 403, "FORBIDDEN");
    }
  }

  if (isInstanceAdmin(principal)) return;

  if (row.ownerType === "organization" && row.organizationId) {
    const allowed =
      mode === "manage"
        ? canManageWorkspace(principal, row.organizationId)
        : canReadWorkspace(principal, row.organizationId);
    if (!allowed) {
      throw new ControlPlaneError("Forbidden: insufficient workspace permissions for this gateway resource", 403, "FORBIDDEN");
    }
    return;
  }

  if (row.userId !== principal.userId) {
    throw new ControlPlaneError("Forbidden: cannot access another user's gateway resource", 403, "FORBIDDEN");
  }
}

function buildScopedWhereClause(table: any, principal: ResolvedPrincipal): SQL | undefined {
  if (principal.tokenPolicy?.organizationId) {
    return and(eq(table.ownerType, "organization"), eq(table.organizationId, principal.tokenPolicy.organizationId));
  }
  if (principal.activeOrganizationId) {
    return and(eq(table.ownerType, "organization"), eq(table.organizationId, principal.activeOrganizationId));
  }
  if (isInstanceAdmin(principal)) {
    return undefined;
  }
  const personalCond = and(eq(table.ownerType, "user"), eq(table.userId, principal.userId));
  const orgIds = principal.memberships.map((m) => m.organizationId);
  if (orgIds.length === 0) return personalCond;
  return or(personalCond, and(eq(table.ownerType, "organization"), inArray(table.organizationId, orgIds)));
}

async function queryScopedRowsPaginated<T>(
  db: any,
  table: any,
  principal: ResolvedPrincipal,
  orderCol: any,
  extraConds: SQL[],
  page: number,
  pageSize: number,
): Promise<{ rows: T[]; pagination: PaginationMetaDTO }> {
  const scopeCond = buildScopedWhereClause(table, principal);
  const allConds = [...(scopeCond ? [scopeCond] : []), ...extraConds];
  const whereClause = allConds.length > 0 ? and(...allConds) : undefined;
  const safePage = Math.max(1, page);
  const safeSize = Math.min(200, Math.max(1, pageSize));
  const offset = (safePage - 1) * safeSize;

  const [countRow] = whereClause
    ? await db.select({ total: sql<number>`COUNT(*)` }).from(table).where(whereClause)
    : await db.select({ total: sql<number>`COUNT(*)` }).from(table);
  const total = Number(countRow?.total ?? 0);

  const rows: T[] = whereClause
    ? await db.select().from(table).where(whereClause).orderBy(desc(orderCol)).limit(safeSize).offset(offset)
    : await db.select().from(table).orderBy(desc(orderCol)).limit(safeSize).offset(offset);

  return { rows, pagination: buildPaginationMeta(total, safePage, safeSize) };
}

async function queryScopedRows<T extends { ownerType: string; userId: string; organizationId: string | null }>(
  db: any,
  table: any,
  principal: ResolvedPrincipal,
  orderCol: any,
): Promise<T[]> {
  const scopeCond = buildScopedWhereClause(table, principal);
  return scopeCond
    ? await db.select().from(table).where(scopeCond).orderBy(desc(orderCol))
    : await db.select().from(table).orderBy(desc(orderCol));
}

// ============================================================================
// 1. PROTOCOL AVAILABILITY SUMMARY
// ============================================================================

export async function getGatewaySummary(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
): Promise<GatewaySummaryDTO> {
  if (!hasPermission(principal, "gateway:read")) {
    throw new ControlPlaneError("Forbidden: missing 'gateway:read' permission", 403, "FORBIDDEN");
  }

  const settings = await deps.engine.getSystemSettings();
  const activeProcessors = await deps.db
    .select({ id: schema.processorNodes.id })
    .from(schema.processorNodes)
    .where(eq(schema.processorNodes.enabled, true));

  const effectiveProfile: DeploymentProfile =
    deps.deploymentProfile === "cloudflare-free" && activeProcessors.length > 0
      ? "cloudflare-free-vps"
      : deps.deploymentProfile;

  const hasVpsOrDocker =
    effectiveProfile === "docker" ||
    effectiveProfile === "systemd" ||
    effectiveProfile === "cloudflare-free-vps" ||
    deps.capabilities.hasExternalProcessor ||
    activeProcessors.length > 0;

  const protocols: GatewayProtocolAvailabilityDTO[] = [
    {
      protocol: "fuse",
      supported: "client_side",
      requiresVpsOrDocker: false,
      requiresLocalNvmeWal: false,
      defaultPort: null,
      transportHint: "FUSE3 / macFUSE / WinFsp local mount speaking S3 over HTTPS (zero server TCP ports)",
      notes:
        "Runs client-side via `planefs mount` on Linux, macOS, and Windows against every deployment profile including Cloudflare Workers Free.",
    },
    {
      protocol: "webdav",
      supported: "native",
      requiresVpsOrDocker: false,
      requiresLocalNvmeWal: false,
      defaultPort: 443,
      transportHint: "HTTPS (/_planefs/dav/*)",
      notes:
        "Native RFC 4918 Class 2 + RFC 4331 WebDAV over HTTPS across every deployment profile including Cloudflare Workers Free ($0/mo, zero VPS). Works with Windows Explorer, macOS Finder, Linux davfs2/GVfs, Infuse, VLC, Kodi, Zotero, Joplin, and rclone.",
    },
    {
      protocol: "nfs",
      supported: hasVpsOrDocker ? "native" : "requires_vps_or_docker",
      requiresVpsOrDocker: true,
      requiresLocalNvmeWal: false,
      defaultPort: 2049,
      transportHint: "Single-port NFSv3 + RFC 9289 TLS on TCP/2049 via planefs-gateway sidecar",
      notes: hasVpsOrDocker
        ? "Native NFSv3 gateway ready with 46-byte HMAC filehandles, TLS 1.3 mTLS, squash policies, and optional PORTMAP :111."
        : "Cloudflare Workers cannot listen on raw TCP/2049. Deploy via Docker or attach a VPS planefs-gateway processor node.",
    },
    {
      protocol: "smb",
      supported: hasVpsOrDocker ? "native" : "requires_vps_or_docker",
      requiresVpsOrDocker: true,
      requiresLocalNvmeWal: false,
      defaultPort: 445,
      transportHint: "SMB 3.1.1 (AES-256-GCM) on TCP/445 via planefs-smb syncing pfk2-wrapped NT hashes",
      notes: hasVpsOrDocker
        ? "Native SMB3 gateway ready. Only pfk2-wrapped NTLM NT hashes are stored; plaintext passwords are discarded immediately."
        : "Cloudflare Workers cannot listen on raw TCP/445. Deploy via Docker or attach a VPS planefs-smb gateway node.",
    },
    {
      protocol: "iscsi",
      supported: hasVpsOrDocker ? "native" : "requires_vps_or_docker",
      requiresVpsOrDocker: true,
      requiresLocalNvmeWal: true,
      defaultPort: 3260,
      transportHint: "iSCSI RFC 7143 block target on TCP/3260 with Mutual CHAP, exclusive single-writer leases, and local NVMe WAL",
      notes: hasVpsOrDocker
        ? "Native iSCSI block storage ready with 64 KiB PFENC1 frames, 16 MiB CoW slab flushing, O(1) snapshots, and strict single-writer lease fencing."
        : "Requires VPS or Docker host with local NVMe/SSD write-ahead log (WAL) and raw TCP/3260.",
    },
  ];

  const [credRows, nfsRows, lunRows] = await Promise.all([
    queryScopedRows<typeof schema.gatewayCredentials.$inferSelect>(
      deps.db,
      schema.gatewayCredentials,
      principal,
      schema.gatewayCredentials.createdAt,
    ),
    queryScopedRows<typeof schema.nfsExports.$inferSelect>(
      deps.db,
      schema.nfsExports,
      principal,
      schema.nfsExports.createdAt,
    ),
    queryScopedRows<typeof schema.iscsiLuns.$inferSelect>(
      deps.db,
      schema.iscsiLuns,
      principal,
      schema.iscsiLuns.createdAt,
    ),
  ]);

  const activeCredCount = credRows.filter((r) => !r.revokedAt).length;
  const lunIds = lunRows.map((l) => l.id);
  let snapshotCount = 0;
  for (const lunBatch of chunkForD1In(lunIds)) {
    const [snapAgg] = await deps.db
      .select({ total: sql<number>`COUNT(*)` })
      .from(schema.iscsiSnapshots)
      .where(inArray(schema.iscsiSnapshots.lunId, lunBatch));
    snapshotCount += Number(snapAgg?.total ?? 0);
  }

  return {
    deploymentProfile: effectiveProfile,
    s3Endpoint: settings.s3PublicEndpoint || deps.baseURL,
    protocols,
    counts: {
      credentials: activeCredCount,
      nfsExports: nfsRows.length,
      iscsiLuns: lunRows.length,
      iscsiSnapshots: snapshotCount,
    },
  };
}

// ============================================================================
// 2. GATEWAY CREDENTIALS (SMB3 NT-Hash, iSCSI Mutual CHAP, NFS mTLS)
// ============================================================================

export async function listGatewayCredentialsPaginated(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  opts?: { kind?: GatewayCredentialKind; includeRevoked?: boolean; search?: string; page?: number; pageSize?: number },
): Promise<{ credentials: GatewayCredentialDTO[]; pagination: PaginationMetaDTO }> {
  if (!hasPermission(principal, "gateway:read")) {
    throw new ControlPlaneError("Forbidden: missing 'gateway:read' permission", 403, "FORBIDDEN");
  }
  const extraConds: SQL[] = [];
  if (!opts?.includeRevoked) {
    extraConds.push(isNull(schema.gatewayCredentials.revokedAt));
  }
  if (opts?.kind) {
    extraConds.push(eq(schema.gatewayCredentials.kind, opts.kind));
  }
  const q = (opts?.search ?? "").trim();
  if (q) {
    extraConds.push(
      or(
        sqlContainsInsensitive(schema.gatewayCredentials.username, q),
        sqlContainsInsensitive(schema.gatewayCredentials.label, q),
        sqlContainsInsensitive(schema.gatewayCredentials.bucket, q),
      )!,
    );
  }
  const { rows, pagination } = await queryScopedRowsPaginated<typeof schema.gatewayCredentials.$inferSelect>(
    deps.db,
    schema.gatewayCredentials,
    principal,
    schema.gatewayCredentials.createdAt,
    extraConds,
    opts?.page ?? 1,
    opts?.pageSize ?? 50,
  );
  return { credentials: rows.map(mapCredentialRow), pagination };
}

export async function listGatewayCredentials(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  opts?: { kind?: GatewayCredentialKind; includeRevoked?: boolean },
): Promise<GatewayCredentialDTO[]> {
  const { credentials } = await listGatewayCredentialsPaginated(deps, principal, { ...opts, page: 1, pageSize: 200 });
  return credentials;
}

export async function createGatewayCredential(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  rawInput: CreateGatewayCredentialInput | Record<string, unknown>,
): Promise<{
  credential: GatewayCredentialDTO;
  secret?: string;
  targetSecret?: string;
  initiatorSecret?: string;
}> {
  if (!hasPermission(principal, "gateway:manage") || principal.readOnly) {
    throw new ControlPlaneError("Forbidden: missing 'gateway:manage' permission", 403, "FORBIDDEN");
  }

  const parsed = createGatewayCredentialSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid gateway credential payload", 400, "INVALID_INPUT");
  }
  const d = parsed.data;
  const prefix = validatePrefix(d.prefix);
  const allowedCidrs = validateCidrList(d.allowedCidrs);

  const { bucket, ownerType, organizationId } = await resolveBucketAndGatewayScope({
    deps,
    principal,
    bucketName: d.bucket,
    requestedOrgId: d.organizationId ?? null,
  });

  const usernamePrefix =
    d.kind === "webdav" ? "dav" : d.kind === "smb" ? "smb" : d.kind === "iscsi_chap" ? "chap" : "nfs";
  const username = d.username ? d.username.toLowerCase() : `pfs_${usernamePrefix}_${randomHex(6)}`;

  const [existingUsername] = await deps.db
    .select({ id: schema.gatewayCredentials.id })
    .from(schema.gatewayCredentials)
    .where(eq(schema.gatewayCredentials.username, username))
    .limit(1);
  if (existingUsername) {
    throw new ControlPlaneError(`Gateway credential username '${username}' already exists`, 409, "CONFLICT");
  }

  const settings = await deps.engine.getSystemSettings();
  const kekVersion = Number(settings.kekVersion ?? 1);
  const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);

  const id = `gwc_${randomHex(10)}`;
  let encSecretMaterial: string | null = null;
  let certFingerprintSha256: string | null = null;
  let oneTimeSecret: string | undefined;
  let oneTimeTargetSecret: string | undefined;
  let oneTimeInitiatorSecret: string | undefined;

  if (d.kind === "webdav") {
    // Generate 32-char high-entropy password (shown ONCE!), store only a salted SHA-256 verifier
    // bound to (salt:id:username:secret) wrapped in pfk2 (ML-KEM-768 + AES-256-GCM) so zero plaintext
    // ever touches DB, Basic Auth verification stays < 0.4ms on CF Workers Free, and KEK rotation works automatically.
    oneTimeSecret = generateHighEntropySecret(32);
    const saltHex = randomHex(16);
    const digestHex = await sha256Hex(`${saltHex}:${id}:${username}:${oneTimeSecret}`);
    encSecretMaterial = await encryptSecretString(masterKey, `sha256:v1:${saltHex}:${digestHex}`, kekVersion);
  } else if (d.kind === "smb") {
    // Generate 32-char high-entropy password, derive NT hash via pure-TS RFC 1320 MD4(UTF-16LE(secret)),
    // wrap ONLY the NT hash with pfk2 (ML-KEM-768 + AES-256-GCM), and discard plaintext from persistence!
    oneTimeSecret = generateHighEntropySecret(32);
    const ntHashHex = computeNtHashHex(oneTimeSecret);
    encSecretMaterial = await encryptSecretString(masterKey, ntHashHex, kekVersion);
  } else if (d.kind === "iscsi_chap") {
    // Mutual CHAP: distinct 24-char targetSecret & initiatorSecret wrapped as JSON under pfk2
    oneTimeTargetSecret = generateHighEntropySecret(24);
    oneTimeInitiatorSecret = generateHighEntropySecret(24);
    encSecretMaterial = await encryptSecretString(
      masterKey,
      JSON.stringify({
        targetSecret: oneTimeTargetSecret,
        initiatorSecret: oneTimeInitiatorSecret,
      }),
      kekVersion,
    );
  } else if (d.kind === "nfs_mtls") {
    const fp = (d.certFingerprintSha256 ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(fp)) {
      throw new ControlPlaneError(
        "NFS mTLS credential requires a valid 64-character hex SHA-256 certificate fingerprint",
        400,
        "INVALID_CERT_FINGERPRINT",
      );
    }
    certFingerprintSha256 = fp;
  }

  const now = Date.now();
  const row: typeof schema.gatewayCredentials.$inferInsert = {
    id,
    kind: d.kind,
    label: d.label,
    username,
    encSecretMaterial,
    certFingerprintSha256,
    bucket: bucket.name,
    prefix,
    readOnly: d.readOnly,
    allowedCidrsJson: JSON.stringify(allowedCidrs),
    ownerType,
    userId: principal.userId,
    organizationId,
    enabled: true,
    suspendedByBan: false,
    expiresAt: d.expiresAt ?? null,
    revokedAt: null,
    createdAt: now,
  };

  await deps.db.insert(schema.gatewayCredentials).values(row);

  await auditGateway(
    deps,
    principal,
    "gateway:credential_created",
    `${d.kind}:${username}`,
    "ok",
    {
      credentialId: id,
      kind: d.kind,
      bucket: bucket.name,
      prefix,
      readOnly: d.readOnly,
      allowedCidrsCount: allowedCidrs.length,
    },
    organizationId,
  );

  const [created] = await deps.db
    .select()
    .from(schema.gatewayCredentials)
    .where(eq(schema.gatewayCredentials.id, id))
    .limit(1);

  return {
    credential: mapCredentialRow(created!),
    ...(oneTimeSecret !== undefined ? { secret: oneTimeSecret } : {}),
    ...(oneTimeTargetSecret !== undefined ? { targetSecret: oneTimeTargetSecret } : {}),
    ...(oneTimeInitiatorSecret !== undefined ? { initiatorSecret: oneTimeInitiatorSecret } : {}),
  };
}

export async function updateGatewayCredential(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  credentialId: string,
  rawInput: UpdateGatewayCredentialInput | Record<string, unknown>,
): Promise<{ credential: GatewayCredentialDTO }> {
  const parsed = updateGatewayCredentialSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid credential update payload", 400, "INVALID_INPUT");
  }
  const [existing] = await deps.db
    .select()
    .from(schema.gatewayCredentials)
    .where(eq(schema.gatewayCredentials.id, credentialId))
    .limit(1);
  if (!existing) throw new ControlPlaneError("Gateway credential not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, existing, "manage");
  if (existing.revokedAt) {
    throw new ControlPlaneError("Cannot modify a revoked gateway credential", 409, "REVOKED");
  }

  const d = parsed.data;
  const updates: Record<string, unknown> = {};
  if (d.label !== undefined) updates.label = d.label;
  if (d.enabled !== undefined) updates.enabled = d.enabled;
  if (d.readOnly !== undefined) updates.readOnly = d.readOnly;
  if (d.allowedCidrs !== undefined) {
    updates.allowedCidrsJson = JSON.stringify(validateCidrList(d.allowedCidrs));
  }

  if (Object.keys(updates).length > 0) {
    await deps.db.update(schema.gatewayCredentials).set(updates).where(eq(schema.gatewayCredentials.id, existing.id));
  }

  await auditGateway(
    deps,
    principal,
    "gateway:credential_updated",
    `${existing.kind}:${existing.username}`,
    "ok",
    { credentialId: existing.id, fields: Object.keys(updates) },
    existing.organizationId ?? null,
  );

  const [updated] = await deps.db
    .select()
    .from(schema.gatewayCredentials)
    .where(eq(schema.gatewayCredentials.id, existing.id))
    .limit(1);
  return { credential: mapCredentialRow(updated!) };
}

export async function revokeGatewayCredential(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  credentialId: string,
): Promise<{ ok: true; id: string; revokedAt: string }> {
  const [existing] = await deps.db
    .select()
    .from(schema.gatewayCredentials)
    .where(eq(schema.gatewayCredentials.id, credentialId))
    .limit(1);
  if (!existing) throw new ControlPlaneError("Gateway credential not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, existing, "manage");

  const now = Date.now();
  await deps.db
    .update(schema.gatewayCredentials)
    .set({ revokedAt: now, enabled: false })
    .where(eq(schema.gatewayCredentials.id, existing.id));

  await auditGateway(
    deps,
    principal,
    "gateway:credential_revoked",
    `${existing.kind}:${existing.username}`,
    "warn",
    { credentialId: existing.id },
    existing.organizationId ?? null,
  );

  return { ok: true, id: existing.id, revokedAt: new Date(now).toISOString() };
}

// ============================================================================
// 3. DAEMON SYNC BUNDLE (planefs-smb & planefs-gateway — instance_admin ONLY)
// ============================================================================

export async function getGatewaySyncBundle(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
): Promise<GatewaySyncBundleDTO> {
  if (!isInstanceAdmin(principal) || !hasPermission(principal, "gateway:read")) {
    throw new ControlPlaneError(
      "Forbidden: Instance Super Admin role required to fetch gateway sync bundle",
      403,
      "FORBIDDEN",
    );
  }

  const now = Date.now();
  const settings = await deps.engine.getSystemSettings();
  const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);

  // Live join against Better Auth `user` table guarantees banned users are IMMEDIATELY excluded!
  const credRows = await deps.db
    .select({
      cred: schema.gatewayCredentials,
      ownerUser: schema.user,
    })
    .from(schema.gatewayCredentials)
    .innerJoin(schema.user, eq(schema.gatewayCredentials.userId, schema.user.id))
    .where(and(eq(schema.gatewayCredentials.enabled, true), isNull(schema.gatewayCredentials.revokedAt)))
    .orderBy(asc(schema.gatewayCredentials.username));

  const smbUsers: GatewaySyncSmbUserDTO[] = [];
  const nfsMtlsClients: GatewaySyncNfsMtlsClientDTO[] = [];
  const iscsiChapCredentials: GatewaySyncIscsiChapDTO[] = [];

  for (const row of credRows) {
    const c = row.cred;
    const u = row.ownerUser;
    if (c.suspendedByBan) continue;
    if (c.expiresAt && Number(c.expiresAt) <= now) continue;
    if (isUserCurrentlyBanned(u)) continue;

    const base = {
      credentialId: c.id,
      username: c.username,
      label: c.label,
      bucket: c.bucket,
      prefix: c.prefix,
      readOnly: Boolean(c.readOnly),
      allowedCidrs: parseJsonStringArray(c.allowedCidrsJson),
      ownerType: (c.ownerType === "organization" ? "organization" : "user") as "user" | "organization",
      userId: c.userId,
      organizationId: c.organizationId ?? null,
    };

    if (c.kind === "smb" && c.encSecretMaterial) {
      const ntHashHex = await decryptSecretString(masterKey, c.encSecretMaterial);
      smbUsers.push({ ...base, ntHashHex });
    } else if (c.kind === "nfs_mtls" && c.certFingerprintSha256) {
      nfsMtlsClients.push({ ...base, certFingerprintSha256: c.certFingerprintSha256 });
    } else if (c.kind === "iscsi_chap" && c.encSecretMaterial) {
      const rawJson = await decryptSecretString(masterKey, c.encSecretMaterial);
      const parsedChap = JSON.parse(rawJson) as { targetSecret: string; initiatorSecret: string };
      iscsiChapCredentials.push({
        ...base,
        targetSecret: parsedChap.targetSecret,
        initiatorSecret: parsedChap.initiatorSecret,
      });
    }
  }

  // Active NFS exports (excluding personal exports of banned users)
  const nfsRows = await deps.db
    .select({ exp: schema.nfsExports, ownerUser: schema.user })
    .from(schema.nfsExports)
    .innerJoin(schema.user, eq(schema.nfsExports.userId, schema.user.id))
    .where(eq(schema.nfsExports.enabled, true))
    .orderBy(asc(schema.nfsExports.exportPath));

  const nfsExports: NfsExportDTO[] = nfsRows
    .filter((r: any) => !(r.exp.ownerType === "user" && isUserCurrentlyBanned(r.ownerUser)))
    .map((r: any) => mapNfsExportRow(r.exp));

  // Active iSCSI LUNs with decrypted Mutual CHAP credentials matched by bucket & workspace scope
  const lunRows = await deps.db
    .select({ lun: schema.iscsiLuns, ownerUser: schema.user })
    .from(schema.iscsiLuns)
    .innerJoin(schema.user, eq(schema.iscsiLuns.userId, schema.user.id))
    .where(eq(schema.iscsiLuns.enabled, true))
    .orderBy(asc(schema.iscsiLuns.iqn));

  const iscsiLuns = lunRows
    .filter((r: any) => !(r.lun.ownerType === "user" && isUserCurrentlyBanned(r.ownerUser)))
    .map((r: any) => {
      const dto = mapIscsiLunRow(r.lun);
      const matchingChap = iscsiChapCredentials.filter(
        (chap) =>
          chap.bucket === dto.bucket &&
          chap.ownerType === dto.ownerType &&
          chap.organizationId === dto.organizationId,
      );
      return {
        ...dto,
        chapCredentials: matchingChap,
      };
    });

  return {
    generatedAt: new Date(now).toISOString(),
    deploymentProfile: deps.deploymentProfile,
    s3Endpoint: settings.s3PublicEndpoint || deps.baseURL,
    smbUsers,
    nfsMtlsClients,
    nfsExports,
    iscsiChapCredentials,
    iscsiLuns,
  };
}

// ============================================================================
// 4. NFS EXPORTS CRUD
// ============================================================================

export async function listNfsExportsPaginated(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  opts?: { search?: string; page?: number; pageSize?: number },
): Promise<{ exports: NfsExportDTO[]; pagination: PaginationMetaDTO }> {
  if (!hasPermission(principal, "gateway:read")) {
    throw new ControlPlaneError("Forbidden: missing 'gateway:read' permission", 403, "FORBIDDEN");
  }
  const extraConds: SQL[] = [];
  const q = (opts?.search ?? "").trim();
  if (q) {
    extraConds.push(
      or(
        sqlContainsInsensitive(schema.nfsExports.name, q),
        sqlContainsInsensitive(schema.nfsExports.exportPath, q),
        sqlContainsInsensitive(schema.nfsExports.bucket, q),
      )!,
    );
  }
  const { rows, pagination } = await queryScopedRowsPaginated<typeof schema.nfsExports.$inferSelect>(
    deps.db,
    schema.nfsExports,
    principal,
    schema.nfsExports.createdAt,
    extraConds,
    opts?.page ?? 1,
    opts?.pageSize ?? 50,
  );
  return { exports: rows.map(mapNfsExportRow), pagination };
}

export async function listNfsExports(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
): Promise<NfsExportDTO[]> {
  const { exports } = await listNfsExportsPaginated(deps, principal, { page: 1, pageSize: 200 });
  return exports;
}

export async function createNfsExport(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  rawInput: CreateNfsExportInput | Record<string, unknown>,
): Promise<{ export: NfsExportDTO }> {
  if (!hasPermission(principal, "gateway:manage") || principal.readOnly) {
    throw new ControlPlaneError("Forbidden: missing 'gateway:manage' permission", 403, "FORBIDDEN");
  }
  const parsed = createNfsExportSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid NFS export payload", 400, "INVALID_INPUT");
  }
  const d = parsed.data;
  const exportPath = validateExportPath(d.exportPath);
  const prefix = validatePrefix(d.prefix);
  const allowedCidrs = validateCidrList(d.allowedCidrs);

  const { bucket, ownerType, organizationId } = await resolveBucketAndGatewayScope({
    deps,
    principal,
    bucketName: d.bucket,
    requestedOrgId: d.organizationId ?? null,
  });

  const [dup] = await deps.db
    .select({ id: schema.nfsExports.id })
    .from(schema.nfsExports)
    .where(eq(schema.nfsExports.exportPath, exportPath))
    .limit(1);
  if (dup) {
    throw new ControlPlaneError(`NFS export path '${exportPath}' already exists`, 409, "CONFLICT");
  }

  const id = `nfs_${randomHex(10)}`;
  const now = Date.now();
  await deps.db.insert(schema.nfsExports).values({
    id,
    name: d.name,
    exportPath,
    bucket: bucket.name,
    prefix,
    readOnly: d.readOnly,
    allowedCidrsJson: JSON.stringify(allowedCidrs),
    squashMode: d.squashMode,
    requireTls: d.requireTls,
    portmapCompat: d.portmapCompat,
    enabled: d.enabled,
    ownerType,
    userId: principal.userId,
    organizationId,
    createdAt: now,
    updatedAt: now,
  });

  await auditGateway(
    deps,
    principal,
    "gateway:nfs_export_created",
    `${exportPath} -> ${bucket.name}`,
    "ok",
    { exportId: id, exportPath, bucket: bucket.name, prefix, readOnly: d.readOnly, requireTls: d.requireTls },
    organizationId,
  );

  const [created] = await deps.db.select().from(schema.nfsExports).where(eq(schema.nfsExports.id, id)).limit(1);
  return { export: mapNfsExportRow(created!) };
}

export async function updateNfsExport(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  exportId: string,
  rawInput: UpdateNfsExportInput | Record<string, unknown>,
): Promise<{ export: NfsExportDTO }> {
  const parsed = updateNfsExportSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid NFS export update payload", 400, "INVALID_INPUT");
  }
  const [existing] = await deps.db.select().from(schema.nfsExports).where(eq(schema.nfsExports.id, exportId)).limit(1);
  if (!existing) throw new ControlPlaneError("NFS export not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, existing, "manage");

  const d = parsed.data;
  const updates: Record<string, unknown> = { updatedAt: Date.now() };
  if (d.name !== undefined) updates.name = d.name;
  if (d.exportPath !== undefined) {
    const nextPath = validateExportPath(d.exportPath);
    if (nextPath !== existing.exportPath) {
      const [dup] = await deps.db
        .select({ id: schema.nfsExports.id })
        .from(schema.nfsExports)
        .where(eq(schema.nfsExports.exportPath, nextPath))
        .limit(1);
      if (dup) throw new ControlPlaneError(`NFS export path '${nextPath}' already exists`, 409, "CONFLICT");
    }
    updates.exportPath = nextPath;
  }
  if (d.prefix !== undefined) updates.prefix = validatePrefix(d.prefix);
  if (d.readOnly !== undefined) updates.readOnly = d.readOnly;
  if (d.allowedCidrs !== undefined) updates.allowedCidrsJson = JSON.stringify(validateCidrList(d.allowedCidrs));
  if (d.squashMode !== undefined) updates.squashMode = d.squashMode;
  if (d.requireTls !== undefined) updates.requireTls = d.requireTls;
  if (d.portmapCompat !== undefined) updates.portmapCompat = d.portmapCompat;
  if (d.enabled !== undefined) updates.enabled = d.enabled;

  await deps.db.update(schema.nfsExports).set(updates).where(eq(schema.nfsExports.id, existing.id));
  await auditGateway(
    deps,
    principal,
    "gateway:nfs_export_updated",
    String(updates.exportPath ?? existing.exportPath),
    "ok",
    { exportId: existing.id, fields: Object.keys(updates).filter((k) => k !== "updatedAt") },
    existing.organizationId ?? null,
  );

  const [updated] = await deps.db.select().from(schema.nfsExports).where(eq(schema.nfsExports.id, existing.id)).limit(1);
  return { export: mapNfsExportRow(updated!) };
}

export async function deleteNfsExport(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  exportId: string,
): Promise<{ ok: true; id: string }> {
  const [existing] = await deps.db.select().from(schema.nfsExports).where(eq(schema.nfsExports.id, exportId)).limit(1);
  if (!existing) throw new ControlPlaneError("NFS export not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, existing, "manage");

  await deps.db.delete(schema.nfsExports).where(eq(schema.nfsExports.id, existing.id));
  await auditGateway(
    deps,
    principal,
    "gateway:nfs_export_deleted",
    existing.exportPath,
    "warn",
    { exportId: existing.id },
    existing.organizationId ?? null,
  );
  return { ok: true, id: existing.id };
}

// ============================================================================
// 5. iSCSI LUNs, O(1) CoW SNAPSHOTS & EXCLUSIVE SINGLE-WRITER LEASES
// ============================================================================

export async function listIscsiLunsPaginated(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  opts?: { search?: string; page?: number; pageSize?: number },
): Promise<{ luns: IscsiLunDTO[]; pagination: PaginationMetaDTO }> {
  if (!hasPermission(principal, "gateway:read")) {
    throw new ControlPlaneError("Forbidden: missing 'gateway:read' permission", 403, "FORBIDDEN");
  }
  const extraConds: SQL[] = [];
  const q = (opts?.search ?? "").trim();
  if (q) {
    extraConds.push(
      or(
        sqlContainsInsensitive(schema.iscsiLuns.name, q),
        sqlContainsInsensitive(schema.iscsiLuns.iqn, q),
        sqlContainsInsensitive(schema.iscsiLuns.bucket, q),
      )!,
    );
  }
  const { rows, pagination } = await queryScopedRowsPaginated<typeof schema.iscsiLuns.$inferSelect>(
    deps.db,
    schema.iscsiLuns,
    principal,
    schema.iscsiLuns.createdAt,
    extraConds,
    opts?.page ?? 1,
    opts?.pageSize ?? 50,
  );
  return { luns: rows.map(mapIscsiLunRow), pagination };
}

export async function listIscsiLuns(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
): Promise<IscsiLunDTO[]> {
  const { luns } = await listIscsiLunsPaginated(deps, principal, { page: 1, pageSize: 200 });
  return luns;
}

export async function createIscsiLun(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  rawInput: CreateIscsiLunInput | Record<string, unknown>,
): Promise<{ lun: IscsiLunDTO }> {
  if (!hasPermission(principal, "gateway:manage") || principal.readOnly) {
    throw new ControlPlaneError("Forbidden: missing 'gateway:manage' permission", 403, "FORBIDDEN");
  }
  const parsed = createIscsiLunSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid iSCSI LUN payload", 400, "INVALID_INPUT");
  }
  const d = parsed.data;
  if (d.sizeBytes < MIN_ISCSI_LUN_SIZE_BYTES) {
    throw new ControlPlaneError(
      `iSCSI LUN sizeBytes must be at least ${MIN_ISCSI_LUN_SIZE_BYTES} bytes (16 MiB)`,
      400,
      "LUN_TOO_SMALL",
    );
  }
  const prefix = validatePrefix(d.prefix);
  const allowedCidrs = validateCidrList(d.allowedCidrs);

  const { bucket, ownerType, organizationId } = await resolveBucketAndGatewayScope({
    deps,
    principal,
    bucketName: d.bucket,
    requestedOrgId: d.organizationId ?? null,
  });

  // Resolve workspace slug for RFC 7143 IQN auto-generation
  let workspaceSlug = "personal";
  if (organizationId) {
    const [orgRow] = await deps.db
      .select({ slug: schema.organization.slug })
      .from(schema.organization)
      .where(eq(schema.organization.id, organizationId))
      .limit(1);
    workspaceSlug = slugifyIqnSegment(orgRow?.slug ?? organizationId, "workspace");
  }

  let iqn = d.iqn?.toLowerCase();
  if (!iqn) {
    const baseSlug = slugifyIqnSegment(d.name, "lun");
    iqn = `iqn.2026-12.dev.planefs:${workspaceSlug}:${baseSlug}`;
    const [collision] = await deps.db
      .select({ id: schema.iscsiLuns.id })
      .from(schema.iscsiLuns)
      .where(eq(schema.iscsiLuns.iqn, iqn))
      .limit(1);
    if (collision) {
      iqn = `${iqn}-${randomHex(3)}`;
    }
  } else {
    const [dup] = await deps.db
      .select({ id: schema.iscsiLuns.id })
      .from(schema.iscsiLuns)
      .where(eq(schema.iscsiLuns.iqn, iqn))
      .limit(1);
    if (dup) {
      throw new ControlPlaneError(`iSCSI LUN IQN '${iqn}' already exists`, 409, "CONFLICT");
    }
  }

  const walRequired = d.walRequired !== undefined ? d.walRequired : !d.readOnly;
  const totalSlabs = Math.max(1, Math.ceil(d.sizeBytes / d.slabSizeBytes));
  const initialTelemetry: IscsiLunTelemetryDTO = {
    dirtyBytes: 0,
    walUtilizationPct: 0,
    flushLagSecs: 0,
    liveBlocks: 0,
    totalSlabs,
  };

  const id = `lun_${randomHex(10)}`;
  const now = Date.now();
  await deps.db.insert(schema.iscsiLuns).values({
    id,
    name: d.name,
    iqn,
    lunNumber: d.lunNumber,
    bucket: bucket.name,
    prefix,
    sizeBytes: d.sizeBytes,
    logicalBlockSize: d.logicalBlockSize,
    slabSizeBytes: d.slabSizeBytes,
    readOnly: d.readOnly,
    walRequired,
    allowedInitiatorIqnsJson: JSON.stringify(d.allowedInitiatorIqns.map((s) => s.toLowerCase())),
    allowedCidrsJson: JSON.stringify(allowedCidrs),
    activeInitiatorIqn: null,
    activeLeaseExpiresAt: null,
    generation: 1,
    telemetryJson: JSON.stringify(initialTelemetry),
    enabled: d.enabled,
    ownerType,
    userId: principal.userId,
    organizationId,
    createdAt: now,
    updatedAt: now,
  });

  await auditGateway(
    deps,
    principal,
    "gateway:iscsi_lun_created",
    iqn,
    "ok",
    { lunId: id, bucket: bucket.name, sizeBytes: d.sizeBytes, readOnly: d.readOnly, walRequired },
    organizationId,
  );

  const [created] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, id)).limit(1);
  return { lun: mapIscsiLunRow(created!) };
}

export async function updateIscsiLun(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  lunId: string,
  rawInput: UpdateIscsiLunInput | Record<string, unknown>,
): Promise<{ lun: IscsiLunDTO }> {
  const parsed = updateIscsiLunSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid iSCSI LUN update payload", 400, "INVALID_INPUT");
  }
  const [existing] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lunId)).limit(1);
  if (!existing) throw new ControlPlaneError("iSCSI LUN not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, existing, "manage");

  const d = parsed.data;
  const updates: Record<string, unknown> = { updatedAt: Date.now() };
  if (d.name !== undefined) updates.name = d.name;
  if (d.lunNumber !== undefined) updates.lunNumber = d.lunNumber;
  if (d.prefix !== undefined) updates.prefix = validatePrefix(d.prefix);
  if (d.sizeBytes !== undefined) {
    if (d.sizeBytes < MIN_ISCSI_LUN_SIZE_BYTES) {
      throw new ControlPlaneError(`iSCSI LUN sizeBytes must be at least ${MIN_ISCSI_LUN_SIZE_BYTES} bytes`, 400, "LUN_TOO_SMALL");
    }
    updates.sizeBytes = d.sizeBytes;
    const currentTel = parseTelemetry(existing.telemetryJson, d.sizeBytes, Number(existing.slabSizeBytes));
    currentTel.totalSlabs = Math.max(1, Math.ceil(d.sizeBytes / Math.max(1, Number(existing.slabSizeBytes))));
    updates.telemetryJson = JSON.stringify(currentTel);
  }
  if (d.readOnly !== undefined) {
    updates.readOnly = d.readOnly;
    if (d.walRequired === undefined && !d.readOnly) {
      updates.walRequired = true;
    }
  }
  if (d.walRequired !== undefined) updates.walRequired = d.walRequired;
  if (d.allowedInitiatorIqns !== undefined) {
    updates.allowedInitiatorIqnsJson = JSON.stringify(d.allowedInitiatorIqns.map((s) => s.toLowerCase()));
  }
  if (d.allowedCidrs !== undefined) {
    updates.allowedCidrsJson = JSON.stringify(validateCidrList(d.allowedCidrs));
  }
  if (d.enabled !== undefined) updates.enabled = d.enabled;

  await deps.db.update(schema.iscsiLuns).set(updates).where(eq(schema.iscsiLuns.id, existing.id));
  await auditGateway(
    deps,
    principal,
    "gateway:iscsi_lun_updated",
    existing.iqn,
    "ok",
    { lunId: existing.id, fields: Object.keys(updates).filter((k) => k !== "updatedAt") },
    existing.organizationId ?? null,
  );

  const [updated] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, existing.id)).limit(1);
  return { lun: mapIscsiLunRow(updated!) };
}

export async function deleteIscsiLun(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  lunId: string,
): Promise<{ ok: true; id: string }> {
  const [existing] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lunId)).limit(1);
  if (!existing) throw new ControlPlaneError("iSCSI LUN not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, existing, "manage");

  await deps.db.delete(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, existing.id));
  await auditGateway(
    deps,
    principal,
    "gateway:iscsi_lun_deleted",
    existing.iqn,
    "warn",
    { lunId: existing.id },
    existing.organizationId ?? null,
  );
  return { ok: true, id: existing.id };
}

export async function listIscsiSnapshotsPaginated(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  lunId: string,
  opts?: { page?: number; pageSize?: number },
): Promise<{ snapshots: IscsiSnapshotDTO[]; pagination: PaginationMetaDTO }> {
  const [lun] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lunId)).limit(1);
  if (!lun) throw new ControlPlaneError("iSCSI LUN not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, lun, "read");

  const page = Math.max(1, opts?.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, opts?.pageSize ?? 50));
  const offset = (page - 1) * pageSize;

  const [countRow] = await deps.db
    .select({ total: sql<number>`COUNT(*)` })
    .from(schema.iscsiSnapshots)
    .where(eq(schema.iscsiSnapshots.lunId, lun.id));
  const total = Number(countRow?.total ?? 0);

  const rows = await deps.db
    .select()
    .from(schema.iscsiSnapshots)
    .where(eq(schema.iscsiSnapshots.lunId, lun.id))
    .orderBy(desc(schema.iscsiSnapshots.generation), desc(schema.iscsiSnapshots.createdAt))
    .limit(pageSize)
    .offset(offset);
  return { snapshots: rows.map(mapIscsiSnapshotRow), pagination: buildPaginationMeta(total, page, pageSize) };
}

export async function listIscsiSnapshots(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  lunId: string,
): Promise<IscsiSnapshotDTO[]> {
  const { snapshots } = await listIscsiSnapshotsPaginated(deps, principal, lunId, { page: 1, pageSize: 200 });
  return snapshots;
}

/**
 * O(1) Copy-on-Write Snapshot:
 * Records the LUN's current `generation` into `iscsi_snapshots` and atomically increments `iscsi_luns.generation`
 * so subsequent slab writes target generation N+1 while leaving generation N immutable in Telegram storage!
 */
export async function createIscsiSnapshot(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  lunId: string,
  rawInput?: CreateIscsiSnapshotInput | Record<string, unknown>,
): Promise<{ snapshot: IscsiSnapshotDTO; lunGeneration: number }> {
  const parsed = createIscsiSnapshotSchema.safeParse(rawInput ?? {});
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid snapshot payload", 400, "INVALID_INPUT");
  }
  const [lun] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lunId)).limit(1);
  if (!lun) throw new ControlPlaneError("iSCSI LUN not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, lun, "manage");

  const currentGeneration = Number(lun.generation);
  const nextGeneration = currentGeneration + 1;
  const now = Date.now();

  // Optimistic atomic generation bump prevents two concurrent snapshots from colliding on the same generation
  const bumped = await deps.db
    .update(schema.iscsiLuns)
    .set({
      generation: sql`${schema.iscsiLuns.generation} + 1`,
      updatedAt: now,
    })
    .where(and(eq(schema.iscsiLuns.id, lun.id), eq(schema.iscsiLuns.generation, currentGeneration)))
    .returning({ generation: schema.iscsiLuns.generation });

  if (!bumped || bumped.length === 0) {
    throw new ControlPlaneError("Concurrent snapshot conflict — please retry", 409, "GENERATION_CONFLICT");
  }

  const snapId = `snap_${randomHex(10)}`;
  const snapName = parsed.data.name || `snap-gen-${currentGeneration}`;
  await deps.db.insert(schema.iscsiSnapshots).values({
    id: snapId,
    lunId: lun.id,
    name: snapName,
    generation: currentGeneration,
    sizeBytes: Number(lun.sizeBytes),
    createdAt: now,
  });

  await auditGateway(
    deps,
    principal,
    "gateway:iscsi_snapshot_created",
    `${lun.iqn}@gen${currentGeneration}`,
    "ok",
    { lunId: lun.id, snapshotId: snapId, snapshotGeneration: currentGeneration, nextLunGeneration: nextGeneration },
    lun.organizationId ?? null,
  );

  const [created] = await deps.db
    .select()
    .from(schema.iscsiSnapshots)
    .where(eq(schema.iscsiSnapshots.id, snapId))
    .limit(1);

  return {
    snapshot: mapIscsiSnapshotRow(created!),
    lunGeneration: Number(bumped[0]!.generation),
  };
}

export async function deleteIscsiSnapshot(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  lunId: string,
  snapshotId: string,
): Promise<{ ok: true; id: string }> {
  const [lun] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lunId)).limit(1);
  if (!lun) throw new ControlPlaneError("iSCSI LUN not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, lun, "manage");

  const [snap] = await deps.db
    .select()
    .from(schema.iscsiSnapshots)
    .where(and(eq(schema.iscsiSnapshots.id, snapshotId), eq(schema.iscsiSnapshots.lunId, lun.id)))
    .limit(1);
  if (!snap) throw new ControlPlaneError("iSCSI snapshot not found", 404, "NOT_FOUND");

  await deps.db.delete(schema.iscsiSnapshots).where(eq(schema.iscsiSnapshots.id, snap.id));
  await auditGateway(
    deps,
    principal,
    "gateway:iscsi_snapshot_deleted",
    `${lun.iqn}@gen${snap.generation}`,
    "warn",
    { lunId: lun.id, snapshotId: snap.id },
    lun.organizationId ?? null,
  );

  return { ok: true, id: snap.id };
}

/**
 * Exclusive Single-Writer Lease Fencing for iSCSI LUNs:
 * Prevents split-brain filesystem corruption by rejecting a second initiator's RW lease
 * with `409 Conflict` while a non-expired lease is held by another initiator.
 */
export async function handleIscsiLease(
  deps: GatewayControlPlaneDeps,
  principal: ResolvedPrincipal,
  lunId: string,
  rawInput: IscsiLeaseRequestInput | Record<string, unknown>,
): Promise<{
  ok: true;
  action: IscsiLeaseRequestInput["action"];
  lun: IscsiLunDTO;
  leaseExpiresAt: string | null;
}> {
  const parsed = iscsiLeaseRequestSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new ControlPlaneError(parsed.error.issues[0]?.message ?? "Invalid iSCSI lease payload", 400, "INVALID_INPUT");
  }
  const d = parsed.data;
  const initiatorIqn = d.initiatorIqn.toLowerCase();

  const [lun] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lunId)).limit(1);
  if (!lun) throw new ControlPlaneError("iSCSI LUN not found", 404, "NOT_FOUND");
  assertGatewayRowAccess(principal, lun, "manage");

  if (!lun.enabled && d.action !== "release") {
    throw new ControlPlaneError("iSCSI LUN is disabled", 409, "LUN_DISABLED");
  }

  const allowedInitiators = parseJsonStringArray(lun.allowedInitiatorIqnsJson).map((s) => s.toLowerCase());
  if (
    d.action !== "release" &&
    allowedInitiators.length > 0 &&
    !allowedInitiators.includes("*") &&
    !allowedInitiators.includes(initiatorIqn)
  ) {
    throw new ControlPlaneError(
      `Initiator '${initiatorIqn}' is not in this LUN's allowedInitiatorIqns allowlist`,
      403,
      "INITIATOR_NOT_ALLOWED",
    );
  }

  const now = Date.now();
  const hasActiveLease = Boolean(
    lun.activeInitiatorIqn && lun.activeLeaseExpiresAt && Number(lun.activeLeaseExpiresAt) > now,
  );

  const currentTel = parseTelemetry(lun.telemetryJson, Number(lun.sizeBytes), Number(lun.slabSizeBytes));
  const mergedTel: IscsiLunTelemetryDTO = d.telemetry ? { ...currentTel, ...d.telemetry } : currentTel;

  if (d.action === "acquire") {
    if (!lun.readOnly && hasActiveLease && lun.activeInitiatorIqn !== initiatorIqn) {
      throw new ControlPlaneError(
        `Exclusive RW lease conflict: LUN '${lun.name}' is currently locked by '${lun.activeInitiatorIqn}' until ${new Date(Number(lun.activeLeaseExpiresAt)).toISOString()}`,
        409,
        "LEASE_CONFLICT",
      );
    }

    const expiresAt = now + d.ttlSeconds * 1000;
    await deps.db
      .update(schema.iscsiLuns)
      .set({
        activeInitiatorIqn: initiatorIqn,
        activeLeaseExpiresAt: expiresAt,
        telemetryJson: JSON.stringify(mergedTel),
        updatedAt: now,
      })
      .where(eq(schema.iscsiLuns.id, lun.id));

    await auditGateway(
      deps,
      principal,
      "gateway:iscsi_lease_acquired",
      `${lun.iqn} (${initiatorIqn})`,
      "ok",
      { lunId: lun.id, initiatorIqn, ttlSeconds: d.ttlSeconds },
      lun.organizationId ?? null,
    );

    const [updated] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lun.id)).limit(1);
    return {
      ok: true,
      action: "acquire",
      lun: mapIscsiLunRow(updated!),
      leaseExpiresAt: new Date(expiresAt).toISOString(),
    };
  }

  if (d.action === "renew") {
    if (!lun.readOnly && hasActiveLease && lun.activeInitiatorIqn !== initiatorIqn) {
      throw new ControlPlaneError(
        `Exclusive RW lease conflict: LUN '${lun.name}' is currently locked by '${lun.activeInitiatorIqn}'`,
        409,
        "LEASE_CONFLICT",
      );
    }
    if (!lun.readOnly && (!hasActiveLease || lun.activeInitiatorIqn !== initiatorIqn)) {
      throw new ControlPlaneError(
        `No active lease held by '${initiatorIqn}' on LUN '${lun.name}' to renew`,
        409,
        "LEASE_EXPIRED",
      );
    }

    const expiresAt = now + d.ttlSeconds * 1000;
    await deps.db
      .update(schema.iscsiLuns)
      .set({
        activeInitiatorIqn: initiatorIqn,
        activeLeaseExpiresAt: expiresAt,
        telemetryJson: JSON.stringify(mergedTel),
        updatedAt: now,
      })
      .where(eq(schema.iscsiLuns.id, lun.id));

    const [updated] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lun.id)).limit(1);
    return {
      ok: true,
      action: "renew",
      lun: mapIscsiLunRow(updated!),
      leaseExpiresAt: new Date(expiresAt).toISOString(),
    };
  }

  // action === "release"
  if (hasActiveLease && lun.activeInitiatorIqn !== initiatorIqn && !isInstanceAdmin(principal)) {
    throw new ControlPlaneError(
      `Cannot release lease held by another initiator ('${lun.activeInitiatorIqn}')`,
      409,
      "LEASE_CONFLICT",
    );
  }

  await deps.db
    .update(schema.iscsiLuns)
    .set({
      activeInitiatorIqn: null,
      activeLeaseExpiresAt: null,
      telemetryJson: JSON.stringify(mergedTel),
      updatedAt: now,
    })
    .where(eq(schema.iscsiLuns.id, lun.id));

  await auditGateway(
    deps,
    principal,
    "gateway:iscsi_lease_released",
    `${lun.iqn} (${initiatorIqn})`,
    "ok",
    { lunId: lun.id, initiatorIqn },
    lun.organizationId ?? null,
  );

  const [updated] = await deps.db.select().from(schema.iscsiLuns).where(eq(schema.iscsiLuns.id, lun.id)).limit(1);
  return {
    ok: true,
    action: "release",
    lun: mapIscsiLunRow(updated!),
    leaseExpiresAt: null,
  };
}
