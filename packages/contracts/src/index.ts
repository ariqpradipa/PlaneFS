import { z } from "zod";

export * from "./permissions.js";
export * from "./cors.js";

export interface PaginationMetaDTO {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
  hasNext: boolean;
  hasPrev: boolean;
}

export interface PaginationQueryParams {
  page?: number;
  pageSize?: number;
  search?: string;
}

export const registrationModeSchema = z.enum(["invite_only", "closed", "open", "sso_only"]);
export type RegistrationMode = z.infer<typeof registrationModeSchema>;

export const deploymentProfileSchema = z.enum([
  "cloudflare-free",
  "cloudflare-free-r2",
  "cloudflare-free-vps",
  "cloudflare-paid",
  "docker",
  "systemd",
]);
export type DeploymentProfile = z.infer<typeof deploymentProfileSchema>;

export const s3KeyScopeRuleSchema = z.object({
  bucket: z.string().min(1), // "*" or exact bucket name or glob like "media-*"
  prefix: z.string().default("*"), // "*" or "backups/*"
  actions: z.array(z.enum(["read", "write", "delete", "list", "admin"])).min(1),
});
export type S3KeyScopeRule = z.infer<typeof s3KeyScopeRuleSchema>;

export const createS3KeySchema = z.object({
  label: z.string().min(1).max(120),
  ownerType: z.enum(["user", "organization"]).default("user"),
  organizationId: z.string().optional().nullable(),
  scopes: z.array(s3KeyScopeRuleSchema).min(1).default([{ bucket: "*", prefix: "*", actions: ["read", "write", "delete", "list"] }]),
  expiresAt: z.number().int().positive().optional().nullable(),
});

export const createBucketSchema = z.object({
  name: z
    .string()
    .min(3)
    .max(63)
    .regex(/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/, "Must be a valid DNS-compliant S3 bucket name (no underscores or uppercase)")
    .refine((v) => !v.includes(".."), "Cannot contain consecutive periods")
    .refine((v) => !/^\d+\.\d+\.\d+\.\d+$/.test(v), "Cannot be formatted as an IP address"),
  ownerType: z.enum(["user", "organization"]).default("user"),
  organizationId: z.string().optional().nullable(),
  teamId: z.string().optional().nullable(),
  storagePoolId: z.string().optional().nullable(),
  versioning: z.enum(["disabled", "enabled", "suspended"]).default("disabled"),
  encryptionEnabled: z.boolean().default(true),
  dedupEnabled: z.boolean().default(false),
  inlineThresholdBytes: z.number().int().min(0).max(65536).default(16384),
  replicationFactor: z.number().int().min(1).max(3).default(1),
});

export const addTelegramBotSchema = z.object({
  poolId: z.string().min(1),
  token: z.string().min(10),
  label: z.string().max(100).optional(),
  maxConcurrency: z.number().int().min(1).max(16).default(4),
  weight: z.number().int().min(1).max(100).default(10),
});

export const addTelegramChannelSchema = z.object({
  poolId: z.string().min(1),
  chatId: z.string().min(1),
  title: z.string().min(1).max(160),
  role: z.enum(["primary", "replica", "manifest"]).default("primary"),
});

export const createStoragePoolSchema = z.object({
  name: z.string().trim().min(1).max(120),
  scope: z.enum(["system", "organization"]).default("system"),
  organizationId: z.string().min(1).optional().nullable(),
  transportMode: z
    .enum(["bot_api", "public_bot_api", "local_bot_api", "mtproto_engine", "memory"])
    .default("bot_api"),
  /** null/"auto" = inherit highest-priority healthy processor node; "direct" = always use api.telegram.org (16 MiB Cloudflare-direct); or a specific processor_nodes.id */
  processorNodeId: z.string().trim().min(1).max(120).nullable().optional(),
  chunkSizeBytes: z
    .number()
    .int()
    .refine((v) => v === 0 || (v >= 64 * 1024 && v <= 512 * 1024 * 1024), {
      message: "chunkSizeBytes must be 0 (auto) or between 64 KiB and 512 MiB",
    })
    .default(0),
  isDefault: z.boolean().default(false),
});
export type CreateStoragePoolInput = z.infer<typeof createStoragePoolSchema>;

export const updateStoragePoolSchema = z.object({
  name: z.string().min(1).max(120).optional(),
  transportMode: z
    .enum(["bot_api", "public_bot_api", "local_bot_api", "mtproto_engine", "memory"])
    .optional(),
  /** null or "auto" = global active node; "direct" = Public Bot API (api.telegram.org, 16 MiB); or a specific processor_nodes.id */
  processorNodeId: z.string().trim().min(1).max(120).nullable().optional(),
  /** 0 = Auto (follows transport limit: 16 MiB public Bot API / 64 MiB Local Bot API), or explicit bytes (64 KiB – 512 MiB) */
  chunkSizeBytes: z
    .number()
    .int()
    .refine((v) => v === 0 || (v >= 64 * 1024 && v <= 512 * 1024 * 1024), {
      message: "chunkSizeBytes must be 0 (auto) or between 64 KiB and 512 MiB",
    })
    .optional(),
  isDefault: z.boolean().optional(),
});

export const addProcessorNodeSchema = z.object({
  name: z.string().min(1).max(100),
  kind: z.enum(["vps", "cloudflare-container", "local-bot-api", "docker-sidecar"]).default("vps"),
  baseUrl: z.string().url(),
  cfAccessClientId: z.string().optional().nullable(),
  cfAccessClientSecret: z.string().optional().nullable(),
  supportsMtproto: z.boolean().default(true),
  supportsThumbnails: z.boolean().default(true),
  maxChunkBytes: z.number().int().min(64 * 1024).max(2000 * 1024 * 1024).default(64 * 1024 * 1024),
  priority: z.number().int().min(1).max(100).default(10),
});

export const updateSystemSettingsSchema = z.object({
  registrationMode: registrationModeSchema.optional(),
  allowByoOrgPools: z.boolean().optional(),
  enforceBucketPrefix: z.boolean().optional(),
  r2CacheEnabled: z.boolean().optional(),
  r2CacheCapBytes: z.number().int().min(0).max(10 * 1024 * 1024 * 1024).optional(),
  r2EvictionPolicy: z.enum(["lru", "lfu", "ttl"]).optional(),
  defaultInlineThresholdBytes: z.number().int().min(0).max(65536).optional(),
  defaultEncryptionEnabled: z.boolean().optional(),
  s3PublicEndpoint: z.string().optional().nullable(),
  virtualHostedStyleEnabled: z.boolean().optional(),
  turnstileSiteKey: z.string().optional().nullable(),
});

export const updateQuotaSchema = z.object({
  ownerType: z.enum(["user", "organization"]),
  ownerId: z.string().min(1),
  maxTelegramBytes: z.number().int().min(0),
  maxR2CacheBytes: z.number().int().min(0),
  maxBuckets: z.number().int().min(0),
  maxDailyEgressBytes: z.number().int().min(0),
});

// ============================================================================
// Enterprise Scoped Access Tiers, Permissions, Management API & MCP Contracts
// ============================================================================

export const accessTierSchema = z.enum(["instance_admin", "workspace_admin", "member"]);
export type AccessTier = z.infer<typeof accessTierSchema>;

export const ALL_SCOPE_PERMISSIONS = [
  "system:read",
  "system:write",
  "users:read",
  "users:manage",
  "workspaces:read",
  "workspaces:manage",
  "workspaces:members",
  "buckets:read",
  "buckets:write",
  "buckets:delete",
  "buckets:policy",
  "objects:read",
  "objects:write",
  "objects:delete",
  "objects:presign",
  "objects:stream",
  "s3keys:read",
  "s3keys:manage",
  "telegram:read",
  "telegram:manage",
  "infra:read",
  "infra:manage",
  "audit:read",
  "security:manage",
  "mcp:manage",
  "gateway:read",
  "gateway:manage",
] as const;

export const PLANEFS_SCOPE_PERMISSIONS = ALL_SCOPE_PERMISSIONS;

export const scopePermissionSchema = z.enum(ALL_SCOPE_PERMISSIONS);
export type PlanefsScopePermission = z.infer<typeof scopePermissionSchema>;

export const READ_ONLY_PERMISSIONS: readonly PlanefsScopePermission[] = [
  "system:read",
  "users:read",
  "workspaces:read",
  "buckets:read",
  "objects:read",
  "objects:presign",
  "objects:stream",
  "s3keys:read",
  "telegram:read",
  "infra:read",
  "audit:read",
  "gateway:read",
];

export const MEMBER_MAX_PERMISSIONS: readonly PlanefsScopePermission[] = [
  "workspaces:read",
  "buckets:read",
  "objects:read",
  "objects:write",
  "objects:delete",
  "objects:presign",
  "objects:stream",
  "s3keys:read",
  "s3keys:manage",
  "gateway:read",
];

export const WORKSPACE_ADMIN_MAX_PERMISSIONS: readonly PlanefsScopePermission[] = [
  ...MEMBER_MAX_PERMISSIONS,
  "workspaces:members",
  "buckets:write",
  "buckets:delete",
  "buckets:policy",
  "audit:read",
  "mcp:manage",
  "gateway:manage",
];

export const INSTANCE_ADMIN_MAX_PERMISSIONS: readonly PlanefsScopePermission[] = [...ALL_SCOPE_PERMISSIONS];

export const TIER_MAX_PERMISSIONS: Record<AccessTier, readonly PlanefsScopePermission[]> = {
  instance_admin: INSTANCE_ADMIN_MAX_PERMISSIONS,
  workspace_admin: WORKSPACE_ADMIN_MAX_PERMISSIONS,
  member: MEMBER_MAX_PERMISSIONS,
};

export const scopedTokenPolicySchema = z.object({
  kind: z.enum(["mcp", "api"]).default("mcp"),
  tier: accessTierSchema,
  organizationId: z.string().min(1).nullable().optional(),
  allowedBuckets: z.array(z.string().min(1).max(63)).max(64).optional(),
  allowedPrefixes: z.array(z.string().min(1).max(256)).max(64).optional(),
  permissions: z.array(scopePermissionSchema).min(1),
  readOnly: z.boolean().default(false),
});
export type ScopedTokenPolicy = z.infer<typeof scopedTokenPolicySchema>;

export const createScopedTokenSchema = z.object({
  name: z.string().min(1).max(120),
  kind: z.enum(["mcp", "api"]).default("mcp"),
  tier: accessTierSchema.default("member"),
  organizationId: z.string().min(1).nullable().optional(),
  allowedBuckets: z.array(z.string().min(1).max(63)).max(64).optional(),
  allowedPrefixes: z.array(z.string().min(1).max(256)).max(64).optional(),
  permissions: z.array(scopePermissionSchema).optional(),
  readOnly: z.boolean().default(false),
  expiresInSeconds: z.number().int().min(60).max(365 * 24 * 60 * 60).nullable().optional(),
});
export type CreateScopedTokenInput = z.infer<typeof createScopedTokenSchema>;

export interface ScopedTokenDTO {
  id: string;
  name: string;
  prefix: string;
  start: string;
  kind: "mcp" | "api";
  tier: AccessTier;
  organizationId: string | null;
  allowedBuckets: string[];
  allowedPrefixes: string[];
  permissions: PlanefsScopePermission[];
  readOnly: boolean;
  enabled: boolean;
  ownerUserId: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface WhoAmIDTO {
  userId: string;
  email: string;
  name: string;
  instanceRole: "admin" | "user";
  effectiveTier: AccessTier;
  activeOrganizationId: string | null;
  activeOrganizationRole: string | null;
  authMethod: "session" | "api_key" | "mcp_token";
  tokenId: string | null;
  readOnly: boolean;
  allowedBuckets: string[] | null;
  allowedPrefixes: string[] | null;
  permissions: PlanefsScopePermission[];
  workspaces: Array<{
    id: string;
    name: string;
    slug: string;
    role: string;
  }>;
}

export interface WorkspaceSummaryDTO {
  id: string;
  name: string;
  slug: string;
  logo: string | null;
  myRole: string | null;
  memberCount: number;
  bucketCount: number;
  usedTelegramBytes: number;
  maxTelegramBytes: number;
  createdAt: string;
}

export interface WorkspaceMemberDTO {
  id: string;
  userId: string;
  email: string;
  name: string;
  role: string;
  banned: boolean;
  createdAt: string;
}

export interface AdminUserDTO {
  id: string;
  name: string;
  email: string;
  role: string;
  banned: boolean;
  banReason: string | null;
  emailVerified: boolean;
  twoFactorEnabled: boolean;
  workspaceCount: number;
  bucketCount: number;
  usedTelegramBytes: number;
  createdAt: string;
}

export interface SystemStatusDTO {
  initialized: boolean;
  deploymentProfile: DeploymentProfile;
  registrationMode: RegistrationMode;
  capabilities: {
    hasD1: boolean;
    hasDurableObjects: boolean;
    hasKv: boolean;
    hasR2: boolean;
    hasQueues: boolean;
    hasWorkflows: boolean;
    hasContainers: boolean;
    hasExternalProcessor: boolean;
    hasTurnstile: boolean;
    hasTelegramOidc: boolean;
    hasCfAccess: boolean;
    maxSingleRequestBytes: number;
    recommendedPartSizeBytes: number;
    databaseDialect: "sqlite" | "pg";
    transportMode: "telegram" | "memory";
  };
  version: string;
  s3Endpoint: string;
  region: string;
  securityPosture?: {
    pqcReady: boolean;
    kemAlgorithm: string;
    signatureAlgorithm: string;
    bulkCipher: string;
    kdfAlgorithm: string;
    transportPqc: string;
    defaultObjectEncryption: boolean;
    auditChainEnabled: boolean;
    ssrfProtectionEnabled: boolean;
    csrfProtectionEnabled: boolean;
    kemPublicKeyFingerprint?: string;
    dsaPublicKeyFingerprint?: string;
  };
}

export interface ChunkMapEntryDTO {
  partNumber: number;
  chunkIndex: number;
  chunkHash: string;
  logicalOffset: number;
  logicalLength: number;
  plaintextSize: number;
  storedSize: number;
  cipherSpec: string;
  isHotInR2: boolean;
  replicas: Array<{
    id: string;
    channelId: string;
    channelTitle?: string;
    channelRole?: string;
    messageId: number;
    botId: string;
    botUsername?: string;
    fileUniqueId: string;
  }>;
}

export interface ObjectDetailDTO {
  bucket: string;
  key: string;
  versionId: string;
  size: number;
  etag: string;
  contentType: string;
  lastModified: string;
  isInline: boolean;
  isHotInR2: boolean;
  encryptionAlgorithm: string | null;
  metadata: Record<string, string>;
  tags: Record<string, string>;
  checksums: Record<string, string>;
  chunks: ChunkMapEntryDTO[];
  versions: Array<{
    versionId: string;
    size: number;
    etag: string;
    isLatest: boolean;
    isDeleteMarker: boolean;
    createdAt: string;
  }>;
}

export interface OverviewMetricsDTO {
  totalTelegramBytes: number;
  totalLogicalBytes: number;
  totalObjects: number;
  totalChunks: number;
  totalBuckets: number;
  r2CacheBytes: number;
  r2CacheCapBytes: number;
  r2CacheHitRatio: number;
  telegramToR2Ratio: number;
  botsTotal: number;
  botsHealthy: number;
  botsInFloodWait: number;
  processorNodesTotal: number;
  processorNodesHealthy: number;
  trafficSeries: Array<{
    bucket: string;
    telegramEgressBytes: number;
    r2CacheEgressBytes: number;
    ingressBytes: number;
    s3Ops: number;
  }>;
  botPool: Array<{
    id: string;
    username: string;
    label: string;
    status: "healthy" | "floodwait" | "disabled" | "error";
    floodWaitRemainingSec: number;
    requestsLastMinute: number;
    totalBytesTransferred: number;
  }>;
  recentEvents: Array<{
    id: string;
    action: string;
    actor: string;
    target: string;
    status: "ok" | "warn" | "error";
    createdAt: string;
    details?: string;
  }>;
  quota?: {
    usedTelegramBytes: number;
    maxTelegramBytes: number;
    usedR2CacheBytes: number;
    maxR2CacheBytes: number;
    usedBuckets: number;
    maxBuckets: number;
  };
}

// ============================================================================
// Multi-Protocol Gateway Control Plane (FUSE, WebDAV, NFSv4.1, SMB3, iSCSI)
// ============================================================================

export const gatewayProtocolKindSchema = z.enum(["fuse", "webdav", "nfs", "smb", "iscsi"]);
export type GatewayProtocolKind = z.infer<typeof gatewayProtocolKindSchema>;

export const gatewayCredentialKindSchema = z.enum(["webdav", "smb", "iscsi_chap", "nfs_mtls"]);
export type GatewayCredentialKind = z.infer<typeof gatewayCredentialKindSchema>;

export const gatewaySupportLevelSchema = z.enum(["native", "client_side", "requires_vps_or_docker"]);
export type GatewaySupportLevel = z.infer<typeof gatewaySupportLevelSchema>;

export const nfsSquashModeSchema = z.enum(["all_squash", "root_squash", "no_root_squash"]);
export type NfsSquashMode = z.infer<typeof nfsSquashModeSchema>;

export const iscsiLeaseActionSchema = z.enum(["acquire", "renew", "release"]);
export type IscsiLeaseAction = z.infer<typeof iscsiLeaseActionSchema>;

export const iscsiLunTelemetrySchema = z.object({
  dirtyBytes: z.number().int().min(0).default(0),
  walUtilizationPct: z.number().min(0).max(100).default(0),
  flushLagSecs: z.number().min(0).default(0),
  liveBlocks: z.number().int().min(0).default(0),
  totalSlabs: z.number().int().min(0).default(0),
});
export type IscsiLunTelemetryDTO = z.infer<typeof iscsiLunTelemetrySchema>;

export const gatewayProtocolAvailabilitySchema = z.object({
  protocol: gatewayProtocolKindSchema,
  supported: gatewaySupportLevelSchema,
  requiresVpsOrDocker: z.boolean(),
  requiresLocalNvmeWal: z.boolean(),
  defaultPort: z.number().int().nullable(),
  transportHint: z.string(),
  notes: z.string(),
});
export type GatewayProtocolAvailabilityDTO = z.infer<typeof gatewayProtocolAvailabilitySchema>;

export const gatewaySummarySchema = z.object({
  deploymentProfile: deploymentProfileSchema,
  s3Endpoint: z.string(),
  protocols: z.array(gatewayProtocolAvailabilitySchema),
  counts: z.object({
    credentials: z.number().int().min(0),
    nfsExports: z.number().int().min(0),
    iscsiLuns: z.number().int().min(0),
    iscsiSnapshots: z.number().int().min(0),
  }),
});
export type GatewaySummaryDTO = z.infer<typeof gatewaySummarySchema>;

export const gatewayCredentialSchema = z.object({
  id: z.string(),
  kind: gatewayCredentialKindSchema,
  label: z.string(),
  username: z.string(),
  bucket: z.string(),
  prefix: z.string(),
  readOnly: z.boolean(),
  enabled: z.boolean(),
  allowedCidrs: z.array(z.string()),
  ownerType: z.enum(["user", "organization"]),
  userId: z.string(),
  organizationId: z.string().nullable(),
  certFingerprintSha256: z.string().nullable(),
  createdAt: z.string(),
  expiresAt: z.string().nullable(),
  revokedAt: z.string().nullable(),
});
export type GatewayCredentialDTO = z.infer<typeof gatewayCredentialSchema>;

export const createGatewayCredentialSchema = z.object({
  kind: gatewayCredentialKindSchema,
  label: z.string().trim().min(1).max(120),
  username: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/, "Username must be alphanumeric with optional ., _, -")
    .optional(),
  bucket: z.string().trim().min(1, "Bucket name is required").max(63),
  prefix: z.string().trim().min(1, "Prefix must be non-empty (use '/' for bucket root)").max(512).default("/"),
  readOnly: z.boolean().default(false),
  allowedCidrs: z.array(z.string().trim().min(1)).max(64).default([]),
  certFingerprintSha256: z.string().trim().optional().nullable(),
  ownerType: z.enum(["user", "organization"]).optional(),
  organizationId: z.string().min(1).optional().nullable(),
  expiresAt: z.number().int().positive().optional().nullable(),
});
export type CreateGatewayCredentialInput = z.infer<typeof createGatewayCredentialSchema>;

export const updateGatewayCredentialSchema = z.object({
  label: z.string().trim().min(1).max(120).optional(),
  enabled: z.boolean().optional(),
  readOnly: z.boolean().optional(),
  allowedCidrs: z.array(z.string().trim().min(1)).max(64).optional(),
});
export type UpdateGatewayCredentialInput = z.infer<typeof updateGatewayCredentialSchema>;

export const nfsExportSchema = z.object({
  id: z.string(),
  name: z.string(),
  exportPath: z.string(),
  bucket: z.string(),
  prefix: z.string(),
  readOnly: z.boolean(),
  allowedCidrs: z.array(z.string()),
  squashMode: nfsSquashModeSchema,
  requireTls: z.boolean(),
  portmapCompat: z.boolean(),
  enabled: z.boolean(),
  ownerType: z.enum(["user", "organization"]),
  organizationId: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type NfsExportDTO = z.infer<typeof nfsExportSchema>;

export const createNfsExportSchema = z.object({
  name: z.string().trim().min(1).max(120),
  exportPath: z
    .string()
    .trim()
    .min(1)
    .max(256)
    .refine((v) => v.startsWith("/"), "NFS exportPath must start with '/'"),
  bucket: z.string().trim().min(1, "Bucket name is required").max(63),
  prefix: z.string().trim().min(1, "Prefix must be non-empty (use '/' for bucket root)").max(512).default("/"),
  readOnly: z.boolean().default(false),
  allowedCidrs: z.array(z.string().trim().min(1)).max(64).default([]),
  squashMode: nfsSquashModeSchema.default("all_squash"),
  requireTls: z.boolean().default(true),
  portmapCompat: z.boolean().default(false),
  enabled: z.boolean().default(true),
  ownerType: z.enum(["user", "organization"]).optional(),
  organizationId: z.string().min(1).optional().nullable(),
});
export type CreateNfsExportInput = z.infer<typeof createNfsExportSchema>;

export const updateNfsExportSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  exportPath: z
    .string()
    .trim()
    .min(1)
    .max(256)
    .refine((v) => v.startsWith("/"), "NFS exportPath must start with '/'")
    .optional(),
  prefix: z.string().trim().min(1).max(512).optional(),
  readOnly: z.boolean().optional(),
  allowedCidrs: z.array(z.string().trim().min(1)).max(64).optional(),
  squashMode: nfsSquashModeSchema.optional(),
  requireTls: z.boolean().optional(),
  portmapCompat: z.boolean().optional(),
  enabled: z.boolean().optional(),
});
export type UpdateNfsExportInput = z.infer<typeof updateNfsExportSchema>;

export const iscsiLunSchema = z.object({
  id: z.string(),
  name: z.string(),
  iqn: z.string(),
  lunNumber: z.number().int().min(0),
  bucket: z.string(),
  prefix: z.string(),
  sizeBytes: z.number().int().positive(),
  logicalBlockSize: z.number().int().positive(),
  slabSizeBytes: z.number().int().positive(),
  readOnly: z.boolean(),
  walRequired: z.boolean(),
  allowedInitiatorIqns: z.array(z.string()),
  allowedCidrs: z.array(z.string()),
  activeInitiatorIqn: z.string().nullable(),
  activeLeaseExpiresAt: z.string().nullable(),
  generation: z.number().int().min(1),
  enabled: z.boolean(),
  ownerType: z.enum(["user", "organization"]),
  organizationId: z.string().nullable(),
  telemetry: iscsiLunTelemetrySchema,
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type IscsiLunDTO = z.infer<typeof iscsiLunSchema>;

export const MIN_ISCSI_LUN_SIZE_BYTES = 16 * 1024 * 1024; // 16 MiB

export const createIscsiLunSchema = z.object({
  name: z.string().trim().min(1).max(120),
  iqn: z
    .string()
    .trim()
    .min(10)
    .max(223)
    .regex(/^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(?::[a-z0-9._:-]+)?$/i, "Must be a valid RFC 7143 IQN (e.g. iqn.2026-12.dev.planefs:ws:lun)")
    .optional(),
  lunNumber: z.number().int().min(0).max(255).default(0),
  bucket: z.string().trim().min(1, "Bucket name is required").max(63),
  prefix: z.string().trim().min(1, "Prefix must be non-empty (use '/' for bucket root)").max(512).default("/"),
  sizeBytes: z.number().int().min(MIN_ISCSI_LUN_SIZE_BYTES, "iSCSI LUN sizeBytes must be at least 16 MiB (16777216 bytes)"),
  logicalBlockSize: z.union([z.literal(512), z.literal(4096)]).default(4096),
  slabSizeBytes: z.number().int().min(65536).max(64 * 1024 * 1024).default(4 * 1024 * 1024),
  readOnly: z.boolean().default(false),
  walRequired: z.boolean().optional(),
  allowedInitiatorIqns: z.array(z.string().trim().min(1)).max(64).default([]),
  allowedCidrs: z.array(z.string().trim().min(1)).max(64).default([]),
  enabled: z.boolean().default(true),
  ownerType: z.enum(["user", "organization"]).optional(),
  organizationId: z.string().min(1).optional().nullable(),
});
export type CreateIscsiLunInput = z.infer<typeof createIscsiLunSchema>;

export const updateIscsiLunSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  lunNumber: z.number().int().min(0).max(255).optional(),
  prefix: z.string().trim().min(1).max(512).optional(),
  sizeBytes: z.number().int().min(MIN_ISCSI_LUN_SIZE_BYTES).optional(),
  readOnly: z.boolean().optional(),
  walRequired: z.boolean().optional(),
  allowedInitiatorIqns: z.array(z.string().trim().min(1)).max(64).optional(),
  allowedCidrs: z.array(z.string().trim().min(1)).max(64).optional(),
  enabled: z.boolean().optional(),
});
export type UpdateIscsiLunInput = z.infer<typeof updateIscsiLunSchema>;

export const iscsiSnapshotSchema = z.object({
  id: z.string(),
  lunId: z.string(),
  name: z.string(),
  generation: z.number().int().min(1),
  sizeBytes: z.number().int().positive(),
  createdAt: z.string(),
});
export type IscsiSnapshotDTO = z.infer<typeof iscsiSnapshotSchema>;

export const createIscsiSnapshotSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
});
export type CreateIscsiSnapshotInput = z.infer<typeof createIscsiSnapshotSchema>;

export const iscsiLeaseRequestSchema = z.object({
  action: iscsiLeaseActionSchema,
  initiatorIqn: z.string().trim().min(3).max(223),
  ttlSeconds: z.number().int().min(10).max(3600).default(60),
  telemetry: iscsiLunTelemetrySchema.partial().optional(),
});
export type IscsiLeaseRequestInput = z.infer<typeof iscsiLeaseRequestSchema>;

export interface GatewaySyncSmbUserDTO {
  credentialId: string;
  username: string;
  label: string;
  ntHashHex: string;
  bucket: string;
  prefix: string;
  readOnly: boolean;
  allowedCidrs: string[];
  ownerType: "user" | "organization";
  userId: string;
  organizationId: string | null;
}

export interface GatewaySyncNfsMtlsClientDTO {
  credentialId: string;
  username: string;
  label: string;
  certFingerprintSha256: string;
  bucket: string;
  prefix: string;
  readOnly: boolean;
  allowedCidrs: string[];
  ownerType: "user" | "organization";
  userId: string;
  organizationId: string | null;
}

export interface GatewaySyncIscsiChapDTO {
  credentialId: string;
  username: string;
  label: string;
  targetSecret: string;
  initiatorSecret: string;
  bucket: string;
  prefix: string;
  readOnly: boolean;
  allowedCidrs: string[];
  ownerType: "user" | "organization";
  userId: string;
  organizationId: string | null;
}

export interface GatewaySyncBundleDTO {
  generatedAt: string;
  deploymentProfile: DeploymentProfile;
  s3Endpoint: string;
  smbUsers: GatewaySyncSmbUserDTO[];
  nfsMtlsClients: GatewaySyncNfsMtlsClientDTO[];
  nfsExports: NfsExportDTO[];
  iscsiChapCredentials: GatewaySyncIscsiChapDTO[];
  iscsiLuns: Array<
    IscsiLunDTO & {
      chapCredentials: GatewaySyncIscsiChapDTO[];
    }
  >;
}

// ============================================================================
// Built-In Storage Migrations, Re-Chunking, Replication Repair & Scrub Contracts
// ============================================================================

export const storageMigrationKindSchema = z.enum([
  "rechunk",
  "pool_migrate",
  "replicate_repair",
  "verify_scrub",
]);
export type StorageMigrationKind = z.infer<typeof storageMigrationKindSchema>;

export const storageMigrationStatusSchema = z.enum([
  "queued",
  "running",
  "paused",
  "completed",
  "completed_with_errors",
  "cancelled",
  "failed",
]);
export type StorageMigrationStatus = z.infer<typeof storageMigrationStatusSchema>;

export const storageMigrationItemStatusSchema = z.enum([
  "pending",
  "running",
  "completed",
  "skipped",
  "failed",
]);
export type StorageMigrationItemStatus = z.infer<typeof storageMigrationItemStatusSchema>;

export const storageMigrationGcModeSchema = z.enum(["deferred", "immediate"]);
export type StorageMigrationGcMode = z.infer<typeof storageMigrationGcModeSchema>;

export const createStorageMigrationSchema = z.object({
  kind: storageMigrationKindSchema,
  bucket: z.string().trim().min(1).max(63),
  prefix: z.string().max(512).default(""),
  targetPoolId: z.string().trim().min(1).max(120).optional().nullable(),
  /** Target chunk size in bytes (64 KiB – 512 MiB). Omit to use target pool's effective chunk size. */
  targetChunkBytes: z
    .number()
    .int()
    .min(64 * 1024)
    .max(512 * 1024 * 1024)
    .optional()
    .nullable(),
  /** Target replication factor (1–3). Omit to inherit bucket's current replicationFactor. */
  targetReplicationFactor: z.number().int().min(1).max(3).optional().nullable(),
  /** For replicate_repair: remove excess replicas when a chunk has more replicas than targetReplicationFactor */
  pruneExcessReplicas: z.boolean().default(false),
  /** Also migrate historical non-latest object versions (for versioned buckets) */
  includeNonLatestVersions: z.boolean().default(false),
  /** Re-read & cryptographically verify SHA-256 of newly written chunks before swapping object pointers */
  verifyAfterWrite: z.boolean().default(true),
  /** Automatically switch bucket.storagePoolId (and bucket.replicationFactor) on zero-error completion */
  switchBucketPoolOnComplete: z.boolean().default(false),
  /** "deferred" marks replaced chunks pending_gc (15m grace window); "immediate" triggers GC deleteMessage sweep on completion */
  gcMode: storageMigrationGcModeSchema.default("deferred"),
  /** Concurrent objects processed per step (1–8; default 1 keeps RAM & VPS local disk O(1)) */
  concurrency: z.number().int().min(1).max(8).default(1),
});
export type CreateStorageMigrationInput = z.infer<typeof createStorageMigrationSchema>;

export interface StorageMigrationWarningDTO {
  severity: "info" | "warn" | "blocker";
  code: string;
  message: string;
}

export interface StorageMigrationPlanDTO {
  kind: StorageMigrationKind;
  bucketId: string;
  bucketName: string;
  prefix: string;
  sourcePoolId: string;
  sourcePoolName: string;
  targetPoolId: string;
  targetPoolName: string;
  targetTransportKind: string;
  targetTransportMaxChunkBytes: number;
  effectiveTargetChunkBytes: number;
  targetReplicationFactor: number;
  canStart: boolean;
  totalScannedVersions: number;
  eligibleObjects: number;
  alreadyCompliantObjects: number;
  inlineSkippedObjects: number;
  sseCSkippedObjects: number;
  eligibleBytes: number;
  estimatedSourceChunks: number;
  estimatedTargetChunks: number;
  largestSourceChunkBytes: number;
  warnings: StorageMigrationWarningDTO[];
}

export interface StorageMigrationJobDTO {
  id: string;
  kind: StorageMigrationKind;
  status: StorageMigrationStatus;
  bucketId: string;
  bucketName: string;
  prefix: string;
  sourcePoolId: string | null;
  targetPoolId: string | null;
  targetChunkBytes: number | null;
  targetReplicationFactor: number | null;
  pruneExcessReplicas: boolean;
  includeNonLatestVersions: boolean;
  verifyAfterWrite: boolean;
  switchBucketPoolOnComplete: boolean;
  gcMode: StorageMigrationGcMode;
  concurrency: number;
  totalObjects: number;
  processedObjects: number;
  migratedObjects: number;
  skippedObjects: number;
  failedObjects: number;
  totalBytes: number;
  processedBytes: number;
  progressPct: number;
  bytesPerSecond: number;
  elapsedSeconds: number;
  etaSeconds: number | null;
  estimatedCompletionAt: number | null;
  currentItemKey: string | null;
  sourceChunksReplaced: number;
  targetChunksCreated: number;
  gcDeletedChunks: number;
  gcDeletedMessages: number;
  lastError: string | null;
  createdByUserId: string | null;
  organizationId: string | null;
  startedAt: number | null;
  completedAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface StorageMigrationItemDTO {
  id: string;
  jobId: string;
  versionId: string;
  key: string;
  sizeBytes: number;
  status: StorageMigrationItemStatus;
  reason: string | null;
  sourceChunkCount: number;
  targetChunkCount: number;
  sourceMaxChunkBytes: number;
  targetMaxChunkBytes: number;
  bytesMigrated: number;
  verifiedSha256: string | null;
  attempts: number;
  errorMessage: string | null;
  startedAt: number | null;
  completedAt: number | null;
  createdAt: number;
}
