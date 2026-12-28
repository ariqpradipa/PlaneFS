import { z } from "zod";

export * from "./permissions.js";

export const registrationModeSchema = z.enum(["invite_only", "closed", "open", "sso_only"]);
export type RegistrationMode = z.infer<typeof registrationModeSchema>;

export const deploymentProfileSchema = z.enum([
  "cloudflare-free",
  "cloudflare-free-r2",
  "cloudflare-free-vps",
  "cloudflare-paid",
  "docker",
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

export const addProcessorNodeSchema = z.object({
  name: z.string().min(1).max(100),
  kind: z.enum(["vps", "cloudflare-container", "local-bot-api", "docker-sidecar"]).default("vps"),
  baseUrl: z.string().url(),
  cfAccessClientId: z.string().optional().nullable(),
  cfAccessClientSecret: z.string().optional().nullable(),
  supportsMtproto: z.boolean().default(true),
  supportsThumbnails: z.boolean().default(true),
  maxChunkBytes: z.number().int().positive().default(512 * 1024 * 1024),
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
] as const;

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
];

export const WORKSPACE_ADMIN_MAX_PERMISSIONS: readonly PlanefsScopePermission[] = [
  ...MEMBER_MAX_PERMISSIONS,
  "workspaces:members",
  "buckets:write",
  "buckets:delete",
  "buckets:policy",
  "audit:read",
  "mcp:manage",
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
