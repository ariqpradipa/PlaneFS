import type {
  AccessTier,
  BucketCorsRule,
  AdminUserDTO,
  CreateStorageMigrationInput,
  GatewayCredentialDTO,
  GatewayCredentialKind,
  GatewaySummaryDTO,
  IscsiLunDTO,
  IscsiSnapshotDTO,
  NfsExportDTO,
  NfsSquashMode,
  ObjectDetailDTO,
  OverviewMetricsDTO,
  PaginationMetaDTO,
  RegistrationMode,
  S3KeyScopeRule,
  ScopedTokenDTO,
  StorageMigrationItemDTO,
  StorageMigrationJobDTO,
  StorageMigrationKind,
  StorageMigrationPlanDTO,
  StorageMigrationStatus,
  SystemStatusDTO,
  PlanefsScopePermission,
  WhoAmIDTO,
  WorkspaceMemberDTO,
  WorkspaceSummaryDTO,
} from "@planefs/contracts";

export type {
  CreateStorageMigrationInput,
  StorageMigrationItemDTO,
  StorageMigrationJobDTO,
  StorageMigrationKind,
  StorageMigrationPlanDTO,
  StorageMigrationStatus,
};

const API_BASE = "/_planefs/api/v1";

export class ApiError extends Error {
  status: number;
  code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !(init.body instanceof FormData) && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: "include",
  });

  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    let code: string | undefined;
    try {
      const errBody = (await res.json()) as { error?: string; message?: string; code?: string };
      msg = errBody.error || errBody.message || msg;
      code = errBody.code;
    } catch {
      // non-json error
    }
    throw new ApiError(msg, res.status, code);
  }

  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

export interface BucketSummaryDTO {
  id: string;
  name: string;
  region: string;
  ownerType: "user" | "organization";
  ownerUserId: string | null;
  ownerOrgId: string | null;
  teamId: string | null;
  storagePoolId: string | null;
  versioningStatus: "disabled" | "enabled" | "suspended";
  encryptionEnabled: boolean;
  dedupEnabled: boolean;
  inlineThresholdBytes: number;
  replicationFactor: number;
  /** Stored S3 CORS rules (JSON) as returned by the bucket listing; use getBucketCors for parsed rules. */
  corsJson?: string | null;
  createdAt: number;
  objectCount: number;
  totalBytes: number;
  r2CachedBytes: number;
}

export interface BucketCorsDTO {
  bucket: string;
  configured: boolean;
  rules: BucketCorsRule[];
}

export interface ObjectListEntryDTO {
  key: string;
  name: string;
  versionId: string;
  size: number;
  etag: string;
  contentType: string;
  lastModified: string;
  isInline: boolean;
  isHotInR2: boolean;
  chunkCount: number;
  encrypted: boolean;
}

export interface ObjectListResponseDTO {
  bucket: string;
  prefix: string;
  folders: Array<{ prefix: string; name: string }>;
  objects: ObjectListEntryDTO[];
  totalFolders?: number;
  totalObjects?: number;
  pagination: PaginationMetaDTO;
}

export interface ObjectVerifyResultDTO {
  ok: boolean;
  sizeVerified: boolean;
  bytesChecked: number;
  etagMatch: boolean;
  sha256: string;
}

export interface TelegramBotDTO {
  id: string;
  poolId: string;
  label: string;
  username: string;
  tokenHint: string;
  enabled: boolean;
  weight: number;
  maxConcurrency: number;
  floodWaitUntil: number;
  totalBytesTransferred: number;
  lastHealthStatus: string;
  lastHealthCheckAt: number | null;
}

export interface TelegramChannelDTO {
  id: string;
  poolId: string;
  chatId: string;
  title: string;
  role: "primary" | "replica" | "manifest";
  chunkCount?: number;
  storedBytes?: number;
  lastVerifiedAt: number | null;
  createdAt: number;
}

export interface StoragePoolDTO {
  id: string;
  name: string;
  scope: string;
  isDefault: boolean;
  transportMode: string;
  processorNodeId?: string | null;
  resolvedNodeId?: string | null;
  transportError?: string | null;
  chunkSizeBytes: number;
  effectiveChunkSizeBytes?: number;
  transportMaxChunkBytes?: number;
  transportKind?: string;
  createdAt: number;
  bots: TelegramBotDTO[];
  channels: TelegramChannelDTO[];
}

export interface ManifestSnapshotDTO {
  id: string;
  channelId: string;
  messageId: number;
  objectCount: number;
  chunkCount: number;
  sizeBytes: number;
  checksumSha256: string;
  createdAt: number;
}

export interface BotProbeResultDTO {
  ok: boolean;
  botId?: string;
  username?: string;
  firstName?: string;
  latencyMs: number;
  error?: string;
}

export interface ChannelProbeResultDTO {
  ok: boolean;
  steps: Array<{
    name: string;
    ok: boolean;
    latencyMs: number;
    detail: string;
  }>;
}

export interface S3AccessKeyDTO {
  accessKeyId: string;
  label: string;
  ownerType: "user" | "organization";
  organizationId: string | null;
  scopes: S3KeyScopeRule[];
  enabled: boolean;
  suspendedByBan: boolean;
  expiresAt: number | null;
  lastUsedAt: number | null;
  createdAt: number;
}

export interface CreatedS3KeyDTO {
  accessKeyId: string;
  secretAccessKey: string;
  label: string;
}

export interface SystemSettingsDTO {
  id: number;
  setupCompleted: boolean;
  bootstrapClaimed: boolean;
  registrationMode: RegistrationMode;
  allowByoOrgPools: boolean;
  enforceBucketPrefix: boolean;
  r2CacheEnabled: boolean;
  r2CacheCapBytes: number;
  r2EvictionPolicy: "lru" | "lfu" | "ttl";
  defaultInlineThresholdBytes: number;
  defaultEncryptionEnabled: boolean;
  s3PublicEndpoint: string | null;
  virtualHostedStyleEnabled: boolean;
  turnstileSiteKey: string | null;
  kekVersion: number;
  updatedAt: number;
}

export interface SystemInvitationDTO {
  id: string;
  email: string;
  role: string;
  invitedByUserId: string | null;
  usedAt: number | null;
  expiresAt: number;
  createdAt: number;
}

export interface TenantQuotaDTO {
  id: string;
  ownerType: "user" | "organization";
  ownerId: string;
  usedTelegramBytes: number;
  maxTelegramBytes: number;
  usedR2CacheBytes: number;
  maxR2CacheBytes: number;
  maxBuckets: number;
  maxDailyEgressBytes: number;
  updatedAt: number;
}

export interface ProcessorNodeDTO {
  id: string;
  name: string;
  kind: "vps" | "cloudflare-container" | "local-bot-api" | "docker-sidecar";
  baseUrl: string;
  enabled: boolean;
  supportsMtproto: boolean;
  supportsThumbnails: boolean;
  maxChunkBytes: number;
  priority: number;
  lastStatus: string;
  lastLatencyMs: number | null;
  lastCheckedAt: number | null;
  hasCfAccessAuth: boolean;
}

export interface AuditLogRowDTO {
  id: string;
  actorUserId: string | null;
  actorEmail: string | null;
  organizationId: string | null;
  action: string;
  target: string;
  status: "ok" | "warn" | "error";
  detailsJson: string | null;
  createdAt: number;
}

export type InitiateUploadResponseDTO =
  | { mode: "single"; putUrl: string; partSize: number; concurrency?: number }
  | { mode: "multipart"; uploadId: string; partSize: number; concurrency: number };

export const api = {
  // System & Setup
  getWhoAmI: () => request<WhoAmIDTO>("/whoami"),
  getSystemStatus: () => request<SystemStatusDTO>("/system/status"),

  // Scoped MCP & Management API Tokens
  listScopedTokens: (params?: {
    kind?: "mcp" | "api";
    organizationId?: string;
    search?: string;
    page?: number;
    pageSize?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.kind) qs.set("kind", params.kind);
    if (params?.organizationId) qs.set("organizationId", params.organizationId);
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ tokens: ScopedTokenDTO[]; pagination: PaginationMetaDTO }>(`/tokens${suffix}`);
  },
  createScopedToken: (payload: {
    name: string;
    kind: "mcp" | "api";
    tier: AccessTier;
    organizationId?: string | null;
    allowedBuckets?: string[];
    allowedPrefixes?: string[];
    permissions?: PlanefsScopePermission[];
    readOnly?: boolean;
    expiresInSeconds?: number | null;
  }) =>
    request<{
      token: ScopedTokenDTO;
      secret: string;
      mcpConfig?: { mcpUrl: string; mcpServers: Record<string, unknown> };
    }>("/tokens", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateScopedToken: (id: string, enabled: boolean) =>
    request<{ ok: boolean }>(`/tokens/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  revokeScopedToken: (id: string) =>
    request<{ ok: boolean }>(`/tokens/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  // Workspaces & Admin Users (Management API)
  listWorkspaces: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ workspaces: WorkspaceSummaryDTO[]; pagination: PaginationMetaDTO }>(`/workspaces${suffix}`);
  },
  listWorkspaceMembers: (
    orgId: string,
    params?: { search?: string; page?: number; pageSize?: number },
  ) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ members: WorkspaceMemberDTO[]; invitations: unknown[]; pagination: PaginationMetaDTO }>(
      `/workspaces/${encodeURIComponent(orgId)}/members${suffix}`,
    );
  },
  listAdminUsers: (params?: string | { search?: string; page?: number; pageSize?: number }) => {
    const opts = typeof params === "string" ? { search: params } : (params ?? {});
    const qs = new URLSearchParams();
    if (opts.search) qs.set("search", opts.search);
    if (opts.page) qs.set("page", String(opts.page));
    if (opts.pageSize) qs.set("pageSize", String(opts.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ users: AdminUserDTO[]; pagination: PaginationMetaDTO }>(`/admin/users${suffix}`);
  },
  setAdminUserRole: (userId: string, role: "admin" | "user") =>
    request<{ ok: boolean; userId: string; role: "admin" | "user" }>(
      `/admin/users/${encodeURIComponent(userId)}/role`,
      { method: "PATCH", body: JSON.stringify({ role }) },
    ),
  completeSetup: (payload: {
    registrationMode: RegistrationMode;
    botTokens?: string[];
    primaryChatId?: string;
    primaryChannelTitle?: string;
    replicaChatId?: string;
    manifestChatId?: string;
    r2CacheEnabled?: boolean;
    r2CacheCapBytes?: number;
    firstBucketName?: string;
    useDemoMemoryPool?: boolean;
  }) =>
    request<{
      ok: boolean;
      bucket: string | null;
      initialS3Key: { accessKeyId: string; secretAccessKey: string };
    }>("/setup/complete", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Overview
  getOverview: () => request<OverviewMetricsDTO>("/overview"),

  // Buckets
  listBuckets: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ buckets: BucketSummaryDTO[]; pagination: PaginationMetaDTO }>(`/buckets${suffix}`);
  },
  createBucket: (payload: {
    name: string;
    ownerType?: "user" | "organization";
    organizationId?: string | null;
    versioning?: "disabled" | "enabled" | "suspended";
    encryptionEnabled?: boolean;
    dedupEnabled?: boolean;
    inlineThresholdBytes?: number;
    replicationFactor?: number;
  }) =>
    request<{ id: string; name: string; createdAt: number }>("/buckets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateBucket: (
    name: string,
    payload: Partial<{
      versioningStatus: "disabled" | "enabled" | "suspended";
      encryptionEnabled: boolean;
      dedupEnabled: boolean;
      inlineThresholdBytes: number;
      replicationFactor: number;
    }>
  ) =>
    request<{ ok: boolean }>(`/buckets/${encodeURIComponent(name)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  getBucketCors: (name: string) => request<BucketCorsDTO>(`/buckets/${encodeURIComponent(name)}/cors`),
  putBucketCors: (name: string, rules: BucketCorsRule[]) =>
    request<BucketCorsDTO>(`/buckets/${encodeURIComponent(name)}/cors`, {
      method: "PUT",
      body: JSON.stringify({ CORSRules: rules }),
    }),
  deleteBucketCors: (name: string) =>
    request<BucketCorsDTO>(`/buckets/${encodeURIComponent(name)}/cors`, { method: "DELETE" }),
  deleteBucket: (name: string, force = false) =>
    request<{ ok: boolean }>(`/buckets/${encodeURIComponent(name)}${force ? "?force=true" : ""}`, {
      method: "DELETE",
    }),

  // Objects
  listObjects: (
    bucket: string,
    params?: { prefix?: string; search?: string; page?: number; pageSize?: number },
  ) => {
    const qs = new URLSearchParams();
    if (params?.prefix) qs.set("prefix", params.prefix);
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<ObjectListResponseDTO>(`/buckets/${encodeURIComponent(bucket)}/objects${suffix}`);
  },
  getObjectDetail: (bucket: string, key: string, versionId?: string) => {
    const qs = new URLSearchParams({ key });
    if (versionId) qs.set("versionId", versionId);
    return request<ObjectDetailDTO>(`/buckets/${encodeURIComponent(bucket)}/object-detail?${qs.toString()}`);
  },
  verifyObject: (bucket: string, key: string) =>
    request<ObjectVerifyResultDTO>(`/buckets/${encodeURIComponent(bucket)}/object-verify`, {
      method: "POST",
      body: JSON.stringify({ key }),
    }),
  createFolder: (bucket: string, prefix: string) =>
    request<{ ok: boolean; prefix: string }>(`/buckets/${encodeURIComponent(bucket)}/folder`, {
      method: "POST",
      body: JSON.stringify({ prefix }),
    }),
  updateObjectMeta: (
    bucket: string,
    payload: {
      key: string;
      metadata?: Record<string, string>;
      tags?: Record<string, string>;
      contentType?: string;
    }
  ) =>
    request<{ ok: boolean }>(`/buckets/${encodeURIComponent(bucket)}/object-meta`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteObjects: (bucket: string, keys: string[]) =>
    request<{ ok: boolean; deleted: number }>(`/buckets/${encodeURIComponent(bucket)}/objects`, {
      method: "DELETE",
      body: JSON.stringify({ keys }),
    }),

  // Presign & Uploads
  presignObject: (payload: {
    bucket: string;
    key: string;
    method?: "GET" | "PUT";
    expiresSeconds?: number;
    downloadFilename?: string;
    inline?: boolean;
  }) =>
    request<{ url: string; expiresSeconds: number }>("/objects/presign", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  createStreamUrl: (payload: {
    bucket: string;
    key: string;
    expiresSeconds?: number;
    scopeToFolder?: boolean;
  }) =>
    request<{
      streamUrl: string;
      thumbnailUrl: string;
      downloadUrl: string;
      mediaKind: string;
      contentType: string;
      etag: string;
      size: number;
      isHls: boolean;
      isDash: boolean;
      folderScoped: boolean;
      expiresSeconds: number;
      expiresAt: string;
      vlcCommand: string;
      mpvCommand: string;
    }>("/objects/stream-url", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  initiateUpload: (payload: { bucket: string; key: string; contentType?: string; size: number }) =>
    request<InitiateUploadResponseDTO>("/uploads/initiate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  presignUploadParts: (payload: { bucket: string; key: string; uploadId: string; partNumbers: number[] }) =>
    request<{ urls: Record<number, string> }>("/uploads/presign-parts", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  completeUpload: (payload: { bucket: string; uploadId: string; parts: Array<{ partNumber: number; etag: string }> }) =>
    request<{ etag: string; size: number; versionId: string }>("/uploads/complete", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  abortUpload: (payload: { bucket: string; uploadId: string }) =>
    request<{ ok: boolean }>("/uploads/abort", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Telegram Engine
  getTelegramPools: () =>
    request<{ pools: StoragePoolDTO[]; snapshots: ManifestSnapshotDTO[] }>("/telegram/pools"),
  createTelegramPool: (payload: {
    name: string;
    scope?: "system" | "organization";
    transportMode?: "bot_api" | "public_bot_api" | "local_bot_api" | "mtproto_engine" | "memory";
    processorNodeId?: string | null;
    chunkSizeBytes?: number;
    isDefault?: boolean;
  }) =>
    request<{
      id: string;
      name: string;
      processorNodeId: string | null;
      resolvedNodeId: string | null;
      chunkSizeBytes: number;
      effectiveChunkSizeBytes: number;
      transportMaxChunkBytes: number;
      transportKind: string;
    }>("/telegram/pools", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  testTelegramBot: (token: string, poolId?: string) =>
    request<BotProbeResultDTO>("/telegram/bots/test", {
      method: "POST",
      body: JSON.stringify(poolId ? { token, poolId } : { token }),
    }),
  addTelegramBot: (payload: {
    poolId: string;
    token: string;
    label?: string;
    maxConcurrency?: number;
    weight?: number;
  }) =>
    request<{ id: string; probe: BotProbeResultDTO }>("/telegram/bots", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateTelegramBot: (
    id: string,
    payload: { label?: string; enabled?: boolean; weight?: number; maxConcurrency?: number },
  ) =>
    request<{ ok: boolean }>(`/telegram/bots/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  probeTelegramBot: (id: string) =>
    request<BotProbeResultDTO>(`/telegram/bots/${encodeURIComponent(id)}/probe`, {
      method: "POST",
    }),
  deleteTelegramBot: (id: string) =>
    request<{ ok: boolean }>(`/telegram/bots/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  logOutBotsFromCloud: (opts?: string[] | { botIds?: string[]; poolId?: string }) => {
    const body = Array.isArray(opts)
      ? opts.length > 0
        ? { botIds: opts }
        : {}
      : (opts ?? {});
    return request<{
      ok: boolean;
      migratedCount: number;
      results: Array<{ botId: string; username: string; ok: boolean; detail: string }>;
    }>("/telegram/bots/logout-cloud", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateTelegramPool: (
    id: string,
    payload: {
      name?: string;
      transportMode?: "bot_api" | "public_bot_api" | "local_bot_api" | "mtproto_engine" | "memory";
      processorNodeId?: string | null;
      chunkSizeBytes?: number;
      isDefault?: boolean;
    },
  ) =>
    request<{
      ok: boolean;
      id: string;
      name: string;
      transportMode: string;
      processorNodeId: string | null;
      resolvedNodeId: string | null;
      chunkSizeBytes: number;
      effectiveChunkSizeBytes: number;
      transportMaxChunkBytes: number;
      transportKind: string;
    }>(`/telegram/pools/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteTelegramPool: (id: string) =>
    request<{ ok: boolean; id: string; promotedDefaultPoolId: string | null }>(
      `/telegram/pools/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),

  // Built-In Storage Migrations & Re-Chunking
  planStorageMigration: (payload: Partial<CreateStorageMigrationInput> & { kind: StorageMigrationKind; bucket: string }) =>
    request<{ plan: StorageMigrationPlanDTO }>("/migrations/plan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listStorageMigrations: (params?: {
    page?: number;
    pageSize?: number;
    status?: string;
    kind?: string;
    bucket?: string;
    search?: string;
  }) => {
    const qs = new URLSearchParams();
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    if (params?.status && params.status !== "all") qs.set("status", params.status);
    if (params?.kind && params.kind !== "all") qs.set("kind", params.kind);
    if (params?.bucket) qs.set("bucket", params.bucket);
    if (params?.search) qs.set("search", params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ jobs: StorageMigrationJobDTO[]; pagination: PaginationMetaDTO }>(`/migrations${suffix}`);
  },
  createStorageMigration: (payload: Partial<CreateStorageMigrationInput> & { kind: StorageMigrationKind; bucket: string }) =>
    request<{ job: StorageMigrationJobDTO; plan: StorageMigrationPlanDTO }>("/migrations", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getStorageMigration: (id: string) =>
    request<{ job: StorageMigrationJobDTO }>(`/migrations/${encodeURIComponent(id)}`),
  listStorageMigrationItems: (
    id: string,
    params?: { page?: number; pageSize?: number; status?: string; search?: string },
  ) => {
    const qs = new URLSearchParams();
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    if (params?.status && params.status !== "all") qs.set("status", params.status);
    if (params?.search) qs.set("search", params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ items: StorageMigrationItemDTO[]; pagination: PaginationMetaDTO }>(
      `/migrations/${encodeURIComponent(id)}/items${suffix}`,
    );
  },
  stepStorageMigration: (id: string, maxItems = 5) =>
    request<{ job: StorageMigrationJobDTO; processedInStep: number; hasMore: boolean }>(
      `/migrations/${encodeURIComponent(id)}/step`,
      { method: "POST", body: JSON.stringify({ maxItems }) },
    ),
  pauseStorageMigration: (id: string) =>
    request<{ job: StorageMigrationJobDTO }>(`/migrations/${encodeURIComponent(id)}/pause`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  resumeStorageMigration: (id: string) =>
    request<{ job: StorageMigrationJobDTO }>(`/migrations/${encodeURIComponent(id)}/resume`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  cancelStorageMigration: (id: string) =>
    request<{ job: StorageMigrationJobDTO }>(`/migrations/${encodeURIComponent(id)}/cancel`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  retryStorageMigration: (id: string) =>
    request<{ job: StorageMigrationJobDTO }>(`/migrations/${encodeURIComponent(id)}/retry-failed`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  deleteStorageMigration: (id: string) =>
    request<{ ok: boolean }>(`/migrations/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  addTelegramChannel: (payload: {
    poolId: string;
    chatId: string;
    title: string;
    role: "primary" | "replica" | "manifest";
  }) =>
    request<{ id: string }>("/telegram/channels", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateTelegramChannel: (
    id: string,
    payload: { title?: string; role?: "primary" | "replica" | "manifest" },
  ) =>
    request<{ ok: boolean }>(`/telegram/channels/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  probeTelegramChannel: (id: string) =>
    request<ChannelProbeResultDTO>(`/telegram/channels/${encodeURIComponent(id)}/probe`, {
      method: "POST",
    }),
  deleteTelegramChannel: (id: string, force = false) =>
    request<{ ok: boolean }>(
      `/telegram/channels/${encodeURIComponent(id)}${force ? "?force=true" : ""}`,
      { method: "DELETE" },
    ),
  createManifestSnapshot: () =>
    request<{
      snapshotId: string;
      messageId: number;
      objectCount: number;
      chunkCount: number;
      sizeBytes: number;
      checksumSha256: string;
    }>("/telegram/snapshot", {
      method: "POST",
    }),
  listTelegramSnapshots: (params?: { page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ snapshots: ManifestSnapshotDTO[]; pagination: PaginationMetaDTO }>(
      `/telegram/snapshots${suffix}`,
    );
  },

  // S3 Access Keys
  listS3Keys: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ keys: S3AccessKeyDTO[]; pagination: PaginationMetaDTO }>(`/s3-keys${suffix}`);
  },
  createS3Key: (payload: {
    label: string;
    ownerType?: "user" | "organization";
    organizationId?: string | null;
    scopes: S3KeyScopeRule[];
    expiresAt?: number | null;
  }) =>
    request<CreatedS3KeyDTO>("/s3-keys", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateS3Key: (accessKeyId: string, enabled: boolean) =>
    request<{ ok: boolean }>(`/s3-keys/${encodeURIComponent(accessKeyId)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  revokeS3Key: (accessKeyId: string) =>
    request<{ ok: boolean }>(`/s3-keys/${encodeURIComponent(accessKeyId)}`, {
      method: "DELETE",
    }),

  // Super Admin & Infrastructure
  getAdminSettings: () => request<{ settings: SystemSettingsDTO }>("/admin/settings"),
  updateAdminSettings: (payload: Partial<SystemSettingsDTO>) =>
    request<{ settings: SystemSettingsDTO }>("/admin/settings", {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  listInvitations: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ invitations: SystemInvitationDTO[]; pagination: PaginationMetaDTO }>(
      `/admin/invitations${suffix}`,
    );
  },
  createInvitation: (payload: { email: string; role?: "user" | "admin"; expiresDays?: number }) =>
    request<{ id: string; email: string }>("/admin/invitations", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteInvitation: (id: string) =>
    request<{ ok: boolean }>(`/admin/invitations/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  listQuotas: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ quotas: TenantQuotaDTO[]; pagination: PaginationMetaDTO }>(`/admin/quotas${suffix}`);
  },
  updateQuota: (payload: {
    ownerType: "user" | "organization";
    ownerId: string;
    maxTelegramBytes: number;
    maxR2CacheBytes: number;
    maxBuckets: number;
    maxDailyEgressBytes: number;
  }) =>
    request<{ ok: boolean }>("/admin/quotas", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listProcessorNodes: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ nodes: ProcessorNodeDTO[]; jwksUrl: string; pagination: PaginationMetaDTO }>(
      `/admin/processor-nodes${suffix}`,
    );
  },
  addProcessorNode: (payload: {
    name: string;
    kind: "vps" | "cloudflare-container" | "local-bot-api" | "docker-sidecar";
    baseUrl: string;
    cfAccessClientId?: string | null;
    cfAccessClientSecret?: string | null;
    supportsMtproto?: boolean;
    supportsThumbnails?: boolean;
    maxChunkBytes?: number;
    priority?: number;
  }) =>
    request<{ id: string }>("/admin/processor-nodes", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  probeProcessorNode: (id: string) =>
    request<{ ok: boolean; latencyMs: number; version?: string; error?: string }>(
      `/admin/processor-nodes/${encodeURIComponent(id)}/probe`,
      { method: "POST" }
    ),
  deleteProcessorNode: (id: string) =>
    request<{ ok: boolean }>(`/admin/processor-nodes/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  purgeR2Cache: (bucketId?: string) =>
    request<{ purgedCount: number; freedBytes: number }>("/admin/r2/purge", {
      method: "POST",
      body: JSON.stringify(bucketId ? { bucketId } : {}),
    }),
  runGcSweep: (forceImmediate = false) =>
    request<{ scanned: number; deletedChunks: number; deletedMessages: number }>("/admin/jobs/gc", {
      method: "POST",
      body: JSON.stringify({ forceImmediate }),
    }),
  listAuditLogs: (
    params?:
      | number
      | { page?: number; pageSize?: number; status?: string; search?: string; action?: string },
  ) => {
    const opts = typeof params === "number" ? { pageSize: params } : (params ?? {});
    const qs = new URLSearchParams();
    if (opts.page) qs.set("page", String(opts.page));
    if (opts.pageSize) qs.set("pageSize", String(opts.pageSize));
    if (opts.status && opts.status !== "all") qs.set("status", opts.status);
    if (opts.search) qs.set("search", opts.search);
    if (opts.action) qs.set("action", opts.action);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ logs: AuditLogRowDTO[]; pagination: PaginationMetaDTO }>(`/admin/audit-logs${suffix}`);
  },
  exportMetadata: () => request<Record<string, unknown>>("/admin/export-meta"),
  importMetadata: (snapshot: Record<string, unknown>) =>
    request<{
      importedBuckets: number;
      importedObjects: number;
      importedChunks: number;
      pqcVerified: boolean;
    }>("/admin/import-meta", {
      method: "POST",
      body: JSON.stringify(snapshot),
    }),
  verifyAuditChain: (limit = 200) =>
    request<{
      ok: boolean;
      totalChecked: number;
      signedEntries: number;
      unsignedLegacyEntries: number;
      brokenLinks: number;
      invalidSignatures: number;
      firstBrokenId: string | null;
      signatureAlgorithm: string;
    }>(`/admin/audit-logs/verify?limit=${limit}`),
  rotateKek: () =>
    request<{ ok: boolean; kekVersion: number; rotated: number; envelopeScheme?: string }>("/admin/rotate-kek", {
      method: "POST",
    }),

  // Protocol Gateways (FUSE, WebDAV, NFSv3 + TLS, SMB 3.1.1, iSCSI Block LUNs)
  getGatewaySummary: () => request<GatewaySummaryDTO>("/gateways/summary"),

  listGatewayCredentials: (
    params?:
      | GatewayCredentialKind
      | {
          kind?: GatewayCredentialKind;
          includeRevoked?: boolean;
          search?: string;
          page?: number;
          pageSize?: number;
        },
    includeRevoked = false,
  ) => {
    const opts =
      typeof params === "string"
        ? { kind: params, includeRevoked }
        : (params ?? { includeRevoked });
    const qs = new URLSearchParams();
    if (opts.kind) qs.set("kind", opts.kind);
    if (opts.includeRevoked) qs.set("includeRevoked", "true");
    if (opts.search) qs.set("search", opts.search);
    if (opts.page) qs.set("page", String(opts.page));
    if (opts.pageSize) qs.set("pageSize", String(opts.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ credentials: GatewayCredentialDTO[]; pagination: PaginationMetaDTO }>(
      `/gateways/credentials${suffix}`,
    );
  },
  createGatewayCredential: (payload: {
    kind: GatewayCredentialKind;
    label: string;
    username?: string;
    bucket: string;
    prefix?: string;
    readOnly?: boolean;
    allowedCidrs?: string[];
    certFingerprintSha256?: string | null;
    ownerType?: "user" | "organization";
    organizationId?: string | null;
    expiresAt?: number | null;
  }) =>
    request<{
      credential: GatewayCredentialDTO;
      secret?: string;
      targetSecret?: string;
      initiatorSecret?: string;
    }>("/gateways/credentials", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateGatewayCredential: (
    id: string,
    payload: {
      label?: string;
      enabled?: boolean;
      readOnly?: boolean;
      allowedCidrs?: string[];
    }
  ) =>
    request<{ credential: GatewayCredentialDTO }>(`/gateways/credentials/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  revokeGatewayCredential: (id: string) =>
    request<{ ok: boolean; id: string; revokedAt: string }>(`/gateways/credentials/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  listNfsExports: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ exports: NfsExportDTO[]; pagination: PaginationMetaDTO }>(`/gateways/nfs/exports${suffix}`);
  },
  createNfsExport: (payload: {
    name: string;
    exportPath: string;
    bucket: string;
    prefix?: string;
    readOnly?: boolean;
    allowedCidrs?: string[];
    squashMode?: NfsSquashMode;
    requireTls?: boolean;
    portmapCompat?: boolean;
    enabled?: boolean;
    ownerType?: "user" | "organization";
    organizationId?: string | null;
  }) =>
    request<{ export: NfsExportDTO }>("/gateways/nfs/exports", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateNfsExport: (
    id: string,
    payload: {
      name?: string;
      exportPath?: string;
      prefix?: string;
      readOnly?: boolean;
      allowedCidrs?: string[];
      squashMode?: NfsSquashMode;
      requireTls?: boolean;
      portmapCompat?: boolean;
      enabled?: boolean;
    }
  ) =>
    request<{ export: NfsExportDTO }>(`/gateways/nfs/exports/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteNfsExport: (id: string) =>
    request<{ ok: boolean; id: string }>(`/gateways/nfs/exports/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  listIscsiLuns: (params?: { search?: string; page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ luns: IscsiLunDTO[]; pagination: PaginationMetaDTO }>(`/gateways/iscsi/luns${suffix}`);
  },
  createIscsiLun: (payload: {
    name: string;
    iqn?: string;
    lunNumber?: number;
    bucket: string;
    prefix?: string;
    sizeBytes: number;
    logicalBlockSize?: 512 | 4096;
    slabSizeBytes?: number;
    readOnly?: boolean;
    walRequired?: boolean;
    allowedInitiatorIqns?: string[];
    allowedCidrs?: string[];
    enabled?: boolean;
    ownerType?: "user" | "organization";
    organizationId?: string | null;
  }) =>
    request<{ lun: IscsiLunDTO }>("/gateways/iscsi/luns", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateIscsiLun: (
    id: string,
    payload: {
      name?: string;
      lunNumber?: number;
      prefix?: string;
      sizeBytes?: number;
      readOnly?: boolean;
      walRequired?: boolean;
      allowedInitiatorIqns?: string[];
      allowedCidrs?: string[];
      enabled?: boolean;
    }
  ) =>
    request<{ lun: IscsiLunDTO }>(`/gateways/iscsi/luns/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteIscsiLun: (id: string) =>
    request<{ ok: boolean; id: string }>(`/gateways/iscsi/luns/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  listIscsiSnapshots: (lunId: string, params?: { page?: number; pageSize?: number }) => {
    const qs = new URLSearchParams();
    if (params?.page) qs.set("page", String(params.page));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<{ snapshots: IscsiSnapshotDTO[]; pagination: PaginationMetaDTO }>(
      `/gateways/iscsi/luns/${encodeURIComponent(lunId)}/snapshots${suffix}`,
    );
  },
  createIscsiSnapshot: (lunId: string, name?: string) =>
    request<{ snapshot: IscsiSnapshotDTO; lunGeneration: number }>(
      `/gateways/iscsi/luns/${encodeURIComponent(lunId)}/snapshots`,
      {
        method: "POST",
        body: JSON.stringify(name?.trim() ? { name: name.trim() } : {}),
      }
    ),
  deleteIscsiSnapshot: (lunId: string, snapId: string) =>
    request<{ ok: boolean; id: string }>(
      `/gateways/iscsi/luns/${encodeURIComponent(lunId)}/snapshots/${encodeURIComponent(snapId)}`,
      {
        method: "DELETE",
      }
    ),
};
