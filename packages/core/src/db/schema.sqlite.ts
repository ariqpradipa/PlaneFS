import { customType, index, integer, primaryKey, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";

// Cross-runtime binary BLOB type: cleanly handles bun:sqlite Uint8Array, Node Buffer, AND Cloudflare D1 number[]!
const binaryBlob = customType<{ data: Uint8Array; driverData: Uint8Array | ArrayBuffer | number[] }>({
  dataType() {
    return "blob";
  },
  toDriver(val: Uint8Array) {
    return val;
  },
  fromDriver(val: Uint8Array | ArrayBuffer | number[]) {
    if (val instanceof Uint8Array) return val;
    if (val instanceof ArrayBuffer) return new Uint8Array(val);
    if (Array.isArray(val)) return new Uint8Array(val);
    return new Uint8Array(val as any);
  },
});

// ============================================================================
// Better Auth Core + Plugin Tables (v1.7.x SQLite / Cloudflare D1 compatible)
// ============================================================================

export const user = sqliteTable("user", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  email: text("email").notNull().unique(),
  emailVerified: integer("email_verified", { mode: "boolean" }).notNull().default(false),
  image: text("image"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull(),
  // admin plugin
  role: text("role").default("user"),
  banned: integer("banned", { mode: "boolean" }).default(false),
  banReason: text("ban_reason"),
  banExpires: integer("ban_expires", { mode: "timestamp_ms" }),
  // twoFactor plugin
  twoFactorEnabled: integer("two_factor_enabled", { mode: "boolean" }).default(false),
  // PlaneFS additionalFields: per-tenant wrapped TKEK for cryptographic isolation
  wrappedTkek: text("wrapped_tkek"),
});

export const session = sqliteTable(
  "session",
  {
    id: text("id").primaryKey(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    token: text("token").notNull().unique(),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull(),
    ipAddress: text("ip_address"),
    userAgent: text("user_agent"),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    impersonatedBy: text("impersonated_by"),
    activeOrganizationId: text("active_organization_id"),
    activeTeamId: text("active_team_id"),
  },
  (t) => [index("session_user_id_idx").on(t.userId)],
);

export const account = sqliteTable(
  "account",
  {
    id: text("id").primaryKey(),
    accountId: text("account_id").notNull(),
    providerId: text("provider_id").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    accessToken: text("access_token"),
    refreshToken: text("refresh_token"),
    idToken: text("id_token"),
    accessTokenExpiresAt: integer("access_token_expires_at", { mode: "timestamp_ms" }),
    refreshTokenExpiresAt: integer("refresh_token_expires_at", { mode: "timestamp_ms" }),
    scope: text("scope"),
    password: text("password"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull(),
  },
  (t) => [index("account_user_id_idx").on(t.userId)],
);

export const verification = sqliteTable(
  "verification",
  {
    id: text("id").primaryKey(),
    identifier: text("identifier").notNull(),
    value: text("value").notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    createdAt: integer("created_at", { mode: "timestamp_ms" }),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }),
  },
  (t) => [index("verification_identifier_idx").on(t.identifier)],
);

export const organization = sqliteTable("organization", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  slug: text("slug").notNull().unique(),
  logo: text("logo"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  metadata: text("metadata"),
  // PlaneFS additionalFields
  wrappedTkek: text("wrapped_tkek"),
  defaultStoragePoolId: text("default_storage_pool_id"),
});

export const member = sqliteTable(
  "member",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organization.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    role: text("role").notNull().default("member"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  },
  (t) => [index("member_org_user_idx").on(t.organizationId, t.userId)],
);

export const invitation = sqliteTable(
  "invitation",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organization.id, { onDelete: "cascade" }),
    email: text("email").notNull(),
    role: text("role"),
    teamId: text("team_id"),
    status: text("status").notNull().default("pending"),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    inviterId: text("inviter_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
  },
  (t) => [index("invitation_email_idx").on(t.email)],
);

export const team = sqliteTable("team", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  organizationId: text("organization_id")
    .notNull()
    .references(() => organization.id, { onDelete: "cascade" }),
  memberCount: integer("member_count"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }),
});

export const teamMember = sqliteTable("team_member", {
  id: text("id").primaryKey(),
  teamId: text("team_id")
    .notNull()
    .references(() => team.id, { onDelete: "cascade" }),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
  membershipKey: text("membership_key"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }),
});

export const organizationRole = sqliteTable("organization_role", {
  id: text("id").primaryKey(),
  organizationId: text("organization_id")
    .notNull()
    .references(() => organization.id, { onDelete: "cascade" }),
  role: text("role").notNull(),
  permission: text("permission").notNull(),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }),
});

export const twoFactor = sqliteTable("two_factor", {
  id: text("id").primaryKey(),
  secret: text("secret").notNull(),
  backupCodes: text("backup_codes").notNull(),
  verified: integer("verified", { mode: "boolean" }).default(false),
  failedVerificationCount: integer("failed_verification_count").default(0),
  lockedUntil: integer("locked_until", { mode: "timestamp_ms" }),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
});

export const passkey = sqliteTable(
  "passkey",
  {
    id: text("id").primaryKey(),
    name: text("name"),
    publicKey: text("public_key").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    credentialID: text("credential_id").notNull(),
    counter: integer("counter").notNull(),
    deviceType: text("device_type").notNull(),
    backedUp: integer("backed_up", { mode: "boolean" }).notNull(),
    transports: text("transports"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }),
    aaguid: text("aaguid"),
  },
  (t) => [index("passkey_user_id_idx").on(t.userId)],
);

export const apikey = sqliteTable(
  "apikey",
  {
    id: text("id").primaryKey(),
    configId: text("config_id").notNull().default("default"),
    name: text("name"),
    start: text("start"),
    prefix: text("prefix"),
    key: text("key").notNull(),
    referenceId: text("reference_id").notNull(),
    refillInterval: integer("refill_interval"),
    refillAmount: integer("refill_amount"),
    lastRefillAt: integer("last_refill_at", { mode: "timestamp_ms" }),
    enabled: integer("enabled", { mode: "boolean" }).default(true),
    rateLimitEnabled: integer("rate_limit_enabled", { mode: "boolean" }).default(true),
    rateLimitTimeWindow: integer("rate_limit_time_window"),
    rateLimitMax: integer("rate_limit_max"),
    requestCount: integer("request_count").default(0),
    remaining: integer("remaining"),
    lastRequest: integer("last_request", { mode: "timestamp_ms" }),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull(),
    permissions: text("permissions"),
    metadata: text("metadata"),
  },
  (t) => [index("apikey_reference_idx").on(t.referenceId)],
);

export const deviceCode = sqliteTable("device_code", {
  id: text("id").primaryKey(),
  deviceCode: text("device_code").notNull(),
  userCode: text("user_code").notNull(),
  userId: text("user_id"),
  clientId: text("client_id"),
  scope: text("scope"),
  status: text("status").notNull(),
  expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
  lastPolledAt: integer("last_polled_at", { mode: "timestamp_ms" }),
  pollingInterval: integer("polling_interval"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }),
});

export const jwks = sqliteTable("jwks", {
  id: text("id").primaryKey(),
  publicKey: text("public_key").notNull(),
  privateKey: text("private_key").notNull(),
  alg: text("alg"),
  crv: text("crv"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  expiresAt: integer("expires_at", { mode: "timestamp_ms" }),
});

export const ssoProvider = sqliteTable("sso_provider", {
  id: text("id").primaryKey(),
  issuer: text("issuer").notNull(),
  oidcConfig: text("oidc_config"),
  samlConfig: text("saml_config"),
  userId: text("user_id").references(() => user.id, { onDelete: "cascade" }),
  providerId: text("provider_id").notNull().unique(),
  organizationId: text("organization_id"),
  domain: text("domain").notNull(),
  domainVerified: integer("domain_verified", { mode: "boolean" }).default(false),
});

export const rateLimit = sqliteTable("rate_limit", {
  id: text("id").primaryKey(),
  key: text("key"),
  count: integer("count"),
  lastRequest: integer("last_request"),
});

// ============================================================================
// PlaneFS Core Tables (System, Quotas, Pools, Bots, Channels, Processors, S3)
// ============================================================================

export const systemSettings = sqliteTable("system_settings", {
  id: integer("id").primaryKey().default(1),
  setupCompleted: integer("setup_completed", { mode: "boolean" }).notNull().default(false),
  bootstrapClaimed: integer("bootstrap_claimed", { mode: "boolean" }).notNull().default(false),
  registrationMode: text("registration_mode").notNull().default("invite_only"),
  allowByoOrgPools: integer("allow_byo_org_pools", { mode: "boolean" }).notNull().default(true),
  enforceBucketPrefix: integer("enforce_bucket_prefix", { mode: "boolean" }).notNull().default(false),
  r2CacheEnabled: integer("r2_cache_enabled", { mode: "boolean" }).notNull().default(false),
  r2CacheCapBytes: integer("r2_cache_cap_bytes").notNull().default(2 * 1024 * 1024 * 1024),
  r2EvictionPolicy: text("r2_eviction_policy").notNull().default("lru"),
  defaultInlineThresholdBytes: integer("default_inline_threshold_bytes").notNull().default(16384),
  defaultEncryptionEnabled: integer("default_encryption_enabled", { mode: "boolean" }).notNull().default(true),
  s3PublicEndpoint: text("s3_public_endpoint"),
  virtualHostedStyleEnabled: integer("virtual_hosted_style_enabled", { mode: "boolean" }).notNull().default(false),
  kekVersion: integer("kek_version").notNull().default(1),
  updatedAt: integer("updated_at").notNull(),
});

export const systemInvitations = sqliteTable(
  "system_invitations",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    role: text("role").notNull().default("user"),
    invitedByUserId: text("invited_by_user_id").references(() => user.id, { onDelete: "set null" }),
    usedAt: integer("used_at"),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("sys_invite_email_idx").on(t.email)],
);

export const tenantQuotas = sqliteTable(
  "tenant_quotas",
  {
    id: text("id").primaryKey(),
    ownerType: text("owner_type").notNull(), // "user" | "organization"
    ownerId: text("owner_id").notNull(),
    maxTelegramBytes: integer("max_telegram_bytes").notNull().default(1024 * 1024 * 1024 * 100), // 100 GiB default
    usedTelegramBytes: integer("used_telegram_bytes").notNull().default(0),
    maxR2CacheBytes: integer("max_r2_cache_bytes").notNull().default(512 * 1024 * 1024), // 512 MiB default
    usedR2CacheBytes: integer("used_r2_cache_bytes").notNull().default(0),
    maxBuckets: integer("max_buckets").notNull().default(100),
    maxDailyEgressBytes: integer("max_daily_egress_bytes").notNull().default(1024 * 1024 * 1024 * 50),
    updatedAt: integer("updated_at").notNull(),
  },
  (t) => [uniqueIndex("tenant_quota_owner_uniq").on(t.ownerType, t.ownerId)],
);

export const storagePools = sqliteTable("storage_pools", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  scope: text("scope").notNull().default("system"), // "system" | "organization"
  organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
  isDefault: integer("is_default", { mode: "boolean" }).notNull().default(false),
  transportMode: text("transport_mode").notNull().default("bot_api"), // "bot_api" | "public_bot_api" | "mtproto_engine" | "local_bot_api" | "memory"
  processorNodeId: text("processor_node_id"), // null/"auto" = global active node; "direct" = api.telegram.org; or specific processor_nodes.id
  chunkSizeBytes: integer("chunk_size_bytes").notNull().default(16 * 1024 * 1024),
  createdAt: integer("created_at").notNull(),
});

export const telegramBots = sqliteTable(
  "telegram_bots",
  {
    id: text("id").primaryKey(),
    poolId: text("pool_id")
      .notNull()
      .references(() => storagePools.id, { onDelete: "cascade" }),
    label: text("label").notNull(),
    username: text("username").notNull(),
    telegramBotId: text("telegram_bot_id"),
    encToken: text("enc_token").notNull(),
    tokenHint: text("token_hint").notNull(),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    weight: integer("weight").notNull().default(10),
    maxConcurrency: integer("max_concurrency").notNull().default(4),
    floodWaitUntil: integer("flood_wait_until").notNull().default(0),
    requestsLastMinute: integer("requests_last_minute").notNull().default(0),
    totalBytesTransferred: integer("total_bytes_transferred").notNull().default(0),
    lastHealthStatus: text("last_health_status").notNull().default("healthy"),
    lastHealthCheckAt: integer("last_health_check_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("tg_bots_pool_idx").on(t.poolId)],
);

export const telegramChannels = sqliteTable(
  "telegram_channels",
  {
    id: text("id").primaryKey(),
    poolId: text("pool_id")
      .notNull()
      .references(() => storagePools.id, { onDelete: "cascade" }),
    chatId: text("chat_id").notNull(),
    title: text("title").notNull(),
    role: text("role").notNull().default("primary"), // "primary" | "replica" | "manifest"
    accessHashJson: text("access_hash_json"), // per-bot MTProto access_hash map
    chunkCount: integer("chunk_count").notNull().default(0),
    storedBytes: integer("stored_bytes").notNull().default(0),
    lastVerifiedAt: integer("last_verified_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("tg_channels_pool_idx").on(t.poolId)],
);

export const processorNodes = sqliteTable("processor_nodes", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  kind: text("kind").notNull().default("vps"), // "vps" | "cloudflare-container" | "local-bot-api" | "docker-sidecar"
  baseUrl: text("base_url").notNull(),
  encCfAccessId: text("enc_cf_access_id"),
  encCfAccessSecret: text("enc_cf_access_secret"),
  enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
  supportsMtproto: integer("supports_mtproto", { mode: "boolean" }).notNull().default(true),
  supportsThumbnails: integer("supports_thumbnails", { mode: "boolean" }).notNull().default(true),
  maxChunkBytes: integer("max_chunk_bytes").notNull().default(512 * 1024 * 1024),
  priority: integer("priority").notNull().default(10),
  lastStatus: text("last_status").notNull().default("unknown"),
  lastLatencyMs: integer("last_latency_ms"),
  lastCheckedAt: integer("last_checked_at"),
  createdAt: integer("created_at").notNull(),
});

export const s3AccessKeys = sqliteTable(
  "s3_access_keys",
  {
    accessKeyId: text("access_key_id").primaryKey(),
    encSecretKey: text("enc_secret_key").notNull(),
    label: text("label").notNull(),
    ownerType: text("owner_type").notNull().default("user"), // "user" | "organization"
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    scopesJson: text("scopes_json").notNull(),
    suspendedByBan: integer("suspended_by_ban", { mode: "boolean" }).notNull().default(false),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    expiresAt: integer("expires_at"),
    lastUsedAt: integer("last_used_at"),
    revokedAt: integer("revoked_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("s3_keys_user_idx").on(t.userId), index("s3_keys_org_idx").on(t.organizationId)],
);

export const buckets = sqliteTable(
  "buckets",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull().unique(),
    region: text("region").notNull().default("us-east-1"),
    ownerType: text("owner_type").notNull().default("user"),
    ownerUserId: text("owner_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    ownerOrgId: text("owner_org_id").references(() => organization.id, { onDelete: "cascade" }),
    teamId: text("team_id").references(() => team.id, { onDelete: "set null" }),
    storagePoolId: text("storage_pool_id").references(() => storagePools.id, { onDelete: "set null" }),
    versioningStatus: text("versioning_status").notNull().default("disabled"), // "disabled" | "enabled" | "suspended"
    encryptionEnabled: integer("encryption_enabled", { mode: "boolean" }).notNull().default(true),
    dedupEnabled: integer("dedup_enabled", { mode: "boolean" }).notNull().default(false),
    inlineThresholdBytes: integer("inline_threshold_bytes").notNull().default(16384),
    replicationFactor: integer("replication_factor").notNull().default(1),
    corsJson: text("cors_json"),
    lifecycleJson: text("lifecycle_json"),
    policyJson: text("policy_json"),
    tagsJson: text("tags_json"),
    aclJson: text("acl_json"),
    encryptionConfigJson: text("encryption_config_json"),
    publicAccessBlockJson: text("public_access_block_json"),
    objectLockEnabled: integer("object_lock_enabled", { mode: "boolean" }).notNull().default(false),
    objectLockConfigJson: text("object_lock_config_json"),
    notificationJson: text("notification_json"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [
    index("buckets_owner_user_idx").on(t.ownerUserId),
    index("buckets_owner_org_idx").on(t.ownerOrgId),
  ],
);

export const chunks = sqliteTable(
  "chunks",
  {
    chunkHash: text("chunk_hash").primaryKey(),
    plaintextSize: integer("plaintext_size").notNull(),
    storedSize: integer("stored_size").notNull(),
    cipherSpec: text("cipher_spec").notNull().default("PFENC1-AES256GCM"),
    frameSize: integer("frame_size").notNull().default(65536),
    refCount: integer("ref_count").notNull().default(1),
    status: text("status").notNull().default("active"), // "active" | "pending_gc" | "deleted"
    gcAfterTs: integer("gc_after_ts"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("chunks_gc_idx").on(t.status, t.gcAfterTs)],
);

export const chunkReplicas = sqliteTable(
  "chunk_replicas",
  {
    id: text("id").primaryKey(),
    chunkHash: text("chunk_hash")
      .notNull()
      .references(() => chunks.chunkHash, { onDelete: "cascade" }),
    channelId: text("channel_id")
      .notNull()
      .references(() => telegramChannels.id, { onDelete: "cascade" }),
    messageId: integer("message_id").notNull(),
    uploaderBotId: text("uploader_bot_id").notNull(),
    botFileId: text("bot_file_id").notNull(),
    fileUniqueId: text("file_unique_id").notNull(),
    dcId: integer("dc_id"),
    cachedFilePath: text("cached_file_path"),
    filePathExpiresAt: integer("file_path_expires_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("chunk_replicas_hash_idx").on(t.chunkHash)],
);

export const objectVersions = sqliteTable(
  "object_versions",
  {
    versionId: text("version_id").primaryKey(),
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    key: text("key").notNull(),
    isLatest: integer("is_latest", { mode: "boolean" }).notNull().default(true),
    isDeleteMarker: integer("is_delete_marker", { mode: "boolean" }).notNull().default(false),
    size: integer("size").notNull().default(0),
    etag: text("etag").notNull(),
    contentType: text("content_type").notNull().default("application/octet-stream"),
    contentEncoding: text("content_encoding"),
    contentDisposition: text("content_disposition"),
    contentLanguage: text("content_language"),
    cacheControl: text("cache_control"),
    expiresHeader: text("expires_header"),
    metadataJson: text("metadata_json").notNull().default("{}"),
    tagsJson: text("tags_json").notNull().default("{}"),
    checksumsJson: text("checksums_json").notNull().default("{}"),
    checksumType: text("checksum_type"),
    storageClass: text("storage_class").notNull().default("STANDARD"),
    sseAlgorithm: text("sse_algorithm"),
    sseCustomerKeyMd5: text("sse_customer_key_md5"),
    wrappedDek: text("wrapped_dek"),
    isInline: integer("is_inline", { mode: "boolean" }).notNull().default(false),
    inlineBlob: binaryBlob("inline_blob"),
    partCount: integer("part_count"),
    retentionMode: text("retention_mode"),
    retainUntilDate: integer("retain_until_date"),
    legalHoldStatus: text("legal_hold_status"),
    aclJson: text("acl_json"),
    state: text("state").notNull().default("committed"), // "uploading" | "committed" | "superseded"
    createdAt: integer("created_at").notNull(),
  },
  (t) => [
    index("obj_bucket_key_latest_idx").on(t.bucketId, t.key, t.isLatest),
    index("obj_bucket_latest_key_idx").on(t.bucketId, t.isLatest, t.key),
  ],
);

export const objectChunks = sqliteTable(
  "object_chunks",
  {
    versionId: text("version_id")
      .notNull()
      .references(() => objectVersions.versionId, { onDelete: "cascade" }),
    partNumber: integer("part_number").notNull().default(1),
    chunkIndex: integer("chunk_index").notNull(),
    chunkHash: text("chunk_hash")
      .notNull()
      .references(() => chunks.chunkHash),
    chunkSliceOffset: integer("chunk_slice_offset").notNull().default(0),
    chunkSliceLength: integer("chunk_slice_length").notNull(),
    logicalOffset: integer("logical_offset").notNull(),
    logicalLength: integer("logical_length").notNull(),
    chunkDek: text("chunk_dek"), // optional per-chunk override (used for zero-copy cross-object slices)
    chunkSalt: text("chunk_salt"),
  },
  (t) => [primaryKey({ columns: [t.versionId, t.partNumber, t.chunkIndex] })],
);

export const multipartUploads = sqliteTable(
  "multipart_uploads",
  {
    uploadId: text("upload_id").primaryKey(),
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    key: text("key").notNull(),
    initiatorUserId: text("initiator_user_id"),
    contentType: text("content_type").notNull().default("application/octet-stream"),
    contentEncoding: text("content_encoding"),
    contentDisposition: text("content_disposition"),
    contentLanguage: text("content_language"),
    cacheControl: text("cache_control"),
    expiresHeader: text("expires_header"),
    metadataJson: text("metadata_json").notNull().default("{}"),
    tagsJson: text("tags_json").notNull().default("{}"),
    checksumAlgorithm: text("checksum_algorithm"),
    checksumType: text("checksum_type"),
    sseAlgorithm: text("sse_algorithm"),
    sseCustomerKeyMd5: text("sse_customer_key_md5"),
    wrappedDek: text("wrapped_dek"),
    status: text("status").notNull().default("active"), // "active" | "completed" | "aborted"
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("mp_bucket_status_idx").on(t.bucketId, t.status, t.key)],
);

export const multipartParts = sqliteTable(
  "multipart_parts",
  {
    uploadId: text("upload_id")
      .notNull()
      .references(() => multipartUploads.uploadId, { onDelete: "cascade" }),
    partNumber: integer("part_number").notNull(),
    size: integer("size").notNull(),
    etag: text("etag").notNull(),
    checksumsJson: text("checksums_json").notNull().default("{}"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.uploadId, t.partNumber] })],
);

export const multipartPartChunks = sqliteTable(
  "multipart_part_chunks",
  {
    uploadId: text("upload_id")
      .notNull()
      .references(() => multipartUploads.uploadId, { onDelete: "cascade" }),
    partNumber: integer("part_number").notNull(),
    chunkIndex: integer("chunk_index").notNull(),
    chunkHash: text("chunk_hash")
      .notNull()
      .references(() => chunks.chunkHash),
    chunkSliceOffset: integer("chunk_slice_offset").notNull().default(0),
    chunkSliceLength: integer("chunk_slice_length").notNull(),
    partOffset: integer("part_offset").notNull(),
    chunkDek: text("chunk_dek"),
    chunkSalt: text("chunk_salt"),
  },
  (t) => [primaryKey({ columns: [t.uploadId, t.partNumber, t.chunkIndex] })],
);

export const r2CacheEntries = sqliteTable(
  "r2_cache_entries",
  {
    cacheKey: text("cache_key").primaryKey(),
    chunkHash: text("chunk_hash"),
    bucketId: text("bucket_id"),
    kind: text("kind").notNull().default("hot_chunk"), // "staging" | "thumbnail" | "hot_chunk"
    sizeBytes: integer("size_bytes").notNull(),
    pinned: integer("pinned", { mode: "boolean" }).notNull().default(false),
    hitCount: integer("hit_count").notNull().default(0),
    lastAccessedAt: integer("last_accessed_at").notNull(),
    expiresAt: integer("expires_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [
    index("r2_cache_lru_idx").on(t.pinned, t.lastAccessedAt),
    index("r2_cache_bucket_idx").on(t.bucketId),
  ],
);

export const auditLogs = sqliteTable(
  "audit_logs",
  {
    id: text("id").primaryKey(),
    actorUserId: text("actor_user_id"),
    actorEmail: text("actor_email"),
    organizationId: text("organization_id"),
    action: text("action").notNull(),
    target: text("target").notNull(),
    status: text("status").notNull().default("ok"), // "ok" | "warn" | "error"
    ipAddress: text("ip_address"),
    detailsJson: text("details_json"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [
    index("audit_created_idx").on(t.createdAt),
    index("audit_status_created_idx").on(t.status, t.createdAt),
    index("audit_org_created_idx").on(t.organizationId, t.createdAt),
  ],
);

export const backgroundJobs = sqliteTable(
  "background_jobs",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(), // "gc_chunks" | "lifecycle_sweep" | "replicate_chunk" | "manifest_snapshot" | "thumbnail"
    status: text("status").notNull().default("queued"), // "queued" | "running" | "completed" | "failed"
    payloadJson: text("payload_json").notNull().default("{}"),
    resultJson: text("result_json"),
    attempts: integer("attempts").notNull().default(0),
    runAfter: integer("run_after").notNull(),
    startedAt: integer("started_at"),
    completedAt: integer("completed_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("jobs_status_run_idx").on(t.status, t.runAfter)],
);

export const manifestSnapshots = sqliteTable(
  "manifest_snapshots",
  {
    id: text("id").primaryKey(),
    channelId: text("channel_id").notNull(),
    messageId: integer("message_id").notNull(),
    botId: text("bot_id").notNull(),
    botFileId: text("bot_file_id").notNull(),
    sizeBytes: integer("size_bytes").notNull(),
    objectCount: integer("object_count").notNull(),
    checksumSha256: text("checksum_sha256").notNull(),
    pinned: integer("pinned", { mode: "boolean" }).notNull().default(true),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("manifest_snapshots_created_idx").on(t.createdAt)],
);

// ============================================================================
// Multi-Protocol Gateway Tables (FUSE POSIX, WebDAV, NFSv4.1, SMB3, iSCSI)
// ============================================================================

export const gatewayCredentials = sqliteTable(
  "gateway_credentials",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(), // "webdav" | "smb" | "iscsi_chap" | "nfs_mtls"
    label: text("label").notNull(),
    username: text("username").notNull().unique(),
    encSecretMaterial: text("enc_secret_material"), // pfk2-wrapped verifier (webdav), NT hash (smb), or Mutual CHAP JSON (iscsi_chap), null for nfs_mtls
    certFingerprintSha256: text("cert_fingerprint_sha256"),
    bucket: text("bucket").notNull(),
    prefix: text("prefix").notNull().default("/"),
    readOnly: integer("read_only", { mode: "boolean" }).notNull().default(false),
    allowedCidrsJson: text("allowed_cidrs_json").notNull().default("[]"),
    ownerType: text("owner_type").notNull().default("user"), // "user" | "organization"
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    suspendedByBan: integer("suspended_by_ban", { mode: "boolean" }).notNull().default(false),
    expiresAt: integer("expires_at"),
    revokedAt: integer("revoked_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [
    index("gw_creds_user_idx").on(t.userId),
    index("gw_creds_org_idx").on(t.organizationId),
    index("gw_creds_kind_idx").on(t.kind),
  ],
);

export const nfsExports = sqliteTable(
  "nfs_exports",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    exportPath: text("export_path").notNull().unique(),
    bucket: text("bucket").notNull(),
    prefix: text("prefix").notNull().default("/"),
    readOnly: integer("read_only", { mode: "boolean" }).notNull().default(false),
    allowedCidrsJson: text("allowed_cidrs_json").notNull().default("[]"),
    squashMode: text("squash_mode").notNull().default("all_squash"), // "all_squash" | "root_squash" | "no_root_squash"
    requireTls: integer("require_tls", { mode: "boolean" }).notNull().default(true),
    portmapCompat: integer("portmap_compat", { mode: "boolean" }).notNull().default(false),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    ownerType: text("owner_type").notNull().default("user"), // "user" | "organization"
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (t) => [
    index("nfs_exports_user_idx").on(t.userId),
    index("nfs_exports_org_idx").on(t.organizationId),
  ],
);

export const iscsiLuns = sqliteTable(
  "iscsi_luns",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    iqn: text("iqn").notNull().unique(),
    lunNumber: integer("lun_number").notNull().default(0),
    bucket: text("bucket").notNull(),
    prefix: text("prefix").notNull().default("/"),
    sizeBytes: integer("size_bytes").notNull(),
    logicalBlockSize: integer("logical_block_size").notNull().default(4096),
    slabSizeBytes: integer("slab_size_bytes").notNull().default(4 * 1024 * 1024),
    readOnly: integer("read_only", { mode: "boolean" }).notNull().default(false),
    walRequired: integer("wal_required", { mode: "boolean" }).notNull().default(true),
    allowedInitiatorIqnsJson: text("allowed_initiator_iqns_json").notNull().default("[]"),
    allowedCidrsJson: text("allowed_cidrs_json").notNull().default("[]"),
    activeInitiatorIqn: text("active_initiator_iqn"),
    activeLeaseExpiresAt: integer("active_lease_expires_at"),
    generation: integer("generation").notNull().default(1),
    telemetryJson: text("telemetry_json")
      .notNull()
      .default('{"dirtyBytes":0,"walUtilizationPct":0,"flushLagSecs":0,"liveBlocks":0,"totalSlabs":0}'),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    ownerType: text("owner_type").notNull().default("user"), // "user" | "organization"
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (t) => [
    index("iscsi_luns_user_idx").on(t.userId),
    index("iscsi_luns_org_idx").on(t.organizationId),
  ],
);

export const iscsiSnapshots = sqliteTable(
  "iscsi_snapshots",
  {
    id: text("id").primaryKey(),
    lunId: text("lun_id")
      .notNull()
      .references(() => iscsiLuns.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    generation: integer("generation").notNull(),
    sizeBytes: integer("size_bytes").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("iscsi_snapshots_lun_idx").on(t.lunId)],
);

export const posixInodes = sqliteTable(
  "posix_inodes",
  {
    ino: integer("ino").primaryKey(),
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    parentIno: integer("parent_ino").notNull(),
    name: text("name").notNull(),
    kind: text("kind").notNull(), // "file" | "dir" | "symlink"
    mode: integer("mode").notNull().default(0o644),
    uid: integer("uid").notNull().default(1000),
    gid: integer("gid").notNull().default(1000),
    nlink: integer("nlink").notNull().default(1),
    size: integer("size").notNull().default(0),
    generation: integer("generation").notNull().default(1),
    objectKey: text("object_key"),
    symlinkTarget: text("symlink_target"),
    xattrsJson: text("xattrs_json").notNull().default("{}"),
    atimeMs: integer("atime_ms").notNull(),
    mtimeMs: integer("mtime_ms").notNull(),
    ctimeMs: integer("ctime_ms").notNull(),
  },
  (t) => [
    uniqueIndex("posix_inodes_bucket_parent_name_uniq").on(t.bucketId, t.parentIno, t.name),
    index("posix_inodes_bucket_parent_idx").on(t.bucketId, t.parentIno),
  ],
);

export const webdavLocks = sqliteTable(
  "webdav_locks",
  {
    token: text("token").primaryKey(),
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    path: text("path").notNull(),
    scope: text("scope").notNull().default("exclusive"), // "exclusive" | "shared"
    depth: text("depth").notNull().default("0"), // "0" | "infinity"
    ownerXml: text("owner_xml"),
    principalId: text("principal_id").notNull(),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [
    index("webdav_locks_bucket_path_idx").on(t.bucketId, t.path),
    index("webdav_locks_expires_idx").on(t.expiresAt),
  ],
);

export const storageMigrationJobs = sqliteTable(
  "storage_migration_jobs",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(), // "rechunk" | "pool_migrate" | "replicate_repair" | "verify_scrub"
    status: text("status").notNull().default("queued"), // "queued" | "running" | "paused" | "completed" | "completed_with_errors" | "cancelled" | "failed"
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    bucketName: text("bucket_name").notNull(),
    prefix: text("prefix").notNull().default(""),
    sourcePoolId: text("source_pool_id").references(() => storagePools.id, { onDelete: "set null" }),
    targetPoolId: text("target_pool_id").references(() => storagePools.id, { onDelete: "set null" }),
    targetChunkBytes: integer("target_chunk_bytes"),
    targetReplicationFactor: integer("target_replication_factor"),
    pruneExcessReplicas: integer("prune_excess_replicas", { mode: "boolean" }).notNull().default(false),
    includeNonLatestVersions: integer("include_non_latest_versions", { mode: "boolean" }).notNull().default(false),
    verifyAfterWrite: integer("verify_after_write", { mode: "boolean" }).notNull().default(true),
    switchBucketPoolOnComplete: integer("switch_bucket_pool_on_complete", { mode: "boolean" }).notNull().default(false),
    gcMode: text("gc_mode").notNull().default("deferred"), // "deferred" | "immediate"
    concurrency: integer("concurrency").notNull().default(2),
    totalObjects: integer("total_objects").notNull().default(0),
    processedObjects: integer("processed_objects").notNull().default(0),
    migratedObjects: integer("migrated_objects").notNull().default(0),
    skippedObjects: integer("skipped_objects").notNull().default(0),
    failedObjects: integer("failed_objects").notNull().default(0),
    totalBytes: integer("total_bytes").notNull().default(0),
    processedBytes: integer("processed_bytes").notNull().default(0),
    sourceChunksReplaced: integer("source_chunks_replaced").notNull().default(0),
    targetChunksCreated: integer("target_chunks_created").notNull().default(0),
    gcDeletedChunks: integer("gc_deleted_chunks").notNull().default(0),
    gcDeletedMessages: integer("gc_deleted_messages").notNull().default(0),
    activeDurationMs: integer("active_duration_ms").notNull().default(0),
    lastResumedAt: integer("last_resumed_at"),
    throughputBytesPerSec: integer("throughput_bytes_per_sec").notNull().default(0),
    currentItemKey: text("current_item_key"),
    lastError: text("last_error"),
    createdByUserId: text("created_by_user_id").references(() => user.id, { onDelete: "set null" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "set null" }),
    startedAt: integer("started_at"),
    completedAt: integer("completed_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (t) => [
    index("storage_mig_jobs_status_idx").on(t.status, t.updatedAt),
    index("storage_mig_jobs_bucket_idx").on(t.bucketId, t.createdAt),
  ],
);

export const storageMigrationItems = sqliteTable(
  "storage_migration_items",
  {
    id: text("id").primaryKey(),
    jobId: text("job_id")
      .notNull()
      .references(() => storageMigrationJobs.id, { onDelete: "cascade" }),
    versionId: text("version_id").notNull(),
    key: text("key").notNull(),
    sizeBytes: integer("size_bytes").notNull().default(0),
    status: text("status").notNull().default("pending"), // "pending" | "running" | "completed" | "skipped" | "failed"
    reason: text("reason"),
    sourceChunkCount: integer("source_chunk_count").notNull().default(0),
    targetChunkCount: integer("target_chunk_count").notNull().default(0),
    sourceMaxChunkBytes: integer("source_max_chunk_bytes").notNull().default(0),
    targetMaxChunkBytes: integer("target_max_chunk_bytes").notNull().default(0),
    bytesMigrated: integer("bytes_migrated").notNull().default(0),
    verifiedSha256: text("verified_sha256"),
    attempts: integer("attempts").notNull().default(0),
    errorMessage: text("error_message"),
    startedAt: integer("started_at"),
    completedAt: integer("completed_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [
    index("storage_mig_items_job_status_idx").on(t.jobId, t.status, t.key),
    uniqueIndex("storage_mig_items_job_version_uniq").on(t.jobId, t.versionId),
  ],
);

export const authSchemaSqlite = {
  user,
  session,
  account,
  verification,
  organization,
  member,
  invitation,
  team,
  teamMember,
  organizationRole,
  twoFactor,
  passkey,
  apikey,
  deviceCode,
  jwks,
  ssoProvider,
  rateLimit,
};

export const fullSchemaSqlite = {
  ...authSchemaSqlite,
  systemSettings,
  systemInvitations,
  tenantQuotas,
  storagePools,
  telegramBots,
  telegramChannels,
  processorNodes,
  s3AccessKeys,
  buckets,
  chunks,
  chunkReplicas,
  objectVersions,
  objectChunks,
  multipartUploads,
  multipartParts,
  multipartPartChunks,
  r2CacheEntries,
  auditLogs,
  backgroundJobs,
  manifestSnapshots,
  gatewayCredentials,
  nfsExports,
  iscsiLuns,
  iscsiSnapshots,
  posixInodes,
  webdavLocks,
  storageMigrationJobs,
  storageMigrationItems,
};
