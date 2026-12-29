import { bigint, boolean, customType, index, integer, pgTable, primaryKey, text, timestamp, uniqueIndex } from "drizzle-orm/pg-core";

const bytea = customType<{ data: Uint8Array }>({
  dataType() {
    return "bytea";
  },
});

// PostgreSQL sibling schema for multi-replica Self-Hosted Docker clusters
// Mirrors schema.sqlite.ts identically for full portability between Cloudflare D1/SQLite & PostgreSQL.

export const user = pgTable("user", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  email: text("email").notNull().unique(),
  emailVerified: boolean("email_verified").notNull().default(false),
  image: text("image"),
  createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  updatedAt: timestamp("updated_at", { mode: "date" }).notNull(),
  role: text("role").default("user"),
  banned: boolean("banned").default(false),
  banReason: text("ban_reason"),
  banExpires: timestamp("ban_expires", { mode: "date" }),
  twoFactorEnabled: boolean("two_factor_enabled").default(false),
  wrappedTkek: text("wrapped_tkek"),
});

export const session = pgTable(
  "session",
  {
    id: text("id").primaryKey(),
    expiresAt: timestamp("expires_at", { mode: "date" }).notNull(),
    token: text("token").notNull().unique(),
    createdAt: timestamp("created_at", { mode: "date" }).notNull(),
    updatedAt: timestamp("updated_at", { mode: "date" }).notNull(),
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

export const account = pgTable(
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
    accessTokenExpiresAt: timestamp("access_token_expires_at", { mode: "date" }),
    refreshTokenExpiresAt: timestamp("refresh_token_expires_at", { mode: "date" }),
    scope: text("scope"),
    password: text("password"),
    createdAt: timestamp("created_at", { mode: "date" }).notNull(),
    updatedAt: timestamp("updated_at", { mode: "date" }).notNull(),
  },
  (t) => [index("account_user_id_idx").on(t.userId)],
);

export const verification = pgTable(
  "verification",
  {
    id: text("id").primaryKey(),
    identifier: text("identifier").notNull(),
    value: text("value").notNull(),
    expiresAt: timestamp("expires_at", { mode: "date" }).notNull(),
    createdAt: timestamp("created_at", { mode: "date" }),
    updatedAt: timestamp("updated_at", { mode: "date" }),
  },
  (t) => [index("verification_identifier_idx").on(t.identifier)],
);

export const organization = pgTable("organization", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  slug: text("slug").notNull().unique(),
  logo: text("logo"),
  createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  metadata: text("metadata"),
  wrappedTkek: text("wrapped_tkek"),
  defaultStoragePoolId: text("default_storage_pool_id"),
});

export const member = pgTable(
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
    createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  },
  (t) => [index("member_org_user_idx").on(t.organizationId, t.userId)],
);

export const invitation = pgTable("invitation", {
  id: text("id").primaryKey(),
  organizationId: text("organization_id")
    .notNull()
    .references(() => organization.id, { onDelete: "cascade" }),
  email: text("email").notNull(),
  role: text("role"),
  teamId: text("team_id"),
  status: text("status").notNull().default("pending"),
  expiresAt: timestamp("expires_at", { mode: "date" }).notNull(),
  createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  inviterId: text("inviter_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
});

export const team = pgTable("team", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  organizationId: text("organization_id")
    .notNull()
    .references(() => organization.id, { onDelete: "cascade" }),
  memberCount: integer("member_count"),
  createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  updatedAt: timestamp("updated_at", { mode: "date" }),
});

export const teamMember = pgTable("team_member", {
  id: text("id").primaryKey(),
  teamId: text("team_id")
    .notNull()
    .references(() => team.id, { onDelete: "cascade" }),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
  membershipKey: text("membership_key"),
  createdAt: timestamp("created_at", { mode: "date" }),
});

export const organizationRole = pgTable("organization_role", {
  id: text("id").primaryKey(),
  organizationId: text("organization_id")
    .notNull()
    .references(() => organization.id, { onDelete: "cascade" }),
  role: text("role").notNull(),
  permission: text("permission").notNull(),
  createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  updatedAt: timestamp("updated_at", { mode: "date" }),
});

export const twoFactor = pgTable("two_factor", {
  id: text("id").primaryKey(),
  secret: text("secret").notNull(),
  backupCodes: text("backup_codes").notNull(),
  verified: boolean("verified").default(false),
  failedVerificationCount: integer("failed_verification_count").default(0),
  lockedUntil: timestamp("locked_until", { mode: "date" }),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
});

export const passkey = pgTable("passkey", {
  id: text("id").primaryKey(),
  name: text("name"),
  publicKey: text("public_key").notNull(),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
  credentialID: text("credential_id").notNull(),
  counter: integer("counter").notNull(),
  deviceType: text("device_type").notNull(),
  backedUp: boolean("backed_up").notNull(),
  transports: text("transports"),
  createdAt: timestamp("created_at", { mode: "date" }),
  aaguid: text("aaguid"),
});

export const apikey = pgTable("apikey", {
  id: text("id").primaryKey(),
  configId: text("config_id").notNull().default("default"),
  name: text("name"),
  start: text("start"),
  prefix: text("prefix"),
  key: text("key").notNull(),
  referenceId: text("reference_id").notNull(),
  refillInterval: integer("refill_interval"),
  refillAmount: integer("refill_amount"),
  lastRefillAt: timestamp("last_refill_at", { mode: "date" }),
  enabled: boolean("enabled").default(true),
  rateLimitEnabled: boolean("rate_limit_enabled").default(true),
  rateLimitTimeWindow: integer("rate_limit_time_window"),
  rateLimitMax: integer("rate_limit_max"),
  requestCount: integer("request_count").default(0),
  remaining: integer("remaining"),
  lastRequest: timestamp("last_request", { mode: "date" }),
  expiresAt: timestamp("expires_at", { mode: "date" }),
  createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  updatedAt: timestamp("updated_at", { mode: "date" }).notNull(),
  permissions: text("permissions"),
  metadata: text("metadata"),
});

export const deviceCode = pgTable("device_code", {
  id: text("id").primaryKey(),
  deviceCode: text("device_code").notNull(),
  userCode: text("user_code").notNull(),
  userId: text("user_id"),
  clientId: text("client_id"),
  scope: text("scope"),
  status: text("status").notNull(),
  expiresAt: timestamp("expires_at", { mode: "date" }).notNull(),
  lastPolledAt: timestamp("last_polled_at", { mode: "date" }),
  pollingInterval: integer("polling_interval"),
  createdAt: timestamp("created_at", { mode: "date" }),
  updatedAt: timestamp("updated_at", { mode: "date" }),
});

export const jwks = pgTable("jwks", {
  id: text("id").primaryKey(),
  publicKey: text("public_key").notNull(),
  privateKey: text("private_key").notNull(),
  alg: text("alg"),
  crv: text("crv"),
  createdAt: timestamp("created_at", { mode: "date" }).notNull(),
  expiresAt: timestamp("expires_at", { mode: "date" }),
});

export const ssoProvider = pgTable("sso_provider", {
  id: text("id").primaryKey(),
  issuer: text("issuer").notNull(),
  oidcConfig: text("oidc_config"),
  samlConfig: text("saml_config"),
  userId: text("user_id").references(() => user.id, { onDelete: "cascade" }),
  providerId: text("provider_id").notNull().unique(),
  organizationId: text("organization_id"),
  domain: text("domain").notNull(),
  domainVerified: boolean("domain_verified").default(false),
});

export const rateLimit = pgTable("rate_limit", {
  id: text("id").primaryKey(),
  key: text("key"),
  count: integer("count"),
  lastRequest: bigint("last_request", { mode: "number" }),
});

// PlaneFS Domain Tables (PostgreSQL)
export const systemSettings = pgTable("system_settings", {
  id: integer("id").primaryKey().default(1),
  setupCompleted: boolean("setup_completed").notNull().default(false),
  bootstrapClaimed: boolean("bootstrap_claimed").notNull().default(false),
  registrationMode: text("registration_mode").notNull().default("invite_only"),
  allowByoOrgPools: boolean("allow_byo_org_pools").notNull().default(true),
  enforceBucketPrefix: boolean("enforce_bucket_prefix").notNull().default(false),
  r2CacheEnabled: boolean("r2_cache_enabled").notNull().default(false),
  r2CacheCapBytes: bigint("r2_cache_cap_bytes", { mode: "number" }).notNull().default(2147483648),
  r2EvictionPolicy: text("r2_eviction_policy").notNull().default("lru"),
  defaultInlineThresholdBytes: integer("default_inline_threshold_bytes").notNull().default(16384),
  defaultEncryptionEnabled: boolean("default_encryption_enabled").notNull().default(true),
  s3PublicEndpoint: text("s3_public_endpoint"),
  virtualHostedStyleEnabled: boolean("virtual_hosted_style_enabled").notNull().default(false),
  kekVersion: integer("kek_version").notNull().default(1),
  updatedAt: bigint("updated_at", { mode: "number" }).notNull(),
});

export const tenantQuotas = pgTable(
  "tenant_quotas",
  {
    id: text("id").primaryKey(),
    ownerType: text("owner_type").notNull(),
    ownerId: text("owner_id").notNull(),
    maxTelegramBytes: bigint("max_telegram_bytes", { mode: "number" }).notNull().default(107374182400),
    usedTelegramBytes: bigint("used_telegram_bytes", { mode: "number" }).notNull().default(0),
    maxR2CacheBytes: bigint("max_r2_cache_bytes", { mode: "number" }).notNull().default(536870912),
    usedR2CacheBytes: bigint("used_r2_cache_bytes", { mode: "number" }).notNull().default(0),
    maxBuckets: integer("max_buckets").notNull().default(100),
    maxDailyEgressBytes: bigint("max_daily_egress_bytes", { mode: "number" }).notNull().default(53687091200),
    updatedAt: bigint("updated_at", { mode: "number" }).notNull(),
  },
  (t) => [uniqueIndex("tenant_quota_owner_uniq").on(t.ownerType, t.ownerId)],
);

export const storagePools = pgTable("storage_pools", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  scope: text("scope").notNull().default("system"),
  organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
  isDefault: boolean("is_default").notNull().default(false),
  transportMode: text("transport_mode").notNull().default("bot_api"),
  processorNodeId: text("processor_node_id"),
  chunkSizeBytes: integer("chunk_size_bytes").notNull().default(16777216),
  createdAt: bigint("created_at", { mode: "number" }).notNull(),
});

export const buckets = pgTable("buckets", {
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
  versioningStatus: text("versioning_status").notNull().default("disabled"),
  encryptionEnabled: boolean("encryption_enabled").notNull().default(true),
  dedupEnabled: boolean("dedup_enabled").notNull().default(false),
  inlineThresholdBytes: integer("inline_threshold_bytes").notNull().default(16384),
  replicationFactor: integer("replication_factor").notNull().default(1),
  corsJson: text("cors_json"),
  lifecycleJson: text("lifecycle_json"),
  policyJson: text("policy_json"),
  tagsJson: text("tags_json"),
  aclJson: text("acl_json"),
  encryptionConfigJson: text("encryption_config_json"),
  publicAccessBlockJson: text("public_access_block_json"),
  objectLockEnabled: boolean("object_lock_enabled").notNull().default(false),
  objectLockConfigJson: text("object_lock_config_json"),
  notificationJson: text("notification_json"),
  createdAt: bigint("created_at", { mode: "number" }).notNull(),
});

export const chunks = pgTable("chunks", {
  chunkHash: text("chunk_hash").primaryKey(),
  plaintextSize: bigint("plaintext_size", { mode: "number" }).notNull(),
  storedSize: bigint("stored_size", { mode: "number" }).notNull(),
  cipherSpec: text("cipher_spec").notNull().default("PFENC1-AES256GCM"),
  frameSize: integer("frame_size").notNull().default(65536),
  refCount: integer("ref_count").notNull().default(1),
  status: text("status").notNull().default("active"),
  gcAfterTs: bigint("gc_after_ts", { mode: "number" }),
  createdAt: bigint("created_at", { mode: "number" }).notNull(),
});

export const objectVersions = pgTable("object_versions", {
  versionId: text("version_id").primaryKey(),
  bucketId: text("bucket_id")
    .notNull()
    .references(() => buckets.id, { onDelete: "cascade" }),
  key: text("key").notNull(),
  isLatest: boolean("is_latest").notNull().default(true),
  isDeleteMarker: boolean("is_delete_marker").notNull().default(false),
  size: bigint("size", { mode: "number" }).notNull().default(0),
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
  isInline: boolean("is_inline").notNull().default(false),
  inlineBlob: bytea("inline_blob"),
  partCount: integer("part_count"),
  retentionMode: text("retention_mode"),
  retainUntilDate: bigint("retain_until_date", { mode: "number" }),
  legalHoldStatus: text("legal_hold_status"),
  aclJson: text("acl_json"),
  state: text("state").notNull().default("committed"),
  createdAt: bigint("created_at", { mode: "number" }).notNull(),
});

export const objectChunks = pgTable(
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
    chunkSliceOffset: bigint("chunk_slice_offset", { mode: "number" }).notNull().default(0),
    chunkSliceLength: bigint("chunk_slice_length", { mode: "number" }).notNull(),
    logicalOffset: bigint("logical_offset", { mode: "number" }).notNull(),
    logicalLength: bigint("logical_length", { mode: "number" }).notNull(),
    chunkDek: text("chunk_dek"),
    chunkSalt: text("chunk_salt"),
  },
  (t) => [primaryKey({ columns: [t.versionId, t.partNumber, t.chunkIndex] })],
);

// Multi-Protocol Gateway Tables (FUSE POSIX, NFSv4.1, SMB3, iSCSI)
export const gatewayCredentials = pgTable(
  "gateway_credentials",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(),
    label: text("label").notNull(),
    username: text("username").notNull().unique(),
    encSecretMaterial: text("enc_secret_material"),
    certFingerprintSha256: text("cert_fingerprint_sha256"),
    bucket: text("bucket").notNull(),
    prefix: text("prefix").notNull().default("/"),
    readOnly: boolean("read_only").notNull().default(false),
    allowedCidrsJson: text("allowed_cidrs_json").notNull().default("[]"),
    ownerType: text("owner_type").notNull().default("user"),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    enabled: boolean("enabled").notNull().default(true),
    suspendedByBan: boolean("suspended_by_ban").notNull().default(false),
    expiresAt: bigint("expires_at", { mode: "number" }),
    revokedAt: bigint("revoked_at", { mode: "number" }),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
  },
  (t) => [
    index("gw_creds_user_idx").on(t.userId),
    index("gw_creds_org_idx").on(t.organizationId),
    index("gw_creds_kind_idx").on(t.kind),
  ],
);

export const nfsExports = pgTable(
  "nfs_exports",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    exportPath: text("export_path").notNull().unique(),
    bucket: text("bucket").notNull(),
    prefix: text("prefix").notNull().default("/"),
    readOnly: boolean("read_only").notNull().default(false),
    allowedCidrsJson: text("allowed_cidrs_json").notNull().default("[]"),
    squashMode: text("squash_mode").notNull().default("all_squash"),
    requireTls: boolean("require_tls").notNull().default(true),
    portmapCompat: boolean("portmap_compat").notNull().default(false),
    enabled: boolean("enabled").notNull().default(true),
    ownerType: text("owner_type").notNull().default("user"),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
    updatedAt: bigint("updated_at", { mode: "number" }).notNull(),
  },
  (t) => [
    index("nfs_exports_user_idx").on(t.userId),
    index("nfs_exports_org_idx").on(t.organizationId),
  ],
);

export const iscsiLuns = pgTable(
  "iscsi_luns",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    iqn: text("iqn").notNull().unique(),
    lunNumber: integer("lun_number").notNull().default(0),
    bucket: text("bucket").notNull(),
    prefix: text("prefix").notNull().default("/"),
    sizeBytes: bigint("size_bytes", { mode: "number" }).notNull(),
    logicalBlockSize: integer("logical_block_size").notNull().default(4096),
    slabSizeBytes: integer("slab_size_bytes").notNull().default(4 * 1024 * 1024),
    readOnly: boolean("read_only").notNull().default(false),
    walRequired: boolean("wal_required").notNull().default(true),
    allowedInitiatorIqnsJson: text("allowed_initiator_iqns_json").notNull().default("[]"),
    allowedCidrsJson: text("allowed_cidrs_json").notNull().default("[]"),
    activeInitiatorIqn: text("active_initiator_iqn"),
    activeLeaseExpiresAt: bigint("active_lease_expires_at", { mode: "number" }),
    generation: integer("generation").notNull().default(1),
    telemetryJson: text("telemetry_json")
      .notNull()
      .default('{"dirtyBytes":0,"walUtilizationPct":0,"flushLagSecs":0,"liveBlocks":0,"totalSlabs":0}'),
    enabled: boolean("enabled").notNull().default(true),
    ownerType: text("owner_type").notNull().default("user"),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
    updatedAt: bigint("updated_at", { mode: "number" }).notNull(),
  },
  (t) => [
    index("iscsi_luns_user_idx").on(t.userId),
    index("iscsi_luns_org_idx").on(t.organizationId),
  ],
);

export const iscsiSnapshots = pgTable(
  "iscsi_snapshots",
  {
    id: text("id").primaryKey(),
    lunId: text("lun_id")
      .notNull()
      .references(() => iscsiLuns.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    generation: integer("generation").notNull(),
    sizeBytes: bigint("size_bytes", { mode: "number" }).notNull(),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
  },
  (t) => [index("iscsi_snapshots_lun_idx").on(t.lunId)],
);

export const posixInodes = pgTable(
  "posix_inodes",
  {
    ino: bigint("ino", { mode: "number" }).primaryKey(),
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    parentIno: bigint("parent_ino", { mode: "number" }).notNull(),
    name: text("name").notNull(),
    kind: text("kind").notNull(),
    mode: integer("mode").notNull().default(0o644),
    uid: integer("uid").notNull().default(1000),
    gid: integer("gid").notNull().default(1000),
    nlink: integer("nlink").notNull().default(1),
    size: bigint("size", { mode: "number" }).notNull().default(0),
    generation: integer("generation").notNull().default(1),
    objectKey: text("object_key"),
    symlinkTarget: text("symlink_target"),
    xattrsJson: text("xattrs_json").notNull().default("{}"),
    atimeMs: bigint("atime_ms", { mode: "number" }).notNull(),
    mtimeMs: bigint("mtime_ms", { mode: "number" }).notNull(),
    ctimeMs: bigint("ctime_ms", { mode: "number" }).notNull(),
  },
  (t) => [
    uniqueIndex("posix_inodes_bucket_parent_name_uniq").on(t.bucketId, t.parentIno, t.name),
    index("posix_inodes_bucket_parent_idx").on(t.bucketId, t.parentIno),
  ],
);

export const webdavLocks = pgTable(
  "webdav_locks",
  {
    token: text("token").primaryKey(),
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    path: text("path").notNull(),
    scope: text("scope").notNull().default("exclusive"),
    depth: text("depth").notNull().default("0"),
    ownerXml: text("owner_xml"),
    principalId: text("principal_id").notNull(),
    expiresAt: bigint("expires_at", { mode: "number" }).notNull(),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
  },
  (t) => [
    index("webdav_locks_bucket_path_idx").on(t.bucketId, t.path),
    index("webdav_locks_expires_idx").on(t.expiresAt),
  ],
);

export const authSchemaPg = {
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

export const storageMigrationJobs = pgTable(
  "storage_migration_jobs",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(),
    status: text("status").notNull().default("queued"),
    bucketId: text("bucket_id")
      .notNull()
      .references(() => buckets.id, { onDelete: "cascade" }),
    bucketName: text("bucket_name").notNull(),
    prefix: text("prefix").notNull().default(""),
    sourcePoolId: text("source_pool_id").references(() => storagePools.id, { onDelete: "set null" }),
    targetPoolId: text("target_pool_id").references(() => storagePools.id, { onDelete: "set null" }),
    targetChunkBytes: integer("target_chunk_bytes"),
    targetReplicationFactor: integer("target_replication_factor"),
    pruneExcessReplicas: boolean("prune_excess_replicas").notNull().default(false),
    includeNonLatestVersions: boolean("include_non_latest_versions").notNull().default(false),
    verifyAfterWrite: boolean("verify_after_write").notNull().default(true),
    switchBucketPoolOnComplete: boolean("switch_bucket_pool_on_complete").notNull().default(false),
    gcMode: text("gc_mode").notNull().default("deferred"),
    concurrency: integer("concurrency").notNull().default(2),
    totalObjects: integer("total_objects").notNull().default(0),
    processedObjects: integer("processed_objects").notNull().default(0),
    migratedObjects: integer("migrated_objects").notNull().default(0),
    skippedObjects: integer("skipped_objects").notNull().default(0),
    failedObjects: integer("failed_objects").notNull().default(0),
    totalBytes: bigint("total_bytes", { mode: "number" }).notNull().default(0),
    processedBytes: bigint("processed_bytes", { mode: "number" }).notNull().default(0),
    sourceChunksReplaced: integer("source_chunks_replaced").notNull().default(0),
    targetChunksCreated: integer("target_chunks_created").notNull().default(0),
    gcDeletedChunks: integer("gc_deleted_chunks").notNull().default(0),
    gcDeletedMessages: integer("gc_deleted_messages").notNull().default(0),
    activeDurationMs: bigint("active_duration_ms", { mode: "number" }).notNull().default(0),
    lastResumedAt: bigint("last_resumed_at", { mode: "number" }),
    throughputBytesPerSec: bigint("throughput_bytes_per_sec", { mode: "number" }).notNull().default(0),
    currentItemKey: text("current_item_key"),
    lastError: text("last_error"),
    createdByUserId: text("created_by_user_id").references(() => user.id, { onDelete: "set null" }),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "set null" }),
    startedAt: bigint("started_at", { mode: "number" }),
    completedAt: bigint("completed_at", { mode: "number" }),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
    updatedAt: bigint("updated_at", { mode: "number" }).notNull(),
  },
  (t) => [
    index("storage_mig_jobs_status_idx").on(t.status, t.updatedAt),
    index("storage_mig_jobs_bucket_idx").on(t.bucketId, t.createdAt),
  ],
);

export const storageMigrationItems = pgTable(
  "storage_migration_items",
  {
    id: text("id").primaryKey(),
    jobId: text("job_id")
      .notNull()
      .references(() => storageMigrationJobs.id, { onDelete: "cascade" }),
    versionId: text("version_id").notNull(),
    key: text("key").notNull(),
    sizeBytes: bigint("size_bytes", { mode: "number" }).notNull().default(0),
    status: text("status").notNull().default("pending"),
    reason: text("reason"),
    sourceChunkCount: integer("source_chunk_count").notNull().default(0),
    targetChunkCount: integer("target_chunk_count").notNull().default(0),
    sourceMaxChunkBytes: integer("source_max_chunk_bytes").notNull().default(0),
    targetMaxChunkBytes: integer("target_max_chunk_bytes").notNull().default(0),
    bytesMigrated: bigint("bytes_migrated", { mode: "number" }).notNull().default(0),
    verifiedSha256: text("verified_sha256"),
    attempts: integer("attempts").notNull().default(0),
    errorMessage: text("error_message"),
    startedAt: bigint("started_at", { mode: "number" }),
    completedAt: bigint("completed_at", { mode: "number" }),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
  },
  (t) => [
    index("storage_mig_items_job_status_idx").on(t.jobId, t.status, t.key),
    uniqueIndex("storage_mig_items_job_version_uniq").on(t.jobId, t.versionId),
  ],
);

export const fullSchemaPg = {
  ...authSchemaPg,
  systemSettings,
  tenantQuotas,
  storagePools,
  buckets,
  chunks,
  objectVersions,
  objectChunks,
  gatewayCredentials,
  nfsExports,
  iscsiLuns,
  iscsiSnapshots,
  posixInodes,
  webdavLocks,
  storageMigrationJobs,
  storageMigrationItems,
};
