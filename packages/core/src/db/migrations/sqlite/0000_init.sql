-- PlaneFS Initial SQLite / Cloudflare D1 Migration (0000_init.sql)
-- Includes Better Auth v1.7.x core + plugin tables AND PlaneFS S3 + Telegram storage tables.

CREATE TABLE IF NOT EXISTS user (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  email_verified INTEGER NOT NULL DEFAULT 0,
  image TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  role TEXT DEFAULT 'user',
  banned INTEGER DEFAULT 0,
  ban_reason TEXT,
  ban_expires INTEGER,
  two_factor_enabled INTEGER DEFAULT 0,
  wrapped_tkek TEXT
);

CREATE TABLE IF NOT EXISTS session (
  id TEXT PRIMARY KEY NOT NULL,
  expires_at INTEGER NOT NULL,
  token TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  ip_address TEXT,
  user_agent TEXT,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  impersonated_by TEXT,
  active_organization_id TEXT,
  active_team_id TEXT
);
CREATE INDEX IF NOT EXISTS session_user_id_idx ON session(user_id);

CREATE TABLE IF NOT EXISTS account (
  id TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL,
  provider_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  access_token TEXT,
  refresh_token TEXT,
  id_token TEXT,
  access_token_expires_at INTEGER,
  refresh_token_expires_at INTEGER,
  scope TEXT,
  password TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS account_user_id_idx ON account(user_id);

CREATE TABLE IF NOT EXISTS verification (
  id TEXT PRIMARY KEY NOT NULL,
  identifier TEXT NOT NULL,
  value TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER,
  updated_at INTEGER
);
CREATE INDEX IF NOT EXISTS verification_identifier_idx ON verification(identifier);

CREATE TABLE IF NOT EXISTS organization (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  logo TEXT,
  created_at INTEGER NOT NULL,
  metadata TEXT,
  wrapped_tkek TEXT,
  default_storage_pool_id TEXT
);

CREATE TABLE IF NOT EXISTS member (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS member_org_user_idx ON member(organization_id, user_id);

CREATE TABLE IF NOT EXISTS invitation (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role TEXT,
  team_id TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  inviter_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS invitation_email_idx ON invitation(email);

CREATE TABLE IF NOT EXISTS team (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
  member_count INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS team_member (
  id TEXT PRIMARY KEY NOT NULL,
  team_id TEXT NOT NULL REFERENCES team(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  membership_key TEXT,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS organization_role (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  permission TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS two_factor (
  id TEXT PRIMARY KEY NOT NULL,
  secret TEXT NOT NULL,
  backup_codes TEXT NOT NULL,
  verified INTEGER DEFAULT 0,
  failed_verification_count INTEGER DEFAULT 0,
  locked_until INTEGER,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS passkey (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT,
  public_key TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL,
  counter INTEGER NOT NULL,
  device_type TEXT NOT NULL,
  backed_up INTEGER NOT NULL,
  transports TEXT,
  created_at INTEGER,
  aaguid TEXT
);
CREATE INDEX IF NOT EXISTS passkey_user_id_idx ON passkey(user_id);

CREATE TABLE IF NOT EXISTS apikey (
  id TEXT PRIMARY KEY NOT NULL,
  config_id TEXT NOT NULL DEFAULT 'default',
  name TEXT,
  start TEXT,
  prefix TEXT,
  key TEXT NOT NULL,
  reference_id TEXT NOT NULL,
  refill_interval INTEGER,
  refill_amount INTEGER,
  last_refill_at INTEGER,
  enabled INTEGER DEFAULT 1,
  rate_limit_enabled INTEGER DEFAULT 1,
  rate_limit_time_window INTEGER,
  rate_limit_max INTEGER,
  request_count INTEGER DEFAULT 0,
  remaining INTEGER,
  last_request INTEGER,
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  permissions TEXT,
  metadata TEXT
);
CREATE INDEX IF NOT EXISTS apikey_reference_idx ON apikey(reference_id);

CREATE TABLE IF NOT EXISTS device_code (
  id TEXT PRIMARY KEY NOT NULL,
  device_code TEXT NOT NULL,
  user_code TEXT NOT NULL,
  user_id TEXT,
  client_id TEXT,
  scope TEXT,
  status TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  last_polled_at INTEGER,
  polling_interval INTEGER,
  created_at INTEGER,
  updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS jwks (
  id TEXT PRIMARY KEY NOT NULL,
  public_key TEXT NOT NULL,
  private_key TEXT NOT NULL,
  alg TEXT,
  crv TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER
);

CREATE TABLE IF NOT EXISTS sso_provider (
  id TEXT PRIMARY KEY NOT NULL,
  issuer TEXT NOT NULL,
  oidc_config TEXT,
  saml_config TEXT,
  user_id TEXT REFERENCES user(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL UNIQUE,
  organization_id TEXT,
  domain TEXT NOT NULL,
  domain_verified INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rate_limit (
  id TEXT PRIMARY KEY NOT NULL,
  key TEXT,
  count INTEGER,
  last_request INTEGER
);

-- ============================================================================
-- PlaneFS Core Domain Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS system_settings (
  id INTEGER PRIMARY KEY NOT NULL DEFAULT 1,
  setup_completed INTEGER NOT NULL DEFAULT 0,
  bootstrap_claimed INTEGER NOT NULL DEFAULT 0,
  registration_mode TEXT NOT NULL DEFAULT 'invite_only',
  allow_byo_org_pools INTEGER NOT NULL DEFAULT 1,
  enforce_bucket_prefix INTEGER NOT NULL DEFAULT 0,
  r2_cache_enabled INTEGER NOT NULL DEFAULT 0,
  r2_cache_cap_bytes INTEGER NOT NULL DEFAULT 2147483648,
  r2_eviction_policy TEXT NOT NULL DEFAULT 'lru',
  default_inline_threshold_bytes INTEGER NOT NULL DEFAULT 16384,
  default_encryption_enabled INTEGER NOT NULL DEFAULT 1,
  s3_public_endpoint TEXT,
  virtual_hosted_style_enabled INTEGER NOT NULL DEFAULT 0,
  kek_version INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_invitations (
  id TEXT PRIMARY KEY NOT NULL,
  email TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  invited_by_user_id TEXT REFERENCES user(id) ON DELETE SET NULL,
  used_at INTEGER,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sys_invite_email_idx ON system_invitations(email);

CREATE TABLE IF NOT EXISTS tenant_quotas (
  id TEXT PRIMARY KEY NOT NULL,
  owner_type TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  max_telegram_bytes INTEGER NOT NULL DEFAULT 107374182400,
  used_telegram_bytes INTEGER NOT NULL DEFAULT 0,
  max_r2_cache_bytes INTEGER NOT NULL DEFAULT 536870912,
  used_r2_cache_bytes INTEGER NOT NULL DEFAULT 0,
  max_buckets INTEGER NOT NULL DEFAULT 100,
  max_daily_egress_bytes INTEGER NOT NULL DEFAULT 53687091200,
  updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS tenant_quota_owner_uniq ON tenant_quotas(owner_type, owner_id);

CREATE TABLE IF NOT EXISTS storage_pools (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'system',
  organization_id TEXT REFERENCES organization(id) ON DELETE CASCADE,
  is_default INTEGER NOT NULL DEFAULT 0,
  transport_mode TEXT NOT NULL DEFAULT 'bot_api',
  processor_node_id TEXT,
  chunk_size_bytes INTEGER NOT NULL DEFAULT 16777216,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS telegram_bots (
  id TEXT PRIMARY KEY NOT NULL,
  pool_id TEXT NOT NULL REFERENCES storage_pools(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  username TEXT NOT NULL,
  telegram_bot_id TEXT,
  enc_token TEXT NOT NULL,
  token_hint TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  weight INTEGER NOT NULL DEFAULT 10,
  max_concurrency INTEGER NOT NULL DEFAULT 4,
  flood_wait_until INTEGER NOT NULL DEFAULT 0,
  requests_last_minute INTEGER NOT NULL DEFAULT 0,
  total_bytes_transferred INTEGER NOT NULL DEFAULT 0,
  last_health_status TEXT NOT NULL DEFAULT 'healthy',
  last_health_check_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tg_bots_pool_idx ON telegram_bots(pool_id);

CREATE TABLE IF NOT EXISTS telegram_channels (
  id TEXT PRIMARY KEY NOT NULL,
  pool_id TEXT NOT NULL REFERENCES storage_pools(id) ON DELETE CASCADE,
  chat_id TEXT NOT NULL,
  title TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'primary',
  access_hash_json TEXT,
  chunk_count INTEGER NOT NULL DEFAULT 0,
  stored_bytes INTEGER NOT NULL DEFAULT 0,
  last_verified_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tg_channels_pool_idx ON telegram_channels(pool_id);

CREATE TABLE IF NOT EXISTS processor_nodes (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'vps',
  base_url TEXT NOT NULL,
  enc_cf_access_id TEXT,
  enc_cf_access_secret TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  supports_mtproto INTEGER NOT NULL DEFAULT 1,
  supports_thumbnails INTEGER NOT NULL DEFAULT 1,
  max_chunk_bytes INTEGER NOT NULL DEFAULT 536870912,
  priority INTEGER NOT NULL DEFAULT 10,
  last_status TEXT NOT NULL DEFAULT 'unknown',
  last_latency_ms INTEGER,
  last_checked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS s3_access_keys (
  access_key_id TEXT PRIMARY KEY NOT NULL,
  enc_secret_key TEXT NOT NULL,
  label TEXT NOT NULL,
  owner_type TEXT NOT NULL DEFAULT 'user',
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organization(id) ON DELETE CASCADE,
  scopes_json TEXT NOT NULL,
  suspended_by_ban INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER,
  last_used_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS s3_keys_user_idx ON s3_access_keys(user_id);
CREATE INDEX IF NOT EXISTS s3_keys_org_idx ON s3_access_keys(organization_id);

CREATE TABLE IF NOT EXISTS buckets (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL UNIQUE,
  region TEXT NOT NULL DEFAULT 'us-east-1',
  owner_type TEXT NOT NULL DEFAULT 'user',
  owner_user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  owner_org_id TEXT REFERENCES organization(id) ON DELETE CASCADE,
  team_id TEXT REFERENCES team(id) ON DELETE SET NULL,
  storage_pool_id TEXT REFERENCES storage_pools(id) ON DELETE SET NULL,
  versioning_status TEXT NOT NULL DEFAULT 'disabled',
  encryption_enabled INTEGER NOT NULL DEFAULT 1,
  dedup_enabled INTEGER NOT NULL DEFAULT 0,
  inline_threshold_bytes INTEGER NOT NULL DEFAULT 16384,
  replication_factor INTEGER NOT NULL DEFAULT 1,
  cors_json TEXT,
  lifecycle_json TEXT,
  policy_json TEXT,
  tags_json TEXT,
  acl_json TEXT,
  encryption_config_json TEXT,
  public_access_block_json TEXT,
  object_lock_enabled INTEGER NOT NULL DEFAULT 0,
  object_lock_config_json TEXT,
  notification_json TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS buckets_owner_user_idx ON buckets(owner_user_id);
CREATE INDEX IF NOT EXISTS buckets_owner_org_idx ON buckets(owner_org_id);

CREATE TABLE IF NOT EXISTS chunks (
  chunk_hash TEXT PRIMARY KEY NOT NULL,
  plaintext_size INTEGER NOT NULL,
  stored_size INTEGER NOT NULL,
  cipher_spec TEXT NOT NULL DEFAULT 'PFENC1-AES256GCM',
  frame_size INTEGER NOT NULL DEFAULT 65536,
  ref_count INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  gc_after_ts INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS chunks_gc_idx ON chunks(status, gc_after_ts);

CREATE TABLE IF NOT EXISTS chunk_replicas (
  id TEXT PRIMARY KEY NOT NULL,
  chunk_hash TEXT NOT NULL REFERENCES chunks(chunk_hash) ON DELETE CASCADE,
  channel_id TEXT NOT NULL REFERENCES telegram_channels(id) ON DELETE CASCADE,
  message_id INTEGER NOT NULL,
  uploader_bot_id TEXT NOT NULL,
  bot_file_id TEXT NOT NULL,
  file_unique_id TEXT NOT NULL,
  dc_id INTEGER,
  cached_file_path TEXT,
  file_path_expires_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS chunk_replicas_hash_idx ON chunk_replicas(chunk_hash);

CREATE TABLE IF NOT EXISTS object_versions (
  version_id TEXT PRIMARY KEY NOT NULL,
  bucket_id TEXT NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  is_latest INTEGER NOT NULL DEFAULT 1,
  is_delete_marker INTEGER NOT NULL DEFAULT 0,
  size INTEGER NOT NULL DEFAULT 0,
  etag TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  content_encoding TEXT,
  content_disposition TEXT,
  content_language TEXT,
  cache_control TEXT,
  expires_header TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  tags_json TEXT NOT NULL DEFAULT '{}',
  checksums_json TEXT NOT NULL DEFAULT '{}',
  checksum_type TEXT,
  storage_class TEXT NOT NULL DEFAULT 'STANDARD',
  sse_algorithm TEXT,
  sse_customer_key_md5 TEXT,
  wrapped_dek TEXT,
  is_inline INTEGER NOT NULL DEFAULT 0,
  inline_blob BLOB,
  part_count INTEGER,
  retention_mode TEXT,
  retain_until_date INTEGER,
  legal_hold_status TEXT,
  acl_json TEXT,
  state TEXT NOT NULL DEFAULT 'committed',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS obj_bucket_key_latest_idx ON object_versions(bucket_id, key, is_latest);
CREATE INDEX IF NOT EXISTS obj_bucket_latest_key_idx ON object_versions(bucket_id, is_latest, key);

CREATE TABLE IF NOT EXISTS object_chunks (
  version_id TEXT NOT NULL REFERENCES object_versions(version_id) ON DELETE CASCADE,
  part_number INTEGER NOT NULL DEFAULT 1,
  chunk_index INTEGER NOT NULL,
  chunk_hash TEXT NOT NULL REFERENCES chunks(chunk_hash),
  chunk_slice_offset INTEGER NOT NULL DEFAULT 0,
  chunk_slice_length INTEGER NOT NULL,
  logical_offset INTEGER NOT NULL,
  logical_length INTEGER NOT NULL,
  chunk_dek TEXT,
  chunk_salt TEXT,
  PRIMARY KEY (version_id, part_number, chunk_index)
);

CREATE TABLE IF NOT EXISTS multipart_uploads (
  upload_id TEXT PRIMARY KEY NOT NULL,
  bucket_id TEXT NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  initiator_user_id TEXT,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  content_encoding TEXT,
  content_disposition TEXT,
  content_language TEXT,
  cache_control TEXT,
  expires_header TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  tags_json TEXT NOT NULL DEFAULT '{}',
  checksum_algorithm TEXT,
  checksum_type TEXT,
  sse_algorithm TEXT,
  sse_customer_key_md5 TEXT,
  wrapped_dek TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mp_bucket_status_idx ON multipart_uploads(bucket_id, status, key);

CREATE TABLE IF NOT EXISTS multipart_parts (
  upload_id TEXT NOT NULL REFERENCES multipart_uploads(upload_id) ON DELETE CASCADE,
  part_number INTEGER NOT NULL,
  size INTEGER NOT NULL,
  etag TEXT NOT NULL,
  checksums_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (upload_id, part_number)
);

CREATE TABLE IF NOT EXISTS multipart_part_chunks (
  upload_id TEXT NOT NULL REFERENCES multipart_uploads(upload_id) ON DELETE CASCADE,
  part_number INTEGER NOT NULL,
  chunk_index INTEGER NOT NULL,
  chunk_hash TEXT NOT NULL REFERENCES chunks(chunk_hash),
  chunk_slice_offset INTEGER NOT NULL DEFAULT 0,
  chunk_slice_length INTEGER NOT NULL,
  part_offset INTEGER NOT NULL,
  chunk_dek TEXT,
  chunk_salt TEXT,
  PRIMARY KEY (upload_id, part_number, chunk_index)
);

CREATE TABLE IF NOT EXISTS r2_cache_entries (
  cache_key TEXT PRIMARY KEY NOT NULL,
  chunk_hash TEXT,
  bucket_id TEXT,
  kind TEXT NOT NULL DEFAULT 'hot_chunk',
  size_bytes INTEGER NOT NULL,
  pinned INTEGER NOT NULL DEFAULT 0,
  hit_count INTEGER NOT NULL DEFAULT 0,
  last_accessed_at INTEGER NOT NULL,
  expires_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS r2_cache_lru_idx ON r2_cache_entries(pinned, last_accessed_at);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY NOT NULL,
  actor_user_id TEXT,
  actor_email TEXT,
  organization_id TEXT,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ok',
  ip_address TEXT,
  details_json TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_logs(created_at);

CREATE TABLE IF NOT EXISTS background_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  payload_json TEXT NOT NULL DEFAULT '{}',
  result_json TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  run_after INTEGER NOT NULL,
  started_at INTEGER,
  completed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_status_run_idx ON background_jobs(status, run_after);

CREATE TABLE IF NOT EXISTS manifest_snapshots (
  id TEXT PRIMARY KEY NOT NULL,
  channel_id TEXT NOT NULL,
  message_id INTEGER NOT NULL,
  bot_id TEXT NOT NULL,
  bot_file_id TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  object_count INTEGER NOT NULL,
  checksum_sha256 TEXT NOT NULL,
  pinned INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

-- ============================================================================
-- Multi-Protocol Gateway Tables (FUSE POSIX, NFSv4.1, SMB3, iSCSI)
-- ============================================================================

CREATE TABLE IF NOT EXISTS gateway_credentials (
  id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE,
  enc_secret_material TEXT,
  cert_fingerprint_sha256 TEXT,
  bucket TEXT NOT NULL,
  prefix TEXT NOT NULL DEFAULT '/',
  read_only INTEGER NOT NULL DEFAULT 0,
  allowed_cidrs_json TEXT NOT NULL DEFAULT '[]',
  owner_type TEXT NOT NULL DEFAULT 'user',
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organization(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 1,
  suspended_by_ban INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS gw_creds_user_idx ON gateway_credentials(user_id);
CREATE INDEX IF NOT EXISTS gw_creds_org_idx ON gateway_credentials(organization_id);
CREATE INDEX IF NOT EXISTS gw_creds_kind_idx ON gateway_credentials(kind);

CREATE TABLE IF NOT EXISTS nfs_exports (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  export_path TEXT NOT NULL UNIQUE,
  bucket TEXT NOT NULL,
  prefix TEXT NOT NULL DEFAULT '/',
  read_only INTEGER NOT NULL DEFAULT 0,
  allowed_cidrs_json TEXT NOT NULL DEFAULT '[]',
  squash_mode TEXT NOT NULL DEFAULT 'all_squash',
  require_tls INTEGER NOT NULL DEFAULT 1,
  portmap_compat INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  owner_type TEXT NOT NULL DEFAULT 'user',
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organization(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nfs_exports_user_idx ON nfs_exports(user_id);
CREATE INDEX IF NOT EXISTS nfs_exports_org_idx ON nfs_exports(organization_id);

CREATE TABLE IF NOT EXISTS iscsi_luns (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  iqn TEXT NOT NULL UNIQUE,
  lun_number INTEGER NOT NULL DEFAULT 0,
  bucket TEXT NOT NULL,
  prefix TEXT NOT NULL DEFAULT '/',
  size_bytes INTEGER NOT NULL,
  logical_block_size INTEGER NOT NULL DEFAULT 4096,
  slab_size_bytes INTEGER NOT NULL DEFAULT 4194304,
  read_only INTEGER NOT NULL DEFAULT 0,
  wal_required INTEGER NOT NULL DEFAULT 1,
  allowed_initiator_iqns_json TEXT NOT NULL DEFAULT '[]',
  allowed_cidrs_json TEXT NOT NULL DEFAULT '[]',
  active_initiator_iqn TEXT,
  active_lease_expires_at INTEGER,
  generation INTEGER NOT NULL DEFAULT 1,
  telemetry_json TEXT NOT NULL DEFAULT '{"dirtyBytes":0,"walUtilizationPct":0,"flushLagSecs":0,"liveBlocks":0,"totalSlabs":0}',
  enabled INTEGER NOT NULL DEFAULT 1,
  owner_type TEXT NOT NULL DEFAULT 'user',
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organization(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS iscsi_luns_user_idx ON iscsi_luns(user_id);
CREATE INDEX IF NOT EXISTS iscsi_luns_org_idx ON iscsi_luns(organization_id);

CREATE TABLE IF NOT EXISTS iscsi_snapshots (
  id TEXT PRIMARY KEY NOT NULL,
  lun_id TEXT NOT NULL REFERENCES iscsi_luns(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  generation INTEGER NOT NULL,
  size_bytes INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS iscsi_snapshots_lun_idx ON iscsi_snapshots(lun_id);

CREATE TABLE IF NOT EXISTS posix_inodes (
  ino INTEGER PRIMARY KEY NOT NULL,
  bucket_id TEXT NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
  parent_ino INTEGER NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  mode INTEGER NOT NULL DEFAULT 420,
  uid INTEGER NOT NULL DEFAULT 1000,
  gid INTEGER NOT NULL DEFAULT 1000,
  nlink INTEGER NOT NULL DEFAULT 1,
  size INTEGER NOT NULL DEFAULT 0,
  generation INTEGER NOT NULL DEFAULT 1,
  object_key TEXT,
  symlink_target TEXT,
  xattrs_json TEXT NOT NULL DEFAULT '{}',
  atime_ms INTEGER NOT NULL,
  mtime_ms INTEGER NOT NULL,
  ctime_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS posix_inodes_bucket_parent_name_uniq ON posix_inodes(bucket_id, parent_ino, name);
CREATE INDEX IF NOT EXISTS posix_inodes_bucket_parent_idx ON posix_inodes(bucket_id, parent_ino);

CREATE TABLE IF NOT EXISTS webdav_locks (
  token TEXT PRIMARY KEY NOT NULL,
  bucket_id TEXT NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
  path TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'exclusive',
  depth TEXT NOT NULL DEFAULT '0',
  owner_xml TEXT,
  principal_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS webdav_locks_bucket_path_idx ON webdav_locks(bucket_id, path);
CREATE INDEX IF NOT EXISTS webdav_locks_expires_idx ON webdav_locks(expires_at);

CREATE TABLE IF NOT EXISTS storage_migration_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  bucket_id TEXT NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
  bucket_name TEXT NOT NULL,
  prefix TEXT NOT NULL DEFAULT '',
  source_pool_id TEXT REFERENCES storage_pools(id) ON DELETE SET NULL,
  target_pool_id TEXT REFERENCES storage_pools(id) ON DELETE SET NULL,
  target_chunk_bytes INTEGER,
  target_replication_factor INTEGER,
  prune_excess_replicas INTEGER NOT NULL DEFAULT 0,
  include_non_latest_versions INTEGER NOT NULL DEFAULT 0,
  verify_after_write INTEGER NOT NULL DEFAULT 1,
  switch_bucket_pool_on_complete INTEGER NOT NULL DEFAULT 0,
  gc_mode TEXT NOT NULL DEFAULT 'deferred',
  concurrency INTEGER NOT NULL DEFAULT 2,
  total_objects INTEGER NOT NULL DEFAULT 0,
  processed_objects INTEGER NOT NULL DEFAULT 0,
  migrated_objects INTEGER NOT NULL DEFAULT 0,
  skipped_objects INTEGER NOT NULL DEFAULT 0,
  failed_objects INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  processed_bytes INTEGER NOT NULL DEFAULT 0,
  source_chunks_replaced INTEGER NOT NULL DEFAULT 0,
  target_chunks_created INTEGER NOT NULL DEFAULT 0,
  gc_deleted_chunks INTEGER NOT NULL DEFAULT 0,
  gc_deleted_messages INTEGER NOT NULL DEFAULT 0,
  active_duration_ms INTEGER NOT NULL DEFAULT 0,
  last_resumed_at INTEGER,
  throughput_bytes_per_sec INTEGER NOT NULL DEFAULT 0,
  current_item_key TEXT,
  last_error TEXT,
  created_by_user_id TEXT REFERENCES user(id) ON DELETE SET NULL,
  organization_id TEXT REFERENCES organization(id) ON DELETE SET NULL,
  started_at INTEGER,
  completed_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS storage_mig_jobs_status_idx ON storage_migration_jobs(status, updated_at);
CREATE INDEX IF NOT EXISTS storage_mig_jobs_bucket_idx ON storage_migration_jobs(bucket_id, created_at);

CREATE TABLE IF NOT EXISTS storage_migration_items (
  id TEXT PRIMARY KEY NOT NULL,
  job_id TEXT NOT NULL REFERENCES storage_migration_jobs(id) ON DELETE CASCADE,
  version_id TEXT NOT NULL,
  key TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  reason TEXT,
  source_chunk_count INTEGER NOT NULL DEFAULT 0,
  target_chunk_count INTEGER NOT NULL DEFAULT 0,
  source_max_chunk_bytes INTEGER NOT NULL DEFAULT 0,
  target_max_chunk_bytes INTEGER NOT NULL DEFAULT 0,
  bytes_migrated INTEGER NOT NULL DEFAULT 0,
  verified_sha256 TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  started_at INTEGER,
  completed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS storage_mig_items_job_status_idx ON storage_migration_items(job_id, status, key);
CREATE UNIQUE INDEX IF NOT EXISTS storage_mig_items_job_version_uniq ON storage_migration_items(job_id, version_id);
