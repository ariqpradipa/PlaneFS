-- PlaneFS Storage Migrations, Re-Chunking & Per-Pool Transport Binding (0001_storage_migrations.sql)
-- Apply to existing Cloudflare D1 / SQLite deployments upgrading from <= v0.5.0.

ALTER TABLE storage_pools ADD COLUMN processor_node_id TEXT;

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
