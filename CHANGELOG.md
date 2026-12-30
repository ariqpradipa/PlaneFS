# Changelog

All notable changes to **PlaneFS** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.3] - 2026-12-30

### Fixed
- **Cloudflare Workers Paid (`AUTH_KV`) Better Auth Rate Limiting (`HTTP 500`):** Added atomic SQLite Durable Object `/rate-limit/increment` to `BotCoordinatorDO` and implemented `.increment()` + `.getAndDelete()` on `createKvSecondaryStorage` (with KV fallback and defense-in-depth memory fallback in `createPlanefsAuth`), unblocking Console login, sign-up, and `/_planefs/api/auth/jwks`.
- **Cloudflare D1 50-Byte `LIKE` Pattern Cap (SMB `mkdir` & Long Prefixes/Searches):** Eliminated `LIKE` across `packages/core`, replacing `sqlPrefixMatch` with B-tree lexicographical range bounds (`col >= prefix AND col < nextLexPrefix(prefix)`) and `sqlContainsInsensitive` with `instr(LOWER(COALESCE(...)), lowerTerm) > 0` — fixing Samba 4.23 `.::TMPNAME:...` `mkdir` and arbitrary-length S3/Console/WebDAV/FUSE/MCP prefixes and searches.
- **Cloudflare Workers Static Assets (`/_planefs/*`):** Cloned `env.ASSETS.fetch()` responses into mutable `Response` objects (fixing `workerd` immutable header `HTTP 500`), normalized `/index.html` fallback, and set `"html_handling": "none"` + `"run_worker_first": true` across all 4 Wrangler configs.
- **Cloudflare D1 100-Parameter `IN(...)` Cap:** Added `chunkForD1In(..., 50)` batching across every dynamic `inArray(...)` site in Management API, Control Plane, Gateways, MCP, WebDAV Locks, and Storage Engine.
- **Out-of-the-Box `deploy/cloudflare-*` Deploy Kits:** Removed unexported `PlanefsBackgroundWorkflow` and `PlanefsEngineContainer` bindings from `deploy/cloudflare-{free,free-r2,paid}/wrangler.jsonc` and added CI `wrangler deploy --dry-run` validation for all 3 kits.
- **DR Manifest Snapshots (`pin_snapshot`) on Public Bot API:** Added gzip compression (`CompressionStream("gzip")`) and automatic multi-part PFENC1 sharding + tiny pinned `planefs-manifest-bundle-v2` index messages for databases exceeding 16–20 MiB.
- **True O(1) Streaming SHA-256 & MD5 ETag Integrity Verification on Workers:** Switched `verifyObjectIntegrity` and `StreamingHasher` to native `node:crypto` `createHash` (`nodejs_compat` C++ in `workerd`, Bun & Node), eliminating synthetic chunk digests and skipped MD5 ETag checks on `> 32 MiB` objects.
- **API 404 Fallback, S3 Bulk Delete Speed & Capability Flags:** Added terminal JSON `404` catch-all on `/_planefs/api/*`, D1-batched S3 `deleteObjectsBatch()` + `decrementChunkRefs()` (~30–50× faster bulk deletes), fixed `capabilities.hasWorkflows` detection, and tightened the Console Migration Parallelism dropdown labels/width.

## [0.6.2] - 2026-12-29

### Fixed
- **O(1) Local VPS Disk Footprint for 100 GB+ Re-Chunking & Local Bot API Streaming:**
  - Added instant **0 ms ephemeral local-file cleanup** (`ephemeralLocalRead` / `x-planefs-ephemeral-read: 1`) across both TypeScript `BotApiTransport` and Rust `planefs-engine` (`GET /v1/chunks` & `POST /v1/stream-object` with `prefetch_concurrency: 1`), immediately unlinking each downloaded `telegram-bot-api --local` chunk file right after reading while strictly preserving TDLib session databases (`td.binlog`, `db.sqlite*`).
  - Bulk storage migrations, re-chunking, replication repair, and cryptographic scrubs now **bypass `LOCAL_CACHE_DIR` / `microR2`**, perform **inline chunk-by-chunk SHA-256 verification**, run **progressive immediate GC** after each migrated object when `gcMode: "immediate"` is enabled, and default to `concurrency: 1` (with a selectable Parallelism control in the Console UI wizard) so peak VPS disk stays ~1 chunk (~80–160 MiB) even on 100 GB–1 TB+ buckets.
  - Added continuous 2-minute size-capped LRU media pruners in `planefs-server` and `planefs-engine` (`TELEGRAM_LOCAL_CACHE_MAX_BYTES=536870912` / `15m`, `POST /v1/maintenance/prune-local-cache`), enforced `LOCAL_CACHE_MAX_BYTES` on disk, and added a low-disk safety check (`PLANEFS_MIN_FREE_DISK_BYTES`, default `512 MiB`) that cleanly **auto-pauses** migrations before hitting `ENOSPC`.
  - Tightened `planefs-local-bot-api-gc.timer` (systemd & NixOS) from hourly / 6h to every **10 minutes / 15m** (including `tmp/`), and added a tiny ~2 MB `local-bot-api-gc` companion pruner to Docker Compose `--profile local-bot-api`.

## [0.6.1] - 2026-12-29

### Added
- **Telegram Storage Engine Console Overhaul & Full Pool/Bot/Channel Management:**
  - Added safe **Storage Pool Deletion** (`DELETE /_planefs/api/v1/telegram/pools/:id`, MCP `delete_pool`, and Console UI trash button + confirmation) with guardrails blocking deletion of pools with live chunk replicas (`409`), active migrations (`409`), or the final remaining pool (`400`).
  - Added **Edit Storage Pool** modal (rename, transport routing, chunk size, default pool promotion), **Edit Bot** modal (label, max concurrency, round-robin weight), **Live `getMe` Bot Health Probe** (`POST /telegram/bots/:id/probe`), **Edit Channel** modal (`PATCH /telegram/channels/:id` for title & role), and **Import Portable Metadata JSON** modal (`FileDropzone` + `ML-DSA-65` signature verification).
  - Added a 4-card **Fleet KPI strip**, per-pool filtering across **Bot Pool** and **Storage Channels** tabs, **Pool** badge columns, channel **Chunks / Stored** telemetry, one-click Chat ID / SHA-256 copy buttons, inline quick-setup actions on empty pools, and **pool-scoped Cloud `logOut`** so Dual-Pool setups only log out bots in their Local Bot API pool.

### Fixed
- **Safe Channel Deletion Guardrail:** `DELETE /_planefs/api/v1/telegram/channels/:id` now blocks (`409`) removal if live chunk replicas are still stored in that channel (unless `?force=true`), preventing accidental data stranding.
- **Rust Clippy Cleanliness & Base UI Select Labels:** Resolved `clippy::unnecessary_lazy_evaluations` in `planefs_mount.rs` under `-D warnings` and added explicit `items` mappings to all Base UI `<Select>` controls on the Telegram Engine page.

## [0.6.0] - 2026-12-29

### Added
- **Built-In Storage Migrations, Re-Chunking & Integrity Scrub Engine (Unattended Background Execution):**
  - Added resumable `storage_migration_jobs` and `storage_migration_items` tables (`0001_storage_migrations.sql` + automatic SQLite additive migration) supporting `rechunk` (`64 MiB <-> 16 MiB`), `pool_migrate`, `replicate_repair` (`1x <-> 2x/3x` cross-channel/bot healing & safe excess pruning), and `verify_scrub` (full `PFENC1` cryptographic scrub).
  - Implemented zero-downtime O(1)-RAM streaming **Copy → Pre-Swap SHA-256 Verify → Optimistic Atomic Swap → Dedup-Safe Telegram `deleteMessage` GC** (`deferred` 15-minute grace or `immediate` cleanup) with zero-orphan rollback on errors or concurrent modifications.
  - Added autonomous background execution on both self-hosted servers (`apps/server` continuous non-overlapping `kick()` drain + automatic crash/reboot recovery via `recoverStaleRunningJobs()`) and Cloudflare Workers (Paid `GC_QUEUE` self-chaining + Free `waitUntil` & Cron drain).
  - Added live chunk-by-chunk byte-weighted progress percentage (`0.0%–100%`), EMA throughput (`bytesPerSecond`), pause-safe elapsed duration, `etaSeconds`, `estimatedCompletionAt`, and active `currentItemKey`.
- **Per-Pool Transport Binding (Dual-Pool Hybrid: Cloudflare Direct 16 MiB + VPS Local Bot API 64 MiB+):**
  - Added `storage_pools.processor_node_id` (`null`/`"auto"`, `"direct"` for 16 MiB Public Bot API zero-VPS-egress Cloudflare reads, or a specific Processor Node ID) and `POST /_planefs/api/v1/telegram/pools`.
  - Upgraded `readStoredChunkBytes` and `runGcSweep` to resolve each replica channel's own pool transport dynamically, enabling zero-downtime mixed-pool reads and per-pool GC message deletion.
- **Full-Stack Control Plane & Console UI:**
  - Exposed REST API (`/_planefs/api/v1/migrations/*`, `POST /telegram/pools`, updated `PATCH /telegram/pools/:id`), OpenAPI 3.1 docs, Scoped MCP tools (`planefs_plan_storage_migration`, `planefs_manage_storage_migrations`, `create_pool`), and CLI (`planefs migrate <plan|start|list|status|items|step|pause|resume|cancel|retry|delete>`).
  - Added **New Storage Pool**, per-pool **Transport Routing**, and a paginated **Migrations & Re-Chunk** tab with live background progress banner, active tab `%` badge, Dry-Run pre-flight planner, live ETA/speed indicators, per-object inspection dialog, and one-click **Purge Pending GC**.
- **Comprehensive Deployment Best Practices Guide:**
  - Added [`docs/deployment-best-practices.md`](docs/deployment-best-practices.md) covering VPS sizing, Dual-Pool Hybrid (Cloudflare + VPS), Telegram bot/channel topology, SMB 3.1.1/NFSv3/iSCSI tuning, backups, atomic upgrades, and troubleshooting.

### Fixed
- **Non-Blocking Multi-GB SMB 3.1.1 / FUSE3 / NFSv3 Async Writeback & Multi-User Permissions (`planefs-mount` & `planefs-gateway`):**
  - Switched FUSE `flush()`/`release()`, `.partial~` `rename()`, and NFSv3 `COMMIT3` to an event-driven background writeback pool (`--cache-mode writes`, opt-in `--sync-flush`) with instant local read-after-write, instant `<50 ms` `uploads/abort` cancellation on unlink/truncate, and RPO=0 drain on `SIGTERM` — eliminating multi-minute `smbd` stalls and Linux CIFS `rc -112` (`EHOSTDOWN`) disconnects on multi-GB copies.
  - Enabled `fuser` `abi-7-28` (`1 MiB` `max_write` + writeback caching), `4 MiB` coalesced `WriteMeta` WAL + open FD caching, and configurable multi-user `--dir-mode 0777 --file-mode 0666` gateway permissions with non-root fail-closed SMB security (`dos filetimes = yes`, `dos filemode = yes`, no `force user = root`).
  - Added bounded `64 KiB` streaming iSCSI WAL startup replay + 5-second background slab flusher and strict WebDAV `400 IncompleteBody` enforcement on premature stream EOF.

## [0.5.0] - 2026-12-29

### Added
- **Bucket CORS Rules Console, Management API & S3/MCP Parity:**
  - Added a per-bucket CORS Rules sheet (from the bucket menu or Bucket Settings) to add, edit, reorder, and delete rules, apply templates, edit raw `CORSRules` JSON, and test origin/method/header matching live; buckets with rules display a `CORS` badge.
  - Added `GET`/`PUT`/`DELETE /_planefs/api/v1/buckets/:name/cors` audited as `bucket:cors:put` / `bucket:cors:delete`, plus wildcard origin support (`https://*.example.com`, `http://localhost:*`).
- **Full-Stack Backend SQL Pagination, Server-Side Search & Zero-N+1 Batching:**
  - Added `PaginationMetaDTO` and standardized `?page=&pageSize=` (plus backwards-compatible `?limit=&offset=`) pagination across Audit Logs (`GET /admin/audit-logs`, `GET /workspaces/:orgId/audit-logs`), Object Browser (`GET /buckets/:name/objects`), Buckets (`GET /buckets`), S3 Keys (`GET /s3-keys`), Scoped MCP/API Tokens (`GET /tokens`), Super Admin Users/Invitations/Quotas/Processor Nodes, Workspace Members, Telegram DR Snapshots (`GET /telegram/snapshots`), and all Protocol Gateway lists (`credentials`, `nfs/exports`, `iscsi/luns`, `iscsi/luns/:id/snapshots`).
  - Eliminated N+1 per-object chunk lookups in Object Browser and `2×N` per-bucket stats queries in Buckets using batched SQL `GROUP BY` / `IN (...)` queries and added composite indexes on `audit_logs`, `r2_cache_entries`, and `manifest_snapshots`.
  - Built a reusable shadcn/ui `DataPagination` component and wired debounced server-side search, rows-per-page selectors, and ML-DSA-65 Audit Chain Verification across all 18 console tables/lists.

### Fixed
- **VFS / FUSE3 / SMB3 Large-File Streaming, Bounded Memory & Fail-Closed Mounts (`planefs-mount` & `planefs-sync-smb`):**
  - Replaced raw payload writes in `wal.log` with compact metadata-only `WalOp::WriteMeta` records and streaming `BufReader` crash recovery — eliminating 2× disk amplification and unrecoverable startup `SIGABRT` allocation crash loops on multi-GB writes.
  - Streamed `patch_object` and `O_TRUNC` uploads in `<= 4 MiB` chunks, guarded open file handles from premature debounced flushes, added bounded staging caps (`--max-cache-bytes`), and aborted truncated uploads on error/disconnect instead of committing partial S3 objects.
  - Locked unmounted `/srv/planefs/<bucket>` directories to `chmod 0000` (with `smbcontrol close-share` on FUSE failure and `OOMPolicy=continue` on `planefs-smb-sync.service`) so `smbd` fails closed instead of exposing the underlying VPS root filesystem.
- **WebUI Containment, Media Previews & Collapsed Sidebar Alignment:**
  - Fixed horizontal/vertical overflows across all modals, sheets, dropdowns, code blocks, protocol gateway cards, and media previews (including 9:16 portrait videos, zoomed images, and long-line JSON/mount commands) across desktop and mobile viewports; replaced remaining native HTML `title` tooltips with shadcn `<Tooltip>`.
  - Centered the collapsed sidebar `<PlanefsLogo />` (`32×32px` exact rail alignment), restored persisted `sidebar_state` cookies on reload, auto-closed mobile drawers on navigation, and added a collapsed footer telemetry indicator with live hover tooltip.
- **CORS Validation & Preflight Hardening:**
  - S3 `PutBucketCors`, `PATCH /buckets/:name` (`corsJson`), and MCP `planefs_update_bucket` now validate all rules; CORS preflights check `Access-Control-Request-Method` and every `Access-Control-Request-Headers` entry (returning `403` when denied, echoing requested headers, and sending `Vary`), and `GetBucketCors` preserves rule `ID`s and `MaxAgeSeconds: 0`.

## [0.4.2] - 2026-12-29

### Fixed
- **CRITICAL Cross-Protocol SQL Prefix Matching (`_` / `%` / `!` / Case-Sensitivity / Unicode):**
  - Replaced all 11 raw Drizzle `like()` prefix queries across S3 `ListObjects`/`ListObjectsV2`, WebDAV (`PROPFIND`, `COPY`, `MOVE`, `DELETE`, `LOCK`), Management API (`GET /buckets/:name/objects`), MCP (`planefs_list_objects`), and `renamePrefix` with a portable `sqlPrefixMatch()` helper (`LIKE ... ESCAPE '!'` paired with exact Unicode code-point `substr(...) = prefix`) that works identically on SQLite, Cloudflare D1, and PostgreSQL.
  - Fixes prefixes and folders containing underscores (`_`, e.g., `dir_a/`, `Season_01/`, `pve_backup/`) returning 0 objects across all 6 protocols.
- **SMB 3.1.1 + FUSE3 + Systemd Hardening (8 Field Fixes):**
  - Removed mount-namespace directives (`PrivateTmp`, `ProtectHome`, `ProtectKernelModules`, `ProtectControlGroups`) from `planefs-smb-sync.service` so FUSE3 mounts under `/srv/planefs/<bucket>` are visible to host `smbd.service`.
  - Implemented native FUSE3 `--allow-other` (delegating permissions to Samba/PlaneFS instead of `DefaultPermissions` against `uid=0` inodes) and full bounded per-inode POSIX xattrs (`setxattr`, `getxattr`, `listxattr`, `removexattr`, `access`, `forget`) in `planefs-mount` so Samba `vfs_fruit`, `streams_xattr`, and SMB `mv`/rename work cleanly with per-user isolation (no `force user = root` workaround required), plus background debounced flush in FUSE mode.
  - Added `PLANEFS_API_URL`/`PLANEFS_GATEWAY_TOKEN` fallbacks and `--api-url` alias in `planefs-mount`, and exported both env pairs (`PLANEFS_URL`+`PLANEFS_API_URL`, `PLANEFS_TOKEN`+`PLANEFS_GATEWAY_TOKEN`, `PLANEFS_ALLOW_OTHER=1`) from `sync-smb.py`.
  - Updated `sync-smb.py` tdbsam provisioning for Samba 4.23+ (`pdbedit -a -t` with ephemeral stdin password followed by immediate `--set-nt-hash` and fail-closed rollback on error) and removed `os.path.exists()` early return from `unmount_path()` so stale `ENOTCONN` FUSE mounts are always cleaned up (`fusermount3 -u/-uz` → `umount -l`).
  - Resolved WireGuard/Tailscale `POINTOPOINT` interface names and bare IPs into explicit `IP/CIDR 127.0.0.1/8` in `deploy/systemd/install.sh` and `deploy/systemd/nixos/module.nix`, populated missing `smb.conf.template` placeholders (`PLANEFS_SMB_SERVER_STRING`, `PLANEFS_SMB_LOG_LEVEL`), and ensured `/etc/fuse.conf` enables `user_allow_other`.
  - Preserved trailing `/` in `PlaneFsHttpBackend::delete_object()` so FUSE/NFS `rmdir` deletes 0-byte `application/x-directory` folder markers from S3 cleanly.
- **Better Auth Gateway Token Rate Limiting & Client IP Detection:**
  - Disabled per-minute Better Auth API key rate limiting on `instance_admin` `pfs_mgmt_*` gateway tokens (with automatic startup SQLite migration for previously provisioned keys), raised the default API key rate limit from `240` → `6000 req/60s`, added `x-real-ip` to `ipAddressHeaders`, and attached peer IP in `Bun.serve` for direct loopback/LAN traffic.
- **NFSv3 / VFS Concurrency & Zombie Object Elimination:**
  - Added per-inode async I/O serialization locks (`inode_io_locks`) in `PlaneFsVfs` and monotonic `edit_seq` (`mark_committed_if_seq`) in `SparseWriteBackCache` so background `flush_debounced()` / `COMMIT3` uploads can never race with `rename()`, `remove()`, or `truncate()` and leave orphaned objects in S3/Telegram.
  - Stopped flipping `created_locally = true` on truncate-to-0 (`O_TRUNC` + `rm` now properly deletes remote objects), pre-committed dirty remote files before rename, and surfaced non-`NotFound` errors on `delete_object()` in `rename()` and `rmdir()`.
- **`planefs-gateway` Boot Sync, Fail-Closed iSCSI Slab Key & Native 4Kn (`4096`) Sectors:**
  - Added 10-attempt startup retry on `/_planefs/api/v1/gateways/sync-bundle`, stopped fabricating phantom unauthenticated `default` NFS exports / `lun0` iSCSI targets in sync-bundle mode, and replaced the hardcoded dev iSCSI slab key fallback with fail-closed `PLANEFS_ISCSI_SLAB_KEY` → `MASTER_ENCRYPTION_KEY` resolution (with random 256-bit `PLANEFS_ISCSI_SLAB_KEY`, `PLANEFS_SYNC_BUNDLE=true`, `PLANEFS_URL`, `PLANEFS_CACHE_DIR`, and `PLANEFS_ENABLE_ISCSI=true` provisioned automatically by `install.sh` + upgrade backfill).
  - Deserialized `logicalBlockSize` and exact `sizeBytes` from `sync-bundle` into `CowPfencBlockStore` (`sector_size`) and updated SCSI `READ CAPACITY (16)` physical block exponent (`0` for native 4Kn `4096`, `3` for 512e).

## [0.4.1] - 2026-12-29

### Added
- **Pre-Built Static Native `telegram-bot-api` Release Binaries (Zero Docker / Zero Compiling on VPS):**
  - GitHub Releases now bundle SHA-256 verified, 100% statically linked musl `planefs-telegram-bot-api-<tag>-linux-{x86_64,aarch64}.tar.gz` binaries (~15 MB, zero shared-library dependencies) with Actions Cache + permanent GitHub Release reuse so future releases skip recompilation unless upstream `tdlib/telegram-bot-api` changes.
  - Updated `deploy/systemd/install.sh --local-bot-api` to download and atomically install `/usr/local/bin/telegram-bot-api` automatically on Debian/Ubuntu/Arch/Fedora/RHEL/openSUSE (zero Docker, zero Podman, zero local CMake compile), while retaining full Docker Compose `--profile local-bot-api` and Alpine/NixOS native support.
- **Enterprise Multi-Bot & Multi-Channel Topology Routing:**
  - Upgraded `InMemoryBotPoolCoordinator` and Cloudflare `BotCoordinatorDO` to smooth weighted least-load + weighted 1-minute request rate + `maxConcurrency` caps + full-pool round-robin / LRU rotation across any number of bots (`1..N`) with up to 6-bot failover per chunk.
  - Switched primary & replica channel placement to uniform SHA-256 `chunkHash` distribution across all configured `primary` (`1..N`) and `replica` (`0..M`) channels — fixing hot-spotting on Primary #1 for small files and `rclone`/`aws` multipart parts — with automatic primary channel failover and cross-primary replica spillover when `0` dedicated replica channels exist.
  - Added cross-bot failure-domain isolation (primary & replica copies prefer distinct bots), FloodWait-aware strict-bot read failover (never sends a `botFileId` to the wrong bot token), multi-manifest DR snapshot replication across all `manifest` channels (`1..K`) via active transport, and multi-bot GC deletion fallback.

### Fixed
- **Go S3 Clients (`rclone`, `aws-sdk-go`, `restic`, `minio-go`) `CompleteMultipartUpload` & Numeric XML Entities (`&#34;`, `&#39;`, `&#x22;`):** Added single-pass RFC XML 1.0 entity decoding across `parseS3Xml()` and defensive ETag normalization in `completeMultipartUpload()`, plus S3 XML XXE (`<!DOCTYPE`/`<!ENTITY`) hardening and prefixed namespace support (`removeNSPrefix: true`).
- **Write-Only Backup Key Multipart `AbortMultipartUpload` & `ListParts`:** Allowed `"write"` OR `"delete"` on `AbortMultipartUpload` and `"list"` OR `"write"` on `ListParts` so ransomware-resistant backup keys (`["read", "write", "list"]` / `["write"]`) can cleanly abort or resume interrupted multipart uploads without holding object-delete permissions.
- **Prefix-Sandboxed Batch `DeleteObjects`, Trailing-Slash Scopes & Atomic `UploadPart` Replacement:** Enforced per-key `authorizeBucket(..., objKey)` inside batch `DeleteObjects`, normalized trailing-slash key prefixes (`scratch/` → `scratch/*`), percent-encoded `CompleteMultipartUpload` `<Location>`, and delayed old part-chunk cleanup until replacement uploads succeed.

### Changed
- **CI/CD Toolchain Upgrade:** Upgraded GitHub Actions workflows to **Node.js 26 LTS** (`actions/checkout@v7`, `actions/setup-node@v7`, `actions/cache@v6`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `actions/attest-build-provenance@v4`, `pnpm/action-setup@v6`, `softprops/action-gh-release@v3`, and `docker/*` v4/v6/v7).

## [0.4.0] - 2026-12-29

### Added
- **First-Class Local Telegram Bot API Server (`--local`) Deployment Across All Modes:**
  - Added full opt-in `telegram-bot-api` (`--local`) support across Docker Compose (`deploy/docker` `--profile local-bot-api`), Cloudflare Free + External VPS Processor (`deploy/vps-processor`), Bare-Metal `systemd` (`planefs-local-bot-api.service`, `planefs-local-bot-api-container.service`, hourly disk-cache GC `planefs-local-bot-api-gc.timer`, `install.sh --local-bot-api --tg-api-id ... --tg-api-hash ... --chunk-size-mb 64`), Alpine OpenRC (`planefs-local-bot-api.initd`), declarative NixOS (`enableLocalBotApi = true`), and Console VPS compose snippets.
  - Added native `--local` absolute `file_path` O(1) range-seeking disk reads (strictly canonicalized & confined to `TELEGRAM_LOCAL_FILES_DIR`) in both TypeScript (`BotApiTransport`) and Rust (`apps/engine-rs/src/telegram.rs`).
  - Added 1-click Telegram Cloud Bot API `logOut` zero-migration tooling (`POST /_planefs/api/v1/telegram/bots/logout-cloud`, Console UI button + `AlertDialog`, CLI `planefs telegram logout-cloud`, and MCP `planefs_manage_telegram_pool(action='logout_cloud')`) that clears stale `chunk_replicas.cachedFilePath` rows automatically.
  - Added live storage pool chunk-size tuning (`PATCH /_planefs/api/v1/telegram/pools/:id`, Console shadcn `Select`, and MCP `planefs_manage_telegram_pool(action='update_pool')`) supporting `0` (Auto) or `1 MiB–512 MiB` with zero data migration when switching chunk sizes.
  - Added complete deployment & migration guide in [`docs/local-bot-api.md`](docs/local-bot-api.md).
- **Dynamic >156 GiB Multipart Part-Size Scaling:** `POST /_planefs/api/v1/uploads/initiate` automatically scales part sizes above 156 GiB (up to 960 GiB on Cloudflare Workers / 5 TiB on self-hosted) to stay cleanly within S3's 10,000-part limit.
- **Full Management API, OpenAPI 3.1 & MCP Parity:**
  - Updated `planefs_list_telegram_pools`, `planefs_manage_telegram_pool` (`update_pool`, `logout_cloud`, active-transport probes, leading-`bot` sanitization), `planefs_manage_processor_nodes` (`local-bot-api` health probes, `planefs-engine` JWT auth, `pfk2`-encrypted CF Access headers), and `planefs_run_maintenance` (`rotate_kek` parity across all `pfk2` secrets).
  - Updated `/_planefs/api/v1/openapi.json` to document every Telegram, multipart upload, processor node, and admin endpoint.

### Fixed
- **Reverse-Proxy Resilient AWS SigV4 (Nginx / Caddy / Cloudflare):** Tolerates reverse proxies stripping `Expect: 100-continue` on `aws-sdk-go` / `rclone` retries (fixes `403 SignatureDoesNotMatch`), stripped `Content-Length: 0` / `x-amz-decoded-content-length`, normalized `Host` default `:443`/`:80` ports & `X-Forwarded-Host`, literal `+` -> `%2B` query encoding (Base64 `continuation-token`), and RFC 7231 `Date` header fallback. Added `merge_slashes off;` & `chunked_transfer_encoding on;` to `deploy/systemd/proxy/nginx.conf.example`.
- **Cross-Protocol Reverse-Proxy `https://` Origin Resolution:** Added `isRequestHttps()` and `resolvePublicRequestOrigin()` honoring `X-Forwarded-Proto`, RFC 7239 `Forwarded`, Cloudflare `CF-Visitor`, and `X-Forwarded-Host` across S3 `CompleteMultipartUpload` `<Location>`, WebDAV `Destination` & `426` HTTPS enforcement, Media Streaming URLs, Management API presign/upload/JWKS/OpenAPI endpoints, CORS, and MCP.
- **Atomic Chunk Persistence, Bot Failover & Convergent Encrypted Dedup:** Uploads chunks to Telegram before upserting `chunks` rows (eliminating zero-replica orphan chunks and post-GC `UNIQUE` collisions on failed uploads), rolls back quota/refs cleanly on error, and derives deterministic tenant+bucket-scoped convergent DEKs (`HKDF-SHA-512`) so deduplication + `PFENC1` encryption work safely together without cross-tenant leakage.
- **Telegram Public API Chunk Safety & Real End-to-End Channel Probes:** Hardened `RustEngineTransport` default `maxChunkBytes` to fail-safe `16 MiB` (preventing silent `400 file is too big` on public `api.telegram.org`), added 20 MiB pre-flight upload guards, aligned `Bun.serve.maxRequestBodySize`, and upgraded `RustEngineTransport.probeChannel()` to a full 5-step upload/download/SHA-256/delete round-trip probe.

## [0.3.1] - 2026-12-29

### Fixed
- **Telegram Bot Probe / Engine `401 Unauthorized` Fix:** Wired automatic cached Better Auth EdDSA JWKS JWT minting (`auth.api.signJWT`) into `RustEngineTransport` and `PlanefsStorageEngine` so Docker Compose, Bare-Metal Fullstack, Containers, and External VPS Processor nodes authenticate cleanly against `planefs-engine` `/v1/*` routes. Also sanitized redundant leading `bot` token prefixes and surfaced exact JSON error details.
- **Honest Real-Time Overview Telemetry:** Replaced the synthetic staircase multiplier in `GET /_planefs/api/v1/overview` with real 24-hour time-bucketed telemetry (live engine/S3 rolling ring buffer + real persisted `object_versions` and storage-only `audit_logs`), computed real cache hit ratios, and added clean empty states when idle.

### Changed
- **Automatic `Self-Hosted (systemd)` Detection & Self-Hosted Cache Labels:** Added the `systemd` deployment profile with automatic runtime detection (`PLANEFS_DEPLOYMENT_PROFILE`, `INVOCATION_ID`/`JOURNAL_STREAM`, and `/.dockerenv`/`/run/.containerenv`), and updated all Console UI views (Sidebar, Overview, Admin, Setup Wizard, Buckets, Object Browser, Auth) to display `Local Cache` / `SQLite` (or `PostgreSQL`) instead of Cloudflare `R2` labels on self-hosted Docker and systemd deployments.

## [0.3.0] - 2026-12-29

### Added
- **Instant O(1) Non-Empty Folder / Prefix Rename & Move (Zero Telegram Traffic):**
  - Added `engine.renamePrefix()`, `POST /_planefs/api/v1/buckets/:name/prefix-rename`, and scoped MCP tool `planefs_rename_folder`.
  - Upgraded **SMB 3.1.1 / NFSv3 / FUSE3** (`PlaneFsVfs::rename()`) and same-bucket **WebDAV `MOVE`** to rewrite folder trees in metadata with 0 bytes transferred on Telegram, preserving `(ino, generation)` (`no ESTALE`) and migrating any locally staged dirty children (`stage_rename_prefix`).
- **Zero-Download Chunk-Spliced Partial Updates, Appends & Truncates:**
  - Added `engine.patchObjectRanges()` and `POST /_planefs/api/v1/buckets/:name/object-patch` splicing untouched `PFENC1` Telegram chunks by reference (`object_chunks`) and uploading only touched byte ranges (0 bytes downloaded on partial writes; 0 bytes uploaded on pure truncates).
  - Wired `PlaneFsVfs::commit()` to use chunk-spliced `patch_object` for edits/appends/truncates and fixed `WalOp::Truncate` to preserve leading bytes on existing remote files.
  - Added a 1-second background `flush_debounced()` loop to `planefs-gateway` so NFSv3 `SETATTR` truncates and `UNSTABLE` writes flush promptly even without `COMMIT3`.
- **Constant-RAM Streaming Multi-GB VFS Commits:**
  - Added `PlaneFsHttpBackend::put_object_from_file()` streaming `16 MiB` parts directly from the local staging file via `/_planefs/api/v1/uploads/{initiate,presign-parts,complete,abort}` for files `> 4 MiB` on SMB/NFS/FUSE.
- **Non-Blocking Optional macOS Release CI (`release.yml`):**
  - Decoupled `build-macos-rust` (`macos-15`) into a post-release job that attaches `planefs-rust-<tag>-macos-aarch64.tar.gz` and updates `SHA256SUMS.txt` without blocking Linux/Windows releases, with one-click retry and `macos_only: true` manual dispatch.

## [0.2.0] - 2026-12-28

### Added
- **Pre-Built Standalone Release Bundles (`release.yml`):**
  - Publishes self-contained `planefs-server-<tag>-<target>.tar.gz` bundles (`linux-x86_64`, `linux-aarch64`, native Alpine `linux-x86_64-musl`, `linux-aarch64-musl`, and `macos-aarch64`) containing standalone `planefs-server`, `planefs` CLI, pre-built Console SPA (`web-dist/`), `systemd` units, Alpine OpenRC init scripts, Caddy/Nginx proxy templates, and SMB sync assets—zero Bun, Node, pnpm, Rust/Cargo, or `git` needed on target VMs.
  - Publishes pre-built Rust fullstack archives (`planefs-rust-<tag>-<target>.tar.gz`/`.zip`) with `planefs-engine`, `planefs-gateway`, and `planefs-mount` (`--features fuse` on Linux), standalone desktop CLI binaries, `SHA256SUMS.txt`, GitHub Build Provenance attestations, and a live CI smoke test against the compiled Linux server binary before publishing.
- **Release-First Bare-Metal VM Installer & Atomic Upgrader (`deploy/systemd/install.sh`):**
  - Defaults to downloading and **fail-closed SHA-256 verifying** pre-built GitHub Releases (`--version latest|vX.Y.Z`) with automatic CPU architecture (`x86_64`/`aarch64`) and libc (`glibc` vs native Alpine `musl`) detection.
  - Performs atomic binary & `web-dist` swaps for safe in-place upgrades while preserving `/etc/planefs/planefs.env`, `/var/lib/planefs`, and existing `/etc/samba/smb.conf`.
  - Preserves `--build-from-source` as an explicit opt-in compiling into the exact same `/usr/local/bin/planefs*` and `/opt/planefs/web-dist` layout.
  - Added pre-built binary options (`serverBin`, `webDistDir`, `smbSyncScript`) to the declarative NixOS module (`deploy/systemd/nixos/module.nix`).

### Changed
- Unified `systemd` (`planefs.service`) and Alpine OpenRC (`planefs.initd`) units to execute `/usr/local/bin/planefs-server` with `PLANEFS_WEB_DIST=/opt/planefs/web-dist`.
- Updated bare-metal uninstaller (`deploy/systemd/uninstall.sh`) to clean up `/usr/local/bin/planefs-server` and `/usr/local/bin/planefs` alongside fullstack binaries.

## [0.1.0] - 2026-12-28

### Added
- **Full S3-Compatible Data Plane (`packages/core/src/s3/`):**
  - AWS SigV4 header & presigned URL authentication, Path-Style & Virtual-Hosted-Style addressing, and SigV4 Presigned Browser `POST` policies.
  - Full 2025/2026 AWS SDK checksum suite (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, `CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`, `Content-MD5`, plus algebraic `FULL_OBJECT`/`COMPOSITE` multipart combination).
  - Multi-GB automatic sharding (`MultipartUpload`), O(1) zero-copy `CompleteMultipartUpload`, `CopyObject`, and `UploadPartCopy` (with byte ranges).
  - Bucket Versioning + DeleteMarkers, CORS, Tagging, Lifecycle rules, JSON Bucket Policies, Object Lock (WORM), Conditional Writes (`If-None-Match`, `If-Match`), `HEAD ?partNumber=N`, `416 Content-Range`, `304 Not Modified`, and Telegram `FloodWait` -> S3 `503 SlowDown`.
- **Multi-Protocol Storage Gateways (WebDAV, FUSE, NFSv3+TLS, SMB 3.1.1 & iSCSI):**
  - **Native WebDAV (`/_planefs/dav/*` — `packages/core/src/webdav/`):** Full RFC 4918 Class 2 locking (`webdav_locks` portable across D1/SQLite/PostgreSQL), RFC 4331 quotas, RFC 5397 principals, Win32 live properties, Windows Explorer MiniRedir root discovery hooks, `pfs_dav_*` (`pfk2`-wrapped verifier) + `PFSA*` + Bearer auth with HTTPS `426` enforcement, CIDR allowlists, live Better Auth ban checks, and `16 MiB` Cloudflare Free open-range sliding window for unlimited Infuse/VLC/Kodi playback.
  - **Client-Side FUSE & Zero-Kext Loopback (`planefs-mount` + `planefs mount`):** Works against all 4 deployment modes including Cloudflare Workers Free `$0/mo` over HTTPS; supports Linux native FUSE3 (`--features fuse`, `FOPEN_KEEP_CACHE`, Linux 6.9+ `FUSE_PASSTHROUGH`), macOS Apple Silicon zero-kext NFSv3 loopback (`127.0.0.1`), Windows WinFsp, sparse CRC32C-framed crash-recoverable write-back WAL (`PFWAL001`), and dual-cursor MP4 `moov` / MKV `Cues` media-adaptive prefetching.
  - **Pure-Rust NFSv3 + RFC 9289 TLS Gateway (`planefs-gateway`, `--profile nfs`):** Single-port TCP `2049` multiplexing `MOUNT v3` + `NFS v3`, 46-byte HMAC-SHA256-128 authenticated stateless filehandles (`NFS3ERR_BADHANDLE` on tamper), `UNSTABLE -> COMMIT3` staging with boot-unique `writeverf3`, Telegram `FloodWait` -> `NFS3ERR_JUKEBOX`, RFC 9289 TLS 1.3 / mTLS (`AUTH_TLS` -> `STARTTLS`), and opt-in RFC 1833 `PORTMAP` (`:111`).
  - **Hardened Enterprise SMB 3.1.1 Sidecar (`planefs-smb`, `--profile smb`):** Samba 4.x over `planefs-mount` FUSE3 with zero-plaintext `pfk2`-wrapped NT hash synchronization (`pdbedit --set-nt-hash`), instant Better Auth ban disconnection (`smbcontrol smbd close-share`), Windows 11 24H2 mandatory signing & encryption, macOS `catia fruit streams_xattr`, iOS 18+ `fruit:nfs_aces = no`, alternate TCP port `1445`, and optional SMB over QUIC (UDP `443`).
  - **Pure-Rust iSCSI Block Storage Target (`planefs-gateway`, `--profile iscsi`):** Tokio RFC 7143 + SPC-5/SBC-4 target on TCP `3260` with `64 KiB` virtual blocks mapped 1:1 to `PFENC1` frames in log-structured CoW slabs, mandatory persistent local NVMe/SSD WAL (`PFBLKWL1`, `fdatasync < 1 ms`), `UNMAP`/TRIM reclamation, O(1) CoW snapshots, RFC 1994 Mutual CHAP, Initiator IQN + CIDR ACLs, and exclusive single-writer session locking (`0x0207` / `409 Conflict`).
  - **Unified Gateway Control Plane & CLI:** `/_planefs/api/v1/gateways/*` REST endpoints, daemon `sync-bundle`, `planefs mount` and `planefs gateway` CLI commands, and 6 new scoped MCP gateway tools.
- **Universal Media & High-Speed Streaming (`/_planefs/stream/*` + S3):**
  - Arbitrary byte-range (`HTTP 206`) & `If-Range` timestamp seeking across multi-chunk encrypted objects, Cloudflare Free open-range windowing, 3-chunk lookahead prefetch, HLS/DASH manifest rewriting, universal MIME detection (video, audio, images, RAW/HEIC, PDF, 3D models, fonts, archives), and HMAC-signed short-lived playback URLs.
- **Post-Quantum Ready Cryptography (`PFENC1` + NIST FIPS 203/204):**
  - 3-tier seekable `AES-256-GCM` 64 KiB frame encryption (`Master KEK -> Tenant TKEK -> Object DEK`).
  - Hybrid `ML-KEM-768` + `AES-256-GCM` (`pfk2`) key wrapping by default (with transparent `pfk1` compatibility) across tenant keys, bot tokens, S3 keys, WebDAV verifiers, SMB3 NT hashes, and iSCSI Mutual CHAP secrets.
  - `ML-DSA-65` signed hash-chained immutable audit logs and Telegram disaster recovery manifest snapshots.
- **Multi-User & Multi-Tenant Auth (`Better Auth`):**
  - Atomic Super Admin first-run bootstrap, 4 registration modes (`invite_only`, `closed`, `open` + Turnstile, `sso_only`), Organizations, Teams, Passkeys, 2FA TOTP, OAuth/OIDC (Telegram, GitHub, Google, Cloudflare Access), RFC 8628 Device Flow (`planefs login`), and live ban-to-S3/WebDAV/SMB3/MCP revocation.
- **Management REST API & Scoped Streamable HTTP MCP Server:**
  - Full zero-trust three-tier RBAC (**Instance Admin**, **Workspace Admin**, **Member / Read-Only**) with OpenAPI 3.1 discovery (`/_planefs/api/v1/openapi.json`) and 30+ scoped MCP tools at `/_planefs/mcp`.
- **Optional Rust Processor (`apps/engine-rs` / `planefs-engine`):**
  - Byte-for-byte compatible `PFENC1` streaming encryption & partial-frame seek decryption, multi-chunk assembly in a single subrequest, Reed-Solomon `RS(k, m)` cross-channel erasure coding, `ffmpeg` media thumbnails, and EdDSA JWKS JWT auth.
- **Enterprise Web Console (`apps/web`):**
  - 100% official shadcn/ui (Base UI) SPA mounted at `/_planefs/` with strict zero-raw-HTML ESLint rules, split-panel auth, guided first-run wizard, storage telemetry charts, virtualized object browser with interactive media/image/chunk inspectors, resumable multipart upload queue, Multi-Protocol Gateway dashboard, and MCP/S3 credential management.
- **4 Portable Deployment Kits (`deploy/`):**
  - Cloudflare Workers Free ($0/mo zero-card), Cloudflare Free + Bounded Opt-In Micro-R2, Cloudflare Free + External VPS Processor & Protocol Gateways (`cloudflared`), Cloudflare Workers Paid Pro (Containers + KV + R2), and Self-Hosted Docker (SQLite/PostgreSQL + opt-in NFS/SMB3/iSCSI profiles).
- **Bespoke Brand Identity:**
  - Custom PlaneFS geometric origami-vault logo, full favicon/PWA icon pack, OpenGraph social card, and GPL-3.0-only licensing.
