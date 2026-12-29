# API, WebDAV, Streaming & MCP Server Reference

PlaneFS exposes five cohesive HTTP(S) interfaces on the same host with zero route collisions:

| Interface | Mount Path | Auth Mechanism |
| :--- | :--- | :--- |
| **S3-Compatible Data Plane** | `/` (path-style or virtual-hosted) | AWS SigV4 (`PFSA*` keys), Presigned URLs, Presigned POST, Bucket Policies |
| **Native WebDAV Server (Class 2)** | `/_planefs/dav/*` | HTTP Basic (`pfs_dav_*` gateway creds or `PFSA*` S3 keys), Bearer `pfs_mgmt_*`/`pfs_mcp_*`, Session Cookie |
| **Media Streaming Gateway** | `/_planefs/stream/:bucket/*` | Better Auth session cookie, `pfs_mgmt_*` token, or HMAC `?token=` stream token |
| **Management & Gateway REST API** | `/_planefs/api/v1/*` | Better Auth session cookie, Bearer CLI token, or `pfs_mgmt_*` API key |
| **Streamable HTTP MCP Server** | `/_planefs/mcp` | Scoped `pfs_mcp_*` Bearer token (`Authorization: Bearer pfs_mcp_...`) |

---

## 1. S3-Compatible API

Compatible with `aws-cli` v2, `@aws-sdk/client-s3` v3 (2025/2026 default checksums), `boto3`, `rclone`, `restic`, `minio-mc`, `Cyberduck`, `Immich`, `Nextcloud`, and `s3fs-fuse`.

```bash
export AWS_ACCESS_KEY_ID="PFSA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_DEFAULT_REGION="us-east-1"

# Create bucket, upload multi-GB file (automatic multipart sharding), and generate presigned stream URL
aws --endpoint-url https://storage.example.com s3 mb s3://media-vault
aws --endpoint-url https://storage.example.com s3 cp movie-4k.mp4 s3://media-vault/movies/movie-4k.mp4
aws --endpoint-url https://storage.example.com s3 presign s3://media-vault/movies/movie-4k.mp4 --expires-in 3600
```

Supported S3 features include:
- `ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation`, Bucket Versioning, CORS, Tagging, Lifecycle, JSON Bucket Policies, Object Lock (WORM).
- `PutObject`, `GetObject` (`Range`, `If-Range`, `If-None-Match`, `If-Match`, `?partNumber=N`), `HeadObject`, `DeleteObject`, `DeleteObjects` (batch XML with CRC32), `CopyObject` (O(1) zero-copy).
- `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy` (zero-copy with ranges), `CompleteMultipartUpload` (zero-copy), `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads`.
- `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`, `Content-MD5`, and SigV4 Presigned Browser `POST`.
- **Reverse-Proxy SigV4 & Origin Resilience (Nginx / Caddy / Cloudflare):** Automatically tolerates proxies that strip `Expect: 100-continue` (fixes `aws-sdk-go` / `rclone` retry `SignatureDoesNotMatch`), omit `Content-Length: 0` or `x-amz-decoded-content-length`, normalize `Host` default `:443`/`:80` ports or set `X-Forwarded-Host`, and handles RFC 3986 `+` -> `%2B` query encoding (Base64 `continuation-token`). Resolves public `https://` origins across S3 `<Location>`, presigned/stream URLs, OpenAPI, CORS, and WebDAV `Destination` via `X-Forwarded-Proto`, RFC 7239 `Forwarded`, and Cloudflare `CF-Visitor`. *(On Nginx, include `merge_slashes off;` and `chunked_transfer_encoding on;` — see [`deploy/systemd/proxy/nginx.conf.example`](../deploy/systemd/proxy/nginx.conf.example)).*

### Bucket CORS (browser apps such as Ente Photos web)

Browsers only let a web app on another origin read S3 responses (or upload with `PUT`/`POST`) when the bucket has a CORS rule for that origin. Manage rules in the console (**Buckets → ⋯ → CORS Rules**), with `aws s3api put-bucket-cors`, or with the Management API:

| Method & Path | Permission | Description |
| :--- | :--- | :--- |
| `GET /_planefs/api/v1/buckets/:name/cors` | `buckets:read` | `{ bucket, configured, rules }` (rules in AWS `CORSRules` shape). |
| `PUT /_planefs/api/v1/buckets/:name/cors` | `buckets:policy` | Replace all rules. Body `{ "CORSRules": [...] }` or a bare array. Invalid rules return `400` with the field path. |
| `DELETE /_planefs/api/v1/buckets/:name/cors` | `buckets:policy` | Remove all rules. |

Rules follow AWS S3: the first rule whose origin, method (`Access-Control-Request-Method`) and every requested header match wins; a preflight that no rule allows gets `403`. Allowed methods are `GET`, `PUT`, `POST`, `DELETE`, `HEAD`. Origins are written as `scheme://host[:port]` with no path, plus three wildcard forms: `*` (any origin), `https://*.example.com` (any subdomain, not `example.com` itself) and `http://localhost:*` (any port). Broader patterns such as `https://*example.com` or `https://*.com` are rejected. Buckets without rules keep the previous behaviour (permissive preflights and read-only CORS on presigned/public reads).

```json
{
  "CORSRules": [
    {
      "ID": "ente-web",
      "AllowedOrigins": ["https://photos.example.com"],
      "AllowedMethods": ["GET", "HEAD", "PUT", "POST", "DELETE"],
      "AllowedHeaders": ["*"],
      "ExposeHeaders": ["ETag", "x-amz-version-id"],
      "MaxAgeSeconds": 3600
    }
  ]
}
```

---

## 2. Native WebDAV Server (`/_planefs/dav/*`)

Runs natively across **all 4 deployment modes** (including **Cloudflare Workers Free `$0/mo`**) with zero VPS requirement.

- **Methods Supported:** `OPTIONS`, `GET`, `HEAD`, `PUT`, `DELETE`, `PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK` (read-only credentials expose `DAV: 1` and `OPTIONS, GET, HEAD, PROPFIND`).
- **Standards:** RFC 4918 Class 2 locking (`webdav_locks` table across D1/SQLite/PostgreSQL), RFC 4331 quotas (`quota-available-bytes`, `quota-used-bytes`), RFC 5397 (`current-user-principal`), RFC 8144 (`Prefer: return=minimal`), Win32 live properties, and Windows MiniRedir root `OPTIONS /` / `PROPFIND /` hooks.
- **Security:** Rejects HTTP Basic Auth over non-loopback plain HTTP with `426 Upgrade Required`; enforces live Better Auth ban checks (`401`), IPv4/IPv6 CIDR allowlists (`403`), and bucket/prefix sandboxing.
- **Streaming & Size Limits:** Unlimited movie playback via `HTTP 206` (`16 MiB` open-range sliding window on Cloudflare Free without VPS); `100 MiB` single-`PUT` cap on Cloudflare Free/Pro edge vs unlimited streaming `PUT` on Self-Hosted Docker and bare-metal `systemd`/OpenRC/NixOS.

```bash
# Test WebDAV discovery and bucket listing with a scoped pfs_dav_* credential
curl -i -u "pfs_dav_YOUR_USER:YOUR_SECRET" -X PROPFIND -H "Depth: 1" \
  https://storage.example.com/_planefs/dav/media-vault/
```

See [`docs/protocols.md`](protocols.md#2-webdav-_planefsdav--rfc-4918-class-2--rfc-4331) for macOS Finder, Windows Explorer, Linux `davfs2`, Infuse/VLC/Kodi, Obsidian/Joplin/Zotero, and Cloudflare WAF configuration.

---

## 3. Media Streaming Gateway (`/_planefs/stream/*`)

Generate a short-lived HMAC-signed playback URL via `POST /_planefs/api/v1/objects/stream-url` (or MCP tool `planefs_create_stream_url`):

```bash
curl -X POST https://storage.example.com/_planefs/api/v1/objects/stream-url \
  -H "Authorization: Bearer pfs_mgmt_YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"bucket":"media-vault","key":"movies/movie-4k.mp4","expiresSeconds":3600}'
```

Returned stream URLs work directly in `<video>`, `<audio>`, `<img>`, `<iframe src="...pdf">`, VLC, MPV, `ffplay`, and `hls.js` with full byte-range timestamp scrubbing, ETag `304` caching, and `?download=1` attachment mode.

---

## 4. Management & Multi-Protocol Gateway REST API (`/api/v1/*`)

Discover the live machine-readable OpenAPI 3.1 schema at:

```bash
curl -s https://storage.example.com/_planefs/api/v1/openapi.json | jq .
```

### Three-Tier Zero-Trust RBAC Model

| Scope Tier | Capabilities | Boundary Enforcement |
| :--- | :--- | :--- |
| **`instance_admin`** | Full instance control: manage users/roles/bans, all workspaces, Telegram bot pools & channels, processor nodes, daemon gateway `sync-bundle`, global settings, KEK rotation, GC/DR snapshots, audit verification, and storage operations. | Requires active Super Admin user (`role === "admin"`). |
| **`workspace_admin`** | Scoped strictly to a single pinned Organization workspace: manage workspace buckets, objects, members, roles, invitations, workspace S3 keys, multi-protocol gateway credentials/exports/LUNs, audit logs, and member tokens. | Token-pinned `organizationId` cannot be overridden via `x-planefs-workspace` header; fails closed if user loses org admin/owner role. |
| **`member`** | Day-to-day storage automation: list/upload/read/copy/delete objects, create presigned & streaming URLs, verify integrity, inspect gateway protocol summary. Supports optional `allowedBuckets`, `allowedPrefixes`, fine-grained `permissions`, and `readOnly: true`. | Strictly restricted to authorized workspace and optional bucket/prefix sandbox. |

> **Live Revocation:** Every Management API, WebDAV, Gateway Sync, and MCP request re-checks the backing user's live ban status, instance role, and organization membership in the database—banning or demoting a user invalidates active tokens and gateway credentials immediately.

### Multi-Protocol Gateway REST Endpoints (`/_planefs/api/v1/gateways/*`)

| Method & Path | Minimum Tier / Permission | Description |
| :--- | :--- | :--- |
| `GET /_planefs/api/v1/gateways/summary` | `member` (`gateway:read`) | Deployment-profile-aware availability matrix (`fuse`, `webdav`, `nfs`, `smb`, `iscsi`) and scoped counts of credentials, NFS exports, iSCSI LUNs, and CoW snapshots. |
| `GET /_planefs/api/v1/gateways/credentials` | `workspace_admin` (`gateway:read`) | List scoped credentials (`?kind=webdav\|smb\|iscsi_chap\|nfs_mtls&includeRevoked=true`). Never exposes wrapped secrets or NT hashes. |
| `POST /_planefs/api/v1/gateways/credentials` | `workspace_admin` (`gateway:manage`) | Create a credential (`webdav`, `smb`, `iscsi_chap`, `nfs_mtls`). Returns one-time secret(s) once; persists only `pfk2`-wrapped verifier / NT hash / Mutual CHAP JSON (or SHA-256 fingerprint for `nfs_mtls`). |
| `PATCH /_planefs/api/v1/gateways/credentials/:id` | `workspace_admin` (`gateway:manage`) | Update credential `label`, `enabled`, `readOnly`, or `allowedCidrs`. |
| `DELETE /_planefs/api/v1/gateways/credentials/:id` | `workspace_admin` (`gateway:manage`) | Soft-revoke a gateway credential immediately (stripped from daemon `sync-bundle` and WebDAV auth). |
| `GET /_planefs/api/v1/gateways/sync-bundle` | `instance_admin` (`gateway:read`) | Daemon sync bundle consumed by `planefs-smb` and `planefs-gateway` containing live-ban-filtered decrypted SMB NT hashes, NFS mTLS clients, NFS exports, and iSCSI LUNs + Mutual CHAP secrets. |
| `GET /_planefs/api/v1/gateways/nfs/exports` | `workspace_admin` (`gateway:read`) | List scoped NFS exports. |
| `POST /_planefs/api/v1/gateways/nfs/exports` | `workspace_admin` (`gateway:manage`) | Create an NFS export bound to an authorized bucket/prefix (`squashMode`, `requireTls`, `portmapCompat`, `allowedCidrs`). |
| `PATCH /_planefs/api/v1/gateways/nfs/exports/:id` | `workspace_admin` (`gateway:manage`) | Update an NFS export. |
| `DELETE /_planefs/api/v1/gateways/nfs/exports/:id` | `workspace_admin` (`gateway:manage`) | Delete an NFS export. |
| `GET /_planefs/api/v1/gateways/iscsi/luns` | `workspace_admin` (`gateway:read`) | List scoped iSCSI LUNs, active single-writer leases, and WAL telemetry. |
| `POST /_planefs/api/v1/gateways/iscsi/luns` | `workspace_admin` (`gateway:manage`) | Create an iSCSI LUN (`>= 16 MiB`, auto-generates RFC 7143 IQN, enforces `walRequired` on RW LUNs, IQN & CIDR allowlists). |
| `PATCH /_planefs/api/v1/gateways/iscsi/luns/:id` | `workspace_admin` (`gateway:manage`) | Update iSCSI LUN geometry, ACLs, or status. |
| `DELETE /_planefs/api/v1/gateways/iscsi/luns/:id` | `workspace_admin` (`gateway:manage`) | Delete an iSCSI LUN and cascade-delete its snapshots. |
| `GET /_planefs/api/v1/gateways/iscsi/luns/:id/snapshots` | `workspace_admin` (`gateway:read`) | List O(1) CoW snapshots for a LUN. |
| `POST /_planefs/api/v1/gateways/iscsi/luns/:id/snapshots` | `workspace_admin` (`gateway:manage`) | Create an O(1) CoW snapshot and atomically increment `generation` (`N -> N+1`). |
| `DELETE /_planefs/api/v1/gateways/iscsi/luns/:id/snapshots/:snapId` | `workspace_admin` (`gateway:manage`) | Delete an iSCSI snapshot. |
| `POST /_planefs/api/v1/gateways/iscsi/luns/:id/lease` | `workspace_admin` (`gateway:manage`) | `acquire`, `renew`, or `release` an exclusive single-writer RW lease (`409 Conflict` on contention) and report WAL telemetry. |

### Telegram Storage Pools, Local Bot API & Processor Endpoints (`/_planefs/api/v1/telegram/*`, `/admin/processor-nodes/*`)

| Method & Path | Minimum Tier / Permission | Description |
| :--- | :--- | :--- |
| `GET /_planefs/api/v1/telegram/pools` | `member` / `instance_admin` (`telegram:read`) | Inspect storage pools (including per-pool `processorNodeId`, `effectiveChunkSizeBytes`, `transportMaxChunkBytes`, and `transportKind`), bots (hints & health, never raw tokens), channels, and DR manifest snapshots. |
| `POST /_planefs/api/v1/telegram/pools` | `instance_admin` (`telegram:manage`) | Create an additional Telegram storage pool (enables Dual-Pool Hybrid setups: e.g. `processorNodeId: "direct"` 16 MiB Public Bot API pool alongside a 64 MiB Local Bot API pool). |
| `PATCH /_planefs/api/v1/telegram/pools/:id` | `instance_admin` (`telegram:manage`) | Update a pool's `name`, `processorNodeId` (`null`/`"auto"`, `"direct"`, or a Processor Node ID), `transportMode`, `isDefault`, or `chunkSizeBytes` (`0` = Auto, or `64 KiB`–`512 MiB`). |
| `DELETE /_planefs/api/v1/telegram/pools/:id` | `instance_admin` (`telegram:manage`) | Delete an unused storage pool (safely blocked with `409` if live chunk replicas or active migrations still reference it, or `400` if it is the last pool). |
| `POST /_planefs/api/v1/migrations/plan` | `instance_admin` (`telegram:read`) | Dry-run pre-flight planner for `rechunk`, `pool_migrate`, `replicate_repair`, or `verify_scrub` (reports eligible/skipped counts, chunk forecast, and transport compatibility checks). |
| `GET /_planefs/api/v1/migrations` | `instance_admin` (`telegram:read`) | Paginated list of storage migration jobs (`page`, `pageSize`, `status`, `kind`, `bucket`, `search`). |
| `POST /_planefs/api/v1/migrations` | `instance_admin` (`telegram:manage`) | Create and queue a resumable storage migration job (`rechunk`, `pool_migrate`, `replicate_repair`, `verify_scrub`) with `verifyAfterWrite`, `switchBucketPoolOnComplete`, and `gcMode` (`deferred` / `immediate`). |
| `GET /_planefs/api/v1/migrations/:id` & `/items` | `instance_admin` (`telegram:read`) | Inspect live migration progress, chunk/GC counters, and paginated per-object verification & error logs. |
| `POST /_planefs/api/v1/migrations/:id/{step,pause,resume,cancel,retry-failed}` & `DELETE /:id` | `instance_admin` (`telegram:manage`) | Execute a bounded step batch (ideal for Cloudflare Workers/CLI), pause, resume, cancel, retry failed items, or delete finished job history. |
| `POST /_planefs/api/v1/telegram/bots/logout-cloud` | `instance_admin` (`telegram:manage`) | Call Telegram's Cloud Bot API `logOut` for selected (`botIds`) or all enabled bots before cutting over to a self-hosted Local Bot API Server (`--local`), and clear stale `chunk_replicas.cachedFilePath` entries. |
| `POST /_planefs/api/v1/telegram/channels/:id/probe` | `instance_admin` (`telegram:manage`) | Run a real 5-step end-to-end verification probe (`health` -> `getMe` -> encrypted 4 KiB upload -> download & SHA-256 check -> cleanup delete) via the active transport. |
| `GET /_planefs/api/v1/admin/processor-nodes` | `instance_admin` (`infra:read`) | List registered `planefs-engine` (`vps`, `cloudflare-container`, `docker-sidecar`) and `local-bot-api` nodes, plus the public Better Auth JWKS URL. |
| `POST /_planefs/api/v1/admin/processor-nodes` | `instance_admin` (`infra:manage`) | Register an SSRF-guarded processor or Local Bot API node (with optional `pfk2`-encrypted Cloudflare Access Service Token headers). |
| `POST /_planefs/api/v1/admin/processor-nodes/:id/probe` | `instance_admin` (`infra:manage`) | Health-probe a `planefs-engine` node (with signed EdDSA JWT) or a `local-bot-api` server directly. |
| `POST /_planefs/api/v1/uploads/initiate` | `member` (`objects:write`) | Initiate a resumable multipart upload with automatic >156 GiB part-size scaling (up to 960 GiB on Cloudflare Workers / 5 TiB self-hosted within S3's 10,000-part limit). |

See [`docs/local-bot-api.md`](local-bot-api.md) for deploying the self-hosted Telegram Local Bot API Server (`--local`) and zero-migration chunk-size upgrades.

---

## 5. Scoped Streamable HTTP MCP Server (`/_planefs/mcp`)

PlaneFS ships a native **Model Context Protocol (MCP)** server using Streamable HTTP JSON-RPC 2.0 at `/_planefs/mcp`. Tools advertised by `tools/list` and enforced by `tools/call` dynamically match the caller's token tier and sandbox.

### Example Client Configuration (Claude Desktop / Cursor / VS Code / T3 Code)

```json
{
  "mcpServers": {
    "planefs": {
      "url": "https://storage.example.com/_planefs/mcp",
      "headers": {
        "Authorization": "Bearer pfs_mcp_YOUR_SCOPED_TOKEN"
      }
    }
  }
}
```

### Scoped Tool Matrix

- **Member Tools (`member`+):** `planefs_whoami`, `planefs_list_buckets`, `planefs_list_objects`, `planefs_get_object_info`, `planefs_upload_object`, `planefs_read_object`, `planefs_copy_object`, `planefs_create_folder`, `planefs_rename_folder`, `planefs_update_object_metadata`, `planefs_delete_objects`, `planefs_create_presigned_url`, `planefs_create_stream_url`, `planefs_verify_object_integrity`, `planefs_get_gateway_summary`.
- **Workspace Admin Tools (`workspace_admin`+):** `planefs_get_workspace`, `planefs_create_bucket`, `planefs_update_bucket`, `planefs_delete_bucket`, `planefs_list_workspace_members`, `planefs_manage_workspace_member`, `planefs_list_s3_keys`, `planefs_create_s3_key`, `planefs_revoke_s3_key`, `planefs_list_tokens`, `planefs_create_token`, `planefs_revoke_token`, `planefs_list_audit_logs`, `planefs_list_gateway_credentials`, `planefs_create_gateway_credential`, `planefs_revoke_gateway_credential`, `planefs_manage_nfs_exports`, `planefs_manage_iscsi_luns`.
- **Instance Admin Tools (`instance_admin` only):** `planefs_get_system_status`, `planefs_update_system_settings`, `planefs_list_users`, `planefs_manage_user`, `planefs_list_workspaces`, `planefs_create_workspace`, `planefs_manage_quotas`, `planefs_list_telegram_pools` *(includes per-pool transport binding & effective chunk size)*, `planefs_manage_telegram_pool` *(`create_pool`, `update_pool`, `delete_pool`, `add_bot`, `toggle_bot`, `delete_bot`, `logout_cloud`, `add_channel`, `probe_channel`, `delete_channel`, `pin_snapshot`)*, `planefs_plan_storage_migration` *(dry-run pre-flight planner)*, `planefs_manage_storage_migrations` *(`list`, `get`, `items`, `create`, `step`, `pause`, `resume`, `cancel`, `retry_failed`, `delete`)*, `planefs_manage_processor_nodes` *(supports `vps`, `cloudflare-container`, `docker-sidecar`, and `local-bot-api` nodes + CF Access headers + live probing)*, `planefs_run_maintenance` *(`gc_sweep`, `r2_purge`, `verify_audit_chain`, `rotate_kek`)*.

### Multi-Protocol Gateway MCP Tools

| MCP Tool | Min Tier | Purpose |
| :--- | :--- | :--- |
| **`planefs_get_gateway_summary`** | `member` | Inspect deployment-profile availability for FUSE, WebDAV, NFS, SMB3, and iSCSI plus scoped resource counts. |
| **`planefs_list_gateway_credentials`** | `workspace_admin` | List scoped `webdav`, `smb`, `iscsi_chap`, and `nfs_mtls` credentials (secrets never returned). |
| **`planefs_create_gateway_credential`** | `workspace_admin` | Mint a scoped WebDAV, SMB3 (NT hash), iSCSI Mutual CHAP, or NFS mTLS credential bound to an authorized bucket/prefix and optional CIDRs. |
| **`planefs_revoke_gateway_credential`** | `workspace_admin` | Immediately revoke a gateway credential (stripped from WebDAV auth and daemon sync bundles). |
| **`planefs_manage_nfs_exports`** | `workspace_admin` | `list`, `create`, `update`, or `delete` workspace-scoped NFS exports (`exportPath`, `squashMode`, `requireTls`, `portmapCompat`, `allowedCidrs`). |
| **`planefs_manage_iscsi_luns`** | `workspace_admin` | `list`, `create`, `update`, `delete`, `snapshot`, `list_snapshots`, or `delete_snapshot` on workspace-scoped iSCSI block LUNs (including O(1) CoW snapshots). |
