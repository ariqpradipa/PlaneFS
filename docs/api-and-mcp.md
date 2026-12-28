# API, Streaming & MCP Server Reference

PlaneFS exposes four cohesive interfaces on the same host with zero route collisions:

| Interface | Mount Path | Auth Mechanism |
| :--- | :--- | :--- |
| **S3-Compatible Data Plane** | `/` (path-style or virtual-hosted) | AWS SigV4 (`PFSA*` keys), Presigned URLs, Presigned POST, Bucket Policies |
| **Media Streaming Gateway** | `/_planefs/stream/:bucket/*` | Better Auth session cookie, `pfs_mgmt_*` token, or HMAC `?token=` stream token |
| **Management REST API** | `/_planefs/api/v1/*` | Better Auth session cookie, Bearer CLI token, or `pfs_mgmt_*` API key |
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

---

## 2. Media Streaming Gateway (`/_planefs/stream/*`)

Generate a short-lived HMAC-signed playback URL via `POST /_planefs/api/v1/objects/stream-url` (or MCP tool `planefs_create_stream_url`):

```bash
curl -X POST https://storage.example.com/_planefs/api/v1/objects/stream-url \
  -H "Authorization: Bearer pfs_mgmt_YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"bucket":"media-vault","key":"movies/movie-4k.mp4","expiresInSeconds":3600}'
```

Returned stream URLs work directly in `<video>`, `<audio>`, `<img>`, `<iframe src="...pdf">`, VLC, MPV, `ffplay`, and `hls.js` with full byte-range timestamp scrubbing, ETag `304` caching, and `?download=1` attachment mode.

---

## 3. Management REST API & OpenAPI 3.1

Discover the live machine-readable OpenAPI 3.1 schema at:

```bash
curl -s https://storage.example.com/_planefs/api/v1/openapi.json | jq .
```

### Three-Tier Zero-Trust RBAC Model

| Scope Tier | Capabilities | Boundary Enforcement |
| :--- | :--- | :--- |
| **`instance_admin`** | Full instance control: manage users/roles/bans, all workspaces, Telegram bot pools & channels, processor nodes, global settings, KEK rotation, GC/DR snapshots, audit verification, and storage operations. | Requires active Super Admin user (`role === "admin"`). |
| **`workspace_admin`** | Scoped strictly to a single pinned Organization workspace: manage workspace buckets, objects, members, roles, invitations, workspace S3 keys, audit logs, and member tokens. | Token-pinned `organizationId` cannot be overridden via `x-planefs-workspace` header; fails closed if user loses org admin/owner role. |
| **`member`** | Day-to-day storage automation: list/upload/read/copy/delete objects, create presigned & streaming URLs, verify integrity. Supports optional `allowedBuckets`, `allowedPrefixes`, fine-grained `permissions`, and `readOnly: true`. | Strictly restricted to authorized workspace and optional bucket/prefix sandbox. |

> **Live Revocation:** Every Management API and MCP request re-checks the backing user's live ban status, instance role, and organization membership in the database—banning or demoting a user invalidates active tokens immediately.

---

## 4. Scoped Streamable HTTP MCP Server (`/_planefs/mcp`)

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

- **Member Tools (`member`+):** `planefs_whoami`, `planefs_list_buckets`, `planefs_list_objects`, `planefs_get_object_info`, `planefs_upload_object`, `planefs_read_object`, `planefs_copy_object`, `planefs_create_folder`, `planefs_update_object_metadata`, `planefs_delete_objects`, `planefs_create_presigned_url`, `planefs_create_stream_url`, `planefs_verify_object_integrity`.
- **Workspace Admin Tools (`workspace_admin`+):** `planefs_get_workspace`, `planefs_create_bucket`, `planefs_update_bucket`, `planefs_delete_bucket`, `planefs_list_workspace_members`, `planefs_manage_workspace_member`, `planefs_list_s3_keys`, `planefs_create_s3_key`, `planefs_revoke_s3_key`, `planefs_list_tokens`, `planefs_create_token`, `planefs_revoke_token`, `planefs_list_audit_logs`.
- **Instance Admin Tools (`instance_admin` only):** `planefs_get_system_status`, `planefs_update_system_settings`, `planefs_list_users`, `planefs_manage_user`, `planefs_list_workspaces`, `planefs_create_workspace`, `planefs_manage_quotas`, `planefs_list_telegram_pools`, `planefs_manage_telegram_pool`, `planefs_manage_processor_nodes`, `planefs_run_maintenance`.
