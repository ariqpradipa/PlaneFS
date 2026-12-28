<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img alt="PlaneFS — S3-Compatible Telegram Object Storage" src="assets/logo-dark.svg" height="68" />
  </picture>
</p>

# PlaneFS — Enterprise S3-Compatible Object Storage Backed by Telegram

**PlaneFS** is a production-grade, **multi-user, multi-tenant, fully S3-compatible** object storage platform using **Telegram** as the authoritative durable storage backend. It runs from a **single codebase** across **Cloudflare Workers (Free & Paid)**, **Cloudflare Free + External VPS Processor (`cloudflared`)**, and **Self-Hosted Docker**, powered by **Hono TypeScript**, **Better Auth (`v1.7.x`)**, an optional **Rust (`planefs-engine`)** native processor, and a **100% shadcn/ui (Base UI)** management console.

---

## Key Capabilities

- **Full S3 Protocol Compatibility (Tier 1–3):**
  - AWS SigV4 (header & presigned URLs), Path-Style & Virtual-Hosted-Style addressing.
  - **2025+ AWS SDK Default Checksums:** Full support for `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, `CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`, `Content-MD5`, and algebraic `FULL_OBJECT`/`COMPOSITE` multipart checksums (`aws-cli`, `@aws-sdk/client-s3` v3, `boto3`, `rclone`, `restic`, `minio-mc`, `Cyberduck`, `Immich`, `Nextcloud`, `s3fs-fuse`).
  - **O(1) Zero-Copy `CompleteMultipartUpload`, `CopyObject`, & `UploadPartCopy` (with byte ranges):** Zero bytes re-uploaded to Telegram.
  - Bucket Versioning + DeleteMarkers, CORS, Tagging, Lifecycle rules, JSON Bucket Policies, Object Lock (WORM), SSE-S3/SSE-C, Conditional Writes (`If-None-Match: *` / `If-Match`), HTTP Range (`206`), and Telegram `FloodWait` → S3 `503 SlowDown`.
- **Telegram-First 4-Tier Storage (Strict Minimal / Zero-R2 Policy):**
  - **L0 Inline Blobs:** Objects `<= 16 KiB` stored inline in D1/SQLite/PostgreSQL to eliminate small-file Telegram latency.
  - **L1 Edge Cache:** Zero-cost Cloudflare Cache API (`caches.default`) / local LRU.
  - **L2 Opt-In Micro-R2:** **Disabled by default** (zero credit card needed on CF Free!); when enabled, strictly capped (`< 10 GB` Free tier) for ephemeral staging (immediate delete + 24h lifecycle) & tiny hot thumbnails/chunks.
  - **L3 Authoritative Telegram Channels:** Multi-bot rotation pools, primary + replica failover, optional cross-channel Reed-Solomon `RS(k, m)` erasure coding, and encrypted manifest disaster recovery snapshots.
- **3-Tier Seekable Envelope Encryption (`PFENC1`):** `Master KEK → Tenant TKEK → Object DEK` with hardware-accelerated `AES-256-GCM` 64 KiB frames enabling O(1)-memory byte-range decryption and instant zero-reupload key rotation.
- **Multi-User & Multi-Tenant Auth (`Better Auth`):**
  - Atomic first-user Super Admin bootstrap + 4 registration modes (`invite_only`, `closed`, `open` + Cloudflare Turnstile, `sso_only`).
  - Organizations, Teams, Dynamic RBAC (`owner`, `admin`, `uploader`, `readonly` + custom roles), Passkeys, 2FA TOTP (`InputOTP`), Telegram Native OIDC, SAML/OIDC SSO, Cloudflare Access bridge, RFC 8628 Device Flow (`planefs login`), JWKS JWTs for `planefs-engine`, and instant ban-to-S3-key revocation.
- **100% shadcn/ui (Base UI `nova`) Console:** Mounted at `/_planefs/` (zero S3 bucket collision), ESLint-enforced zero raw HTML controls, virtualized object explorer, browser resumable multipart upload queue, Telegram Chunk Map inspector, rich media previewer, and 6-client S3 config snippet generator.

---

## 4 Deployment Methods (100% Portable Metadata Across All 4!)

| Deployment Method | Monthly Cost | Storage Backend | Processor & Features | Template |
| :--- | :--- | :--- | :--- | :--- |
| **1. Cloudflare Free Only** | **$0/mo** *(no card)* | Telegram (16 MiB Bot API) + D1 + SQLite DO + Queues + Workflows | Zero-R2 default (opt-in Micro-R2 kit also included) | [`deploy/cloudflare-free`](deploy/cloudflare-free) / [`deploy/cloudflare-free-r2`](deploy/cloudflare-free-r2) |
| **2. Cloudflare Free + VPS Processor** | **$0 CF + VPS** | Telegram (2–4 GB MTProto) + D1 + SQLite DO | Rust `planefs-engine` on your VPS via free `cloudflared` tunnel (1-subrequest multi-GB reads, 1 KiB seeking, FFmpeg thumbnails) | [`deploy/cloudflare-free`](deploy/cloudflare-free) + [`deploy/vps-processor`](deploy/vps-processor) |
| **3. Cloudflare Paid (Pro)** | **$5/mo+** | Telegram (2–4 GB MTProto) + D1 + KV + Micro-R2 + Containers | 100% Cloudflare-managed scale-to-zero Rust `planefs-engine` Container | [`deploy/cloudflare-paid`](deploy/cloudflare-paid) |
| **4. Self-Hosted Docker (VPS)** | **Your VPS** | Telegram + SQLite (WAL) or PostgreSQL + Local Disk LRU | Zero Cloudflare dependency; single container or full Compose + Rust sidecar | [`deploy/docker`](deploy/docker) |

### One-Click Cloudflare Deploy

- **Deploy Free (Zero Credit Card):**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/planefs/planefs/tree/main/deploy/cloudflare-free`
- **Deploy Free + Opt-In Micro-R2:**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/planefs/planefs/tree/main/deploy/cloudflare-free-r2`
- **Deploy Pro (Workers Paid + Rust Container):**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/planefs/planefs/tree/main/deploy/cloudflare-paid`

---

## Local Development & Verification

```bash
# Install workspace dependencies
pnpm install

# Build the 100% shadcn/ui Base UI Console
pnpm build:web

# Start self-hosted Bun server (set PLANEFS_TRANSPORT_MODE=memory for instant local demo without bot tokens)
PLANEFS_TRANSPORT_MODE=memory pnpm dev:server

# Run all automated tests (Crypto, Better Auth, @aws-sdk/client-s3 v3, Rust cargo test)
pnpm test
pnpm test:rust

# Run typecheck & strict zero-raw-HTML ESLint gate
pnpm typecheck
pnpm lint

# Dry-run bundle Cloudflare Worker
pnpm build:worker
```

---

## License

PlaneFS is licensed under the **GNU General Public License v3.0 (`GPL-3.0-only`)**. See [`LICENSE`](LICENSE) for the full license text.
