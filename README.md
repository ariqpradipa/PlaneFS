<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img alt="PlaneFS — S3-Compatible Object Storage for Telegram" src="assets/logo-dark.svg" height="68" />
  </picture>
</p>

<p align="left">
  <a href="LICENSE"><img alt="License: GPL-3.0" src="https://img.shields.io/badge/License-GPLv3-0284c7.svg?style=flat-square" /></a>
  <img alt="TypeScript + Rust" src="https://img.shields.io/badge/Stack-Hono%20TS%20%2B%20Rust-0ea5e9.svg?style=flat-square" />
  <img alt="S3 Compatible" src="https://img.shields.io/badge/Protocol-S3%20SigV4%20%2B%20MCP-0369a1.svg?style=flat-square" />
  <img alt="Post-Quantum Ready" src="https://img.shields.io/badge/Crypto-ML--KEM--768%20%2B%20PFENC1-10b981.svg?style=flat-square" />
  <img alt="Deployment" src="https://img.shields.io/badge/Deploy-Cloudflare%20Free%2FPaid%20%7C%20Docker-18181b.svg?style=flat-square" />
</p>

# PlaneFS — Enterprise S3-Compatible Object Storage for Telegram

**PlaneFS** is an open-source, **multi-user, multi-tenant, S3-compatible** object storage platform that uses your own **Telegram private channels** as the authoritative durable storage tier. Built from a **single unified codebase**, it runs identically on **Cloudflare Workers (Free & Paid)**, **Cloudflare Free + External VPS Processor (`cloudflared`)**, and **Self-Hosted Docker**, powered by **Hono TypeScript**, **Better Auth**, **NIST Post-Quantum Cryptography (`ML-KEM-768` + `ML-DSA-65`)**, an optional **Rust (`planefs-engine`)** streaming processor, a **Scoped Streamable HTTP MCP Server**, and a **100% shadcn/ui (Base UI)** management console.

> [!IMPORTANT]
> **Independent Project — Not Affiliated with Telegram:** PlaneFS is an independent, community open-source project and is **not affiliated with, endorsed by, sponsored by, or officially connected to Telegram FZ-LLC or Telegram Messenger Inc.** Use strictly at your own risk—see the [Disclaimer & Risk Notice](#disclaimer--use-at-your-own-risk) below.

---

## Screenshots

### Storage Telemetry & Overview
![PlaneFS Storage Telemetry and Overview Dashboard](assets/screenshots/overview-dashboard.png)

### S3 Object Explorer, Inline vs Telegram Shards & Encrypted Media
![PlaneFS Virtualized S3 Object Explorer](assets/screenshots/object-browser.png)

<details>
<summary><strong>More Console Screenshots (Scoped MCP Server & Split-Panel Authentication)</strong></summary>

#### Access Keys, Three-Tier Scoped MCP Server & Management API
![PlaneFS Access Keys and Scoped MCP Server](assets/screenshots/access-mcp.png)

#### Enterprise Split-Panel Authentication (Email, Passkeys, 2FA, OIDC & Device Flow)
![PlaneFS Split-Panel Authentication](assets/screenshots/auth-login.png)

</details>

---

## Key Capabilities

- **Full S3-Compatible Data Plane (Tier 1–3):**
  - AWS SigV4 (headers, presigned URLs, and Presigned Browser `POST`), Path-Style & Virtual-Hosted-Style addressing (`0%` collision with `/_planefs/*`).
  - **2025/2026 AWS SDK Default Checksums:** Native support for `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, `CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`, `Content-MD5`, and algebraic `FULL_OBJECT`/`COMPOSITE` multipart checksum combination (`aws-cli`, `@aws-sdk/client-s3` v3, `boto3`, `rclone`, `restic`, `minio-mc`, `Cyberduck`, `Immich`, `Nextcloud`, `s3fs-fuse`).
  - **Multi-GB Sharding & O(1) Zero-Copy Operations:** Automatic chunk sharding for 10 GiB+ multipart uploads; zero-copy `CompleteMultipartUpload`, `CopyObject`, and `UploadPartCopy` (with byte ranges) with zero bytes re-uploaded to Telegram.
  - Bucket Versioning + DeleteMarkers, CORS, Tagging, Lifecycle rules, JSON Bucket Policies, Object Lock (WORM), Conditional Writes (`If-None-Match` / `If-Match`), `HEAD ?partNumber=N`, `416 Content-Range`, `304 Not Modified`, and Telegram `FloodWait` -> S3 `503 SlowDown`.
- **High-Speed Universal Media Streaming (S3 + `/_planefs/stream/*`):**
  - Arbitrary timestamp scrubbing (`HTTP 206 Partial Content`, `Accept-Ranges: bytes`, `If-Range`) across multi-chunk encrypted objects with partial-frame decryption and 3-chunk concurrent lookahead prefetch.
  - Cloudflare Workers Free open-range windowing (prevents memory/subrequest exhaustion on `Range: bytes=0-`), HLS/DASH playlist token rewriting, universal MIME detection (video, audio, images/RAW/HEIC, PDF, 3D models, fonts), and interactive Console media & image viewers.
- **Telegram-First 4-Tier Storage (Strict Minimal / Zero-R2 Policy):**
  - **L0 Inline Blobs:** Objects `<= 16 KiB` stored inline in D1/SQLite/PostgreSQL to eliminate small-file round-trip latency.
  - **L1 Edge Cache:** Zero-cost Cloudflare Cache API (`caches.default`) or local bounded disk LRU.
  - **L2 Opt-In Micro-R2:** **Disabled by default** (zero credit card needed on Cloudflare Free); when opted in, strictly capped (`< 8 GiB`, inside R2's free tier) for ephemeral 24h staging & hot cache only.
  - **L3 Authoritative Telegram Channels:** Weighted multi-bot pools, SQLite Durable Object FloodWait coordination (`BotCoordinatorDO`), primary + replica failover, optional cross-channel Reed-Solomon `RS(k, m)` erasure coding, and signed DR manifest snapshots.
- **Secure by Default & Post-Quantum Ready (`PFENC1` + NIST FIPS 203/204):**
  - **Hybrid PQC Key Wrapping (`pfk2`):** `ML-KEM-768` + `AES-256-GCM` via `HKDF-SHA-512` wraps every Tenant TKEK, Object DEK, Telegram Bot Token, and S3 Secret Key.
  - **Seekable AEAD Frames (`PFENC1`):** Fixed 64 KiB `AES-256-GCM` frames with context-bound AAD for O(1)-memory random-access decryption and instant zero-reupload KEK rotation.
  - **Tamper-Evident Audit Chain:** SHA-256 hash-chained audit logs and DR manifests signed with `ML-DSA-65`, plus fail-closed secret checks, CSRF origin enforcement, and SSRF guards.
- **Multi-User & Multi-Tenant Auth (`Better Auth`):**
  - Atomic first-user Super Admin bootstrap, 4 registration modes (`invite_only`, `closed`, `open` + Cloudflare Turnstile, `sso_only`), Organizations, Teams, Passkeys, 2FA TOTP, OAuth/OIDC (Telegram, GitHub, Google, Cloudflare Access), RFC 8628 CLI Device Flow (`planefs login`), and instant live ban/role revocation across sessions, S3 keys, and MCP tokens.
- **Management REST API & Scoped Streamable HTTP MCP Server:**
  - Machine-readable OpenAPI 3.1 discovery (`/_planefs/api/v1/openapi.json`) and native Streamable HTTP MCP server (`/_planefs/mcp`) with strict zero-trust three-tier RBAC (**Instance Admin**, **Workspace Admin**, **Member / Read-Only**) and per-bucket/prefix sandboxing.
- **100% shadcn/ui (Base UI) Console:**
  - ESLint-enforced zero raw HTML controls, keyboard command palette (`⌘K`), virtualized object explorer, resumable multipart upload queue, Telegram Chunk Map inspector, and 6-client S3 config generator.

---

## Architecture

```text
  S3 Clients (aws-cli, rclone, restic, apps)      AI Agents / Scripts         Web Operators
                     │                                     │                         │
                     ▼                                     ▼                         ▼
         ┌───────────────────────────────────────────────────────────────────────────────────┐
         │   PlaneFS Unified Edge / Server Core (@planefs/core — Hono TypeScript)            │
         │   • S3 Data Plane (/*)               • Scoped MCP Server (/_planefs/mcp)          │
         │   • Media Gateway (/_planefs/stream) • Management API + OpenAPI (/_planefs/api)   │
         │   • Better Auth + 3-Tier RBAC        • 100% shadcn/ui Console (/_planefs/*)       │
         │   • PFENC1 Seekable AEAD + ML-KEM-768 / ML-DSA-65 Post-Quantum Cryptography       │
         └──────────────────────────┬───────────────────────────────────┬────────────────────┘
                                    │                                   │ (Optional High-Throughput)
                       Metadata & L0/L1/L2 Cache             ┌──────────▼────────────────────┐
               ┌────────────────────┴────────────────┐       │ planefs-engine (Rust Sidecar) │
               │ D1 / SQLite / Postgres + BotDO      │       │ • Single-subrequest assembly  │
               │ Optional Bounded Micro-R2 (< 8 GiB) │       │ • 1 KiB partial-frame seek    │
               └────────────────────┬────────────────┘       │ • RS(k,m) erasure & FFmpeg    │
                                    │                        └──────────┬────────────────────┘
                                    └─────────────────┬─────────────────┘
                                                      ▼
                            Telegram Private Channels (Authoritative Encrypted Chunks)
```

Read the full deep dive in [`docs/architecture.md`](docs/architecture.md) and [`docs/api-and-mcp.md`](docs/api-and-mcp.md).

---

## 4 Deployment Methods (100% Portable Metadata Across All 4)

| Deployment Method | Monthly Cost | Storage Backend | Processor & Features | Guide |
| :--- | :--- | :--- | :--- | :--- |
| **1. Cloudflare Free Only** | **$0/mo** *(no card)* | Telegram (16 MiB Bot API) + D1 + SQLite DO + Queues + Workflows | Zero-R2 default (opt-in `< 8 GiB` Micro-R2 template also included) | [`deploy/cloudflare-free`](deploy/cloudflare-free/README.md) / [`deploy/cloudflare-free-r2`](deploy/cloudflare-free-r2/README.md) |
| **2. Cloudflare Free + VPS Processor** | **$0 CF + VPS** | Telegram (512 MiB–2 GiB chunks) + D1 + SQLite DO | Rust `planefs-engine` on your VPS via free `cloudflared` tunnel (zero open ports, 1-subrequest reads, FFmpeg thumbnails) | [`deploy/cloudflare-free`](deploy/cloudflare-free/README.md) + [`deploy/vps-processor`](deploy/vps-processor/README.md) |
| **3. Cloudflare Paid (Pro)** | **$5/mo+** | Telegram + D1 + KV + Bounded Micro-R2 + Containers | 100% Cloudflare-managed scale-to-zero Rust `planefs-engine` Container | [`deploy/cloudflare-paid`](deploy/cloudflare-paid/README.md) |
| **4. Self-Hosted Docker (VPS)** | **Your VPS** | Telegram + SQLite (WAL) or PostgreSQL + Local Disk LRU | Zero Cloudflare dependency; single container or full Compose + Rust sidecar + optional Local Bot API | [`deploy/docker`](deploy/docker/README.md) |

### One-Click Cloudflare Deploy

- **Cloudflare Workers Free (Zero Credit Card):**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/planefs/planefs/tree/main/deploy/cloudflare-free`
- **Cloudflare Workers Free + Opt-In Bounded Micro-R2:**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/planefs/planefs/tree/main/deploy/cloudflare-free-r2`
- **Cloudflare Workers Paid Pro (+ Rust Container):**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/planefs/planefs/tree/main/deploy/cloudflare-paid`

---

## Quickstart

### Option A: Self-Hosted Docker Compose (5 Minutes)

```bash
cd deploy/docker
cat > .env <<EOF
BETTER_AUTH_SECRET=$(openssl rand -hex 32)
MASTER_ENCRYPTION_KEY=$(openssl rand -hex 32)
BETTER_AUTH_URL=http://localhost:9000
S3_BASE_DOMAINS=localhost:9000
EOF

docker compose up -d --build
# Open Console & First-Run Setup Wizard: http://localhost:9000/_planefs/
```

### Option B: Local Development (Instant Memory-Transport Demo)

```bash
# Install dependencies & build the Console SPA
pnpm install
pnpm build:web

# Start self-hosted Bun server (memory mode needs no Telegram bot token to explore!)
PLANEFS_TRANSPORT_MODE=memory pnpm dev:server

# Console UI:   http://localhost:9000/_planefs/
# S3 Endpoint:  http://localhost:9000/
# MCP Server:   http://localhost:9000/_planefs/mcp
# OpenAPI 3.1:  http://localhost:9000/_planefs/api/v1/openapi.json
```

### Connect an MCP Agent (Claude Code / Cursor / Desktop)

Mint a scoped `pfs_mcp_*` token in **Access & Keys -> MCP & Management API**, then register:

```json
{
  "mcpServers": {
    "planefs": {
      "url": "https://your-planefs-domain.example.com/_planefs/mcp",
      "headers": {
        "Authorization": "Bearer pfs_mcp_YOUR_SCOPED_TOKEN"
      }
    }
  }
}
```

### Verification & Tests

```bash
# Full gate: 6 workspace typechecks, zero-warning ESLint, Vite build, Wrangler dry-run, Bun suites & Rust tests
RUSTFLAGS="-D warnings" pnpm verify:all
```

---

## Documentation & Community

- **Architecture & Storage Pipeline:** [`docs/architecture.md`](docs/architecture.md)
- **S3 API, Streaming Gateway, Management REST API & MCP:** [`docs/api-and-mcp.md`](docs/api-and-mcp.md)
- **Contributing Guide:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Security Policy & Vulnerability Reporting:** [`SECURITY.md`](SECURITY.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- **Release History:** [`CHANGELOG.md`](CHANGELOG.md)

---

## Disclaimer & Use at Your Own Risk

- **No Affiliation with Telegram:** PlaneFS is an independent open-source software project. It is **not affiliated with, endorsed by, sponsored by, maintained by, or officially connected to Telegram FZ-LLC, Telegram Messenger Inc., or any of its subsidiaries or affiliates**. "Telegram" and related marks are trademarks of their respective owners.
- **Use at Your Own Risk:** This software is provided **"AS IS"**, without warranty of any kind, express or implied, as set forth in the GNU General Public License v3.0. By deploying or using PlaneFS, you acknowledge and accept that:
  1. You are solely responsible for complying with **Telegram's Terms of Service**, Bot API / MTProto usage policies, Cloudflare's Terms of Service, and all applicable local laws and regulations.
  2. Relying on third-party messaging infrastructure for object storage carries inherent operational risks—including rate limiting (`FloodWait`), API changes, bot or channel restrictions/suspension, and potential loss of access to stored data.
  3. **Always maintain independent backups** of critical data and securely back up your `MASTER_ENCRYPTION_KEY` and metadata database. The authors and contributors accept no liability for any data loss, service interruption, account suspension, or damages arising from the use of this software.

---

## License

PlaneFS is free software licensed under the **GNU General Public License v3.0 (`GPL-3.0-only`)**. See [`LICENSE`](LICENSE) for the full license text.
