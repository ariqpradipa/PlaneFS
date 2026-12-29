<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img alt="PlaneFS — Multi-Protocol Object, File & Block Storage for Telegram" src="assets/logo-dark.svg" height="68" />
  </picture>
</p>

<p align="left">
  <a href="LICENSE"><img alt="License: GPL-3.0" src="https://img.shields.io/badge/License-GPLv3-0284c7.svg?style=flat-square" /></a>
  <img alt="TypeScript + Rust" src="https://img.shields.io/badge/Stack-Hono%20TS%20%2B%20Rust-0ea5e9.svg?style=flat-square" />
  <img alt="Multi-Protocol" src="https://img.shields.io/badge/Protocols-S3%20%7C%20WebDAV%20%7C%20FUSE%20%7C%20NFS%20%7C%20SMB3%20%7C%20iSCSI-0369a1.svg?style=flat-square" />
  <img alt="Post-Quantum Ready" src="https://img.shields.io/badge/Crypto-ML--KEM--768%20%2B%20PFENC1-10b981.svg?style=flat-square" />
  <img alt="Deployment" src="https://img.shields.io/badge/Deploy-Cloudflare%20Free%2FPaid%20%7C%20Docker%20%7C%20systemd-18181b.svg?style=flat-square" />
</p>

# PlaneFS — Enterprise Multi-Protocol Object, File & Block Storage for Telegram

**PlaneFS** is an open-source, **multi-user, multi-tenant, S3-compatible** and **multi-protocol** storage platform (**S3, WebDAV, FUSE, NFSv3+TLS, SMB 3.1.1, and iSCSI**) that uses your own **Telegram private channels** as the authoritative durable storage tier. Built from a **single unified codebase**, it runs identically on **Cloudflare Workers (Free & Paid)**, **Cloudflare Free + External VPS Processor (`cloudflared`)**, **Self-Hosted Docker**, and **Bare-Metal Linux VMs (`systemd`, Alpine OpenRC, NixOS)**, powered by **Hono TypeScript**, **Better Auth**, **NIST Post-Quantum Cryptography (`ML-KEM-768` + `ML-DSA-65`)**, optional **Rust (`planefs-engine`, `planefs-gateway`, `planefs-mount`)**, **Local Telegram Bot API Server (`--local`)**, & **hardened SMB 3.1.1 (`planefs-smb`)** daemons, a **Scoped Streamable HTTP MCP Server**, and a **100% shadcn/ui (Base UI)** management console.

> [!IMPORTANT]
> **Independent Project — Not Affiliated with Telegram:** PlaneFS is an independent, community open-source project and is **not affiliated with, endorsed by, sponsored by, or officially connected to Telegram FZ-LLC or Telegram Messenger Inc.** Use strictly at your own risk—see the [Disclaimer & Risk Notice](#disclaimer--use-at-your-own-risk) below.

---

## Screenshots

### Storage Telemetry & Overview
![PlaneFS Storage Telemetry and Overview Dashboard](assets/screenshots/overview-dashboard.png)

### S3 Object Explorer, Inline vs Telegram Shards & Encrypted Media
![PlaneFS Virtualized S3 Object Explorer](assets/screenshots/object-browser.png)

<details>
<summary><strong>More Console Screenshots (Protocol Gateways, Scoped MCP Server & Split-Panel Authentication)</strong></summary>

#### Multi-Protocol Gateways (FUSE, WebDAV, NFSv3+TLS, SMB 3.1.1 & iSCSI Block LUNs)
![PlaneFS Multi-Protocol Gateways Console](assets/screenshots/protocol-gateways.png)

#### Access Keys, Three-Tier Scoped MCP Server & Management API
![PlaneFS Access Keys and Scoped MCP Server](assets/screenshots/access-mcp.png)

#### Enterprise Split-Panel Authentication (Email, Passkeys, 2FA, OIDC & Device Flow)
![PlaneFS Split-Panel Authentication](assets/screenshots/auth-login.png)

</details>

---

## Multi-Protocol Support × Deployment Mode Matrix

| Protocol | 1. Cloudflare Free Only ($0/mo) | 2. Cloudflare Free + VPS Processor | 3. Cloudflare Paid Pro ($5/mo+) | 4. Self-Hosted Docker / VPS |
| :--- | :--- | :--- | :--- | :--- |
| **S3 API / Media Stream / MCP** | **Native** *(HTTPS `443`, `16 MiB` chunks)* | **Native** *(16 MiB public Bot API, or 64–512 MiB / 2 GiB via [Local Bot API](docs/local-bot-api.md))* | **Native** *(Rust Container + KV + Micro-R2)* | **Native** *(unlimited streaming + optional [Local Bot API](docs/local-bot-api.md))* |
| **WebDAV (`/_planefs/dav/*`)** | **Native** *(HTTPS; 100 MiB edge PUT cap, unlimited 4K movie playback)* | **Native** *(accelerated reads via VPS engine)* | **Native** *(100 MiB edge PUT cap, Container + Micro-R2 reads)* | **Native** *(unlimited streaming PUT & playback)* |
| **FUSE (`planefs mount`)** | **Client-Side Native** *(HTTPS; Linux FUSE3, macOS zero-kext loopback, WinFsp)* | **Client-Side Native** *(accelerated reads via VPS engine)* | **Client-Side Native** *(accelerated reads via Container)* | **Client-Side Native** *(direct LAN/HTTPS)* |
| **NFSv3 + RFC 9289 TLS (`:2049`)** | Requires VPS / LAN `planefs-gateway` | **Native on VPS** *(`--profile nfs`)* | Requires VPS / LAN sidecar *(not in CF Containers)* | **Native** *(`--profile nfs`)* |
| **SMB 3.1.1 (`planefs-smb`, `:445`)** | Requires VPS / LAN `planefs-smb` | **Native on VPS** *(`--profile smb`)* | Requires VPS / LAN sidecar *(not in CF Containers)* | **Native** *(`--profile smb`)* |
| **iSCSI Block Target (`:3260`)** | Requires VPS / Docker + local NVMe WAL | **Native on VPS** *(`--profile iscsi` + NVMe WAL)* | Requires VPS / LAN sidecar *(not in CF Containers)* | **Native** *(`--profile iscsi` + NVMe WAL)* |

Read the complete protocol setup, client mount commands, security rules, and iSCSI workload safety guide in **[`docs/protocols.md`](docs/protocols.md)**.

---

## Key Capabilities

- **Full S3-Compatible Data Plane (Tier 1–3):**
  - AWS SigV4 (headers, presigned URLs, and Presigned Browser `POST`) with **reverse-proxy resilience** (tolerates Nginx/Caddy/Cloudflare stripping `Expect: 100-continue` on `rclone`/`aws-sdk-go` retries, `Content-Length: 0`, and default `:443`/`:80` ports, plus automatic `X-Forwarded-Proto`/`Forwarded`/`CF-Visitor` HTTPS origin resolution), Path-Style & Virtual-Hosted-Style addressing (`0%` collision with `/_planefs/*`).
  - **2025/2026 AWS SDK Default Checksums:** Native support for `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, `CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`, `Content-MD5`, and algebraic `FULL_OBJECT`/`COMPOSITE` multipart checksum combination (`aws-cli`, `@aws-sdk/client-s3` v3, `boto3`, `rclone`, `restic`, `minio-mc`, `Cyberduck`, `Immich`, `Nextcloud`, `s3fs-fuse`).
  - **Multi-GB/TB Sharding, Local Bot API & O(1) Zero-Copy Operations:** Automatic chunk sharding (`16 MiB` safe default on public Bot API; `64–512 MiB` up to `2,000 MiB` with optional [Local Bot API Server (`--local`)](docs/local-bot-api.md) and zero-migration chunk-size upgrades) with dynamic >156 GiB multipart part scaling; zero-copy `CompleteMultipartUpload`, `CopyObject`, `UploadPartCopy`, folder renames, and chunk-spliced `object-patch` without re-uploading unchanged bytes to Telegram.
  - Bucket Versioning + DeleteMarkers, CORS, Tagging, Lifecycle rules, JSON Bucket Policies, Object Lock (WORM), Conditional Writes (`If-None-Match` / `If-Match`), `HEAD ?partNumber=N`, `416 Content-Range`, `304 Not Modified`, and Telegram `FloodWait` -> S3 `503 SlowDown`.
- **Native Multi-Protocol Access (WebDAV, FUSE, NFSv3+TLS, SMB 3.1.1 & iSCSI):**
  - **WebDAV (`/_planefs/dav/*`):** RFC 4918 Class 2 locking (`webdav_locks`), RFC 4331 quotas, `pfs_dav_*` + `PFSA*` + Bearer auth, Windows Explorer MiniRedir support, macOS Finder, Linux `davfs2`, Infuse/VLC/Kodi, Obsidian/Joplin/Zotero — works natively even on **Cloudflare Free ($0/mo)** with a 16 MiB open-range streaming window!
  - **FUSE (`planefs mount`):** Client-side Rust daemon over HTTPS (works on all 4 modes!) with pure-Rust Linux FUSE3 (`abi-7-28` 1 MiB big writes + in-memory xattrs), zero-kext Apple Silicon macOS NFSv3 loopback, WinFsp, non-blocking async writeback with instant multipart cancellation (`uploads/abort`), 4 MiB coalesced metadata-only WAL, and dual-cursor MP4 `moov` media prefetching.
  - **NFSv3 + RFC 9289 TLS (`planefs-gateway`):** Single-port TCP `2049`, 46-byte HMAC-SHA256-128 stateless filehandles, non-blocking async `UNSTABLE -> COMMIT3`, `NFS3ERR_JUKEBOX` on `FloodWait`, TLS 1.3 / mTLS (`xprtsec=mtls`), and opt-in `PORTMAP :111`.
  - **SMB 3.1.1 (`planefs-smb`):** Hardened Samba 4.x over non-blocking FUSE3 with zero-plaintext `pfk2`-wrapped NT hash sync, non-root fail-closed `chmod 0000` mountpoint protection, instant Better Auth ban disconnection, Windows 11 24H2 mandatory signing/encryption, macOS `vfs_fruit`, iOS 18+ `fruit:nfs_aces = no`, alt TCP `1445`, and optional SMB over QUIC (UDP `443`).
  - **iSCSI Block Storage (`planefs-gateway`):** Pure-Rust RFC 7143 + SBC-4 target with `64 KiB` virtual blocks mapped 1:1 to `PFENC1` frames, 512B/4Kn sector sizes, mandatory persistent local NVMe/SSD WAL (`fdatasync < 1 ms`, streaming bounded-RAM replay & 5s background slab flusher), `UNMAP`/TRIM reclamation, O(1) CoW snapshots, Mutual CHAP, and exclusive single-writer fencing (`0x0207`).
- **High-Speed Universal Media Streaming (S3 + `/_planefs/stream/*`):**
  - Arbitrary timestamp scrubbing (`HTTP 206 Partial Content`, `Accept-Ranges: bytes`, `If-Range`) across multi-chunk encrypted objects with partial-frame decryption and 3-chunk concurrent lookahead prefetch.
  - Cloudflare Workers Free open-range windowing (prevents memory/subrequest exhaustion on `Range: bytes=0-`), HLS/DASH playlist token rewriting, universal MIME detection (video, audio, images/RAW/HEIC, PDF, 3D models, fonts), and interactive Console media & image viewers.
- **Telegram-First 4-Tier Storage (Strict Minimal / Zero-R2 Policy):**
  - **L0 Inline Blobs:** Objects `<= 16 KiB` stored inline in D1/SQLite/PostgreSQL to eliminate small-file round-trip latency.
  - **L1 Edge Cache:** Zero-cost Cloudflare Cache API (`caches.default`) or local bounded disk LRU.
  - **L2 Opt-In Micro-R2:** **Disabled by default** (zero credit card needed on Cloudflare Free); when opted in, strictly capped (`< 8 GiB`, inside R2's free tier) for ephemeral 24h staging & hot cache only.
  - **L3 Authoritative Telegram Channels:** Weighted multi-bot pools, SQLite Durable Object FloodWait coordination (`BotCoordinatorDO`), primary + replica failover, optional cross-channel Reed-Solomon `RS(k, m)` erasure coding, and signed DR manifest snapshots.
- **Secure by Default & Post-Quantum Ready (`PFENC1` + NIST FIPS 203/204):**
  - **Hybrid PQC Key Wrapping (`pfk2`):** `ML-KEM-768` + `AES-256-GCM` via `HKDF-SHA-512` wraps every Tenant TKEK, Object DEK, Telegram Bot Token, S3 Secret Key, WebDAV verifier, SMB NT hash, and iSCSI Mutual CHAP secret.
  - **Seekable AEAD Frames (`PFENC1`):** Fixed 64 KiB `AES-256-GCM` frames with context-bound AAD for O(1)-memory random-access decryption and instant zero-reupload KEK rotation.
  - **Tamper-Evident Audit Chain:** SHA-256 hash-chained audit logs and DR manifests signed with `ML-DSA-65`, plus fail-closed secret checks, CSRF origin enforcement, and SSRF guards.
- **Multi-User & Multi-Tenant Auth (`Better Auth`):**
  - Atomic first-user Super Admin bootstrap, 4 registration modes (`invite_only`, `closed`, `open` + Cloudflare Turnstile, `sso_only`), Organizations, Teams, Passkeys, 2FA TOTP, OAuth/OIDC (Telegram, GitHub, Google, Cloudflare Access), RFC 8628 CLI Device Flow (`planefs login`), and instant live ban/role revocation across sessions, S3 keys, WebDAV, SMB3, and MCP tokens.
- **Management REST API & Scoped Streamable HTTP MCP Server:**
  - Machine-readable OpenAPI 3.1 discovery (`/_planefs/api/v1/openapi.json`) and native Streamable HTTP MCP server (`/_planefs/mcp`) with strict zero-trust three-tier RBAC (**Instance Admin**, **Workspace Admin**, **Member / Read-Only**) and per-bucket/prefix sandboxing, including 6 dedicated multi-protocol gateway tools.
- **100% shadcn/ui (Base UI) Console:**
  - ESLint-enforced zero raw HTML controls, keyboard command palette (`⌘K`), virtualized object explorer, resumable multipart upload queue, Telegram Chunk Map inspector, Multi-Protocol Gateway manager, and 6-client S3 config generator.

---

## Architecture

```text
  S3 Clients / WebDAV / Media Players    Client-Side FUSE (All 4 Modes)    AI Agents & Web Operators
  (aws, rclone, Finder, Explorer, VLC)   (planefs mount -> HTTPS)          (MCP / Console / CLI)
                   │                                  │                               │
                   ▼                                  ▼                               ▼
       ┌──────────────────────────────────────────────────────────────────────────────────────────┐
       │   PlaneFS Unified Edge / Server Core (@planefs/core — Hono TypeScript)                   │
       │   • S3 Data Plane (/*)                   • Native WebDAV Class 2 (/_planefs/dav/*)       │
       │   • Media Gateway (/_planefs/stream/*)   • Scoped MCP Server (/_planefs/mcp)             │
       │   • Management + Gateway API (/api/v1)   • 100% shadcn/ui Console (/_planefs/*)          │
       │   • Better Auth + 3-Tier RBAC            • PFENC1 Seekable AEAD + ML-KEM-768 / ML-DSA-65 │
       └──────────────────────────┬───────────────────────────────────┬───────────────────────────┘
                                  │                                   │ (Optional VPS / Docker Sidecars)
                     Metadata & L0/L1/L2 Cache             ┌──────────▼─────────────────────────┐
             ┌────────────────────┴────────────────┐       │ planefs-engine   (Rust Streaming)  │
             │ D1 / SQLite / Postgres + BotDO      │       │ planefs-gateway  (NFSv3+TLS, iSCSI)│
             │ Optional Bounded Micro-R2 (< 8 GiB) │       │ planefs-smb      (SMB 3.1.1+FUSE3) │
             └────────────────────┬────────────────┘       └──────────┬─────────────────────────┘
                                  │                                   │
                                  └─────────────────┬─────────────────┘
                                                    ▼
                          Telegram Private Channels (Authoritative Encrypted Chunks)
```

Read the full deep dive in [`docs/architecture.md`](docs/architecture.md), [`docs/protocols.md`](docs/protocols.md), and [`docs/api-and-mcp.md`](docs/api-and-mcp.md).

---

## 4 Deployment Methods (100% Portable Metadata Across All 4)

| Deployment Method | Monthly Cost | Storage Backend | Processor & Protocols | Guide |
| :--- | :--- | :--- | :--- | :--- |
| **1. Cloudflare Free Only** | **$0/mo** *(no card)* | Telegram (16 MiB Bot API) + D1 + SQLite DO + Queues + Workflows | Zero-R2 default (+ opt-in `< 8 GiB` Micro-R2). Native **S3, WebDAV, Stream, MCP** + client-side **FUSE** | [`deploy/cloudflare-free`](deploy/cloudflare-free/README.md) / [`deploy/cloudflare-free-r2`](deploy/cloudflare-free-r2/README.md) |
| **2. Cloudflare Free + VPS Processor** | **$0 CF + VPS** | Telegram (512 MiB–2 GiB chunks) + D1 + SQLite DO | Rust `planefs-engine` via free `cloudflared` tunnel + opt-in LAN/VPN **NFSv3+TLS, SMB 3.1.1, iSCSI** | [`deploy/cloudflare-free`](deploy/cloudflare-free/README.md) + [`deploy/vps-processor`](deploy/vps-processor/README.md) |
| **3. Cloudflare Paid (Pro)** | **$5/mo+** | Telegram + D1 + KV + Bounded Micro-R2 + Containers | Managed scale-to-zero Rust `planefs-engine` Container. Native **S3, WebDAV, Stream, MCP** + fast **FUSE** *(optional VPS/LAN sidecar for NFS/SMB/iSCSI)* | [`deploy/cloudflare-paid`](deploy/cloudflare-paid/README.md) |
| **4. Self-Hosted VPS (Docker OR Bare-Metal `systemd`/OpenRC/NixOS)** | **Your VPS** | Telegram + SQLite (WAL) or PostgreSQL + Local Disk LRU | Zero Cloudflare dependency; all 6 protocols (**S3, WebDAV, FUSE, NFSv3+TLS, SMB 3.1.1, iSCSI**); bare-metal runs in **~65 MB RAM**! | [`deploy/docker`](deploy/docker/README.md) / [`deploy/systemd`](deploy/systemd/README.md) |

### One-Click Cloudflare Deploy

- **Cloudflare Workers Free (Zero Credit Card):**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/ariqpradipa/PlaneFS/tree/main/deploy/cloudflare-free`
- **Cloudflare Workers Free + Opt-In Bounded Micro-R2:**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/ariqpradipa/PlaneFS/tree/main/deploy/cloudflare-free-r2`
- **Cloudflare Workers Paid Pro (+ Rust Container):**
  `https://deploy.workers.cloudflare.com/?url=https://github.com/ariqpradipa/PlaneFS/tree/main/deploy/cloudflare-paid`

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

# Core stack (S3 + WebDAV + Media Stream + MCP + Console + Rust engine)
docker compose up -d --build

# Optional: also launch NFSv3+TLS, SMB 3.1.1 & iSCSI gateways (set PLANEFS_GATEWAY_BIND_IP to LAN/VPN IP first!)
# docker compose --profile gateway up -d --build

# Open Console & First-Run Setup Wizard: http://localhost:9000/_planefs/
# Native WebDAV Endpoint:                http://localhost:9000/_planefs/dav/
```

### Option A2: Ultra-Light Bare-Metal Linux VM (Zero Docker — ~65 MB RAM!)

Works on **Debian, Ubuntu, Arch Linux, Fedora/RHEL/Rocky, openSUSE, Alpine (OpenRC), and NixOS** — saves ~150–300 MB of Docker daemon RAM and downloads **SHA-256 verified pre-built binaries** from GitHub Releases by default (**no Bun, Rust, or local build needed on the VM**; pass `--build-from-source` to compile locally):

```bash
# Install Minimal (512 MB RAM ready — S3, WebDAV, Streaming, MCP, Console UI + Caddy HTTPS):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile minimal --domain storage.example.com --proxy caddy

# Install Fullstack (1 GB RAM ready — adds pre-built Rust engine, NFSv3+TLS, native SMB 3.1.1 & iSCSI):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile fullstack --domain storage.example.com --bind-ip 10.66.0.1 --proxy caddy

# Optional: Enable Local Telegram Bot API Server (--local, 64–512 MiB chunks, zero Docker/zero compile — downloads pre-built static binary):
# Add `--local-bot-api --tg-api-id YOUR_ID --tg-api-hash YOUR_HASH --chunk-size-mb 64` to either install command,
# then run `planefs telegram logout-cloud` once if migrating existing bots from api.telegram.org.

# Upgrade later to latest release (atomic binary swap, preserves /etc/planefs & /var/lib/planefs):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile minimal

# Uninstall (keeps /var/lib/planefs & /etc/planefs; add `-- --purge` to wipe data & secrets):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/uninstall.sh | sudo bash
```

See [`deploy/systemd/README.md`](deploy/systemd/README.md) for `--version vX.Y.Z` pinning, `--build-from-source`, `--dry-run`, Nginx, Alpine OpenRC, and declarative NixOS instructions.

### Option B: Mount Locally via FUSE or WebDAV (Works on Cloudflare Free Too!)

```bash
# Client-side FUSE / zero-kext macOS loopback mount over HTTPS
planefs login --url https://your-planefs-domain.example.com
planefs mount media-vault ~/mnt/media

# Or connect directly from macOS Finder (⌘K), Windows Explorer, Infuse, VLC, or Obsidian via WebDAV:
#   https://your-planefs-domain.example.com/_planefs/dav/media-vault/
```

### Option C: Local Development (Instant Memory-Transport Demo)

```bash
# Install dependencies & build the Console SPA
pnpm install
pnpm build:web

# Start self-hosted Bun server (memory mode needs no Telegram bot token to explore!)
PLANEFS_TRANSPORT_MODE=memory pnpm dev:server

# Console UI:   http://localhost:9000/_planefs/
# S3 Endpoint:  http://localhost:9000/
# WebDAV:       http://localhost:9000/_planefs/dav/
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

- **Production Deployment Best Practices & Runbook (VPS Sizing, Telegram Pools, WireGuard, Proxmox/Media & Troubleshooting):** [`docs/deployment-best-practices.md`](docs/deployment-best-practices.md)
- **Multi-Protocol Storage Guide (WebDAV, FUSE, NFSv3+TLS, SMB 3.1.1 & iSCSI):** [`docs/protocols.md`](docs/protocols.md)
- **Local Telegram Bot API Server Guide (64–512 MiB Chunks & Zero-Migration Upgrade):** [`docs/local-bot-api.md`](docs/local-bot-api.md)
- **Architecture & Storage Pipeline:** [`docs/architecture.md`](docs/architecture.md)
- **S3 API, WebDAV, Streaming Gateway, Management REST API & MCP:** [`docs/api-and-mcp.md`](docs/api-and-mcp.md)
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
