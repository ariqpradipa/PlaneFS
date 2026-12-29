# PlaneFS — Self-Hosted Docker Stack (All 6 Protocols)

Run the entire PlaneFS control plane, S3 API, **native WebDAV (`/_planefs/dav/*`)**, Admin Console, high-throughput Rust `planefs-engine` (with `ffmpeg` thumbnails & Reed-Solomon erasure coding), and optional **NFSv3+TLS**, **SMB 3.1.1**, and **iSCSI** gateways on any Linux server, NAS, or VPS with zero Cloudflare dependency.

## Supported Protocols on Self-Hosted Docker

| Protocol | Availability | How to Enable |
| :--- | :--- | :--- |
| **S3 API / Media Stream / MCP** | **Native Out of the Box** | Included in base `docker compose up -d` (`:9000`). |
| **WebDAV (`/_planefs/dav/*`)** | **Native Out of the Box** | Included in base stack (`:9000/_planefs/dav/`) with **unlimited streaming PUT** & playback! |
| **FUSE (`planefs mount`)** | **Client-Side Native** | Run `planefs login` + `planefs mount <bucket> <dir>` from Linux, macOS, or Windows. |
| **NFSv3 + RFC 9289 TLS (`:2049`)** | **Native (Opt-In Profile)** | `docker compose --profile nfs up -d` (`planefs-gateway`). |
| **SMB 3.1.1 (`:445` / `:1445`)** | **Native (Opt-In Profile)** | `docker compose --profile smb up -d` (`planefs-smb`, requires `/dev/fuse`). |
| **iSCSI Block Target (`:3260`)** | **Native (Opt-In Profile)** | `docker compose --profile iscsi up -d` (`planefs-gateway` + local NVMe/SSD WAL). |

## Quickstart (SQLite + Local LRU Cache + Rust Engine)

```bash
# 1. Create a .env file in deploy/docker/
cd deploy/docker
cat > .env <<EOF
BETTER_AUTH_SECRET=$(openssl rand -hex 32)
MASTER_ENCRYPTION_KEY=$(openssl rand -hex 32)
BETTER_AUTH_URL=http://localhost:9000
S3_BASE_DOMAINS=localhost:9000
EOF

# 2. Build and start PlaneFS + Rust engine
docker compose up -d --build

# 3. Open the Admin Console & First-Run Setup Wizard
open http://localhost:9000/_planefs/
```

### Instant WebDAV & Local FUSE Quickstarts

```bash
# WebDAV (macOS Finder ⌘K, Windows Explorer over HTTPS, Infuse, VLC, Obsidian, davfs2):
#   https://your-domain.example.com/_planefs/dav/<bucket>/
#   (Local loopback testing: http://localhost:9000/_planefs/dav/<bucket>/)

# Client-side FUSE / zero-kext macOS loopback mount:
planefs login --url http://localhost:9000
planefs mount media-vault ~/mnt/media
```

## Optional Multi-Protocol Gateway Profiles (NFSv3+TLS, SMB 3.1.1 & iSCSI)

> [!CAUTION]
> **Security & Durability Check Before Enabling Gateways:**
> 1. **`PLANEFS_GATEWAY_BIND_IP`:** Defaults safely to `127.0.0.1`. Set it to your **private LAN**, **Tailscale (`100.x.y.z`)**, or **WireGuard (`10.x.y.z`)** IP in `.env` — **NEVER expose raw NFS (`2049`/`111`), SMB (`445`/`1445`), or iSCSI (`3260`) on public `0.0.0.0` WAN!**
> 2. **Mandatory Local NVMe/SSD WAL for iSCSI:** Every Read-Write iSCSI LUN strictly requires persistent local NVMe/SSD storage mounted at `/var/lib/planefs/wal` (`planefs_iscsi_wal` volume) so `fdatasync` completes in `< 1 ms` and prevents 30s/60s initiator timeouts. Never back `planefs_iscsi_wal` with `tmpfs` or network storage!

Set `PLANEFS_GATEWAY_BIND_IP` and `PLANEFS_GATEWAY_TOKEN` (minted in **Console -> Access & Keys** or **Gateways**) in `.env`, then launch the profiles you want:

```bash
# NFSv3 + RFC 9289 TLS (set PLANEFS_NFS_TLS_CERT / PLANEFS_NFS_TLS_KEY for TLS/mTLS)
docker compose --profile nfs up -d

# Hardened Enterprise SMB 3.1.1 (Windows 11 24H2 signing/encryption, macOS/iOS 18+ vfs_fruit)
docker compose --profile smb up -d

# iSCSI Block Target (set PLANEFS_ENABLE_ISCSI=true in .env; uses persistent NVMe volume planefs_iscsi_wal)
docker compose --profile iscsi up -d

# All Protocol Gateways together (NFSv3+TLS + SMB 3.1.1 + iSCSI)
docker compose --profile gateway up -d
```

See **[`docs/protocols.md`](../../docs/protocols.md)** for full mount commands (Linux, macOS, Windows, iOS 18+, Proxmox, Kubernetes), TLS/mTLS & Mutual CHAP setup, and the iSCSI Workload Safety Matrix, and **[`docs/deployment-best-practices.md`](../../docs/deployment-best-practices.md)** for VPS sizing, Telegram bot/channel pool sizing, WireGuard CIDR rules, and media/backup tuning.

## Optional Production Profiles

### PostgreSQL + Redis
Enable PostgreSQL for multi-node HA metadata and Redis for Better Auth secondary session storage:

```bash
# Add to deploy/docker/.env:
# DATABASE_URL=postgres://planefs:planefs-change-me@postgres:5432/planefs
# REDIS_URL=redis://redis:6379
docker compose --profile postgres --profile redis up -d
```

### Local Telegram Bot API (64–512 MiB Chunks, up to 2,000 MiB)
Bypass Telegram Cloud Bot API's 20 MiB download cap by running a Local Bot API Server alongside `planefs` & `planefs-engine` (with shared `:ro` volume for direct O(1)-RAM disk reads):

```bash
# 1. Copy .env.example (or add to deploy/docker/.env):
#    TELEGRAM_API_ID=12345678
#    TELEGRAM_API_HASH=your_32_char_api_hash
#    TELEGRAM_API_BASE=http://local-bot-api:8081
#    PLANEFS_MAX_CHUNK_BYTES=67108864
# 2. If migrating existing bots from api.telegram.org, run Cloud logOut in Console -> Telegram -> Bot Pool
# 3. Start with the local-bot-api profile:
docker compose --profile local-bot-api up -d
```

See **[`docs/local-bot-api.md`](../../docs/local-bot-api.md)** for full setup, zero-migration bot upgrade, and tuning details.

## Seamless Cloudflare <-> Docker Migration

Because `PLANEFS_PASSWORD_ALGO=pbkdf2` (default) and `PFENC1` envelope encryption are 100% identical across Cloudflare Workers and Docker:

```bash
# Export portable metadata from your existing deployment
bun apps/cli/src/index.ts export-meta --url https://old.example.com --out backup.json

# Import into the new host (reuse the same MASTER_ENCRYPTION_KEY — zero Telegram re-uploads!)
bun apps/cli/src/index.ts import-meta --url https://new.example.com --in backup.json
```

## Reverse Proxy (Virtual-Hosted S3 & WebDAV)

Point both `storage.example.com` and `*.storage.example.com` to port `9000`, forwarding `Host`, `X-Forwarded-Proto`, and `X-Forwarded-For`, and disable proxy request buffering (`proxy_request_buffering off;` in Nginx) for streaming S3 and unlimited WebDAV `PUT` uploads.

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
