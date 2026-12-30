# PlaneFS Production Deployment Best Practices & Operations Runbook

This guide distills real-world production best practices for deploying, sizing, securing, and tuning **PlaneFS** across **Bare-Metal Linux VMs (`systemd`/OpenRC/NixOS)**, **Docker Compose**, and **Cloudflare Workers (Free & Paid)** — including homelab / Proxmox VE, Sonarr/Radarr, Plex/Jellyfin, `rclone`, SMB 3.1.1, NFSv3+TLS, iSCSI, WebDAV, and Local Telegram Bot API setups.

---

## Table of Contents

1. [Deployment Topology & VPS Sizing](#1-deployment-topology--vps-sizing)
2. [Telegram Pool Topology & Chunk Size Best Practices](#2-telegram-pool-topology--chunk-size-best-practices)
3. [Reverse Proxy & S3 / WebDAV Client Hardening](#3-reverse-proxy--s3--webdav-client-hardening)
4. [Private Networking, WireGuard & Gateway Security](#4-private-networking-wireguard--gateway-security)
5. [Multi-GB SMB 3.1.1, FUSE3 & NFSv3 Tuning (Media & Proxmox)](#5-multi-gb-smb-311-fuse3--nfsv3-tuning-media--proxmox)
6. [iSCSI Block Storage & WAL Durability Rules](#6-iscsi-block-storage--wal-durability-rules)
7. [Backups, Atomic Upgrades, Monitoring & Troubleshooting](#7-backups-atomic-upgrades-monitoring--troubleshooting)

---

## 1. Deployment Topology & VPS Sizing

Choose the lightest deployment profile that fits the protocols you need:

| Profile | Idle RAM | Recommended Minimum VM | Best For |
| :--- | :--- | :--- | :--- |
| **Cloudflare Workers Free (`$0/mo`)** | N/A | Zero VPS | S3 API, native WebDAV (`<= 100 MiB` PUT, unlimited media playback), client-side FUSE (`planefs mount`), MCP, Console UI. |
| **Bare-Metal `systemd` — `minimal`** | **~65–100 MB** | **512 MB–1 GB RAM**, 1 vCPU, 15 GB SSD | Lowest-RAM VPS for unlimited S3, WebDAV, media streaming, MCP, and client-side FUSE (zero Docker overhead!). |
| **Bare-Metal `systemd` — `fullstack`** | **~130–220 MB** | **2 GB RAM (+ 1 GB swap)**, 2 vCPU, 30+ GB SSD | All 6 protocols (**S3, WebDAV, FUSE3, SMB 3.1.1, NFSv3+TLS, iSCSI**) + optional native static Local Bot API (`--local-bot-api`). |
| **Docker Compose (`--profile gateway`)** | **~300–500 MB** | **2–4 GB RAM**, 2 vCPU, 40+ GB SSD | Containerized environments, PostgreSQL + Redis HA stacks, or existing Portainer/Docker hosts. |

### Sizing VPS Disk & Staging Cache (`PLANEFS_MAX_CACHE_BYTES`)

When running **SMB 3.1.1 (`planefs-mount`)** or **NFSv3 (`planefs-gateway`)**, PlaneFS stages active writes locally on disk (`objs/<ino>.stage`) using an event-driven **async writeback queue** (`--cache-mode writes`) so clients never time out waiting for Telegram uploads.

- **Recommended rule of thumb:** Set `PLANEFS_MAX_CACHE_BYTES` to **`min(50% of free VPS disk, 2× your largest single file)`** so a burst of concurrent multi-GB transfers can never fill the VPS `/` root filesystem (when hit, PlaneFS cleanly returns `ENOSPC` and discards the failed stage instead of crashing or committing a truncated object).
  - Example on a `30 GB` VPS (`~22 GB` free) receiving `4–8 GiB` media files:
    ```env
    PLANEFS_MOUNT_CACHE_MODE=writes
    PLANEFS_MAX_CACHE_BYTES=10737418240   # 10 GiB staging cap
    PLANEFS_MAX_READAHEAD_MB=32           # 32 MiB bounded sequential RAM prefetch
    PLANEFS_WRITEBACK_DELAY_MS=1500       # 1.5s post-close settle delay
    ```
- **Keep 1–2 GB swap** on 1–2 GB RAM edge VPSs as safety headroom for OS page cache and Local Bot API bursts.
- **Local Bot API Disk Hygiene & 100 GB+ Re-Chunking on Small VPSs:** When using `--local-bot-api`, PlaneFS enforces a bounded local footprint automatically:
  - Background re-chunking, pool migrations, and integrity scrubs bypass `LOCAL_CACHE_DIR`, stream 1 chunk at a time (`concurrency=1` default), and unlink each downloaded `telegram-bot-api --local` file at **0 ms** right after reading/verifying it — keeping peak VPS disk usage around **~80–160 MiB** even on a **100 GB+** bucket!
  - Both `planefs-server` and `planefs-engine` enforce a continuous 2-minute LRU cap (`TELEGRAM_LOCAL_CACHE_MAX_BYTES=536870912`, 512 MiB default, strictly preserving TDLib `td.binlog`/DBs), `planefs-local-bot-api-gc.timer` sweeps every 10 minutes (`> 15m`), and migrations automatically pause before hitting `ENOSPC` if free disk falls below `PLANEFS_MIN_FREE_DISK_BYTES` (`512 MiB` default).

---

## 2. Telegram Pool Topology & Chunk Size Best Practices

### Recommended Bot & Channel Topology

| Component | Recommended Count | Role & Best Practice |
| :--- | :--- | :--- |
| **Telegram Bots** | **3–5 bots** *(1 minimum)* | Create via `@BotFather`. PlaneFS rotates across bots (weighted round-robin + concurrency caps + automatic `FloodWait` failover), multiplying aggregate throughput and eliminating single-bot bottlenecks. **Add every bot as an Administrator** in every channel in the pool with post/edit/delete permissions. |
| **Channel Type** | **Private Channels** *(not Groups)* | Always create **Private Channels** (IDs start with `-100...`). Avoid regular groups or supergroups with member/message clutter. |
| **Primary Channels** | **1–2 channels** | Authoritative chunk storage. With 2+ primary channels, PlaneFS stripes chunks and multipart parts across primaries and fails over automatically if one channel errors. |
| **Replica Channels** | **0 (for `1x`) or 1 (for `2x`)** | **1× replication** stores 1 encrypted copy (lowest Telegram bandwidth, ideal for replaceable media or caches). **2× replication** writes a second copy to a **distinct replica channel using a distinct bot** (ideal for backups, documents, and irreplaceable archives). If 0 replica channels are configured on a `2x` bucket, PlaneFS automatically spills replicas across distinct primary channels. |
| **Manifest Channels** | **1 channel** *(optional, recommended)* | Receives `ML-DSA-65` signed Disaster Recovery (DR) metadata snapshots separately from data chunks for fast audit & recovery. |

> [!TIP]
> **Mute & Archive Your Storage Channels Safely:** You can mute notifications and move your private PlaneFS storage channels into Telegram's **Archived Chats** folder in your personal client. Archiving/muting is purely a client UI setting and has **zero impact** on bot API uploads, downloads, or channel permissions.

### Public Bot API (`16 MiB`) vs. Local Bot API (`64 MiB+`)

- **Public `api.telegram.org` (`16 MiB` chunks):** Zero extra services, works on Cloudflare Free `$0/mo` and 512 MB VMs. Still handles **100 GB+ / multi-TB files** cleanly via transparent sharding.
- **Local Bot API Server (`--local`, `64 MiB` recommended sweet spot):**
  - **4× fewer Telegram API calls** on 100 GB+ uploads (far lower `FloodWait` risk).
  - Unlocks chunks up to **2,000 MiB** (recommended: **`64 MiB`** balanced for media + backups + SMB/NFS; **`128–256 MiB`** only for huge cold archives on ≥ 2–4 GB RAM VMs).
  - Direct local disk reads (`TELEGRAM_LOCAL_FILES_DIR`) with O(1)-RAM seeking and zero extra HTTP proxy copy.
  - **Zero Data Migration on Upgrade:** Switching from `16 MiB` (public) to `64 MiB` (local) later requires **zero re-uploads** — PlaneFS records per-chunk sizes in metadata and seamlessly reads existing 16 MiB chunks alongside new 64 MiB chunks. Just keep the same bot tokens and run **Cloud `logOut`** once (`planefs telegram logout-cloud` or **Console → Telegram → Bot Pool**). See [`docs/local-bot-api.md`](local-bot-api.md).

### Understanding "Stored in Telegram" vs. "Logical Size"

In the Console Overview, **Stored in Telegram** can legitimately be higher than **Logical Size** because:
1. **`2×` Replication:** Every replicated chunk occupies 2× physical storage across Telegram channels.
2. **PFENC1 Framing Overhead:** `32 B` header + `16 B` AES-256-GCM tag per 64 KiB frame (`~0.025%`).
3. **Bucket Versioning & Deferred GC:** Overwritten object versions, DeleteMarkers, and aborted/expired multipart uploads remain counted until pruned by the deferred garbage collector.

---

## 3. Reverse Proxy & S3 / WebDAV Client Hardening

### Nginx & Caddy Essential Settings

PlaneFS ships production-ready templates in [`deploy/systemd/proxy/Caddyfile.example`](../deploy/systemd/proxy/Caddyfile.example) and [`deploy/systemd/proxy/nginx.conf.example`](../deploy/systemd/proxy/nginx.conf.example). If writing your own vhost, **always** verify:

1. **Disable request & response buffering** (critical for multi-GB S3/WebDAV streaming and zero proxy disk exhaustion):
   ```nginx
   client_max_body_size 0;
   proxy_request_buffering off;
   proxy_buffering off;
   proxy_read_timeout 600s;
   proxy_send_timeout 600s;
   ```
2. **Forward real client headers** so SigV4 canonical host/origin resolution and per-IP Better Auth rate limiting work accurately:
   ```nginx
   proxy_set_header Host $http_host;
   proxy_set_header X-Forwarded-Proto $scheme;
   proxy_set_header X-Forwarded-Host $http_host;
   proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
   ```
3. **Wildcard subdomain DNS** (`*.storage.example.com` -> same server) if using S3 Virtual-Hosted-Style buckets alongside Path-Style.

### Recommended `rclone`, `restic` & Proxmox `vzdump` S3 Settings

PlaneFS natively handles reverse-proxy quirks (Nginx/Caddy/Cloudflare stripping `Expect: 100-continue` on `aws-sdk-go` retries, Go `encoding/xml` `&#34;` ETag escaping in `CompleteMultipartUpload`, and write-scoped `AbortMultipartUpload`):

```bash
# Configure rclone for PlaneFS S3 (works with Public 16M or Local Bot API 64M chunks)
rclone config create planefs s3 \
  provider Other \
  env_auth false \
  access_key_id PFSA_YOUR_ACCESS_KEY \
  secret_access_key YOUR_SECRET_KEY \
  region us-east-1 \
  endpoint https://storage.example.com \
  force_path_style true

# Recommended high-throughput sync flags (align --s3-chunk-size with your pool's chunk size: 16M or 64M)
rclone copy /var/lib/vz/dump planefs:pve-vzdump/ \
  --s3-chunk-size 64M \
  --s3-upload-concurrency 2 \
  --transfers 2 \
  --retries 5 \
  --low-level-retries 10
```

---

## 4. Private Networking, WireGuard & Gateway Security

> [!CAUTION]
> **Never expose raw NFS (`2049`/`111`), SMB (`445`/`1445`), or iSCSI (`3260`) on public `0.0.0.0` WAN!** Always bind `PLANEFS_GATEWAY_HOST` / `PLANEFS_GATEWAY_BIND_IP` to `127.0.0.1`, a private RFC 1918 LAN IP, a **WireGuard** IP (`10.99.0.1`), or a **Tailscale** IP (`100.x.y.z`), and lock down UFW/nftables so only VPN/LAN peers can reach those ports.

### WireGuard (`wg0`) + Samba `POINTOPOINT` Binding Rule

Samba ignores bare `POINTOPOINT` interface names without `IFF_BROADCAST` (logging `not adding non-broadcast interface wg0`).

- **Correct (`install.sh --bind-ip 10.99.0.1` and NixOS module do this automatically):**
  ```ini
  interfaces = 10.99.0.1/24 127.0.0.1/8
  bind interfaces only = yes
  ```
- **Avoid:** `interfaces = wg0 lo` (Samba silently skips `wg0` and binds only `127.0.0.1`).

### Gateway Token & Rate-Limit Hygiene

- Mint a dedicated **`instance_admin` API token (`pfs_mgmt_...`)** in **Console → Access & Keys → MCP & Management API** for `PLANEFS_GATEWAY_TOKEN` (used by `planefs-gateway` and `planefs-smb-sync` over `127.0.0.1:9000`).
- **Keep internal gateway tokens unthrottled** (PlaneFS disables API key rate limits for internal gateway tokens so SMB/FUSE directory scans never trigger `HTTP 429`).
- **Fail-Closed RootFS Protection (SMB3 + FUSE3):**
  - `planefs-smb-sync` runs with `OOMPolicy=continue`, locks unmounted `/srv/planefs/<bucket>` directories to **`chmod 0000`**, withholds unhealthy shares from `/etc/samba/shares.conf`, and forcefully drops sessions via `smbcontrol smbd close-share <share>` if `planefs-mount` ever dies.
  - **Do NOT add `force user = root` to `/etc/samba/smb.conf`!** Running `smbd` as UID 0 (`CAP_DAC_OVERRIDE`) bypasses `chmod 0000` fail-closed protection. Instead, PlaneFS configures `planefs-mount --allow-other` with `0777`/`0666` gateway permissions + Samba `dos filetimes = yes` & `dos filemode = yes`, so authenticated non-root SMB users (`valid users = ...`, `read only`, `write list`, `hosts allow`) have full write/rename/timestamp access while staying strictly non-root!

---

## 5. Multi-GB SMB 3.1.1, FUSE3 & NFSv3 Tuning (Media & Proxmox)

### How Async Writeback Prevents Multi-GB Client Timeouts

Both `planefs-mount` (FUSE3 / SMB3) and `planefs-gateway` (NFSv3) run an **event-driven async writeback pool** by default (`--cache-mode writes`, `--writeback-delay-ms 1500`):

1. **Non-Blocking `close()` / `flush()` / `rename()` / `COMMIT3`:** Multi-GB copies stage locally in `objs/<ino>.stage` with a coalesced `WriteMeta` WAL (`~170 KiB` for a 4 GiB file) and `1 MiB` FUSE big writes (`abi-7-28`), returning from `flush()`, `release()`, `.partial~ -> .mkv` `rename()`, and NFS `COMMIT3` in **`< 1 ms`**. `smbd` always answers `SMB2_ECHO` heartbeats immediately and `df`/`ls` never stall.
2. **Instant Local Read-After-Write:** Media servers (Plex, Jellyfin, Sonarr/Radarr MediaInfo probes) reading a freshly copied file read straight from `objs/<ino>.stage` at full local SSD speed even while background 64 MiB parts are still uploading to Telegram — and open `O_RDONLY` reader handles never block background upload.
3. **Instant Abort on Rollback / Unlink:** Deleting or truncating a file mid-upload cancels the in-flight HTTP PUT within `< 50 ms` and invokes `POST /_planefs/api/v1/uploads/abort` so zero orphaned multipart parts or zombie objects remain.
4. **RPO=0 Graceful Shutdown:** `SIGTERM` / clean unmount drains all pending uploads cleanly (`TimeoutStopSec=60s` in systemd units).

> Need strict synchronous uploads on `close()` for a single-client script? Opt in with `--sync-flush` (`PLANEFS_SYNC_FLUSH=true`).

### Recommended Linux CIFS Mount Options (Proxmox VE / Sonarr / Radarr / Plex)

```bash
# Example /etc/fstab entry over WireGuard (10.99.0.1 -> arr-media share)
//10.99.0.1/arr-media /mnt/planefs/arr-media cifs \
  credentials=/etc/samba/planefs-arr.cred,vers=3.1.1,seal,uid=1000,gid=1000,file_mode=0664,dir_mode=0775,rsize=1048576,wsize=1048576,echo_interval=30,nofail,_netdev 0 0
```

- Always use **`vers=3.1.1,seal`** (AES-GCM transport encryption).
- Use **`rsize=1048576,wsize=1048576`** for high sequential throughput.
- Keep **`echo_interval=30`** (or higher on WAN links) and avoid overly aggressive `soft` drops on congested links.
- For **unprivileged Proxmox LXC containers** (e.g., Sonarr/Radarr/Plex), mount CIFS on the Proxmox host and pass it into the container via `mp0: /mnt/planefs/arr-media,mp=/data/media` with matching UID/GID mapping (`uid=100000,gid=100000` or your container's mapped media UID/GID).

### Recommended Linux NFSv3 Mount Options

```bash
# Single-port NFSv3 over WireGuard/LAN (async COMMIT3 + 1 MiB rsize/wsize + JUKEBOX backpressure)
sudo mount -t nfs -o vers=3,proto=tcp,port=2049,mountport=2049,nolock,rsize=1048576,wsize=1048576,_netdev \
  10.99.0.1:/media /mnt/planefs-nfs
```

---

## 6. iSCSI Block Storage & WAL Durability Rules

1. **Mandatory Persistent NVMe/SSD WAL:** Keep `PLANEFS_ISCSI_WAL_DIR=/var/lib/planefs/wal` on fast local NVMe/SSD — never `tmpfs` or network storage. Every `FUA` / `SYNCHRONIZE CACHE` commits locally in `< 1 ms`.
2. **Mandatory Slab Encryption Key:** Always set a dedicated 256-bit `PLANEFS_ISCSI_SLAB_KEY` (`openssl rand -hex 32`) in `/etc/planefs/planefs.env` (`install.sh` generates one automatically; `planefs-gateway` refuses to start iSCSI with a dev key in production). Back it up alongside `MASTER_ENCRYPTION_KEY`!
3. **4Kn Sector Alignment:** Prefer `logicalBlockSize: 4096` (4Kn) for modern Linux/Proxmox/Windows volumes to reduce metadata overhead and align cleanly with 64 KiB `PFENC1` virtual blocks.
4. **Automatic Background Slab Flushing & Bounded WAL Replay:** `planefs-gateway` flushes dirty iSCSI slabs in the background every 5 seconds once dirty RAM reaches `16 MiB` or WAL reaches `50%`, replays WAL via a bounded 64 KiB streaming reader on startup (zero startup OOM), and performs an RPO=0 `flush_and_quiesce()` on `SIGTERM`.
5. **Match Workloads Carefully:** Great for backups, archives, media pools, and dev/test volumes; **never** use for high-IOPS OLTP databases, OS boot/swap disks, or shared multi-writer cluster filesystems (single-writer fencing `0x0207` is strictly enforced).

---

## 7. Built-In Re-Chunking, Cross-Pool Migrations & Dual-Pool Hybrid (Cloudflare + VPS)

PlaneFS includes a native **Storage Migration & Re-Chunking Engine** plus **per-pool transport binding** (`storage_pools.processor_node_id`), letting you mix and transition between **VPS Local Bot API (`64 MiB` chunks)** and **Cloudflare Direct Public Bot API (`16 MiB` chunks)** without downtime or data loss.

### Dual-Pool Hybrid Pattern (Zero VPS Egress on Hot Downloads)

1. **Pool A — `Cloudflare Direct (16 MiB)`:** Create a pool in **Telegram Storage Engine → New Storage Pool** with **Transport Routing = `Direct Public Bot API (16 MiB · CF Direct)`** and a dedicated set of Public Bot API tokens + storage channels. Cloudflare Workers reads S3, WebDAV, and presigned media streams directly from `api.telegram.org` with **0 VPS download bandwidth**.
2. **Pool B — `VPS Local Bot API (64 MiB)`:** Bind a second pool to your self-hosted `local-bot-api` or `planefs-engine` Processor Node (`64 MiB`–`512 MiB` chunks) for high-throughput SMB 3.1.1, NFSv3, FUSE3, iSCSI, and Proxmox `vzdump` writes.
3. **Zero-Downtime Mixed-Pool Reads:** Every chunk replica resolves its own channel's pool transport at read time, so buckets containing a mix of Pool A and Pool B objects remain 100% readable before, during, and after migration.

### Safe Migration Pipeline (Copy → Verify → Optimistic Atomic Swap → Ref-Counted GC)

Use the Console UI (**Telegram Storage Engine → Migrations & Re-Chunk**), CLI (`planefs migrate`), REST API (`/_planefs/api/v1/migrations/*`), or MCP (`planefs_plan_storage_migration` / `planefs_manage_storage_migrations`):

```bash
# 1. Dry-run pre-flight check (exact eligible objects, skips compliant files, verifies transport caps)
planefs migrate plan --bucket arr-media --kind rechunk \
  --target-pool pool_cf_direct --target-chunk-mb 16

# 2. Run resumable migration with SHA-256 verification, automatic bucket cutover, and immediate Telegram cleanup
planefs migrate start --bucket arr-media --kind rechunk \
  --target-pool pool_cf_direct --target-chunk-mb 16 \
  --switch-bucket-pool --immediate-gc --watch

# 3. Other built-in lifecycle operations:
planefs migrate start --bucket important --kind replicate_repair --replication 2 --watch
planefs migrate start --bucket arr-media --kind verify_scrub --watch
```

- **O(1) Streaming RAM:** Reads & decrypts source chunks in bounded `targetChunkBytes` windows — safe on 2 GiB VPS hosts even for 10+ GiB media files.
- **Cryptographic Proof Before Swap:** With `verifyAfterWrite: true` (default), newly written chunks are read back, decrypted, and SHA-256 verified against the source stream before `object_chunks` is swapped.
- **Optimistic Concurrency & Zero-Orphan Rollback:** If an object is concurrently overwritten or deleted mid-migration, new chunks are rolled back automatically and the item is safely skipped.
- **Clean Telegram Message Removal (`deleteMessage`):** Replaced old chunks decrement `ref_count` (preserving deduplicated/zero-copy chunks still referenced by other objects!). Unreferenced chunks enter `pending_gc` (15-minute grace window) or are deleted immediately via Telegram `deleteMessage` when `--immediate-gc` / `gcMode: "immediate"` is selected.

---

## 8. Backups, Atomic Upgrades, Monitoring & Troubleshooting

### Critical Backup Checklist

Telegram stores your encrypted chunks, while **your secrets + metadata DB** make them decryptable and locatable. Back up these two items offline on a schedule:

```bash
# 1. Online-safe SQLite WAL hot backup (zero downtime!)
sqlite3 /var/lib/planefs/data/planefs.db ".backup '/var/backups/planefs-db-$(date +%F).sqlite'"

# 2. Encrypted offline copy of /etc/planefs/planefs.env (contains MASTER_ENCRYPTION_KEY & PLANEFS_ISCSI_SLAB_KEY!)
#    Losing MASTER_ENCRYPTION_KEY makes stored Telegram chunks permanently unrecoverable.
```

Also enable a **Manifest Channel** in your Telegram Storage Pool so PlaneFS periodically publishes `ML-DSA-65` signed DR snapshots.

### Zero-Downtime Atomic Upgrades & Rollback (Bare-Metal)

```bash
# Upgrade to the latest GitHub Release (preserves /etc/planefs/planefs.env, DB, and smb.conf):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile fullstack

# Roll back or pin a specific release tag:
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --version v0.6.3 --profile fullstack
```

### Health & Telemetry Endpoints

```bash
curl -fsS http://127.0.0.1:9000/_planefs/healthz   # Core server, DB & deployment profile
curl -fsS http://127.0.0.1:8080/health             # Rust planefs-engine (Local Bot API, max chunk size)
curl -fsS http://127.0.0.1:8090/health             # Rust planefs-gateway (NFS/PORTMAP/iSCSI listeners)
curl -fsS http://127.0.0.1:8090/metrics            # Live iSCSI WAL utilization & slab telemetry
```

### Quick Troubleshooting Table

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| **`401` when adding Telegram bot** | Invalid/revoked BotFather token, extra whitespace, or bot already logged out to Local Bot API while pointing at public `api.telegram.org`. | Verify token via `@BotFather`, confirm `TELEGRAM_API_BASE` matches where the bot is active (remember 10-minute cooldown after Cloud `logOut`). |
| **SMB `Permission denied` (`EACCES`) on writes** | Old `planefs-mount` exposing `0755 root:root` or stale `smb.conf`. | Upgrade `planefs-mount` + `planefs-sync-smb` to `v0.6.0+`, verify `planefs-mount` runs with `--allow-other --dir-mode 0777 --file-mode 0666`, and remove any legacy manual `force user = root` from `/etc/samba/smb.conf`. |
| **Samba not listening on WireGuard `wg0`** | `interfaces = wg0` in `/etc/samba/smb.conf` (Samba skips non-broadcast `POINTOPOINT` names). | Use explicit IP/CIDR (`interfaces = 10.99.0.1/24 127.0.0.1/8` + `bind interfaces only = yes`), or re-run `install.sh --bind-ip 10.99.0.1`. |
| **FUSE mount invisible to `smbd`** | Systemd sandboxing (`PrivateTmp`/`ProtectHome`) placed `planefs-smb-sync` in a private mount namespace. | Ensure `planefs-smb-sync.service` matches the shipped unit (no `PrivateTmp`/`ProtectHome`/`ProtectKernelModules`/`ProtectControlGroups`). |
| **`HTTP 429` in `planefs-smb-sync` / `planefs-mount`** | Gateway token has Better Auth API key rate limiting enabled. | Mint/use an unthrottled `instance_admin` gateway token (`pfs_mgmt_...`) and ensure reverse proxy forwards `X-Forwarded-For`. |
| **S3 `403 SignatureDoesNotMatch` on `rclone` retries** | Reverse proxy strips `Expect: 100-continue` or rewrites `Host` / port. | Upgrade to `v0.4.0+` (built-in `Expect` retry tolerance) and verify `proxy_set_header Host $http_host;` in Nginx/Caddy. |
| **WebDAV `400 IncompleteBody`** | Client or proxy closed TCP stream before sending all `Content-Length` bytes. | Disable `proxy_request_buffering`, set `client_max_body_size 0`, and check client timeout / Windows 50 MB `FileSizeLimitInBytes` registry cap. |

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See [`README.md`](../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../LICENSE).
