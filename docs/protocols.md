# PlaneFS Multi-Protocol Storage Guide (WebDAV, FUSE, NFSv3+TLS, SMB 3.1.1 & iSCSI)

PlaneFS exposes your encrypted **Telegram channel storage** through **six cohesive storage interfaces** — all sharing the same `PFENC1` seekable 64 KiB AES-256-GCM encryption, `pfk2` post-quantum (`ML-KEM-768`) secret wrapping, Better Auth live ban revocation, and `ML-DSA-65` signed audit chain:

1. **S3-Compatible API, Media Streaming & MCP** (`/`, `/_planefs/stream/*`, `/_planefs/mcp`)
2. **WebDAV (RFC 4918 Class 2 + RFC 4331)** (`/_planefs/dav/*`)
3. **FUSE Local Mount** (`planefs mount` / `planefs-mount`)
4. **NFSv3 + RFC 9289 TLS 1.3 / mTLS** (`planefs-gateway`, TCP `2049`)
5. **SMB 3.1.1 Enterprise File Shares** (`planefs-smb`, TCP `445` / `1445` / optional QUIC UDP `443`)
6. **iSCSI Block Storage Target** (`planefs-gateway`, TCP `3260`)

> [!IMPORTANT]
> **Know Your Deployment Mode First:** **WebDAV** and **FUSE (`planefs mount`)** work natively on **every deployment mode — including Cloudflare Workers Free ($0/mo, zero VPS, zero credit card)**. **NFSv3+TLS**, **SMB 3.1.1**, and **iSCSI** require a **VPS or Self-Hosted Docker** sidecar (`planefs-gateway` / `planefs-smb`). See the Master Compatibility Matrix below for exact details.

---

## Table of Contents

- [1. Master Protocol × Deployment Mode Compatibility Matrix](#1-master-protocol--deployment-mode-compatibility-matrix)
  - [Why Each Protocol Runs Where It Does](#why-each-protocol-runs-where-it-does)
  - [Network Transport & Security Hierarchy (LAN / VPN / WARP)](#network-transport--security-hierarchy-lan--vpn--warp)
- [2. WebDAV (`/_planefs/dav/*` — RFC 4918 Class 2 + RFC 4331)](#2-webdav-_planefsdav--rfc-4918-class-2--rfc-4331)
- [3. FUSE Local Mount (`planefs mount`)](#3-fuse-local-mount-planefs-mount)
- [4. NFSv3 + RFC 9289 TLS (`planefs-gateway`, `--profile nfs`)](#4-nfsv3--rfc-9289-tls-planefs-gateway---profile-nfs)
- [5. SMB 3.1.1 Enterprise Shares (`planefs-smb`, `--profile smb`)](#5-smb-311-enterprise-shares-planefs-smb---profile-smb)
- [6. iSCSI Block Storage (`planefs-gateway`, `--profile iscsi`)](#6-iscsi-block-storage-planefs-gateway---profile-iscsi)
  - [iSCSI Workload Safety Matrix](#iscsi-workload-safety-matrix)
- [7. Management CLI, REST API & MCP Quick Reference](#7-management-cli-rest-api--mcp-quick-reference)

---

## 1. Master Protocol × Deployment Mode Compatibility Matrix

| Protocol | Default Port / Path | 1. Cloudflare Free Only ($0/mo) | 2. Cloudflare Free + VPS Processor | 3. Cloudflare Paid Pro ($5/mo+) | 4. Self-Hosted Docker / Bare-Metal VM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S3 API / Media Stream / MCP** | HTTPS `443` (`/`, `/_planefs/stream/*`, `/_planefs/mcp`) | **Native** *(16 MiB chunks, zero-R2 default)* | **Native** *(16 MiB public Bot API, or 64–512 MiB / up to 2 GiB with VPS [Local Bot API](local-bot-api.md))* | **Native** *(Rust Container + KV + Micro-R2)* | **Native** *(unlimited streaming, local LRU + Rust sidecar + optional Local Bot API)* |
| **WebDAV (RFC 4918 Class 2)** | HTTPS `443` (`/_planefs/dav/*`) | **Native** *(100 MiB edge PUT cap; unlimited movie playback via 16 MiB sliding window)* | **Native** *(100 MiB edge PUT cap; accelerated reads via VPS engine)* | **Native** *(100 MiB edge PUT cap; accelerated reads via Container + Micro-R2)* | **Native** *(unlimited streaming PUT & playback)* |
| **FUSE (`planefs mount`)** | Client-side over HTTPS `443` *(zero server TCP ports)* | **Client-Side Native** *(Linux FUSE3, macOS zero-kext loopback, Windows WinFsp)* | **Client-Side Native** *(accelerated reads via VPS engine)* | **Client-Side Native** *(accelerated reads via Container + Micro-R2)* | **Client-Side Native** *(direct LAN/HTTPS, lowest latency)* |
| **NFSv3 + RFC 9289 TLS** | TCP `2049` *(opt-in PORTMAP `111`)* | **Not Supported on Edge** *(attach VPS/LAN `planefs-gateway`)* | **Native on VPS** *(`--profile nfs` / `--profile gateway`)* | **Requires VPS/LAN Sidecar** *(do NOT run in CF Containers)* | **Native** *(`--profile nfs` / `--profile gateway`)* |
| **SMB 3.1.1 (`planefs-smb`)** | TCP `445` / `1445` *(opt-in QUIC UDP `443`)* | **Not Supported on Edge** *(attach VPS/LAN `planefs-smb`)* | **Native on VPS** *(`--profile smb` / `--profile gateway`)* | **Requires VPS/LAN Sidecar** *(do NOT run in CF Containers)* | **Native** *(`--profile smb` / `--profile gateway`)* |
| **iSCSI Block Target** | TCP `3260` *(+ mandatory local NVMe WAL)* | **Not Supported on Edge** *(requires VPS/Docker + NVMe WAL)* | **Native on VPS** *(`--profile iscsi` + local NVMe/SSD WAL)* | **Requires VPS/LAN Sidecar** *(do NOT run in CF Containers)* | **Native** *(`--profile iscsi` + local NVMe/SSD WAL)* |

### Why Each Protocol Runs Where It Does

- **Why WebDAV (`/_planefs/dav/*`) works on ALL 4 modes (including Cloudflare Free $0/mo, zero VPS):**
  WebDAV is implemented inside `@planefs/core` using 100% Web Standards HTTP/XML and Drizzle SQL (`webdav_locks` runs identically on Cloudflare D1, SQLite, and PostgreSQL). Because all traffic travels over standard HTTPS `443`:
  - On **Cloudflare Free & Paid Pro**, single-request HTTP `PUT` uploads are subject to Cloudflare's **100 MiB edge request body limit** (for multi-GB uploads on Cloudflare, use S3 multipart via `aws-cli`/`rclone`/Console or `planefs mount`).
  - On **Self-Hosted Docker**, `PUT` uploads stream with **no 100 MiB cap**.
  - On **all 4 modes**, video and media playback of multi-GB movies is **unlimited**: on Cloudflare Free without a VPS processor, PlaneFS automatically clamps open-ended `Range: bytes=0-` requests to a **16 MiB sliding window** (`HTTP 206 Partial Content`) with `PFENC1` partial-frame seek decryption so Infuse, VLC, and Kodi scrub 4K files smoothly without hitting Worker memory or subrequest limits.
- **Why FUSE (`planefs mount`) works on ALL 4 modes (including Cloudflare Free $0/mo, zero VPS):**
  The Rust `planefs-mount` daemon runs **client-side** on your workstation, laptop, or media server. It talks to your PlaneFS deployment over standard HTTPS (`/_planefs/api/v1/*` and S3/streaming endpoints) using a scoped Bearer token (`planefs login`), requiring **zero open server TCP ports** and **never** storing `MASTER_ENCRYPTION_KEY` or Telegram bot tokens on client machines.
- **Why NFSv3+TLS (`:2049`), SMB 3.1.1 (`:445`), and iSCSI (`:3260`) require VPS or Self-Hosted Docker (Modes 2 & 4, or an optional local LAN gateway):**
  These protocols **cannot and must not run inside Cloudflare Workers or Cloudflare Containers** for three architectural reasons:
  1. **Raw TCP Port Restrictions:** Cloudflare Workers and Containers handle HTTP/HTTPS traffic and cannot bind raw TCP `2049` (NFS), `445` (SMB), or `3260` (iSCSI) on the public edge.
  2. **Ephemeral Container Disk Wipes on Sleep:** Cloudflare Containers wipe local ephemeral disk state whenever an instance sleeps or scales to zero. That would immediately destroy an **iSCSI NVMe Write-Ahead Log (WAL)** (causing silent block data loss) and wipe FUSE/SMB write-back staging buffers.
  3. **Container Egress Billing:** Streaming terabytes of NAS or block traffic through Cloudflare Containers incurs metered egress charges, whereas a self-hosted Docker server or VPS/homelab sidecar connects directly over your LAN or WireGuard/Tailscale mesh.
  > **Hybrid Tip:** You can still run your control plane on **Cloudflare Free** or **Cloudflare Paid Pro** and deploy `planefs-gateway` / `planefs-smb` on a private LAN server, homelab, or VPS pointing `PLANEFS_API_URL` at your Cloudflare Worker HTTPS URL!
  > **Lowest-RAM Bare-Metal Alternative (Zero Docker):** For standard Linux VMs (Debian, Ubuntu, Arch, Fedora/RHEL, openSUSE, Alpine OpenRC, NixOS), use [`deploy/systemd`](../deploy/systemd/README.md) to run native `systemd`/OpenRC services in **~65–220 MB RAM** without Docker daemon overhead or FUSE-in-Docker workarounds.

### Network Transport & Security Hierarchy (LAN / VPN / WARP)

> [!CAUTION]
> **NEVER expose raw NFS (`2049`/`111`), SMB (`445`/`1445`), or iSCSI (`3260`) on public `0.0.0.0` WAN interfaces!** Both `deploy/docker/docker-compose.yml` and `deploy/vps-processor/docker-compose.yml` bind gateway ports to **`127.0.0.1` by default** via `PLANEFS_GATEWAY_BIND_IP`. Always set `PLANEFS_GATEWAY_BIND_IP` to a private LAN, Tailscale, or WireGuard IP.

Choose the highest-ranked transport available for your environment:

| Priority | Transport | Latency & Reliability | Recommended For |
| :--- | :--- | :--- | :--- |
| **1 (Best)** | **Direct Private LAN** (RFC 1918 subnet, e.g. `192.168.x.y`, `10.x.y.z`) | Sub-ms jitter, full gigabit/10GbE | **All protocols:** NFSv3 (+ TLS), SMB 3.1.1, and **iSCSI** |
| **2 (Great)** | **WireGuard / Tailscale Mesh VPN** (e.g. `100.x.y.z`) | Encrypted L3 overlay, NAT traversal, predictable RTT | **NFSv3 (+ TLS)**, **SMB 3.1.1**, and warm/archive **iSCSI** |
| **3 (Fallback)** | **Cloudflare WARP Private Network CIDR** *(free up to 50 users via `cloudflared`)* | Higher TCP-over-tunnel jitter | **SMB 3.1.1 fallback only** — **NEVER use WARP for iSCSI or NFS** (tunnel jitter triggers kernel SCSI/RPC timeouts) |
| **N/A (Public HTTPS)** | **Standard HTTPS `443`** | Global edge / zero VPN | **S3 API, WebDAV (`/_planefs/dav/*`), FUSE (`planefs mount`), Media Stream, MCP** |

---

## 2. WebDAV (`/_planefs/dav/*` — RFC 4918 Class 2 + RFC 4331)

**Availability:** **All 4 Deployment Modes** (including Cloudflare Workers Free `$0/mo`, zero VPS).

PlaneFS includes a full native **RFC 4918 Class 2** and **RFC 4331** WebDAV server mounted at `/_planefs/dav/` (bucket root at `/_planefs/dav/<bucket>/`) with zero route collision against S3 buckets.

### Capabilities & Architecture

- **RFC 4918 Class 2 Locking (`webdav_locks`):** Portable Drizzle SQL lock table across Cloudflare D1, SQLite, and PostgreSQL supporting `exclusive` and `shared` write locks, `Depth: 0` and `Depth: infinity` ancestor/descendant conflict checks, `If` header evaluation, automatic timeout clamping (`60s`–`24h`, default `3600s`), lazy expiry cleanup, and recursive subtree cleanup on `DELETE`/`MOVE`.
- **RFC 4331 Quotas & Standards:** Reports `quota-available-bytes` and `quota-used-bytes`, `current-user-principal` (RFC 5397), `Prefer: return=minimal` (RFC 8144), Windows live properties (`Win32CreationTime`, `Win32LastAccessTime`, `Win32LastModifiedTime`, `Win32FileAttributes`), and up to 8 KiB per-object WebDAV dead properties.
- **Windows Explorer (MiniRedir) Root Compatibility:** Safely answers MiniRedir root discovery probes (`OPTIONS /`, `PROPFIND /`, `OPTIONS /_planefs/`) without interfering with authenticated S3 requests or S3 CORS preflights.
- **Zero-Copy `COPY` / `MOVE` & Truncation Protection:** Reuses PlaneFS's O(1) metadata copy/move without re-uploading chunk data to Telegram, and strictly validates declared `Content-Length` on streaming `PUT` uploads (returning `400 IncompleteBody` and releasing quota/chunks if a client or proxy disconnects mid-stream so partial objects are never committed).
- **Media Playback & Upload Limits:**
  - **Playback:** Supports `HTTP 206 Partial Content`, `Accept-Ranges: bytes`, `If-Range`, and `PFENC1` partial-frame seek. On Cloudflare Free without a VPS processor, open-ended `Range: bytes=0-` requests use a **16 MiB sliding window** so Infuse, VLC, and Kodi stream multi-GB 4K movies seamlessly.
  - **Uploads:** Cloudflare Free and Paid Pro enforce Cloudflare's **100 MiB** single-`PUT` HTTP body cap; Self-Hosted Docker supports **unlimited streaming `PUT`** uploads. For multi-GB uploads on Cloudflare Free/Pro, use `planefs mount`, S3 multipart (`aws-cli`, `rclone`), or the Console uploader.

### Authentication & Security

WebDAV supports three authentication mechanisms over HTTPS (plain HTTP Basic Auth outside loopback is strictly rejected with **`426 Upgrade Required`**):

1. **Dedicated Scoped WebDAV Credentials (`pfs_dav_*`) — Recommended:** Created per bucket/prefix with optional read-only mode (`DAV: 1`), expiration, and IPv4/IPv6 CIDR allowlists (`403 Forbidden` outside allowlist). PlaneFS stores only a salted SHA-256 verifier wrapped under `pfk2` (`ML-KEM-768` + `AES-256-GCM`) — zero plaintext passwords in the database, `< 0.4 ms` verification on Cloudflare Free, and automatic rotation on KEK rotation.
2. **S3 Access Keys (`PFSA*`):** Use your S3 Access Key ID as username and S3 Secret Access Key as password (honors bucket/prefix scopes and live ban status).
3. **Scoped Bearer Tokens (`pfs_mgmt_*` / `pfs_mcp_*`):** Pass `Authorization: Bearer <token>` (or `x-api-key`) for scripts and `rclone`.

All three methods perform **live Better Auth ban checks** on every request.

#### Create a Scoped WebDAV Credential

Create one in **Console -> Gateways -> Credentials -> New Credential (WebDAV)**, via MCP (`planefs_create_gateway_credential`), or via the Management REST API:

```bash
curl -X POST https://storage.example.com/_planefs/api/v1/gateways/credentials \
  -H "Authorization: Bearer pfs_mgmt_YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "kind": "webdav",
    "label": "MacBook Finder + Infuse",
    "bucket": "media-vault",
    "prefix": "/",
    "readOnly": false,
    "allowedCidrs": ["203.0.113.0/24"]
  }'
# Save the one-time `secret` and generated `username` (e.g. pfs_dav_a1b2c3d4e5f6)!
```

### Client Configuration Guides

#### macOS Finder
1. Press **`⌘K`** (**Go -> Connect to Server**).
2. Enter: `https://storage.example.com/_planefs/dav/media-vault/` (or `/_planefs/dav/` to browse all authorized buckets).
3. Select **Registered User** and enter your `pfs_dav_*` username (or `PFSA*` key) and secret.

#### Windows Explorer (`net use` / Map Network Drive)
Windows WebClient requires **HTTPS** for Basic Auth by default and works directly with PlaneFS's MiniRedir hooks:

```powershell
# Map bucket to drive Z: (prompts securely for password)
net use Z: https://storage.example.com/_planefs/dav/media-vault /user:pfs_dav_YOUR_USER * /persistent:yes
```

> [!WARNING]
> **Windows `FileSizeLimitInBytes` 50 MB Limit:** Windows' built-in WebClient service caps WebDAV file downloads at **50,000,000 bytes (~47.6 MiB)** by default (causing `Error 0x800700DF`). To raise it to the Windows maximum (`4 GiB - 1` = `0xffffffff`), run PowerShell as Administrator and restart the `WebClient` service:
> ```powershell
> Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters" -Name "FileSizeLimitInBytes" -Value 0xffffffff
> Restart-Service WebClient
> ```
> For files > 4 GiB on Windows, use **SMB 3.1.1**, **Cyberduck / RaiDrive / rclone**, or **`planefs mount`**.

#### Linux (`davfs2` & GNOME Files)
- **GNOME Files / Dolphin:** Connect to `davs://storage.example.com/_planefs/dav/media-vault/`.
- **`davfs2` (CLI / `/etc/fstab`):**
  ```bash
  sudo apt install -y davfs2
  sudo mkdir -p /mnt/planefs-dav
  echo "https://storage.example.com/_planefs/dav/media-vault/ pfs_dav_YOUR_USER YOUR_SECRET" | sudo tee -a /etc/davfs2/secrets
  sudo chmod 600 /etc/davfs2/secrets
  sudo mount -t davfs https://storage.example.com/_planefs/dav/media-vault/ /mnt/planefs-dav
  ```

#### Media Players (Infuse, VLC, Kodi)
- **Infuse (Apple TV / iOS / macOS):** **Add Files -> Add WebDAV (HTTPS)** -> Address: `storage.example.com`, Path: `/_planefs/dav/media-vault/`, Username: `pfs_dav_...` (read-only recommended!), Password: `<secret>`.
- **VLC / Kodi:** Add a WebDAV (HTTPS) network source pointing to `https://storage.example.com:443/_planefs/dav/media-vault/`.

#### Knowledge & Sync Apps (Obsidian, Joplin, Zotero, KeePassXC, `rclone`)
- **Obsidian (Remotely Save plugin):** Choose **WebDAV**, Address `https://storage.example.com/_planefs/dav/notes-vault/obsidian/`.
- **Joplin:** **Settings -> Synchronization -> WebDAV**, URL `https://storage.example.com/_planefs/dav/notes-vault/joplin/`.
- **Zotero:** **Settings -> Sync -> File Syncing -> WebDAV**, URL `https://storage.example.com/_planefs/dav/research/zotero/` (remember to pre-create the `zotero/` folder or let Zotero run `MKCOL`).
- **`rclone`:** `rclone config create planefs-dav webdav url=https://storage.example.com/_planefs/dav/ vendor=other user=pfs_dav_YOUR_USER pass=YOUR_SECRET`.

### Cloudflare WAF Rule Tip

If your domain is proxied through Cloudflare with Managed WAF Rules enabled, some rulesets inspect or challenge non-standard HTTP methods (`PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`) or XML bodies. Add a **Cloudflare WAF Skip Rule** (**Security -> WAF -> Custom rules**) if clients see unexpected `403` responses:

- **When incoming requests match:**
  `(starts_with(http.request.uri.path, "/_planefs/dav") or (http.request.uri.path eq "/" and http.request.method in {"OPTIONS" "PROPFIND"})) and http.request.method in {"OPTIONS" "GET" "HEAD" "PUT" "DELETE" "PROPFIND" "PROPPATCH" "MKCOL" "COPY" "MOVE" "LOCK" "UNLOCK"}`
- **Then take action:** **Skip** -> WAF Managed Rules (keep Bot/DDoS protection and rate limiting enabled).

---

## 3. FUSE Local Mount (`planefs mount`)

**Availability:** **All 4 Deployment Modes** (including Cloudflare Workers Free `$0/mo`, zero VPS).

`planefs mount` mounts any PlaneFS bucket as a native local filesystem using the Rust `planefs-mount` daemon running **client-side** over HTTPS.

### Quickstart

```bash
# 1. Authenticate once via Better Auth RFC 8628 Device Flow (stores token with mode 0600)
planefs login --url https://storage.example.com

# 2. Build the Rust mount daemon (if not installed on PATH)
#    macOS / Linux (zero-kext NFSv3 loopback):
cargo build --release --manifest-path apps/engine-rs/Cargo.toml --bin planefs-mount
#    Linux with native FUSE3 (/dev/fuse):
cargo build --release --manifest-path apps/engine-rs/Cargo.toml --bin planefs-mount --features fuse

# 3. Mount a bucket locally (token is passed strictly via PLANEFS_TOKEN env, NEVER process argv)
planefs mount media-vault ~/mnt/media

# Optional: inspect the resolved command and backend without mounting
planefs mount media-vault ~/mnt/media --dry-run
```

### Mount Options

| Flag | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--backend` | `auto`, `fuse`, `nfs-loopback` | `auto` | Transport backend. `auto` selects `nfs-loopback` on Apple Silicon macOS (zero-kext) and `fuse` on Linux when `/dev/fuse` is available. |
| `--cache-mode` | `writes`, `full`, `off` | `writes` | Local staging mode (`writes` stages dirty writes only—recommended for SMB/edge VPS; `full` also caches reads; `off` streams directly). |
| `--cache-dir` | `<path>` | `~/.cache/planefs/mount/<bucket>` | Local staging (`objs/<ino>.stage`) and crash-recoverable WAL (`wal.log`) directory. |
| `--max-cache-bytes` | `<bytes>` | `0` *(unlimited)* | Cap total uncommitted staged bytes on disk (`PLANEFS_MAX_CACHE_BYTES`). Returns `ENOSPC` cleanly and aborts failed commits instead of filling the host root disk. |
| `--max-readahead-mb` | `<MiB>` | `32` | Cap in-RAM sequential media read-ahead buffer (`PLANEFS_MAX_READAHEAD_MB`). |
| `--writeback-delay-ms` | `<ms>` | `1500` | Post-close settle delay (`PLANEFS_WRITEBACK_DELAY_MS`) before background upload starts (keeps `.partial~ -> .mkv` renames & quick rollbacks 100% local). |
| `--sync-flush` | flag | `false` | Opt out of non-blocking async writeback and block `flush()`/`release()`/`fsync()` until remote upload finishes (not recommended for Samba/SMB3). |
| `--allow-other` | flag | `false` | Allow non-root users (e.g. Samba `smbd`) to access the FUSE3 mount (`PLANEFS_ALLOW_OTHER=1`). Defaults permissions to `0777`/`0666` (`0555`/`0444` when `--read-only`). |
| `--uid` / `--gid` | `<u32>` | current `euid`/`egid` | Override synthetic inode owner UID/GID (`PLANEFS_UID`, `PLANEFS_GID`). |
| `--dir-mode` / `--file-mode` | `<octal>` | `0755`/`0644` *(or `0777`/`0666` with `--allow-other`)* | Override exposed POSIX directory/file modes (`PLANEFS_DIR_MODE`, `PLANEFS_FILE_MODE`). |
| `--prefix` | `<prefix>` | `/` | Scope mount to a bucket subdirectory prefix. |
| `--read-only` | flag | `false` | Mount filesystem read-only (`EROFS` on writes; masks write bits to `0555`/`0444`). |
| `--bin` | `<path>` | auto-discovered | Explicit path to `planefs-mount` binary (also honors `PLANEFS_MOUNT_BIN`). |
| `--dry-run` | flag | `false` | Print resolved backend, binary path, argv, and redacted env without executing. |

### Platform Backends

- **Linux (Native FUSE3 + `abi-7-28` 1 MiB Big Writes & In-Memory Xattrs):** When compiled with `--features fuse` and `/dev/fuse` is present, `planefs-mount` uses pure-Rust FUSE3 (`abi-7-28` enabling `FUSE_BIG_WRITES`, `FUSE_MAX_PAGES`, and `FUSE_ASYNC_READ` with `1 MiB` max write/readahead), kernel page-cache preservation (`FOPEN_KEEP_CACHE`), and a bounded per-inode xattr store (`InodeXattrStore`) supporting Samba `user.DOSATTRIB` and `vfs_streams_xattr`/`vfs_fruit`. If `/dev/fuse` is unavailable (e.g., restricted containers), `--backend auto` falls back seamlessly to `nfs-loopback`.
- **macOS (Apple Silicon & Intel — Zero-Kext Loopback):** On Apple Silicon (`darwin/arm64`), `--backend auto` spawns an ephemeral `127.0.0.1:<port>` NFSv3 loopback server and mounts it via macOS's built-in `mount_nfs -o vers=3,tcp,port=<port>,mountport=<port>,nolocks,noresvport` — requiring **zero kernel extensions**, **no macFUSE**, **no SIP relaxation**, and **no Recovery Mode reboot**. Intel macOS systems with macFUSE installed can also opt into `--backend fuse`.
- **Windows:** Supported via the **WinFsp** FUSE compatibility layer (or connect natively with zero client installs via [WebDAV](#2-webdav-_planefsdav--rfc-4918-class-2--rfc-4331) or [SMB 3.1.1](#5-smb-311-enterprise-shares-planefs-smb---profile-smb)).

### VFS Performance Engine (Instant Folder Rename, Zero-Download Chunk Splicing, Multipart Streaming & Media Prefetcher)

`planefs-mount` (and the server-side `planefs-gateway` / `planefs-smb` gateways) share the Rust `PlaneFsVfs` engine (`apps/engine-rs/src/vfs/`):

- **Instant O(1) File & Non-Empty Folder Rename / Move:** Moving individual files (`POST /buckets/:name/object-copy` + delete) OR entire non-empty folder trees (`POST /buckets/:name/prefix-rename`, also powering WebDAV `MOVE` and MCP `planefs_rename_folder`) updates only metadata rows in SQLite/PostgreSQL/D1 while keeping inodes/filehandles intact (zero `ESTALE`) and transferring **0 bytes on Telegram**—even for 10 TB folders.
- **Zero-Download Chunk-Spliced Partial Updates & Truncates:** Modifying a slice inside an existing multi-chunk file, appending bytes, or truncating a file (`POST /buckets/:name/object-patch`) splices untouched `PFENC1` Telegram chunks by reference (`object_chunks` slices) and uploads **only the touched byte ranges**—with **0 bytes downloaded from Telegram** and **0 bytes uploaded on pure truncates**.
- **Non-Blocking Async Writeback Pool & Instant Multipart Cancellation:** By default in `planefs-mount` and `planefs-gateway` (disable with `--sync-flush`), FUSE `flush()`/`release()`/`fsync()`, local `.partial~ -> .mkv` renames, and NFS `COMMIT3` `fdatasync` the local stage + WAL in **`< 1 ms`** and enqueue remote upload to a bounded background worker pool (2 concurrent uploads, exponential retry backoff on `FloodWait`/5xx). `statfs`, `getattr`, `readdir`, and `read()` (served straight from `objs/<ino>.stage`) remain 100% non-blocking, open `O_RDONLY` readers never stall uploads, and `unlink()`/`O_TRUNC`/`rename()` during an active upload cancel the HTTP PUT in `< 50 ms` and invoke `POST /_planefs/api/v1/uploads/abort`.
- **Constant-RAM Streaming Multi-GB Commits:** Brand-new or full-overwrite files larger than `4 MiB` stream straight from `objs/<ino>.stage` in S3 Multipart Upload parts (`/uploads/{initiate,presign-parts,complete}`), keeping VFS RAM usage constant (`~50–70 MiB` peak) even for 10 GB+ files.
- **Metadata-Only Coalesced WAL (`PFWAL001` `WriteMeta`):** Absorbs random-offset writes, sparse pre-allocations, and noisy OS/editor temp churn (`.DS_Store`, `Thumbs.db`, `desktop.ini`, `._*`, `~$*`, `~WRL*.tmp`, `*.swp`, `*.crdownload`, `*.part`, `*.partial~`) locally with cached stage FDs and `4 MiB` coalesced metadata-only WAL records (keeping `wal.log` at **~170 KiB** for a 4 GiB transfer instead of gigabytes) plus bounded-memory streaming WAL recovery on startup (zero startup OOM). Clean unmount / `SIGTERM` runs an RPO=0 `flush_all()`.
- **Dual-Cursor Media-Adaptive Prefetcher:** Separates **head probes (`0..1 MiB`)** and **tail probes (`EOF - 2 MiB..EOF`)** from the active sequential playback cursor. When `ffprobe`, VLC, Plex, or Jellyfin jumps to EOF to parse MP4 `moov` atoms or MKV `Cues`, it fetches only the tiny tail range without downloading a full 16 MiB chunk or resetting mid-file sequential read-ahead (`1 -> 2 -> 4 -> 8 -> 16 MiB` adaptive window, up to `48 MiB` / 3 chunks buffered ahead, `2 MiB` out-of-order tolerance).

---

## 4. NFSv3 + RFC 9289 TLS (`planefs-gateway`, `--profile nfs`)

**Availability:** **Self-Hosted Docker / VPS** (`deploy/docker`) and **Cloudflare Free/Paid + External VPS / LAN Gateway** (`deploy/vps-processor`).

`planefs-gateway` implements a pure-Rust, single-port multiplexed **NFSv3 (RFC 1813) + MOUNT v3 + RFC 9289 RPC-over-TLS 1.3** server with zero `nfs-kernel-server` dependency.

### Protocol & Security Architecture

- **Single-Port TCP `2049`:** Multiplexes both `MOUNT v3 (program 100005)` and `NFS v3 (program 100003)` on TCP `2049` — only **one TCP port** is required through your LAN/VPN firewall.
- **46-Byte HMAC-SHA256-128 Stateless Filehandles:** Every filehandle uses the exact 46-byte layout `[version(1) | kind(1) | tenant_hash(8) | bucket_id(8) | inode_id(8) | gen(4) | hmac_sha256_128(16)]` (well within RFC 1813's 64-byte `FHSIZE3`), verified in constant time on every RPC. Forged or cross-tenant handles are immediately rejected with `NFS3ERR_BADHANDLE (10001)`.
- **Non-Blocking `UNSTABLE -> COMMIT3` Async Writeback:** Stages async `WRITE` RPCs locally in `PlaneFsVfs`, `fdatasync`s the local stage + WAL in `< 1 ms` on `COMMIT3` (returning a boot-unique 8-byte `writeverf3` so Linux NFSv3 clients never hit `timeo=600` RPC timeouts on multi-GB copies), and drains uploads via the bounded background writeback pool (`FSINFO` advertises `1 MiB` `rtmax`/`wtmax` and `64 KiB` `dtpref`; multi-user exports default to `0777`/`0666` RW or `0555`/`0444` RO, configurable via `--nfs-dir-mode`/`--nfs-file-mode`).
- **Transparent Telegram Backpressure (`NFS3ERR_JUKEBOX`):** Maps Telegram `FloodWait` rate limits (`VfsError::RateLimited`) directly to RFC 1813 `NFS3ERR_JUKEBOX (10008)` so Linux, macOS, and BSD kernel NFS clients pause and retry cleanly instead of failing applications with `EIO`.
- **RFC 9289 TLS 1.3 & Mutual TLS (`mTLS`):** Implements `AUTH_TLS (7)` -> `"STARTTLS"` with seamless in-place `tokio-rustls` TLS 1.3 upgrade (`PLANEFS_NFS_TLS_CERT`, `PLANEFS_NFS_TLS_KEY`, optional `PLANEFS_NFS_TLS_CA`). Manage client SHA-256 certificate fingerprints via `planefs gateway credentials create --kind nfs_mtls`.
- **Opt-In RFC 1833 `PORTMAP` (`:111`):** Disabled by default (`PLANEFS_ENABLE_PORTMAP=false`). Enable it (and publish TCP/UDP `111` in Docker Compose, ensuring host `rpcbind` is stopped) when mounting from legacy clients such as **Windows Services for NFS** or **VMware ESXi**.

### Starting the NFS Gateway

1. Create an export (and optional mTLS client certificate credential) via CLI, Console (**Gateways -> NFS Exports**), or MCP:
   ```bash
   planefs gateway exports create \
     --name "Media Vault" \
     --export-path /media \
     --bucket media-vault \
     --cidr 10.0.0.0/24 \
     --squash all_squash

   # Optional: register a client certificate SHA-256 fingerprint for mTLS
   planefs gateway credentials create \
     --kind nfs_mtls \
     --label "Proxmox Node 1" \
     --bucket media-vault \
     --cert-fingerprint "$(openssl x509 -in client.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
   ```
2. Set `PLANEFS_GATEWAY_BIND_IP` to your private LAN, Tailscale, or WireGuard IP in `.env` (along with `PLANEFS_GATEWAY_TOKEN` and optional `PLANEFS_NFS_TLS_CERT`/`PLANEFS_NFS_TLS_KEY`) and start the `nfs` (or `gateway`) profile:
   ```bash
   docker compose --profile nfs up -d
   ```

### Client Mount Examples

#### Linux (Plaintext Private LAN / Tailscale)
```bash
sudo mkdir -p /mnt/planefs-media
sudo mount -t nfs -o vers=3,proto=tcp,port=2049,mountport=2049,nolock,rsize=1048576,wsize=1048576 \
  10.0.0.10:/media /mnt/planefs-media
```

#### Linux with RFC 9289 TLS 1.3 or Mutual TLS (`xprtsec=tls` / `xprtsec=mtls`)
Requires Linux kernel `6.5+` and `ktls-utils` (`tlshd` running with your CA/client certificate configured in `/etc/tlshd.conf`):

```bash
# Server-authenticated TLS 1.3
sudo mount -t nfs -o vers=3,proto=tcp,port=2049,mountport=2049,nolock,xprtsec=tls \
  nfs.lan.example.com:/media /mnt/planefs-media

# Mutual TLS (client certificate verified by planefs-gateway)
sudo mount -t nfs -o vers=3,proto=tcp,port=2049,mountport=2049,nolock,xprtsec=mtls \
  nfs.lan.example.com:/media /mnt/planefs-media
```

#### macOS
```bash
mkdir -p ~/mnt/planefs-media
mount_nfs -o vers=3,tcp,port=2049,mountport=2049,nolocks,noresvport \
  10.0.0.10:/media ~/mnt/planefs-media
```

#### Proxmox VE (Backups, ISOs & Templates)
Configure via CLI or `/etc/pve/storage.cfg` (ideal for `backup`, `iso`, and `vztmpl` content):

```bash
pvesm add nfs planefs-backups \
  --server 10.0.0.10 \
  --export /media \
  --content backup,iso,vztmpl \
  --options vers=3,proto=tcp,port=2049,mountport=2049,nolock
```

#### Kubernetes Static `PersistentVolume` & `PersistentVolumeClaim`
```yaml
apiVersion: v1
kind: PersistentVolume
metadata:
  name: planefs-media-pv
spec:
  capacity:
    storage: 1Ti
  accessModes:
    - ReadWriteMany
  persistentVolumeReclaimPolicy: Retain
  mountOptions:
    - vers=3
    - proto=tcp
    - port=2049
    - mountport=2049
    - nolock
    - rsize=1048576
    - wsize=1048576
  nfs:
    server: 10.0.0.10
    path: /media
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: planefs-media-pvc
spec:
  accessModes:
    - ReadWriteMany
  storageClassName: ""
  volumeName: planefs-media-pv
  resources:
    requests:
      storage: 1Ti
```

---

## 5. SMB 3.1.1 Enterprise Shares (`planefs-smb`, `--profile smb`)

**Availability:** **Self-Hosted Docker / VPS** (`deploy/docker`) and **Cloudflare Free/Paid + External VPS / LAN Gateway** (`deploy/vps-processor`).

`planefs-smb` runs a hardened **Samba 4.x** sidecar layered over per-bucket `planefs-mount` FUSE3 mounts (`/srv/planefs/<bucket>`), automatically synchronized with your PlaneFS control plane by `sync-smb.py`.

### Zero-Plaintext Security & Instant Ban Revocation

- **Zero-Plaintext NT Hash Pipeline:** When you mint an SMB credential, the PlaneFS control plane generates a 32-character high-entropy secret, shows it **once**, derives the RFC 1320 MD4(UTF-16LE) NT hash, wraps **only** the 32-hex-char NT hash with `pfk2` (`ML-KEM-768` + `AES-256-GCM`), and permanently discards the plaintext password.
- **Automated Sync (`sync-smb.py`):** Polls `GET /_planefs/api/v1/gateways/sync-bundle` every 15 seconds (configurable via `PLANEFS_SMB_SYNC_INTERVAL`, or use `PLANEFS_SMB_STATIC_BUNDLE` for airgapped setups), injects NT hashes directly into Samba `tdbsam` via `pdbedit --set-nt-hash=<ntHashHex>` (redacted from all logs and error strings), and atomically writes `/etc/samba/shares.conf` with per-share `valid users`, `write list`, and `hosts allow` CIDR allowlists.
- **Instant Better Auth Ban & Revocation:** Banning a user or revoking an SMB credential immediately omits them from `sync-bundle`. On the next sync cycle, `sync-smb.py` deletes the user from `tdbsam` (`pdbedit -x`), removes them from `shares.conf`, reloads `smbd`, and **forcefully drops active sessions** with `smbcontrol smbd close-share <share>`.
- **Non-Root Fail-Closed RootFS Guard & Multi-User Permissions:** `sync-smb.py` launches `planefs-mount` with `--allow-other --dir-mode 0777 --file-mode 0666 --cache-mode writes` and generates per-share `create mask = 0666`, `directory mask = 0777`, `dos filetimes = yes`, and `dos filemode = yes` (with `strict sync = no` in `[global]`). Authenticated Samba users (`valid users`, `read only`, `write list`, `hosts allow`) pass `check_parent_access_fsp` and `SetLastWriteTime` **without `force user = root`**, so if a FUSE mount ever dies, the underlying `chmod 0000` mountpoint stays 100% fail-closed (`EACCES`) while `sync-smb.py` withholds the share and calls `smbcontrol smbd close-share`.
- **WireGuard / Tailscale `POINTOPOINT` Binding:** When binding Samba to a WireGuard or Tailscale VPN interface on bare-metal VMs, always pass explicit IP/CIDR (`interfaces = 10.99.0.1/24 127.0.0.1/8` + `bind interfaces only = yes`; `install.sh --bind-ip` does this automatically) rather than a bare interface name like `wg0` (which Samba skips as non-broadcast).

### OS Hardening & Compatibility Highlights

- **Windows 11 24H2 Compliance:** Enforces `server min protocol = SMB3_00`, `server max protocol = SMB3`, `server signing = mandatory`, `smb encrypt = required` (set `PLANEFS_SMB_ENCRYPT=desired` only if legacy Android `smbj` clients require unencrypted fallback), `ntlm auth = ntlmv2-only`, `guest ok = no`, `restrict anonymous = 2`, `disable netbios = yes`, and `disable spoolss = yes`.
- **macOS Finder & iOS 18+ Files:** Declares `vfs objects = catia fruit streams_xattr` in `[global]` so Apple `AAPL` extensions negotiate on the very first `TREE_CONNECT`, with `fruit:metadata = stream`, `fruit:resource = file`, **`fruit:nfs_aces = no`** (critical for iOS 18+ Files write compatibility!), `catia:mappings` for special filename characters, and configurable `veto files` (`/._*/.DS_Store/Thumbs.db/desktop.ini/`).
- **Alternate TCP Port `1445` & Optional SMB over QUIC (UDP `443`):** Listens on both TCP `445` and `1445` (`PLANEFS_SMB_PORTS="445 1445"`) to work around ISP port-445 blocks. Set `PLANEFS_SMB_QUIC=1` with a valid TLS certificate/key (and host Linux kernel `quic.ko` + Samba 4.23+) to enable **SMB over QUIC on UDP `443`**.

### Provisioning & Mounting

1. Mint an SMB credential (save the one-time password):
   ```bash
   planefs gateway credentials create \
     --kind smb \
     --label "Studio Workstation" \
     --bucket media-vault \
     --cidr 10.0.0.0/24
   ```
2. Set `PLANEFS_GATEWAY_BIND_IP` (LAN / Tailscale / WireGuard IP) and `PLANEFS_GATEWAY_TOKEN` in `.env`, then start `planefs-smb`:
   ```bash
   docker compose --profile smb up -d
   # Requires host /dev/fuse (mapped automatically in docker-compose.yml)
   ```

#### Windows 11 / Server (PowerShell or `net use`)
```powershell
# Standard SMB 3.1.1 (TCP 445, mandatory signing + encryption)
net use M: \\10.0.0.10\media-vault /user:pfs_smb_YOUR_USER * /persistent:yes

# Or via PowerShell with explicit SMB encryption
New-SmbMapping -LocalPath "M:" -RemotePath "\\10.0.0.10\media-vault" -UserName "pfs_smb_YOUR_USER" -RequirePrivacy $true

# Optional SMB over QUIC (Windows 11 / Server 2022+ when PLANEFS_SMB_QUIC=1)
net use M: \\smb.yourdomain.com\media-vault /TRANSPORT:QUIC /user:pfs_smb_YOUR_USER *
```

#### macOS Finder & CLI
- **Finder:** Press **`⌘K`** and enter `smb://10.0.0.10/media-vault` (or `smb://10.0.0.10:1445/media-vault` on alternate port `1445`).
- **CLI:**
  ```bash
  mkdir -p ~/mnt/media-vault
  mount_smbfs //pfs_smb_YOUR_USER@10.0.0.10/media-vault ~/mnt/media-vault
  ```

#### iOS 18+ / iPadOS Files App
1. Open the **Files** app -> tap **`...`** -> **Connect to Server**.
2. Enter `smb://10.0.0.10` (over your LAN or Tailscale VPN) -> **Registered User** -> enter your `pfs_smb_*` username and secret.
3. Because `planefs-smb` sets `fruit:nfs_aces = no`, reading, creating folders, and saving files from iOS 18+ works cleanly without permission errors.

#### Linux (`cifs-utils` — Proxmox VE / Media Servers / Workstations)
```bash
sudo apt install -y cifs-utils
sudo mkdir -p /mnt/planefs-smb
sudo mount -t cifs //10.0.0.10/media-vault /mnt/planefs-smb \
  -o username=pfs_smb_YOUR_USER,vers=3.1.1,seal,uid=$(id -u),gid=$(id -g),rsize=1048576,wsize=1048576,echo_interval=30,_netdev
# Add `,port=1445` when connecting over the alternate TCP port.
```
*(See [`docs/deployment-best-practices.md`](deployment-best-practices.md#5-multi-gb-smb-311-fuse3--nfsv3-tuning-media--proxmox) for Proxmox LXC bind-mount and Sonarr/Radarr/Plex tuning.)*

---

## 6. iSCSI Block Storage (`planefs-gateway`, `--profile iscsi`)

**Availability:** **Self-Hosted Docker / VPS** (`deploy/docker`) and **Cloudflare Free/Paid + External VPS / LAN Gateway** (`deploy/vps-processor`) — **requires persistent local NVMe/SSD storage for the WAL**.

`planefs-gateway` includes a pure-Rust Tokio **RFC 7143 iSCSI + SPC-5 / SBC-4** block storage target on TCP `3260`.

### Architecture: 1:1 `PFENC1` Frames & Mandatory NVMe WAL

- **64 KiB Virtual Blocks = 1 `PFENC1` Frame:** Every virtual block is `64 KiB` (`65,536` bytes), aligned **1:1 to a single `PFENC1` AES-256-GCM frame**. Dirty blocks are packed into log-structured Copy-on-Write (CoW) immutable `PFENC1` slabs (default `4 MiB` slab size, minimum LUN `16 MiB`, `512` or `4096`-byte logical sectors) stored under `luns/<lun_id>/slabs/<slab_id>`.
- **Mandatory Persistent Local NVMe/SSD WAL (`PFBLKWL1`):**
  > [!CAUTION]
  > **Local NVMe/SSD WAL is strictly mandatory for every Read-Write iSCSI LUN.** `CowPfencBlockStore` refuses to open a Read-Write LUN without a persistent local WAL path (`WalRequiredForReadWrite`; Read-Only LUNs may omit WAL). Mount `/var/lib/planefs/wal` (`planefs_iscsi_wal`) on fast local NVMe/SSD — **never** on `tmpfs`, ephemeral container disks, or remote network storage!
  - Why: Linux (`30s`) and Windows (`60s`) SCSI initiators will offline or corrupt a block device if synchronous writes block on remote Telegram uploads. PlaneFS appends CRC32C-checksummed write records to the local NVMe WAL and calls `fdatasync` (`File::sync_data()`) in **`< 1 ms`** on `FUA` / `SYNCHRONIZE CACHE`, acknowledging the initiator immediately while flushing slabs to Telegram asynchronously.
  - On restart or power loss, `planefs-gateway` verifies the `PFBLKMF1` manifest, replays all CRC32C-valid committed WAL records using a **bounded 64 KiB streaming reader** (zero startup OOM even on large WALs), and cleanly truncates any torn tail record. During normal operation, a periodic 5-second background flusher flushes dirty slabs automatically once dirty RAM reaches `16 MiB` or WAL reaches `50%`, and clean shutdown performs an RPO=0 `flush_and_quiesce()`.
  - **Mandatory Slab Key:** Set `PLANEFS_ISCSI_SLAB_KEY` (`openssl rand -hex 32`) in production; `planefs-gateway` fails closed if neither `PLANEFS_ISCSI_SLAB_KEY` nor `MASTER_ENCRYPTION_KEY` is provided.
- **Thin Provisioning, `UNMAP` / TRIM & O(1) CoW Snapshots:**
  - Advertises `LBPU=1`, `LBPWS=1`, `LBPRZ=1`, and `LBPME=1` (SBC-4 VPD `0xB0`/`0xB2`), reclaiming freed blocks on `UNMAP` / `WRITE SAME (UNMAP)`, eliding all-zero blocks, and compacting fragmented slabs.
  - **O(1) CoW Snapshots:** Taking a snapshot atomically bumps the LUN generation (`gen N -> N+1`), freezing all `gen N` slabs as an immutable point-in-time snapshot with zero data copying.
- **Security & Single-Writer Fencing:**
  - Supports **RFC 1994 Mutual CHAP** (distinct 24-character initiator and target secrets wrapped under `pfk2`), Initiator IQN allowlists, IPv4/IPv6 CIDR ACLs, and optional `CRC32C` `HeaderDigest`/`DataDigest`.
  - **Exclusive Single-Writer Session Lock:** To prevent split-brain filesystem corruption on standard filesystems (ext4, XFS, NTFS), a second concurrent RW initiator attempting to log into an active RW LUN is strictly rejected at iSCSI Login with status **`0x0207`** (and control-plane lease contention returns `HTTP 409 Conflict`).

### Provisioning & Connecting an iSCSI LUN

1. Create Mutual CHAP credentials and an iSCSI LUN (via CLI, Console **Gateways -> iSCSI LUNs**, or MCP):
   ```bash
   # 1. Create Mutual CHAP credentials (save both one-time secrets!)
   planefs gateway credentials create \
     --kind iscsi_chap \
     --label "Backup Server Initiator" \
     --bucket block-pool \
     --cidr 10.0.0.0/24

   # 2. Create a 200 GiB block LUN (auto-generates RFC 7143 IQN, enforces NVMe WAL)
   planefs gateway luns create \
     --name archive-vol \
     --bucket block-pool \
     --size 200GiB \
     --block-size 4096 \
     --initiator-iqn iqn.1993-08.org.debian:01:backup-host \
     --cidr 10.0.0.0/24

   # 3. Take an instant O(1) Copy-on-Write snapshot at any time
   planefs gateway luns snapshot <lunId> --name before-upgrade
   ```
2. Enable iSCSI in `.env` (`PLANEFS_ENABLE_ISCSI=true`, `PLANEFS_GATEWAY_BIND_IP=<LAN/WireGuard IP>`, `PLANEFS_GATEWAY_TOKEN=...`), verify `planefs_iscsi_wal` sits on local NVMe/SSD, and start the gateway:
   ```bash
   docker compose --profile iscsi up -d
   ```

#### Linux (`open-iscsi` / `iscsiadm`)
```bash
sudo apt install -y open-iscsi

# 1. Discover targets on your private LAN / WireGuard gateway IP
sudo iscsiadm -m discovery -t sendtargets -p 10.0.0.10:3260

# Replace <TARGET_IQN> with the IQN returned by discovery (e.g., iqn.2026-12.dev.planefs:personal:archive-vol)
TARGET_IQN="iqn.2026-12.dev.planefs:personal:archive-vol"

# 2. Configure Mutual CHAP authentication
sudo iscsiadm -m node -T "$TARGET_IQN" -p 10.0.0.10:3260 -o update -n node.session.auth.authmethod -v CHAP
sudo iscsiadm -m node -T "$TARGET_IQN" -p 10.0.0.10:3260 -o update -n node.session.auth.username -v "pfs_chap_YOUR_USER"
sudo iscsiadm -m node -T "$TARGET_IQN" -p 10.0.0.10:3260 -o update -n node.session.auth.password -v "YOUR_INITIATOR_SECRET"
sudo iscsiadm -m node -T "$TARGET_IQN" -p 10.0.0.10:3260 -o update -n node.session.auth.username_in -v "pfs_chap_YOUR_USER"
sudo iscsiadm -m node -T "$TARGET_IQN" -p 10.0.0.10:3260 -o update -n node.session.auth.password_in -v "YOUR_TARGET_SECRET"

# 3. Log in, format with TRIM/discard support, and mount
sudo iscsiadm -m node -T "$TARGET_IQN" -p 10.0.0.10:3260 --login
lsblk -o NAME,SIZE,TRAN,MODEL
# Example: assuming new block device is /dev/sdb
sudo mkfs.ext4 -E nodiscard /dev/sdb
sudo mkdir -p /mnt/planefs-iscsi
sudo mount -o discard /dev/sdb /mnt/planefs-iscsi
```

#### Windows (PowerShell as Administrator)
```powershell
# Start and enable Microsoft iSCSI Initiator service
Set-Service -Name MSiSCSI -StartupType Automatic
Start-Service MSiSCSI

# Discover target portal on your private LAN / WireGuard gateway IP
New-IscsiTargetPortal -TargetPortalAddress "10.0.0.10" -TargetPortalPortNumber 3260
Get-IscsiTarget

# Set the local initiator Mutual CHAP secret (TargetSecret from PlaneFS)
Set-IscsiChapSecret -ChapSecret "YOUR_TARGET_SECRET"

# Connect with Mutual CHAP (ChapSecret = InitiatorSecret from PlaneFS)
Connect-IscsiTarget `
  -NodeAddress "iqn.2026-12.dev.planefs:personal:archive-vol" `
  -TargetPortalAddress "10.0.0.10" `
  -TargetPortalPortNumber 3260 `
  -AuthenticationType MUTUALCHAP `
  -ChapUsername "pfs_chap_YOUR_USER" `
  -ChapSecret "YOUR_INITIATOR_SECRET" `
  -IsPersistent $true

# Initialize and format the newly attached disk (verify Disk Number first!)
Get-Disk | Where-Object PartitionStyle -eq 'RAW'
# Initialize-Disk -Number <N> -PartitionStyle GPT
# New-Partition -DiskNumber <N> -UseMaximumSize -AssignDriveLetter | Format-Volume -FileSystem NTFS -NewFileSystemLabel "PlaneFS-Block"
```

### iSCSI Workload Safety Matrix

Because authoritative cold slabs live on Telegram channels behind your local NVMe WAL, match your workload carefully:

| Workload Category | Rating | Guidance |
| :--- | :--- | :--- |
| **Cold & Warm Archives / Deduplicated Backups** *(Veeam, Borg, Restic, Acronis, macOS Time Machine sparsebundles)* | **Great** | Ideal sequential/batch write patterns; local NVMe WAL absorbs bursts smoothly and `UNMAP`/TRIM reclaims pruned backups. |
| **Media Libraries & Scratch Volumes** *(Plex/Jellyfin bulk storage, NLE archive pools)* | **Great** | 64 KiB 1:1 `PFENC1` frames deliver fast random reads and sequential throughput. |
| **PC / Steam Game Libraries & Read-Only Golden Images** | **Great** | Write-once / read-many workloads thrive; RO LUNs don't even require a local WAL. |
| **Single-Host Dev/Test Ext4 / XFS / NTFS Volumes** | **Good** | Keep WAL sized larger than peak burst writes and monitor `walUtilizationPct` / `flushLagSecs` via `/metrics` or Console. |
| **Light Single-User Homelab VM Disks** | **Caution** | Use only with generous NVMe WAL capacity, UPS power protection, and non-latency-sensitive guests. |
| **High-IOPS Production OLTP Databases** *(PostgreSQL, MySQL, MongoDB, Redis AOF)* | **DO NOT USE** | Sustained random sync writes will saturate Telegram upload rates and fill the WAL. |
| **Shared Multi-Writer Cluster Filesystems** *(VMware ESXi Shared VMFS, Proxmox Shared LVM, GFS2, OCFS2, Windows CSV)* | **DO NOT USE** | PlaneFS strictly enforces single-writer fencing (`0x0207`) and does not implement SCSI-3 Persistent Reservations for active-active shared disks. |
| **OS Boot / Swap / Pagefile Disks** | **DO NOT USE** | Network + remote object store latency is unsuitable for kernel swap or latency-critical OS root volumes. |

---

## 7. Management CLI, REST API & MCP Quick Reference

- **CLI Commands:**
  - `planefs mount <bucket> <mountpoint> [--backend auto|fuse|nfs-loopback] [--cache-mode full|writes|off]`
  - `planefs gateway status` — Shows live deployment-profile availability matrix & active counts.
  - `planefs gateway credentials [list|create|revoke]` — Manage SMB3, iSCSI Mutual CHAP, and NFS mTLS credentials.
  - `planefs gateway exports [list|create|delete]` — Manage NFSv3+TLS exports.
  - `planefs gateway luns [list|create|delete|snapshot]` — Manage iSCSI LUNs and O(1) CoW snapshots.
- **REST API & MCP Server:** Full endpoint and tool documentation (including `/_planefs/dav/*`, `/_planefs/api/v1/gateways/*`, and all 6 scoped MCP gateway tools) lives in [`docs/api-and-mcp.md`](api-and-mcp.md).
- **Production Deployment Best Practices & Troubleshooting:** [`docs/deployment-best-practices.md`](deployment-best-practices.md)
- **System Architecture:** See [`docs/architecture.md`](architecture.md).
- **Deployment Guides:**
  - [`deploy/cloudflare-free/README.md`](../deploy/cloudflare-free/README.md) — $0/mo Cloudflare Free (S3 + WebDAV + FUSE)
  - [`deploy/cloudflare-free-r2/README.md`](../deploy/cloudflare-free-r2/README.md) — $0/mo Cloudflare Free + `< 8 GiB` R2 Micro-Cache
  - [`deploy/cloudflare-paid/README.md`](../deploy/cloudflare-paid/README.md) — Cloudflare Workers Paid Pro (+ Rust Container)
  - [`deploy/vps-processor/README.md`](../deploy/vps-processor/README.md) — External VPS Processor + Opt-In NFS/SMB3/iSCSI Gateways
  - [`deploy/docker/README.md`](../deploy/docker/README.md) — Full All-in-One Self-Hosted Docker Stack
