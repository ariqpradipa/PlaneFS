# PlaneFS Architecture

PlaneFS runs a **single unified TypeScript core (`@planefs/core`)** identically across **Cloudflare Workers (`workerd`)**, **Self-Hosted Docker (`Bun`)**, and **Bare-Metal Linux VMs (`systemd`, Alpine OpenRC, NixOS)**, complemented by optional native **Rust daemons (`planefs-engine`, `planefs-gateway`, `planefs-mount`)**, an optional **Local Telegram Bot API Server (`--local`)**, and a **hardened SMB 3.1.1 sidecar (`planefs-smb`)** for high-throughput streaming, cross-channel erasure coding, media thumbnails, and native OS file/block mounts.

---

## 1. Zero-Collision Request Routing

RFC 1123 forbids underscores (`_`) in valid S3 bucket names. PlaneFS mounts every non-S3 endpoint under `/_planefs/*`, guaranteeing **0% collision** with any S3 bucket on the exact same domain and port:

```text
Incoming HTTP(S) Request
  ├── Virtual-hosted S3 subdomain (*.storage.example.com) ──▶ S3 Data Plane (SigV4)
  ├── /_planefs/healthz                                   ──▶ Liveness / Readiness Probe
  ├── /_planefs/api/auth/*                                ──▶ Better Auth (OIDC, Passkeys, 2FA, Device Flow)
  ├── /_planefs/api/v1/*                                  ──▶ Management & Gateway Control API + OpenAPI 3.1
  ├── /_planefs/stream/:bucket/*                          ──▶ High-Speed Media Streaming Gateway
  ├── /_planefs/mcp                                       ──▶ Scoped Streamable HTTP MCP Server
  ├── /_planefs/dav/*                                     ──▶ Native WebDAV Server (RFC 4918 Class 2 + RFC 4331)
  ├── OPTIONS / & PROPFIND / (unauth non-S3, no CORS)     ──▶ Windows MiniRedir WebDAV Discovery Hooks
  ├── /_planefs/*                                         ──▶ 100% shadcn/ui (Base UI) Console SPA
  ├── /favicon.ico, /apple-touch-icon.png (browser, unauth)──▶ Console Icon Assets
  ├── / (browser navigation, unauthenticated)             ──▶ 302 Redirect -> /_planefs/
  └── Everything else (/*)                                ──▶ S3 Data Plane (Path-Style SigV4)
```

---

## 2. Telegram-First 4-Tier Storage Pipeline

PlaneFS strictly keeps **Telegram private channels** as the authoritative durable storage backend. Cloudflare R2 is **never required** and is disabled by default.

| Tier | Backing Store | Default Policy | Purpose |
| :--- | :--- | :--- | :--- |
| **L0 Inline Blobs** | D1 / SQLite / PostgreSQL | `<= 16 KiB` | Sub-millisecond reads/writes for manifests, configs, HLS playlists, and tiny objects without Telegram round-trips. |
| **L1 Edge Cache** | Cloudflare Cache API (`caches.default`) / Local LRU | Automatic | Zero-cost immutable chunk caching on custom domains and local self-hosted disks. |
| **L2 Micro-R2** | Cloudflare R2 (`R2_MICRO`) | **Opt-in (OFF by default)** | Strictly bounded (`< 8 GiB`, inside R2's 10 GB Free tier) for ephemeral 24h multipart staging and hot thumbnail/chunk caching. Eviction never causes data loss. |
| **L3 Authoritative Storage** | Telegram Private Channels | Always authoritative | Multi-bot weighted round-robin pools, FloodWait isolation via SQLite Durable Object (`BotCoordinatorDO`), primary + replica failover, optional `RS(k, m)` erasure coding, and signed DR manifest snapshots. |

---

## 3. Multi-GB Sharding & O(1) Zero-Copy Operations

- **Automatic Chunk Sharding & Zero-Migration Local Bot API Upgrade:** Large uploads (including 10 GiB–5 TiB multipart uploads with dynamic >156 GiB part scaling) are split into encrypted Telegram chunks (`16 MiB` safe default on public `api.telegram.org`, hard-capped below Telegram's 20 MiB download ceiling; `64 MiB` recommended default and configurable up to `512 MiB`–`2,000 MiB` when paired with a self-hosted [Local Bot API Server (`--local`)](local-bot-api.md) with canonicalized O(1) direct-disk reads). Because every chunk's exact plaintext/ciphertext size is recorded in `chunks` & `object_chunks`, upgrading from `16 MiB` to `64–512 MiB` requires **zero data migration** — existing chunks remain readable alongside new larger chunks.
- **Atomic Chunk Persistence & Zero-Copy Operations:** Every chunk is uploaded to Telegram **before** persisting its `chunks` metadata row (with automatic multi-bot failover), preventing zero-replica orphan chunks on transient upstream errors. `CompleteMultipartUpload`, `CopyObject`, `UploadPartCopy`, prefix/folder renames, and chunk-spliced `object-patch` compose pointer ranges inside the metadata database without re-uploading unchanged bytes to Telegram (also leveraged by WebDAV `COPY` / `MOVE`).
- **Tenant-Isolated Convergent Encrypted Deduplication & GC:** On buckets with both deduplication and `PFENC1` encryption enabled (excluding SSE-C), PlaneFS derives a deterministic tenant+bucket-scoped convergent DEK (`HKDF-SHA-512` over Tenant TKEK + bucket + plaintext chunk hash) with chunk-scoped AAD so identical chunks uploaded across objects within the same bucket safely deduplicate while remaining cryptographically isolated across tenants and buckets, backed by reference-counted deferred GC via Cloudflare Queues/Cron or self-hosted interval sweepers.

---

## 4. Cryptography: `PFENC1` & Post-Quantum Readiness

```text
MASTER_ENCRYPTION_KEY (256-bit Root KEK)
  └── [pfk2: ML-KEM-768 (FIPS 203) + AES-256-GCM Hybrid via HKDF-SHA-512]
        ├── Tenant TKEK (per-user / per-organization isolation)
        │     └── [pfk2 Hybrid Wrap] ──▶ Object DEK (unique per object)
        │                                  └── [PFENC1: 64 KiB AES-256-GCM Frames]
        │                                        ├── 32-byte Header ("PFE1" magic + 12B noncePrefix)
        │                                        └── Frame i: 64 KiB plaintext + 16 B GCM tag
        │                                            AAD = "PFENC1|tenant|bucket|object|chunk|frame|isFinal"
        ├── Encrypted Telegram Bot Tokens & S3 Secret Access Keys
        ├── Encrypted Gateway Secret Material (WebDAV SHA-256 Verifiers, SMB3 NT Hashes, iSCSI Mutual CHAP)
        └── [ML-DSA-65 (FIPS 204)] ──▶ Tamper-Evident Hash-Chained Audit Log & DR Manifest Signatures
```

Because every 64 KiB frame is independently authenticated with a deterministic XOR nonce, PlaneFS can seek directly to any arbitrary byte offset (e.g., jumping to minute `42:15` of an encrypted 4K movie, or mapping 1:1 to a `64 KiB` iSCSI virtual block) and decrypt only the overlapping frames in O(1) memory.

---

## 5. Media Streaming & Range Seeking

- The S3 Data Plane (`GET /:bucket/:key`), dedicated Media Streaming Gateway (`GET /_planefs/stream/:bucket/:key`), and Native WebDAV server (`GET /_planefs/dav/:bucket/*`) all support:
  - Exact `HTTP 206 Partial Content`, `Accept-Ranges: bytes`, `If-Range`, `If-None-Match` (`304 Not Modified`), and `416 Range Not Satisfiable` (`Content-Range: bytes */total`).
  - **Cloudflare Workers Free Open-Range Windowing:** Automatically clamps open-ended player requests (`Range: bytes=0-`) into safe **`16 MiB` sliding windows** across S3, Media Streaming, and WebDAV so Workers Free never exceeds memory or subrequest caps during continuous scrubbing.
  - **Concurrent Lookahead Prefetch:** Streams multi-chunk objects with 3-chunk lookahead pipelining and partial-frame `PFENC1` seek decryption.
  - **HLS/DASH Playlist Rewriting:** Automatically appends short-lived HMAC playback tokens (`?token=...`) to relative `.m3u8` / `.mpd` segment references so media players (VLC, MPV, Safari, `hls.js`) play private encrypted streams seamlessly.

---

## 6. Optional Rust Processor (`planefs-engine`)

`planefs-engine` (`apps/engine-rs`) is completely **optional**—Cloudflare Free and Self-Hosted Bun work end-to-end without it. Attaching it (via Cloudflare Paid Containers, Docker Compose sidecar, or an external VPS over free `cloudflared` tunnel) unlocks:

- Single-subrequest multi-chunk assembly (eliminates Cloudflare Free's 50-subrequest limit on massive multi-GB reads).
- Native byte-range partial-frame `PFENC1` decryption (`1 KiB` seek precision).
- Cross-channel **Reed-Solomon `RS(k, m)`** erasure coding.
- Hardware/FFmpeg video, audio, and image thumbnail extraction.
- Stateless **Better Auth JWKS EdDSA (Ed25519)** JWT verification with zero shared static secrets.

---

## 7. Multi-Protocol Access Plane (`/_planefs/dav/*`, `planefs-mount`, `planefs-gateway`, `planefs-smb`)

PlaneFS extends its object storage core into native OS file and block access across all deployment models (see [`docs/protocols.md`](protocols.md) for the complete deployment matrix and client setup):

| Component | Runtime & Location | Protocols | Architecture Highlights |
| :--- | :--- | :--- | :--- |
| **`/_planefs/dav/*`** (`packages/core/src/webdav/`) | Inside `@planefs/core` (**All 4 modes** incl. CF Free `$0/mo`) | WebDAV (RFC 4918 Class 2 + RFC 4331) | Portable `webdav_locks` table (D1/SQLite/PG), `pfs_dav_*` (`pfk2`-wrapped verifier) + `PFSA*` + Bearer auth, HTTPS `426` enforcement, 16 MiB CF Free sliding window, strict `Content-Length` truncation guard (`400 IncompleteBody`), Windows MiniRedir root hooks. |
| **`planefs-mount`** (`apps/engine-rs/src/bin/planefs_mount.rs`) | **Client-side** Rust binary (**All 4 modes** over HTTPS) | FUSE3 / Zero-Kext NFSv3 Loopback / WinFsp | Shared `PlaneFsVfs` with non-blocking async writeback pool (`< 1 ms` `flush`/`release`/`.partial~` rename + instant multipart `uploads/abort` cancellation), 4 MiB coalesced metadata-only WAL (`PFWAL001`), dual-cursor MP4 `moov` prefetcher, pure-Rust FUSE3 `abi-7-28` 1 MiB big writes, `FOPEN_KEEP_CACHE`, in-memory `InodeXattrStore`, configurable multi-user `--dir-mode`/`--file-mode`, and zero-kext Apple Silicon loopback. Zero server secrets on client. |
| **`planefs-gateway`** (`apps/engine-rs/src/bin/planefs_gateway.rs`) | **VPS / Docker** sidecar (`--profile nfs` / `iscsi` / `gateway`) | NFSv3 + RFC 9289 TLS (`:2049`), opt-in `PORTMAP` (`:111`), iSCSI RFC 7143 (`:3260`) | Single-port NFSv3+MOUNTv3 with 46-byte HMAC-SHA256-128 filehandles, non-blocking async `COMMIT3`, `NFS3ERR_JUKEBOX` backpressure, and TLS 1.3/mTLS; iSCSI with 64 KiB 1:1 `PFENC1` log-structured CoW slabs, 4Kn/512B sector support, mandatory local NVMe WAL (`PFBLKWL1`) with streaming bounded-RAM replay & 5s background slab flusher, `UNMAP`, O(1) CoW snapshots, Mutual CHAP, and single-writer fencing (`0x0207`). |
| **`planefs-smb`** (`deploy/docker/smb/`) | **VPS / Docker** sidecar (`--profile smb` / `gateway`) | SMB 3.1.1 (`:445` / `:1445`, opt-in QUIC UDP `443`) | Hardened Samba 4.x over `planefs-mount` FUSE3 (`--allow-other --dir-mode 0777 --file-mode 0666 --cache-mode writes`). `sync-smb.py` polls `/_planefs/api/v1/gateways/sync-bundle`, injects `pfk2`-unwrapped NT hashes via `pdbedit --set-nt-hash` (zero plaintext), keeps `smbd` non-root with `dos filetimes/filemode = yes` + `chmod 0000` fail-closed mountpoint guard, enforces Windows 11 24H2 signing/encryption & macOS/iOS 18+ `vfs_fruit` (`fruit:nfs_aces = no`), and immediately disconnects banned/revoked/unhealthy shares via `smbcontrol close-share`. |
