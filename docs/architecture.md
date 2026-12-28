# PlaneFS Architecture

PlaneFS runs a **single unified TypeScript core (`@planefs/core`)** identically across **Cloudflare Workers (`workerd`)** and **Self-Hosted Docker (`Bun`)**, with an optional native **Rust processor (`planefs-engine`)** for heavy streaming, cross-channel erasure coding, and media thumbnails.

---

## 1. Zero-Collision Request Routing

RFC 1123 forbids underscores (`_`) in valid S3 bucket names. PlaneFS mounts every non-S3 endpoint under `/_planefs/*`, guaranteeing **0% collision** with any S3 bucket on the exact same domain and port:

```text
Incoming HTTP(S) Request
  ├── Virtual-hosted S3 subdomain (*.storage.example.com) ──▶ S3 Data Plane (SigV4)
  ├── /_planefs/healthz                                   ──▶ Liveness / Readiness Probe
  ├── /_planefs/api/auth/*                                ──▶ Better Auth (OIDC, Passkeys, 2FA, Device Flow)
  ├── /_planefs/api/v1/*                                  ──▶ Management REST API + OpenAPI 3.1
  ├── /_planefs/stream/:bucket/*                          ──▶ High-Speed Media Streaming Gateway
  ├── /_planefs/mcp                                       ──▶ Scoped Streamable HTTP MCP Server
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

- **Automatic Chunk Sharding:** Large uploads (including 10 GiB+ files) are split into encrypted Telegram chunks (`16 MiB` default on Bot API; up to `512 MiB–2 GiB` with `planefs-engine` + Local Bot API) tracked in `object_chunks` using D1-safe batched writes.
- **Zero-Copy `CompleteMultipartUpload`, `CopyObject`, & `UploadPartCopy`:** Operations compose chunk pointer ranges inside the metadata database without re-uploading a single byte to Telegram.
- **Deduplication & Garbage Collection:** Tenant-isolated HMAC chunk hashes (`computeTenantDedupHash`) enable safe per-tenant deduplication with reference-counted deferred GC via Cloudflare Queues/Cron or self-hosted interval sweepers.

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
        └── [ML-DSA-65 (FIPS 204)] ──▶ Tamper-Evident Hash-Chained Audit Log & DR Manifest Signatures
```

Because every 64 KiB frame is independently authenticated with a deterministic XOR nonce, PlaneFS can seek directly to any arbitrary byte offset (e.g., jumping to minute `42:15` of an encrypted 4K movie) and decrypt only the overlapping frames in O(1) memory.

---

## 5. Media Streaming & Range Seeking

- Both the S3 Data Plane (`GET /:bucket/:key`) and dedicated Media Streaming Gateway (`GET /_planefs/stream/:bucket/:key`) support:
  - Exact `HTTP 206 Partial Content`, `Accept-Ranges: bytes`, `If-Range`, `If-None-Match` (`304 Not Modified`), and `416 Range Not Satisfiable` (`Content-Range: bytes */total`).
  - **Cloudflare Workers Free Open-Range Windowing:** Automatically clamps open-ended player requests (`Range: bytes=0-`) into safe 8 MiB windows so Workers Free never exceeds memory or subrequest caps during continuous scrubbing.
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
