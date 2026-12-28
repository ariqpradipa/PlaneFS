# PlaneFS — Cloudflare Workers Free + Bounded Opt-In R2 Micro-Cache

Adds an optional **`R2_MICRO`** bucket (`planefs-r2-micro`) on top of the Cloudflare Workers Free stack for sub-50ms hot-chunk caching, thumbnail caching, and ephemeral multipart upload staging—while keeping **authoritative multi-TB object storage on Telegram** and enforcing a strict **`< 8 GiB` cap** (safely inside Cloudflare R2's 10 GB/month free tier!).

## Supported Protocols on Cloudflare Free + Micro-R2

| Protocol | Support | Notes |
| :--- | :--- | :--- |
| **S3 API / Media Stream / MCP** | **Native (HTTPS)** | Full S3 SigV4, Media Streaming, and Scoped MCP with sub-50ms R2 hot-chunk reads. |
| **WebDAV (`/_planefs/dav/*`)** | **Native (HTTPS, Zero VPS)** | RFC 4918 Class 2 + RFC 4331 quotas (`100 MiB` edge PUT cap; unlimited movie playback via `16 MiB` sliding window). **Hot WebDAV reads & media chunks are accelerated by the `< 8 GiB` R2 micro-cache!** |
| **FUSE (`planefs mount`)** | **Client-Side Native (HTTPS, Zero VPS)** | Client-side Rust daemon (Linux FUSE3, macOS Apple Silicon zero-kext loopback, Windows WinFsp) with **accelerated hot chunk reads from R2 micro-cache**. |
| **NFSv3+TLS / SMB 3.1.1 / iSCSI** | **Requires VPS or LAN Sidecar** | Raw TCP `:2049`, `:445`, and `:3260` cannot bind on Cloudflare Workers. Attach [`deploy/vps-processor`](../vps-processor/README.md) with `--profile nfs`, `--profile smb`, `--profile iscsi`, or `--profile gateway`. |

See [`docs/protocols.md`](../../docs/protocols.md) for the complete protocol matrix and client mount instructions.

## Safety Guardrails Built In

1. **8 GiB Hard UI & Engine Cap (`R2_CACHE_CAP_BYTES = 8589934592`):** PlaneFS tracks every cached key in `r2_cache_entries` and automatically evicts least-recently-used (`lru`) / `lfu` / `ttl` entries before approaching 8 GiB. You can lower or disable the R2 cap at any time in **Settings -> Cache Policy** (or click **Purge R2 Cache** without losing any object—Telegram remains the authoritative store).
2. **24-Hour Ephemeral Staging Lifecycle Rule:** Automatically expires any abandoned multipart staging objects under `staging/` after 24 hours at the R2 bucket level.

## Deployment Steps

```bash
# 1. Build Web UI static assets
pnpm install
pnpm --filter @planefs/web build

# 2. Provision D1, R2 bucket, and Queue
cd deploy/cloudflare-free-r2
npx wrangler d1 create planefs-db         # paste database_id into wrangler.jsonc
npx wrangler r2 bucket create planefs-r2-micro
npx wrangler queues create planefs-gc

# 3. Apply the 24-hour ephemeral staging lifecycle rule to R2_MICRO
pnpm r2:lifecycle

# 4. Configure required secrets
openssl rand -hex 32 | npx wrangler secret put BETTER_AUTH_SECRET
openssl rand -hex 32 | npx wrangler secret put MASTER_ENCRYPTION_KEY
printf "https://planefs.your-subdomain.workers.dev" | npx wrangler secret put BETTER_AUTH_URL

# 5. Run D1 migrations and deploy
pnpm deploy
```

## Equivalent R2 Lifecycle Rule (Dashboard / JSON)

If you prefer configuring the lifecycle rule in the Cloudflare Dashboard (**R2 -> `planefs-r2-micro` -> Settings -> Object lifecycle rules**):

- **Rule name:** `staging-24h`
- **Prefix:** `staging/`
- **Action:** Delete uploaded objects after **1 day (24 hours)**
- **Abort incomplete multipart uploads:** after **1 day**

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
