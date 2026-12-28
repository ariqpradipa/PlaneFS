# PlaneFS — Cloudflare Workers Paid Pro

Enterprise-grade Cloudflare Workers Paid deployment combining **zero-egress Telegram multi-TB storage** with every Cloudflare Paid superpower:

- **Pre-Built Rust `planefs-engine` Container (`ghcr.io/ariqpradipa/planefs-engine:latest`):** Deployed directly via Cloudflare Containers without needing a Docker daemon during Cloudflare Workers Builds. Enables 512 MiB chunks, 1 KiB exact HTTP `206` byte-range seek, Reed-Solomon `RS(k, m)` cross-channel erasure coding, and `ffmpeg` media thumbnails.
- **`AUTH_KV` Namespace:** Sub-5ms Better Auth session cache & distributed rate limiting.
- **`R2_MICRO` Bounded Micro-Cache:** Hot chunks and 24-hour ephemeral multipart staging capped below 8 GiB.
- **Elevated Runtime Limits:** `cpu_ms: 300000` (5 min) and `subrequests: 10000` for massive S3 multipart streams and multi-chunk assemblies.
- **14-Day Queue Retention:** Durable background GC, cross-channel replication, and manifest DR snapshots (`1,209,600` seconds).

## Supported Protocols on Cloudflare Paid Pro

| Protocol | Support | Notes |
| :--- | :--- | :--- |
| **S3 API / Media Stream / MCP** | **Native (HTTPS)** | Full S3 SigV4, Media Streaming, and Scoped MCP with Rust Container assembly & `R2_MICRO`. |
| **WebDAV (`/_planefs/dav/*`)** | **Native (HTTPS)** | RFC 4918 Class 2 + RFC 4331 quotas. Fast multi-chunk streaming reads via `planefs-engine` Container + `R2_MICRO`; Cloudflare Pro enforces a `100 MiB` edge single-PUT request body cap (use S3 multipart or `planefs mount` for multi-GB uploads). |
| **FUSE (`planefs mount`)** | **Client-Side Native (HTTPS)** | Fast client-side mounts over HTTPS (Linux FUSE3, macOS Apple Silicon zero-kext loopback, Windows WinFsp) accelerated by the managed Rust Container & `R2_MICRO`. |
| **NFSv3+TLS / SMB 3.1.1 / iSCSI** | **Optional VPS / LAN Sidecar Only** | **Do NOT run NFS, SMB3, or iSCSI inside Cloudflare Containers** — see warning below. |

> [!WARNING]
> **Do NOT run NFSv3 (`:2049`), SMB 3.1.1 (`:445`), or iSCSI (`:3260`) inside Cloudflare Containers:**
> 1. Cloudflare Containers do not publish raw TCP `:2049`, `:445`, or `:3260` on the edge.
> 2. Cloudflare Containers **wipe ephemeral local disks on sleep / scale-to-zero**, which would destroy an iSCSI Write-Ahead Log (WAL) and FUSE/SMB write-back caches.
> 3. Heavy NAS/block traffic through Containers incurs metered Container egress charges.
>
> Instead, keep this Cloudflare Paid Worker as your global control plane and optionally run `planefs-gateway` / `planefs-smb` on a private LAN server or VPS using [`deploy/vps-processor`](../vps-processor/README.md) pointing `PLANEFS_API_URL` at your Cloudflare Worker HTTPS URL. See [`docs/protocols.md`](../../docs/protocols.md) for details.

## Deployment Steps

```bash
# 1. Build Web UI static assets
pnpm install
pnpm --filter @planefs/web build

# 2. Provision Cloudflare resources (update IDs in deploy/cloudflare-paid/wrangler.jsonc)
cd deploy/cloudflare-paid
npx wrangler d1 create planefs-db
npx wrangler kv namespace create AUTH_KV
npx wrangler r2 bucket create planefs-r2-micro
npx wrangler queues create planefs-gc

# 3. Configure 14-day Queue retention & 24-hour R2 staging lifecycle
pnpm queues:retention
pnpm r2:lifecycle

# 4. Set required secrets
openssl rand -hex 32 | npx wrangler secret put BETTER_AUTH_SECRET
openssl rand -hex 32 | npx wrangler secret put MASTER_ENCRYPTION_KEY
printf "https://storage.yourdomain.com" | npx wrangler secret put BETTER_AUTH_URL

# 5. Apply D1 migrations and deploy Worker + Container
pnpm deploy
```

## Custom Domain & Virtual-Hosted S3 Buckets

To enable virtual-hosted S3 addressing (`https://my-bucket.storage.yourdomain.com/key`):

1. Add both `storage.yourdomain.com` and `*.storage.yourdomain.com` as Worker routes on your Cloudflare zone.
2. Set `S3 Public Endpoint` and toggle **Virtual-Hosted Style** inside **Settings -> Storage & S3** in the PlaneFS Admin Console.

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
