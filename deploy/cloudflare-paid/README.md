# PlaneFS — Cloudflare Workers Paid Pro

Enterprise-grade Cloudflare Workers Paid deployment combining **zero-egress Telegram multi-TB storage** with every Cloudflare Paid superpower:

- **Pre-Built Rust `planefs-engine` Container (`ghcr.io/planefs/planefs-engine:latest`):** Deployed directly via Cloudflare Containers without needing a Docker daemon during Cloudflare Workers Builds. Enables 512 MiB chunks, 1 KiB exact HTTP `206` byte-range seek, Reed-Solomon `RS(k, m)` cross-channel erasure coding, and `ffmpeg` media thumbnails.
- **`AUTH_KV` Namespace:** Sub-5ms Better Auth session cache & distributed rate limiting.
- **`R2_MICRO` Bounded Micro-Cache:** Hot chunks and 24-hour ephemeral multipart staging capped below 8 GiB.
- **Elevated Runtime Limits:** `cpu_ms: 300000` (5 min) and `subrequests: 10000` for massive S3 multipart streams and multi-chunk assemblies.
- **14-Day Queue Retention:** Durable background GC, cross-channel replication, and manifest DR snapshots (`1,209,600` seconds).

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
