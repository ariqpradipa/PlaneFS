# PlaneFS — Cloudflare Workers Free ($0/mo, Zero Credit Card)

Deploy PlaneFS globally on Cloudflare's edge with **$0/month** and **no credit card on file**.

- **Authoritative Data Plane:** Telegram Private Channels (multi-TB capacity, encrypted with `PFENC1` AES-256-GCM 64 KiB seekable frames)
- **Control & Metadata Plane:** Cloudflare D1 (SQLite) + SQLite-backed Durable Object (`BotCoordinatorDO` via `new_sqlite_classes`)
- **Background Jobs & DR:** Cloudflare Queues (`planefs-gc`, 24h default retention) + Cloudflare Workflows + Cron
- **Admin Console & File Explorer:** Served directly from Workers Static Assets (`run_worker_first: ["/*", "!/_planefs/assets/*"]`)
- **Zero Paid Bindings:** Strictly no `r2_buckets`, no `containers`, and no paid `limits` overrides.

## 1-Click Deploy (Cloudflare Workers Builds)

1. Click **Deploy to Cloudflare** (or connect your forked repo in Cloudflare Dashboard -> **Workers & Pages -> Create -> Import a repository**).
2. Set the **Root directory** to `deploy/cloudflare-free`.
3. Set the **Build command** to `pnpm install --frozen-lockfile && pnpm --filter @planefs/web build`.
4. Set the **Deploy command** to `pnpm --dir deploy/cloudflare-free deploy`.
5. Cloudflare will automatically provision the D1 database (`planefs-db`), SQLite Durable Object (`BotCoordinatorDO`), Queue (`planefs-gc`), and Workflow (`planefs-background-workflow`), and prompt you for the three required secrets defined in `package.json`:
   - `BETTER_AUTH_SECRET` (`openssl rand -hex 32`)
   - `BETTER_AUTH_URL` (e.g. `https://planefs.<account>.workers.dev`)
   - `MASTER_ENCRYPTION_KEY` (`openssl rand -hex 32`)

## CLI Deploy

```bash
# 1. Build the Vite Web UI assets
pnpm install
pnpm --filter @planefs/web build

# 2. Provision the D1 database and paste its ID into deploy/cloudflare-free/wrangler.jsonc
cd deploy/cloudflare-free
npx wrangler d1 create planefs-db

# 3. Provision the default 24h queue
npx wrangler queues create planefs-gc

# 4. Configure required secrets
openssl rand -hex 32 | npx wrangler secret put BETTER_AUTH_SECRET
openssl rand -hex 32 | npx wrangler secret put MASTER_ENCRYPTION_KEY
printf "https://planefs.your-subdomain.workers.dev" | npx wrangler secret put BETTER_AUTH_URL

# 5. Apply D1 SQLite migrations and deploy!
pnpm deploy
```

## First-Run Bootstrap

Visit `https://<your-worker-url>/_planefs/` to create the initial **Super Admin** account (atomically bootstrapped on first sign-up) and run the guided Telegram Bot + Channel Setup Wizard.

## Want 512 MiB+ Chunks, 1 KiB Range Seek & Thumbnails for $0/mo?

Keep this Cloudflare Free Worker and attach any free/cheap VPS or homelab using [`deploy/vps-processor`](../vps-processor/README.md) over a free **Cloudflare Tunnel (`cloudflared`)** with **zero open ports**!

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
