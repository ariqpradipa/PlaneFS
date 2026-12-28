# PlaneFS — Cloudflare Workers Free ($0/mo, Zero Credit Card)

Deploy PlaneFS globally on Cloudflare's edge with **$0/month** and **no credit card on file**.

- **Authoritative Data Plane:** Telegram Private Channels (multi-TB capacity, encrypted with `PFENC1` AES-256-GCM 64 KiB seekable frames)
- **Control & Metadata Plane:** Cloudflare D1 (SQLite) + SQLite-backed Durable Object (`BotCoordinatorDO` via `new_sqlite_classes`)
- **Background Jobs & DR:** Cloudflare Queues (`planefs-gc`, 24h default retention) + Cloudflare Workflows + Cron
- **Admin Console & File Explorer:** Served directly from Workers Static Assets (`run_worker_first: ["/*", "!/_planefs/assets/*"]`)
- **Zero Paid Bindings:** Strictly no `r2_buckets`, no `containers`, and no paid `limits` overrides.

## Supported Protocols on Cloudflare Free ($0/mo)

| Protocol | Support on CF Free | Notes |
| :--- | :--- | :--- |
| **S3 API / Media Stream / MCP** | **Native (HTTPS)** | Full S3 SigV4 (`/`), Media Streaming (`/_planefs/stream/*`), and Scoped MCP (`/_planefs/mcp`). |
| **WebDAV (`/_planefs/dav/*`)** | **Native (HTTPS, Zero VPS)** | Full RFC 4918 Class 2 locking (`webdav_locks` in D1) + RFC 4331 quotas. Works with macOS Finder, Windows Explorer, Linux `davfs2`, Infuse/VLC/Kodi, Obsidian, Joplin & Zotero. Subject to Cloudflare's `100 MiB` edge single-PUT cap; **unlimited movie playback** via automatic `16 MiB` open-range sliding window! |
| **FUSE (`planefs mount`)** | **Client-Side Native (HTTPS, Zero VPS)** | Runs `planefs-mount` locally over HTTPS (Linux FUSE3 + `FUSE_PASSTHROUGH`, macOS Apple Silicon zero-kext NFSv3 loopback, Windows WinFsp). Handles multi-GB uploads & sparse write-back WAL locally. |
| **NFSv3+TLS / SMB 3.1.1 / iSCSI** | **Requires VPS or LAN Sidecar** | Cloudflare Workers cannot bind raw TCP `:2049`, `:445`, or `:3260`. Attach [`deploy/vps-processor`](../vps-processor/README.md) with `--profile nfs`, `--profile smb`, `--profile iscsi`, or `--profile gateway`! |

See [`docs/protocols.md`](../../docs/protocols.md) for the complete compatibility matrix, WebDAV client setup, Cloudflare WAF rule tip, and `planefs mount` options.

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

## Want 512 MiB+ Chunks, Thumbnails, or Native NFSv3 / SMB 3.1.1 / iSCSI for $0/mo CF?

Keep this Cloudflare Free Worker and attach any free/cheap VPS or homelab using [`deploy/vps-processor`](../vps-processor/README.md) — connecting `planefs-engine` over a free **Cloudflare Tunnel (`cloudflared`)** with **zero open ports**, plus optional private LAN/VPN **NFSv3+TLS**, **SMB 3.1.1**, and **iSCSI** gateways!

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
