# PlaneFS — Self-Hosted Docker Stack

Run the entire PlaneFS control plane, S3 API, Admin Console, and high-throughput Rust `planefs-engine` (with `ffmpeg` thumbnails & Reed-Solomon erasure coding) on any Linux server, NAS, or VPS.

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

## Optional Production Profiles

### PostgreSQL + Redis
Enable PostgreSQL for multi-node HA metadata and Redis for Better Auth secondary session storage:

```bash
# Add to deploy/docker/.env:
# DATABASE_URL=postgres://planefs:planefs-change-me@postgres:5432/planefs
# REDIS_URL=redis://redis:6379
docker compose --profile postgres --profile redis up -d
```

### Local Telegram Bot API (2,000 MB Chunks)
Bypass Telegram Cloud Bot API's 20 MB download cap by running a local Bot API server alongside `planefs-engine`:

```bash
# Add to deploy/docker/.env:
# TELEGRAM_API_ID=12345678
# TELEGRAM_API_HASH=your_api_hash
# TELEGRAM_API_BASE=http://local-bot-api:8081
docker compose --profile local-bot-api up -d
```

## Seamless Cloudflare <-> Docker Migration

Because `PLANEFS_PASSWORD_ALGO=pbkdf2` (default) and `PFENC1` envelope encryption are 100% identical across Cloudflare Workers and Docker:

```bash
# Export portable metadata from your existing deployment
bun apps/cli/src/index.ts export-meta --url https://old.example.com --out backup.json

# Import into the new host (reuse the same MASTER_ENCRYPTION_KEY — zero Telegram re-uploads!)
bun apps/cli/src/index.ts import-meta --url https://new.example.com --in backup.json
```

## Reverse Proxy (Virtual-Hosted S3 Buckets)

Point both `storage.example.com` and `*.storage.example.com` to port `9000`, forwarding `Host`, `X-Forwarded-Proto`, and `X-Forwarded-For`, and disable proxy request buffering (`proxy_request_buffering off;` in Nginx) for streaming S3 uploads.

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
