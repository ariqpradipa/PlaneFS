# PlaneFS — External VPS Processor + Free Cloudflare Tunnel (`cloudflared`)

Give a **Cloudflare Workers Free ($0/mo)** PlaneFS deployment full enterprise streaming throughput—**512 MiB+ chunks**, **1 KiB exact HTTP `206` range seeking**, **Reed-Solomon `RS(k, m)` cross-channel erasure coding**, and **`ffmpeg` thumbnails**—using any cheap/free VPS, Oracle Always Free ARM instance, Raspberry Pi, or homelab with **ZERO open ports**.

## Architecture

```
Cloudflare Worker (Free $0/mo)
  │  Short-lived Better Auth EdDSA JWT
  │  + Optional CF-Access-Client-Id / CF-Access-Client-Secret
  ▼
Cloudflare Zero Trust Tunnel (free, outbound-only HTTPS)
  ▼
cloudflared  ──(private Docker bridge)──▶  planefs-engine (Rust, :8080)
                                              │
                                              ▼
                                    Telegram Bot API / Local Bot API
```

- **Zero public inbound ports:** `planefs-engine` is never bound to host ports—only `cloudflared` establishes an outbound encrypted tunnel to Cloudflare's edge.
- **Zero static shared secrets:** `planefs-engine` fetches your PlaneFS Better Auth JWKS (`PLANEFS_JWKS_URL`) and verifies short-lived Ed25519 JWTs on every `/v1/*` request.
- **Optional Cloudflare Access Service Token:** Add a Cloudflare Access policy on `engine.your-domain.com` requiring a Service Token for defense-in-depth at Cloudflare's edge before traffic ever reaches your VPS.

## Setup (5 Minutes)

1. **Create a free Cloudflare Tunnel:**
   - Open **Cloudflare Zero Trust -> Networks -> Tunnels -> Create a tunnel -> Cloudflared**.
   - Name it `planefs-vps-engine` and copy the **Tunnel Token**.
   - Add a **Public Hostname** (e.g., `engine.your-domain.com`) pointing to Service: **`HTTP`** -> **`planefs-engine:8080`**.

2. **Configure `.env` on your VPS / homelab:**
   ```bash
   cd deploy/vps-processor
   cp .env.example .env
   # Edit .env with your PLANEFS_JWKS_URL and CLOUDFLARED_TUNNEL_TOKEN
   ```

3. **Start the processor:**
   ```bash
   docker compose up -d
   docker compose logs -f planefs-engine cloudflared
   ```

4. **Verify health over your tunnel:**
   ```bash
   curl https://engine.your-domain.com/health
   # {"ok":true,"version":"0.1.0","capabilities":{"mtproto_ready":true,"range_seek":true,"reed_solomon":true,"thumbnails":true,...}}
   ```

5. **Attach inside PlaneFS Admin Console:**
   - Open your PlaneFS Web Console -> **Infrastructure -> Processor Nodes -> Add Node**.
   - Enter Name (`vps-eu-1`), Kind (`vps`), Base URL (`https://engine.your-domain.com`), and optional Cloudflare Access Service Token headers.
   - Click **Test & Save** — PlaneFS will automatically route heavy chunks, byte-range seeks, and thumbnail requests through your VPS!

## Optional: 2,000 MB Chunks via Local Telegram Bot API

If you obtain a Telegram `API_ID` and `API_HASH` from [my.telegram.org](https://my.telegram.org):

1. Set `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, and `TELEGRAM_API_BASE=http://local-bot-api:8081` in `.env`.
2. Start with the `local-bot-api` profile:
   ```bash
   docker compose --profile local-bot-api up -d
   ```

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
