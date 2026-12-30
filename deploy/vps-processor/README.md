# PlaneFS — External VPS Processor + Protocol Gateways (`cloudflared`)

Give a **Cloudflare Workers Free ($0/mo)** (or **Cloudflare Paid**) PlaneFS deployment full enterprise streaming throughput—**512 MiB+ chunks**, **1 KiB exact HTTP `206` range seeking**, **Reed-Solomon `RS(k, m)` cross-channel erasure coding**, and **`ffmpeg` thumbnails**—plus optional private LAN/VPN **NFSv3+TLS**, **SMB 3.1.1**, and **iSCSI Block Storage** gateways using any cheap/free VPS, Oracle Always Free ARM instance, Raspberry Pi, or homelab.

## Architecture

```
Cloudflare Worker (Free $0/mo — S3, WebDAV, Media Stream, MCP, Client FUSE)
  │  Short-lived Better Auth EdDSA JWT
  │  + Optional CF-Access-Client-Id / CF-Access-Client-Secret
  ▼
Cloudflare Zero Trust Tunnel (free, outbound-only HTTPS)
  ▼
cloudflared  ──(private Docker bridge)──▶  planefs-engine (Rust, :8080)
                                              │
                                              ▼
                                    Telegram Bot API / Local Bot API

Optional Private LAN / Tailscale / WireGuard Protocol Gateways (PLANEFS_GATEWAY_BIND_IP):
  • planefs-gateway (--profile nfs / iscsi / gateway) ──▶ NFSv3+TLS (:2049) & iSCSI (:3260 + NVMe WAL)
  • planefs-smb     (--profile smb / gateway)         ──▶ Hardened SMB 3.1.1 (:445 / :1445 + FUSE3)
```

- **Zero public inbound ports for `planefs-engine`:** `planefs-engine` is never bound to host ports—only `cloudflared` establishes an outbound encrypted tunnel to Cloudflare's edge.
- **Zero static shared secrets:** `planefs-engine` fetches your PlaneFS Better Auth JWKS (`PLANEFS_JWKS_URL`) and verifies short-lived Ed25519 JWTs on every `/v1/*` request.
- **Optional Cloudflare Access Service Token:** Add a Cloudflare Access policy on `engine.your-domain.com` requiring a Service Token for defense-in-depth at Cloudflare's edge before traffic ever reaches your VPS.

## Setup (5 Minutes — Streaming Processor)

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
   # {"ok":true,"version":"0.6.3","capabilities":{"mtproto_ready":true,"range_seek":true,"reed_solomon":true,"thumbnails":true,...}}
   ```

5. **Attach inside PlaneFS Admin Console:**
   - Open your PlaneFS Web Console -> **Infrastructure -> Processor Nodes -> Add Node**.
   - Enter Name (`vps-eu-1`), Kind (`vps`), Base URL (`https://engine.your-domain.com`), and optional Cloudflare Access Service Token headers.
   - Click **Test & Save** — PlaneFS will automatically route heavy chunks, byte-range seeks, and thumbnail requests through your VPS!

## Optional: Protocol Gateways (NFSv3+TLS, SMB 3.1.1 & iSCSI)

Your VPS or homelab can also serve **NFSv3 + RFC 9289 TLS**, **SMB 3.1.1**, and **iSCSI** over your private network while your control plane remains on Cloudflare Free/Paid!

> [!CAUTION]
> **CRITICAL `PLANEFS_GATEWAY_BIND_IP` SECURITY RULE:**
> **NEVER bind raw NFS (`2049`/`111`), SMB (`445`/`1445`), or iSCSI (`3260`) to `0.0.0.0` on a public VPS!**
> `docker-compose.yml` defaults safely to `PLANEFS_GATEWAY_BIND_IP=127.0.0.1`. Before starting gateway profiles, set `PLANEFS_GATEWAY_BIND_IP` in `.env` to:
> - Your **private LAN** IP (e.g., `192.168.1.50` / `10.0.0.10`),
> - Your **Tailscale** IP (e.g., `100.x.y.z`), or
> - Your **WireGuard** interface IP (e.g., `10.x.y.z`).
>
> Prefer **LAN Direct > WireGuard / Tailscale > Cloudflare WARP Private CIDR** (WARP is an SMB-only fallback; never use WARP for iSCSI or NFS).

Configure `.env` with your control-plane sync credentials (`PLANEFS_API_URL`, `PLANEFS_GATEWAY_TOKEN`, `PLANEFS_GATEWAY_BIND_IP`, plus `PLANEFS_ENABLE_ISCSI=true` if enabling iSCSI) and start whichever profiles you need:

```bash
# NFSv3 + RFC 9289 TLS (TCP 2049; opt-in PORTMAP :111 via PLANEFS_ENABLE_PORTMAP=true)
docker compose --profile nfs up -d

# Hardened SMB 3.1.1 sidecar (TCP 445 / 1445; optional QUIC UDP 443; requires host /dev/fuse)
docker compose --profile smb up -d

# iSCSI Block Target (TCP 3260; requires persistent local NVMe/SSD for `planefs_iscsi_wal` -> /var/lib/planefs/wal!)
# Ensure PLANEFS_ENABLE_ISCSI=true in .env
docker compose --profile iscsi up -d

# All three gateways together (NFSv3+TLS + SMB 3.1.1 + iSCSI)
docker compose --profile gateway up -d
```

See **[`docs/protocols.md`](../../docs/protocols.md)** for full NFS/SMB3/iSCSI provisioning, TLS/mTLS certificates, Mutual CHAP, client mount commands, and the iSCSI Workload Safety Matrix.

## Optional: 64–512 MiB Chunks via Local Telegram Bot API (`--local`)

If you obtain a Telegram `API_ID` and `API_HASH` from [my.telegram.org](https://my.telegram.org):

1. Set `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_API_BASE=http://local-bot-api:8081`, and optionally `PLANEFS_MAX_CHUNK_BYTES=67108864` (64 MiB) in `.env`.
2. If migrating existing bots from `api.telegram.org`, click **Migrate to Local Bot API (Cloud logOut)** in **Console → Telegram → Bot Pool** (or run `planefs telegram logout-cloud`).
3. Start with the `local-bot-api` profile (`planefs-engine` automatically mounts `bot_api_data:ro` for zero-HTTP local disk reads!):
   ```bash
   docker compose --profile local-bot-api up -d
   ```

See **[`docs/local-bot-api.md`](../../docs/local-bot-api.md)** for the full walkthrough.

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
