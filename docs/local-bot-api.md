# PlaneFS — Local Telegram Bot API Server Guide (`--local`, 64–512 MiB Chunks)

By default, PlaneFS talks to Telegram's public Cloud Bot API (`https://api.telegram.org`), which enforces a **20 MiB download cap** (`getFile`) and **50 MiB upload cap** (`sendDocument`). PlaneFS safely caps chunks at **16 MiB** in public mode (which still supports **100 GB+ / multi-TB objects** via transparent sharding).

Running Telegram's official open-source **Local Bot API Server** (`tdlib/telegram-bot-api` with `--local`) removes Telegram's 20 MiB / 50 MiB limits up to **2,000 MiB per chunk**, cuts Telegram API message rate by **4×–16×** on 100 GB+ uploads, and lets PlaneFS read downloaded chunks straight from local disk with **O(1)-RAM byte-range seeking** and zero HTTP proxy overhead.

> [!NOTE]
> **Zero Data Migration Required:** Upgrading from public `api.telegram.org` (16 MiB chunks) to a Local Bot API Server (64 MiB+ chunks) does **not** require re-uploading any existing files. PlaneFS reads old 16 MiB chunks and new 64 MiB+ chunks side-by-side seamlessly—just keep the same bot tokens and run the one-time **Cloud `logOut`** step below.

---

## Prerequisite: Obtain `TELEGRAM_API_ID` & `TELEGRAM_API_HASH`

1. Sign in at **[https://my.telegram.org](https://my.telegram.org)** with your Telegram account.
2. Open **API development tools**, create an application, and copy your numeric **`api_id`** (`TELEGRAM_API_ID`) and 32-character **`api_hash`** (`TELEGRAM_API_HASH`).

## Recommended Chunk Sizes

| Mode | Recommended Chunk Size | Notes |
| :--- | :--- | :--- |
| Public `api.telegram.org` (default) | **16 MiB** *(hard-clamped)* | Max safe plaintext under Telegram's 20 MiB download ceiling |
| Local Bot API Server — **Balanced** | **64 MiB** *(PlaneFS default)* | Best mix of **4× faster 100 GB+ uploads**, fast video seeking, low RAM, and efficient SMB/NFS/FUSE edits |
| Local Bot API Server — **Cold Archives** | **128–256 MiB** | Huge 100 GB–1 TB+ backups/ISOs on VMs with ≥ 2–4 GB RAM |

---

## Deployment Guides by Mode

### 1. Self-Hosted Docker Compose (`deploy/docker/`)

`deploy/docker/docker-compose.yml` shares the `bot_api_data` volume read-only (`:ro`) with both `planefs` and `planefs-engine` so `--local` files are read straight off disk with zero HTTP copy overhead:

```bash
cd deploy/docker
cp .env.example .env

# Edit .env and set:
#   TELEGRAM_API_ID=12345678
#   TELEGRAM_API_HASH=your_32_char_api_hash
#   TELEGRAM_API_BASE=http://local-bot-api:8081
#   PLANEFS_MAX_CHUNK_BYTES=67108864   # 64 MiB (optional)

# Start PlaneFS + Rust engine + Local Bot API Server
docker compose --profile local-bot-api up -d
```

Verify health:

```bash
docker compose ps local-bot-api planefs-engine planefs
docker compose exec planefs-engine curl -fsS http://127.0.0.1:8080/health
# Confirm: "is_local_bot_api": true, "max_chunk_bytes": 67108864
```

---

### 2. Cloudflare Free / Paid + External VPS Processor (`deploy/vps-processor/`)

Keep your PlaneFS Control Plane on **Cloudflare Workers Free ($0/mo)** or **Paid**, and run `planefs-engine` + `local-bot-api` + `cloudflared` on any VPS with **zero open firewall ports**:

```bash
cd deploy/vps-processor
cp .env.example .env

# Edit .env and set:
#   PLANEFS_JWKS_URL=https://storage.example.com/_planefs/api/auth/jwks
#   CLOUDFLARED_TUNNEL_TOKEN=eyJhIjoi...
#   TELEGRAM_API_ID=12345678
#   TELEGRAM_API_HASH=your_32_char_api_hash
#   TELEGRAM_API_BASE=http://local-bot-api:8081
#   PLANEFS_MAX_CHUNK_BYTES=67108864   # 64 MiB (stays cleanly under CF's 100 MiB edge upload limit!)

# Start engine + cloudflared tunnel + Local Bot API Server
docker compose --profile local-bot-api up -d
```

Then register your tunnel URL (`https://engine.example.com`) under **Console → Super Admin → Processor Nodes → Add Node**:
- **Kind:** `vps`
- **Base URL:** `https://engine.example.com`
- **Max Chunk Size:** `64` MiB *(note: Cloudflare Free/Pro enforces a 100 MiB per-request upload ceiling, so `64 MiB` works cleanly over the edge!)*
- Click **Probe** to verify connectivity.

---

### 3. Bare-Metal Linux VM (`systemd`, Alpine OpenRC & NixOS)

#### Debian / Ubuntu / Arch / Fedora / RHEL / openSUSE / Alpine (`install.sh`)

Pass `--local-bot-api` (works with **both** `--profile minimal` and `--profile fullstack`, fresh installs AND upgrades!):

```bash
# Minimal + Local Bot API Server (64 MiB chunks):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- \
  --profile minimal \
  --domain storage.example.com \
  --proxy caddy \
  --local-bot-api \
  --tg-api-id 12345678 \
  --tg-api-hash your_32_char_api_hash \
  --chunk-size-mb 64

# Fullstack + Local Bot API Server (all 6 protocols + 64 MiB chunks):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- \
  --profile fullstack \
  --domain storage.example.com \
  --bind-ip 10.66.0.1 \
  --proxy caddy \
  --local-bot-api \
  --tg-api-id 12345678 \
  --tg-api-hash your_32_char_api_hash \
  --chunk-size-mb 64
```

How `install.sh --local-bot-api` provisions `telegram-bot-api` automatically per OS (**zero Docker, zero Podman, zero compiling on the VPS!**):
1. **Debian / Ubuntu / Arch / Fedora / RHEL / openSUSE (Default Pre-Built Release):** Downloads **`planefs-telegram-bot-api-<tag>-linux-<arch>.tar.gz`** (`x86_64` & `aarch64`, 100% statically linked musl ELF binary with zero shared-library dependencies) from GitHub Releases, verifies its SHA-256 against `SHA256SUMS.txt`, installs `/usr/local/bin/telegram-bot-api`, and runs hardened native `planefs-local-bot-api.service` (`User=planefs`, bound strictly to `127.0.0.1:8081`).
2. **Alpine Linux (OpenRC):** Installs the official native `apk add telegram-bot-api` package + `/etc/init.d/planefs-local-bot-api`.
3. **Opt-In Local Source Build / Older Release Fallback:** Pass **`--build-local-bot-api`** if you prefer compiling `tdlib/telegram-bot-api` locally via CMake, or if pinning an older pre-static release tag, `install.sh` gracefully falls back to an existing `/usr/local/bin/telegram-bot-api` binary or a Podman/Docker loopback container unit (`aiogram/telegram-bot-api:latest`). *(Full Docker Compose `--profile local-bot-api` deployments remain 100% supported as well.)*
4. **Automatic Zero-Bloat Disk Hygiene:** PlaneFS enforces a strict O(1) disk footprint automatically across three layers:
   - **Instant 0 ms ephemeral cleanup:** During background re-chunking, pool migrations, and integrity scrubs, both `planefs-server` and `planefs-engine` unlink each downloaded `telegram-bot-api --local` chunk file immediately after reading/verifying it (and bypass `LOCAL_CACHE_DIR` completely), keeping peak local disk usage to ~1 chunk (`~64–128 MiB`) even when re-chunking **100 GB–1 TB+** buckets on a **20–30 GB VPS**.
   - **Continuous size-capped LRU pruner:** Both `planefs-server` and `planefs-engine` automatically cap ephemeral `--local` media/temp files to `TELEGRAM_LOCAL_CACHE_MAX_BYTES` (default `512 MiB` / `15 min`, strictly preserving TDLib `td.binlog` & session DBs) and auto-pause migrations cleanly if free disk drops below `PLANEFS_MIN_FREE_DISK_BYTES` (default `512 MiB`).
   - **Periodic safety timer:** `install.sh` enables `planefs-local-bot-api-gc.timer` (every 10 minutes, pruning media/temp files older than 15 minutes), and Docker Compose `--profile local-bot-api` ships a ~2 MB `local-bot-api-gc` companion container.

#### Declarative NixOS (`deploy/systemd/nixos/module.nix`)

NixOS ships `pkgs.telegram-bot-api` natively—just set `enableLocalBotApi = true;`:

```nix
services.planefs = {
  enable = true;
  profile = "fullstack"; # or "minimal"
  serverBin = "/usr/local/bin/planefs-server";
  environmentFile = "/etc/planefs/planefs.env"; # add TELEGRAM_API_ID & TELEGRAM_API_HASH here (mode 0600)
  domain = "storage.example.com";
  gatewayBindIp = "10.66.0.1";
  enableCaddy = true;

  # Native Local Telegram Bot API Server (--local on 127.0.0.1:8081 + hourly cache GC):
  enableLocalBotApi = true;
  localBotApiChunkBytes = 67108864; # 64 MiB
};
```

---

## Migrating Existing Bots from Public `api.telegram.org` (Zero Data Loss)

Telegram forbids running the same bot token concurrently on `api.telegram.org` and a Local Bot API Server. When upgrading an existing PlaneFS deployment:

1. **Keep the exact same bot tokens** in your pool (Telegram `file_id`s are bound per bot token).
2. **Call Cloud `logOut`** once for all enabled bots (clears stale `cached_file_path` entries automatically):
   - **Web Console:** Open **Telegram Storage Engine → Bot Pool → Migrate to Local Bot API (Cloud logOut)**.
   - **CLI:**
     ```bash
     planefs telegram logout-cloud
     ```
   - **REST API:**
     ```bash
     curl -X POST https://storage.example.com/_planefs/api/v1/telegram/bots/logout-cloud \
       -H "Authorization: Bearer pfs_mgmt_YOUR_ADMIN_TOKEN"
     ```
   - **MCP Server (`instance_admin`):** Call `planefs_manage_telegram_pool` with `{"action": "logout_cloud"}` (and `{"action": "update_pool", "poolId": "...", "chunkSizeBytes": 67108864}` to tune chunk sizes).
3. **Switch `TELEGRAM_API_BASE` & restart** (Docker `--profile local-bot-api up -d`, or `install.sh --local-bot-api`, or register the Processor Node in Console).
4. **Optional:** Pick your preferred chunk size (**Auto**, **64 MiB**, **128 MiB**, etc.) right on your pool card in **Console → Telegram Storage Engine**.

> [!WARNING]
> After calling `logOut`, Telegram enforces a **10-minute cooldown** before those bot tokens can connect back to public `https://api.telegram.org` if you ever decide to roll back.

---

## 6. Re-Chunking Existing Objects (64 MiB <-> 16 MiB) & Cross-Pool Migration

Upgrading from public Bot API (`16 MiB`) to Local Bot API (`64 MiB`) requires **zero mandatory data migration** — existing `16 MiB` chunks remain 100% readable forever alongside new `64 MiB` chunks.

When you **do** want to re-shard existing objects (for example, coalescing `16 MiB -> 64 MiB` to reduce chunk count, or splitting `64 MiB -> 16 MiB` into a **Direct Public Bot API** pool so Cloudflare Workers can serve S3/WebDAV/HTTP downloads directly without VPS egress), use PlaneFS's built-in **Storage Migrations & Re-Chunking** engine:

```bash
# Preview exact object counts, chunk splits, and transport compatibility (dry run)
planefs migrate plan --bucket my-bucket --kind rechunk --target-chunk-mb 16 --target-pool <poolId>

# Execute with pre-swap SHA-256 verification and progressive Telegram deleteMessage GC cleanup
# (streams 1 chunk at a time with instant local-bot-api temp-file cleanup so 100 GB+ fits on a 30 GB VPS!)
planefs migrate start --bucket my-bucket --kind rechunk --target-chunk-mb 16 --target-pool <poolId> \
  --switch-bucket-pool --immediate-gc --watch
```

You can also create and monitor jobs in **Console → Telegram Storage Engine → Migrations & Re-Chunk**, via REST (`/_planefs/api/v1/migrations/*`), or via MCP (`planefs_plan_storage_migration` / `planefs_manage_storage_migrations`).

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data.
