# PlaneFS — Bare-Metal Linux VM Deployment (`systemd`, OpenRC & NixOS — Zero Docker)

Run **PlaneFS** natively on any Linux VM or bare-metal server with **zero Docker daemon overhead** (~150–300 MB RAM saved vs. Docker Compose), direct NVMe WAL I/O for iSCSI, and native `/dev/fuse` + Samba SMB 3.1.1 without privileged container workarounds.

---

## Minimal vs. Fullstack Resource Comparison

| Profile | Services Running | Idle RAM | Minimum VM | Supported Protocols |
| :--- | :--- | :--- | :--- | :--- |
| **`minimal`** | Pre-built standalone `planefs-server` + SQLite WAL + LRU cache (+ optional Caddy/Nginx) | **~65–100 MB** | **512 MB RAM / 1 vCPU** | **S3 API**, **WebDAV (`/_planefs/dav/*`)**, **Media Streaming**, **MCP Server**, **Console UI**, **Client-Side FUSE (`planefs mount`)** |
| **`fullstack`** | `planefs-server` + pre-built Rust `planefs-engine` + `planefs-gateway` + native Samba `smbd` & `planefs-smb-sync` | **~130–220 MB** | **1 GB RAM / 1–2 vCPU** | **All 6 Protocols:** S3, WebDAV, FUSE, **NFSv3 + RFC 9289 TLS**, **SMB 3.1.1**, **iSCSI Block Target** (+ FFmpeg thumbnails & Reed-Solomon `RS(k,m)`) |

> **Pre-Built by Default (Zero Local Build):** `install.sh` downloads **SHA-256 verified** pre-built binaries from GitHub Releases (`x86_64` & `aarch64`, native `glibc` + native Alpine `musl`). Target VMs need **zero Bun, Node, pnpm, Rust/Cargo, or git**—even 512 MB VPSs install and upgrade in seconds. Pass `--build-from-source` only if you prefer compiling locally on the VM.

---

## Linux Distribution Compatibility Matrix

| Distribution | Init System | Supported | How to Deploy |
| :--- | :--- | :--- | :--- |
| **Debian 12 / 13** | `systemd` | Full (`minimal` & `fullstack`) | `sudo ./deploy/systemd/install.sh` |
| **Ubuntu 22.04 / 24.04 LTS** | `systemd` | Full (`minimal` & `fullstack`) | `sudo ./deploy/systemd/install.sh` |
| **Arch Linux / EndeavourOS / CachyOS** | `systemd` | Full (`minimal` & `fullstack`) | `sudo ./deploy/systemd/install.sh` |
| **Fedora / RHEL / Rocky / AlmaLinux** | `systemd` | Full (`minimal` & `fullstack`) | `sudo ./deploy/systemd/install.sh` |
| **openSUSE Leap / Tumbleweed** | `systemd` | Full (`minimal` & `fullstack`) | `sudo ./deploy/systemd/install.sh` |
| **Alpine Linux 3.20+** | **OpenRC** | Full (`minimal` & `fullstack`, ~50 MB!) | `sudo ./deploy/systemd/install.sh` *(installs native `/etc/init.d/planefs*` OpenRC scripts)* |
| **NixOS 24.11 / 25.05+** | `systemd` (declarative) | Full (`minimal` & `fullstack`) | Import [`nixos/module.nix`](nixos/module.nix) in `configuration.nix` or `flake.nix` |

---

## Quickstart (One-Line Copy-Paste)

### Install — Minimal (~65–100 MB RAM — 512 MB VPS Ready)

Downloads the SHA-256 verified standalone `planefs-server`, `planefs` CLI, and pre-built Console SPA from GitHub Releases (no Bun, Node, or git needed), generates 256-bit secrets into `/etc/planefs/planefs.env` (`0600`), enables hardened `systemd` (or Alpine OpenRC), and configures auto-HTTPS via Caddy:

```bash
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile minimal --domain storage.example.com --proxy caddy
```

### Install — Fullstack (~130–220 MB RAM — All 6 Protocols: S3, WebDAV, FUSE, NFSv3+TLS, SMB 3.1.1, iSCSI)

Downloads both the standalone `planefs-server` bundle and the pre-built Rust `planefs-engine`, `planefs-gateway`, and `planefs-mount` binaries (no Rust compiler needed on the VM!).

> **Security:** Replace `10.66.0.1` with your private LAN, WireGuard, or Tailscale IP—never bind raw NFS/SMB/iSCSI to public `0.0.0.0`.

```bash
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile fullstack --domain storage.example.com --bind-ip 10.66.0.1 --proxy caddy
```

### Optional: Local Telegram Bot API Server (`--local`, 64–512 MiB Chunks)

Add `--local-bot-api` (works with **both** `minimal` and `fullstack`, fresh installs and upgrades) to run a loopback-only Local Bot API Server with direct disk reads and automatic hourly cache pruning:

```bash
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- \
  --profile fullstack --domain storage.example.com --bind-ip 10.66.0.1 --proxy caddy \
  --local-bot-api --tg-api-id 12345678 --tg-api-hash your_32_char_api_hash --chunk-size-mb 64
```

*(Downloads a **SHA-256 verified 100% static pre-built `telegram-bot-api` binary** from GitHub Releases on Debian/Ubuntu/Arch/Fedora/RHEL/openSUSE — **zero Docker, zero Podman, zero compiling on the VPS!** Alpine uses official `apk add telegram-bot-api`; NixOS uses `enableLocalBotApi = true;` with `pkgs.telegram-bot-api`; opt-in `--build-local-bot-api` and Docker Compose `--profile local-bot-api` remain fully supported. Full walkthrough in **[`docs/local-bot-api.md`](../../docs/local-bot-api.md)**.)*

### Upgrade, Pin a Release Version, or Opt-In Local Source Build

Re-running `install.sh` atomically swaps `/usr/local/bin/planefs*` and `/opt/planefs/web-dist`, preserves `/etc/planefs/planefs.env`, `/var/lib/planefs`, and `/etc/samba/smb.conf`, and restarts your services cleanly:

```bash
# Upgrade to latest GitHub Release (Minimal):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile minimal

# Upgrade to a pinned release tag (e.g. v0.6.3):
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --version v0.6.3 --profile fullstack

# Opt-in: compile locally from source instead of downloading pre-built releases:
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --build-from-source --profile minimal --domain storage.example.com --proxy caddy
```

*(Want to preview before changing anything? Append `--dry-run`, or inspect the script first by cloning the repo and running `sudo ./deploy/systemd/install.sh ...`.)*

### Uninstall — One-Line Copy-Paste

```bash
# Uninstall services & binaries (SAFE: keeps /var/lib/planefs database & /etc/planefs secrets)
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/uninstall.sh | sudo bash

# Complete purge (DESTRUCTIVE: also deletes /var/lib/planefs & /etc/planefs secrets!)
curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/uninstall.sh | sudo bash -s -- --purge
```

### Post-Install (Fullstack Gateways Only)

After bootstrapping your Super Admin in `https://storage.example.com/_planefs/`:
1. Go to **Access & Keys -> MCP & Management API** and mint an `instance_admin` API token (`pfs_mgmt_...`).
2. Add `PLANEFS_GATEWAY_TOKEN=pfs_mgmt_...` to `/etc/planefs/planefs.env` (verify `PLANEFS_SYNC_BUNDLE=true` and `PLANEFS_ISCSI_SLAB_KEY` are set — `install.sh` populates both automatically).
3. Recommended for edge VPSs hosting multi-GB SMB/NFS writes: set `PLANEFS_MAX_CACHE_BYTES` (e.g., `10737418240` for `10 GiB`, roughly `<= 50%` of free VPS disk) so bursty staging never fills `/`.
4. Restart the gateway services:
   ```bash
   # systemd (Debian / Ubuntu / Arch / Fedora / openSUSE):
   sudo systemctl restart planefs-gateway planefs-smb-sync

   # OpenRC (Alpine Linux):
   sudo rc-service planefs-gateway restart && sudo rc-service planefs-smb-sync restart
   ```

> [!TIP]
> **Production Tuning & Troubleshooting:** Read **[`docs/deployment-best-practices.md`](../../docs/deployment-best-practices.md)** for Telegram bot/channel pool sizing, WireGuard `POINTOPOINT` Samba CIDR rules, non-root fail-closed SMB security (do not add `force user = root`), Proxmox/Sonarr/Radarr CIFS mount options, and disaster recovery checklists.

---

## Declarative NixOS Setup

Import [`deploy/systemd/nixos/module.nix`](nixos/module.nix) directly into `/etc/nixos/configuration.nix`:

```nix
{
  imports = [ /opt/planefs/deploy/systemd/nixos/module.nix ];

  services.planefs = {
    enable = true;
    profile = "fullstack"; # or "minimal"
    # Pre-built release binaries (or set serverBin = null & sourceDir = "/opt/planefs" to run via pkgs.bun):
    serverBin = "/usr/local/bin/planefs-server";
    webDistDir = "/opt/planefs/web-dist";
    environmentFile = "/etc/planefs/planefs.env"; # 0600 with BETTER_AUTH_SECRET & MASTER_ENCRYPTION_KEY
    domain = "storage.example.com";
    gatewayBindIp = "10.66.0.1"; # LAN / WireGuard / Tailscale IP
    enableCaddy = true;
  };
}
```

Then run `sudo nixos-rebuild switch`.

---

## Zero-RAM Remote VPN Recommendation (Native Kernel WireGuard)

For remote **NFSv3, SMB 3.1.1, and iSCSI** access to a bare-metal VPS, use **native Linux kernel WireGuard (`wg-quick`)** — it runs directly inside the kernel with **0 MB userspace RAM**, sub-millisecond overhead, and no TCP-over-TCP congestion stalls. Pass `--bind-ip <your-wg0-ip>` to `install.sh` (or set `PLANEFS_GATEWAY_HOST=<your-wg0-ip>` in `/etc/planefs/planefs.env` and explicit IP/CIDR `interfaces = <your-wg0-ip>/24 127.0.0.1/8` in `/etc/samba/smb.conf` so Samba binds cleanly to `POINTOPOINT` WireGuard interfaces).

---

## Operations, Logs & Uninstall

```bash
# View live logs (systemd)
journalctl -u planefs -u planefs-engine -u planefs-gateway -u planefs-smb-sync -f

# Check service health
curl -fsS http://127.0.0.1:9000/_planefs/healthz
curl -fsS http://127.0.0.1:8090/health # fullstack gateway

# Back up critical state (SQLite WAL + 0600 secrets file!)
sqlite3 /var/lib/planefs/data/planefs.db ".backup '/root/planefs-backup.db'"
cp -p /etc/planefs/planefs.env /root/planefs.env.bak

# Uninstall (preserves /var/lib/planefs & /etc/planefs unless --purge is passed)
sudo ./deploy/systemd/uninstall.sh
```

---

## Files in This Kit

- [`units/planefs.service`](units/planefs.service) — Hardened core server unit (`minimal` & `fullstack`)
- [`units/planefs-engine.service`](units/planefs-engine.service) — Optional Rust streaming / Reed-Solomon / FFmpeg engine
- [`units/planefs-gateway.service`](units/planefs-gateway.service) — Optional Rust NFSv3+TLS & iSCSI target
- [`units/planefs-smb-sync.service`](units/planefs-smb-sync.service) — Optional native Samba SMB 3.1.1 + FUSE3 sync daemon
- [`units/planefs-fullstack.target`](units/planefs-fullstack.target) — Grouped target for fullstack lifecycle control
- [`openrc/`](openrc/planefs.initd) — Native Alpine Linux OpenRC init scripts (`supervise-daemon`)
- [`nixos/module.nix`](nixos/module.nix) — Declarative NixOS module (`minimal` & `fullstack`)
- [`proxy/Caddyfile.example`](proxy/Caddyfile.example) & [`proxy/nginx.conf.example`](proxy/nginx.conf.example) — Zero-buffering TLS reverse proxy templates
- [`planefs.env.example`](planefs.env.example) — Annotated `/etc/planefs/planefs.env` template

---

> **Disclaimer:** PlaneFS is an independent open-source project and is **not affiliated with or endorsed by Telegram**. Use at your own risk and maintain independent backups of critical data. See the root [`README.md`](../../README.md#disclaimer--use-at-your-own-risk) and [`LICENSE`](../../LICENSE).
