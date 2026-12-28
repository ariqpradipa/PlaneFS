#!/usr/bin/env bash
# PlaneFS Cross-Distro Bare-Metal Installer (Minimal & Fullstack — Zero Docker Overhead!)
# Supports: Debian, Ubuntu, Arch Linux, Fedora, RHEL/Rocky/Alma, openSUSE, Alpine (OpenRC), and NixOS guidance.
#
# Examples:
#   sudo ./deploy/systemd/install.sh --profile minimal --domain storage.example.com --proxy caddy
#   sudo ./deploy/systemd/install.sh --profile fullstack --domain storage.example.com --bind-ip 100.64.0.10 --proxy nginx
#   ./deploy/systemd/install.sh --profile minimal --dry-run

set -euo pipefail

# Works BOTH inside a local git checkout AND when piped via `curl -fsSL ... | sudo bash -s -- ...`
SOURCE_FILE="${BASH_SOURCE[0]:-}"
SCRIPT_DIR=""
REPO_ROOT=""
TEMP_CLONE_DIR=""
REPO_URL="${PLANEFS_REPO_URL:-https://github.com/ariqpradipa/PlaneFS.git}"
REPO_REF="${PLANEFS_REF:-main}"

if [[ -n "$SOURCE_FILE" && -f "$SOURCE_FILE" ]]; then
  _cand_dir="$(cd "$(dirname "$SOURCE_FILE")" && pwd)"
  _cand_root="$(cd "${_cand_dir}/../.." && pwd)"
  if [[ -f "${_cand_root}/package.json" && -f "${_cand_dir}/units/planefs.service" ]]; then
    SCRIPT_DIR="${_cand_dir}"
    REPO_ROOT="${_cand_root}"
  fi
fi

cleanup_temp_clone() {
  if [[ -n "${TEMP_CLONE_DIR}" && -d "${TEMP_CLONE_DIR}" ]]; then
    rm -rf "${TEMP_CLONE_DIR}"
  fi
}
trap cleanup_temp_clone EXIT

PROFILE="minimal"
PROXY="none"
DOMAIN=""
BIND_IP="127.0.0.1"
INSTALL_DIR="/opt/planefs"
DATA_DIR="/var/lib/planefs"
ENV_FILE="/etc/planefs/planefs.env"
DRY_RUN=0
SKIP_BUILD=0

usage() {
  cat <<'EOF'
PlaneFS Bare-Metal VM Installer (systemd & Alpine OpenRC — Zero Docker)

Usage:
  install.sh [options]

Options:
  --profile <minimal|fullstack>  Deployment profile (default: minimal)
                                   minimal:   Single Bun + SQLite WAL process (~65-100 MB RAM)
                                              Serves S3, WebDAV, Streaming, MCP & Console UI
                                   fullstack: Adds Rust planefs-engine, planefs-gateway
                                              (NFSv3+TLS & iSCSI+NVMe WAL), planefs-mount (FUSE3),
                                              and native Samba SMB 3.1.1 (~130-220 MB RAM)
  --domain <hostname>            Public HTTPS domain (e.g. storage.example.com)
  --proxy <none|caddy|nginx>     Install reverse proxy template (default: none)
  --bind-ip <ip>                 Bind IP for NFS/SMB/iSCSI (default: 127.0.0.1 — use LAN/WireGuard/Tailscale!)
  --install-dir <path>           App install root (default: /opt/planefs)
  --data-dir <path>              Persistent data/WAL root (default: /var/lib/planefs)
  --repo <git-url>               Git repository URL when running via curl | bash (default: https://github.com/ariqpradipa/PlaneFS.git)
  --ref <branch-or-tag>          Git branch or tag to clone when running via curl | bash (default: main)
  --skip-build                   Skip pnpm/cargo builds (use pre-built artifacts in repo)
  --dry-run                      Print detected distro & exact planned steps without modifying the system
  -h, --help                     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --proxy) PROXY="${2:-}"; shift 2 ;;
    --bind-ip) BIND_IP="${2:-}"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:-}"; shift 2 ;;
    --repo) REPO_URL="${2:-}"; shift 2 ;;
    --ref) REPO_REF="${2:-}"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$PROFILE" != "minimal" && "$PROFILE" != "fullstack" ]]; then
  echo "ERROR: --profile must be 'minimal' or 'fullstack' (got '$PROFILE')" >&2
  exit 2
fi

if [[ "$PROXY" != "none" && "$PROXY" != "caddy" && "$PROXY" != "nginx" ]]; then
  echo "ERROR: --proxy must be 'none', 'caddy', or 'nginx' (got '$PROXY')" >&2
  exit 2
fi

log() { printf '[planefs-install] %s\n' "$*"; }

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    eval "$@"
  fi
}

detect_distro() {
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    local id_lower="${ID:-unknown}"
    local like_lower="${ID_LIKE:-}"
    case "$id_lower" in
      nixos) echo "nixos" ;;
      alpine) echo "alpine" ;;
      debian|ubuntu|raspbian|linuxmint|pop) echo "debian" ;;
      arch|endeavouros|manjaro|cachyos|garuda) echo "arch" ;;
      fedora|rhel|rocky|almalinux|centos|ol) echo "rhel" ;;
      opensuse*|sles) echo "suse" ;;
      *)
        if [[ "$like_lower" == *debian* || "$like_lower" == *ubuntu* ]]; then
          echo "debian"
        elif [[ "$like_lower" == *arch* ]]; then
          echo "arch"
        elif [[ "$like_lower" == *fedora* || "$like_lower" == *rhel* ]]; then
          echo "rhel"
        elif [[ "$like_lower" == *suse* ]]; then
          echo "suse"
        else
          echo "unknown"
        fi
        ;;
    esac
  else
    echo "unknown"
  fi
}

detect_init() {
  if [[ -d /run/systemd/system ]] || command -v systemctl >/dev/null 2>&1; then
    echo "systemd"
  elif command -v rc-service >/dev/null 2>&1; then
    echo "openrc"
  else
    echo "unknown"
  fi
}

DISTRO="$(detect_distro)"
INIT_SYS="$(detect_init)"

log "Detected distro family: ${DISTRO} | init system: ${INIT_SYS}"
log "Profile: ${PROFILE} | Proxy: ${PROXY} | Gateway Bind IP: ${BIND_IP}"

if [[ "$DISTRO" == "nixos" ]]; then
  nix_domain="null"
  [[ -n "$DOMAIN" ]] && nix_domain="\"${DOMAIN}\""
  if [[ -z "$REPO_ROOT" ]]; then
    REPO_ROOT="/opt/planefs"
    SCRIPT_DIR="${REPO_ROOT}/deploy/systemd"
  fi
  cat <<EOF

NixOS detected! NixOS uses declarative configuration rather than imperative systemd scripts.
Import the included PlaneFS NixOS module directly in your /etc/nixos/configuration.nix or flake.nix:

  imports = [ ${SCRIPT_DIR}/nixos/module.nix ];

  services.planefs = {
    enable = true;
    profile = "${PROFILE}";
    sourceDir = "${REPO_ROOT}";
    environmentFile = "${ENV_FILE}";
    domain = ${nix_domain};
    gatewayBindIp = "${BIND_IP}";
    enableCaddy = $([[ "$PROXY" == "caddy" ]] && echo "true" || echo "false");
  };

Then create ${ENV_FILE} (mode 0600) with BETTER_AUTH_SECRET and MASTER_ENCRYPTION_KEY and run:
  sudo nixos-rebuild switch
EOF
  exit 0
fi

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run this installer as root (sudo) or pass --dry-run to preview." >&2
  exit 1
fi

install_os_packages() {
  local extra_pkgs=()
  case "$DISTRO" in
    debian)
      extra_pkgs=(ca-certificates curl openssl unzip git rsync)
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(build-essential pkg-config libfuse3-dev fuse3 ffmpeg samba samba-vfs-modules smbclient python3)
      fi
      [[ "$PROXY" == "caddy" ]] && extra_pkgs+=(caddy)
      [[ "$PROXY" == "nginx" ]] && extra_pkgs+=(nginx)
      run "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ${extra_pkgs[*]}"
      ;;
    arch)
      extra_pkgs=(ca-certificates curl openssl unzip git rsync)
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(base-devel pkgconf fuse3 ffmpeg samba python)
      fi
      [[ "$PROXY" == "caddy" ]] && extra_pkgs+=(caddy)
      [[ "$PROXY" == "nginx" ]] && extra_pkgs+=(nginx)
      run "pacman -Sy --noconfirm --needed ${extra_pkgs[*]}"
      ;;
    rhel)
      extra_pkgs=(ca-certificates curl openssl unzip git rsync)
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(gcc make pkgconf-pkg-config fuse3-devel fuse3 samba samba-client python3)
      fi
      [[ "$PROXY" == "caddy" ]] && extra_pkgs+=(caddy)
      [[ "$PROXY" == "nginx" ]] && extra_pkgs+=(nginx)
      run "dnf install -y ${extra_pkgs[*]}"
      ;;
    suse)
      extra_pkgs=(ca-certificates curl openssl unzip git rsync)
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(gcc make pkg-config fuse3-devel fuse3 ffmpeg samba samba-client python3)
      fi
      [[ "$PROXY" == "caddy" ]] && extra_pkgs+=(caddy)
      [[ "$PROXY" == "nginx" ]] && extra_pkgs+=(nginx)
      run "zypper --non-interactive install ${extra_pkgs[*]}"
      ;;
    alpine)
      extra_pkgs=(ca-certificates curl openssl unzip git rsync bash gcompat libstdc++)
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(build-base pkgconf fuse3-dev fuse3 ffmpeg samba samba-client python3 shadow)
      fi
      [[ "$PROXY" == "caddy" ]] && extra_pkgs+=(caddy)
      [[ "$PROXY" == "nginx" ]] && extra_pkgs+=(nginx)
      run "apk add --no-cache ${extra_pkgs[*]}"
      ;;
    *)
      log "Unknown distro '${DISTRO}': skipping OS package installation. Ensure curl, openssl, bun (and rust/fuse3/samba/ffmpeg for fullstack) are installed."
      ;;
  esac
}

ensure_bun() {
  if command -v bun >/dev/null 2>&1; then
    local bun_path
    bun_path="$(command -v bun)"
    if [[ "$bun_path" != "/usr/local/bin/bun" ]]; then
      run "ln -sf '${bun_path}' /usr/local/bin/bun"
    fi
    log "Using existing Bun at ${bun_path}"
    return
  fi
  log "Installing Bun runtime into /usr/local/bin/bun..."
  run "BUN_INSTALL=/usr/local curl -fsSL https://bun.sh/install | bash"
}

ensure_rust_if_fullstack() {
  if [[ "$PROFILE" != "fullstack" ]]; then
    return 0
  fi
  if command -v cargo >/dev/null 2>&1; then
    log "Using existing Cargo at $(command -v cargo)"
    return 0
  fi
  log "Installing Rust stable toolchain for fullstack engine/gateway/mount binaries..."
  run "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal"
  export PATH="${HOME}/.cargo/bin:${PATH}"
}

create_user_and_dirs() {
  if ! id -u planefs >/dev/null 2>&1; then
    if [[ "$DISTRO" == "alpine" ]]; then
      run "addgroup -S planefs && adduser -S -G planefs -h '${DATA_DIR}' -s /sbin/nologin planefs"
    else
      run "groupadd --system planefs || true"
      run "useradd --system --gid planefs --home-dir '${DATA_DIR}' --no-create-home --shell /usr/sbin/nologin planefs"
    fi
  fi
  run "mkdir -p '${INSTALL_DIR}' '${DATA_DIR}/data' '${DATA_DIR}/cache/gateway' '${DATA_DIR}/wal' '${DATA_DIR}/tls' /etc/planefs /var/log/planefs"
  run "chown -R planefs:planefs '${DATA_DIR}' /var/log/planefs"
  run "chmod 0750 '${DATA_DIR}' /etc/planefs"
  if [[ "$PROFILE" == "fullstack" ]]; then
    run "mkdir -p /srv/planefs /var/cache/planefs-smb"
    if [[ -f /etc/fuse.conf ]] && ! grep -q '^user_allow_other' /etc/fuse.conf; then
      run "echo 'user_allow_other' >> /etc/fuse.conf"
    fi
  fi
}

ensure_repo_source() {
  if [[ -n "$REPO_ROOT" && -n "$SCRIPT_DIR" ]]; then
    return 0
  fi
  log "Running standalone/piped installer — cloning ${REPO_URL} (${REPO_REF})..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    REPO_ROOT="/tmp/planefs-src"
    SCRIPT_DIR="${REPO_ROOT}/deploy/systemd"
    echo "[dry-run] git clone --depth 1 --branch '${REPO_REF}' '${REPO_URL}' '${REPO_ROOT}'"
    return 0
  fi
  TEMP_CLONE_DIR="$(mktemp -d /tmp/planefs-src.XXXXXX)"
  git clone --depth 1 --branch "${REPO_REF}" "${REPO_URL}" "${TEMP_CLONE_DIR}"
  REPO_ROOT="${TEMP_CLONE_DIR}"
  SCRIPT_DIR="${REPO_ROOT}/deploy/systemd"
}

sync_and_build_app() {
  ensure_repo_source
  log "Syncing PlaneFS workspace into ${INSTALL_DIR}..."
  run "rsync -a --delete --exclude '.git' --exclude 'apps/engine-rs/target' --exclude 'data' '${REPO_ROOT}/' '${INSTALL_DIR}/'"

  if [[ "$SKIP_BUILD" -eq 0 ]]; then
    log "Installing JS workspace dependencies & building 100% shadcn/ui Console SPA..."
    run "cd '${INSTALL_DIR}' && /usr/local/bin/bun install --frozen-lockfile || /usr/local/bin/bun install"
    run "cd '${INSTALL_DIR}/apps/web' && /usr/local/bin/bun run build"

    if [[ "$PROFILE" == "fullstack" ]]; then
      log "Building native Rust release binaries (planefs-engine, planefs-gateway, planefs-mount --features fuse)..."
      run "cargo build --release --manifest-path '${INSTALL_DIR}/apps/engine-rs/Cargo.toml' --features fuse --bin planefs-engine --bin planefs-gateway --bin planefs-mount"
      run "install -m 0755 '${INSTALL_DIR}/apps/engine-rs/target/release/planefs-engine' /usr/local/bin/planefs-engine"
      run "install -m 0755 '${INSTALL_DIR}/apps/engine-rs/target/release/planefs-gateway' /usr/local/bin/planefs-gateway"
      run "install -m 0755 '${INSTALL_DIR}/apps/engine-rs/target/release/planefs-mount' /usr/local/bin/planefs-mount"
      run "install -m 0755 '${INSTALL_DIR}/deploy/docker/smb/sync-smb.py' /usr/local/bin/planefs-sync-smb"
    fi
  fi
  run "chown -R planefs:planefs '${INSTALL_DIR}'"
}

provision_env_file() {
  if [[ -f "$ENV_FILE" ]]; then
    log "Preserving existing ${ENV_FILE}"
    return
  fi
  local auth_secret master_key auth_url s3_domains engine_line
  if [[ "$DRY_RUN" -eq 1 ]]; then
    auth_secret="<generated-256bit-hex>"
    master_key="<generated-256bit-hex>"
  else
    auth_secret="$(openssl rand -hex 32)"
    master_key="$(openssl rand -hex 32)"
  fi
  auth_url="${DOMAIN:+https://${DOMAIN}}"
  auth_url="${auth_url:-http://localhost:9000}"
  s3_domains="${DOMAIN:-localhost:9000}"
  engine_line="$([[ "$PROFILE" == "fullstack" ]] && echo "PLANEFS_ENGINE_URL=http://127.0.0.1:8080" || echo "# PLANEFS_ENGINE_URL=http://127.0.0.1:8080")"

  log "Provisioning fresh 256-bit secrets in ${ENV_FILE} (mode 0600)..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] write ${ENV_FILE} (BETTER_AUTH_URL=${auth_url}, PLANEFS_GATEWAY_HOST=${BIND_IP})"
    return
  fi

  umask 0077
  cat > "$ENV_FILE" <<EOF
NODE_ENV=production
HOST=$([[ "$PROXY" == "none" ]] && echo "0.0.0.0" || echo "127.0.0.1")
PORT=9000

BETTER_AUTH_SECRET=${auth_secret}
MASTER_ENCRYPTION_KEY=${master_key}
BETTER_AUTH_URL=${auth_url}
S3_REGION=us-east-1
S3_BASE_DOMAINS=${s3_domains}

SQLITE_PATH=${DATA_DIR}/data/planefs.db
LOCAL_CACHE_DIR=${DATA_DIR}/cache
LOCAL_CACHE_MAX_BYTES=1073741824
PLANEFS_WEB_DIST=${INSTALL_DIR}/apps/web/dist
PLANEFS_TRANSPORT_MODE=telegram
PLANEFS_PASSWORD_ALGO=pbkdf2
PLANEFS_REQUIRE_ENV_SECRETS=1

${engine_line}
PLANEFS_ENGINE_HOST=127.0.0.1
PLANEFS_ENGINE_PORT=8080
PLANEFS_ENGINE_MODE=telegram
PLANEFS_JWKS_URL=http://127.0.0.1:9000/_planefs/api/auth/jwks
TELEGRAM_API_BASE=https://api.telegram.org
PLANEFS_MAX_BODY_BYTES=536870912
RUST_LOG=planefs_engine=info,planefs_gateway=info

PLANEFS_API_URL=http://127.0.0.1:9000
PLANEFS_GATEWAY_TOKEN=
PLANEFS_GATEWAY_HOST=${BIND_IP}
PLANEFS_GATEWAY_HEALTH_PORT=8090
PLANEFS_GATEWAY_CACHE_DIR=${DATA_DIR}/cache/gateway
PLANEFS_ENABLE_NFS=$([[ "$PROFILE" == "fullstack" ]] && echo "true" || echo "false")
PLANEFS_NFS_PORT=2049
PLANEFS_ENABLE_PORTMAP=false
PLANEFS_PORTMAP_PORT=111
PLANEFS_ENABLE_ISCSI=false
PLANEFS_ISCSI_PORT=3260
PLANEFS_ISCSI_WAL_DIR=${DATA_DIR}/wal
PLANEFS_SMB_WORKGROUP=PLANEFS
PLANEFS_SMB_MIN_PROTOCOL=SMB3_00
PLANEFS_SMB_ENCRYPT=required
PLANEFS_SMB_PORTS="445 1445"
PLANEFS_SMB_SYNC_INTERVAL=15
PLANEFS_SMB_QUIC=0
EOF
  chown planefs:planefs "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
}

configure_native_samba() {
  if [[ "$PROFILE" != "fullstack" ]]; then
    return 0
  fi
  log "Configuring hardened native Samba SMB 3.1.1 (/etc/samba/smb.conf)..."
  run "mkdir -p /etc/samba && touch /etc/samba/shares.conf"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    sed \
      -e "s|\${PLANEFS_SMB_WORKGROUP}|PLANEFS|g" \
      -e "s|\${PLANEFS_SMB_MIN_PROTOCOL}|SMB3_00|g" \
      -e "s|\${PLANEFS_SMB_ENCRYPT}|required|g" \
      -e "s|\${PLANEFS_SMB_PORTS}|445 1445|g" \
      -e "s|\${PLANEFS_SMB_VETO_FILES}|/._*/.DS_Store/Thumbs.db/desktop.ini/|g" \
      -e "s|\${PLANEFS_SMB_SHARES_CONF}|/etc/samba/shares.conf|g" \
      -e "s|\${PLANEFS_SMB_QUIC_BLOCK}|interfaces = ${BIND_IP} lo\n   bind interfaces only = yes|g" \
      "${INSTALL_DIR}/deploy/docker/smb/smb.conf.template" > /etc/samba/smb.conf
  else
    echo "[dry-run] render /etc/samba/smb.conf bound strictly to ${BIND_IP} + lo"
  fi
}

install_services() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    log "Installing hardened systemd units into /etc/systemd/system/..."
    run "install -m 0644 '${SCRIPT_DIR}/units/planefs.service' /etc/systemd/system/planefs.service"
    if [[ "$PROFILE" == "fullstack" ]]; then
      run "install -m 0644 '${SCRIPT_DIR}/units/planefs-engine.service' /etc/systemd/system/planefs-engine.service"
      run "install -m 0644 '${SCRIPT_DIR}/units/planefs-gateway.service' /etc/systemd/system/planefs-gateway.service"
      run "install -m 0644 '${SCRIPT_DIR}/units/planefs-smb-sync.service' /etc/systemd/system/planefs-smb-sync.service"
      run "install -m 0644 '${SCRIPT_DIR}/units/planefs-fullstack.target' /etc/systemd/system/planefs-fullstack.target"
    fi
    run "systemctl daemon-reload"
    if [[ "$PROFILE" == "fullstack" ]]; then
      run "systemctl enable --now planefs-engine.service planefs.service"
      run "systemctl enable --now smbd.service 2>/dev/null || systemctl enable --now smb.service 2>/dev/null || true"
      run "systemctl enable --now planefs-gateway.service planefs-smb-sync.service"
    else
      run "systemctl enable --now planefs.service"
    fi
  elif [[ "$INIT_SYS" == "openrc" ]]; then
    log "Installing native Alpine OpenRC services into /etc/init.d/..."
    run "install -m 0755 '${SCRIPT_DIR}/openrc/planefs.initd' /etc/init.d/planefs"
    run "rc-update add planefs default && rc-service planefs restart"
    if [[ "$PROFILE" == "fullstack" ]]; then
      run "install -m 0755 '${SCRIPT_DIR}/openrc/planefs-engine.initd' /etc/init.d/planefs-engine"
      run "install -m 0755 '${SCRIPT_DIR}/openrc/planefs-gateway.initd' /etc/init.d/planefs-gateway"
      run "install -m 0755 '${SCRIPT_DIR}/openrc/planefs-smb-sync.initd' /etc/init.d/planefs-smb-sync"
      run "rc-update add planefs-engine default && rc-service planefs-engine restart"
      run "rc-update add samba default 2>/dev/null || true"
      run "rc-service samba restart 2>/dev/null || true"
      run "rc-update add planefs-gateway default && rc-service planefs-gateway restart"
      run "rc-update add planefs-smb-sync default && rc-service planefs-smb-sync restart"
    fi
  else
    log "No systemd or OpenRC detected; units are ready under ${SCRIPT_DIR}/units and ${SCRIPT_DIR}/openrc."
  fi
}

configure_proxy() {
  if [[ "$PROXY" == "none" ]]; then
    return 0
  fi
  local host_label="${DOMAIN:-storage.example.com}"
  if [[ "$PROXY" == "caddy" ]]; then
    log "Installing Caddyfile for ${host_label}..."
    run "mkdir -p /etc/caddy"
    if [[ "$DRY_RUN" -eq 0 ]]; then
      sed "s|storage\.example\.com|${host_label}|g" "${SCRIPT_DIR}/proxy/Caddyfile.example" > /etc/caddy/Caddyfile
    else
      echo "[dry-run] render /etc/caddy/Caddyfile for ${host_label}"
    fi
    if [[ "$INIT_SYS" == "systemd" ]]; then
      run "systemctl enable --now caddy.service && systemctl reload caddy.service"
    elif [[ "$INIT_SYS" == "openrc" ]]; then
      run "rc-update add caddy default && rc-service caddy restart"
    fi
  elif [[ "$PROXY" == "nginx" ]]; then
    log "Installing Nginx vhost template for ${host_label}..."
    local nginx_dir="/etc/nginx/conf.d"
    [[ -d /etc/nginx/sites-available ]] && nginx_dir="/etc/nginx/sites-available"
    if [[ "$DRY_RUN" -eq 0 ]]; then
      sed "s|storage\.example\.com|${host_label}|g" "${SCRIPT_DIR}/proxy/nginx.conf.example" > "${nginx_dir}/planefs.conf"
      if [[ "$nginx_dir" == "/etc/nginx/sites-available" && -d /etc/nginx/sites-enabled ]]; then
        ln -sf /etc/nginx/sites-available/planefs.conf /etc/nginx/sites-enabled/planefs.conf
      fi
    else
      echo "[dry-run] render ${nginx_dir}/planefs.conf for ${host_label}"
    fi
    log "NOTE: Provision TLS certs (e.g. certbot) for ${host_label}, then run: nginx -t && systemctl reload nginx"
  fi
}

install_os_packages
ensure_bun
ensure_rust_if_fullstack
create_user_and_dirs
sync_and_build_app
provision_env_file
configure_native_samba
install_services
configure_proxy

PUBLIC_BASE="http://localhost:9000"
[[ -n "$DOMAIN" ]] && PUBLIC_BASE="https://${DOMAIN}"

cat <<EOF

====================================================================
PlaneFS Bare-Metal (${PROFILE}) installation complete!
====================================================================
  Console UI:   ${PUBLIC_BASE}/_planefs/
  WebDAV Root:  ${PUBLIC_BASE}/_planefs/dav/
  S3 Endpoint:  ${PUBLIC_BASE}/
  Config File:  ${ENV_FILE} (mode 0600 — BACK UP MASTER_ENCRYPTION_KEY!)

Next steps:
  1. Open Console UI -> create Super Admin -> configure Telegram Bot + Channel.
  2. $([[ "$PROFILE" == "fullstack" ]] && echo "Mint an instance_admin API token (pfs_mgmt_...) in Console -> Access & Keys, set PLANEFS_GATEWAY_TOKEN in ${ENV_FILE}, and restart planefs-gateway & planefs-smb-sync." || echo "To upgrade later to fullstack (Rust engine + NFS/SMB/iSCSI), re-run with --profile fullstack.")
EOF
