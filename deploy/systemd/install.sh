#!/usr/bin/env bash
# PlaneFS Cross-Distro Bare-Metal Installer & Upgrader (Zero Docker Overhead!)
# Default mode: Downloads SHA-256 verified pre-built GitHub Release binaries (NO local build, NO Bun/Rust/git on VM!).
# Opt-in mode:  Pass --build-from-source to compile locally on the VM.
# Supports: Debian, Ubuntu, Arch Linux, Fedora, RHEL/Rocky/Alma, openSUSE, Alpine (OpenRC), and NixOS guidance.
#
# Examples:
#   # Fast pre-built release install / upgrade (default):
#   curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile minimal --domain storage.example.com --proxy caddy
#   curl -fsSL https://raw.githubusercontent.com/ariqpradipa/PlaneFS/main/deploy/systemd/install.sh | sudo bash -s -- --profile fullstack --domain storage.example.com --bind-ip 10.66.0.1 --proxy caddy
#
#   # Pin a specific release tag:
#   sudo ./deploy/systemd/install.sh --version v0.6.0 --profile minimal --domain storage.example.com --proxy caddy
#
#   # Explicit local build from source (opt-in):
#   sudo ./deploy/systemd/install.sh --build-from-source --profile minimal --domain storage.example.com --proxy caddy

set -euo pipefail

# Works BOTH inside a local git checkout AND when piped via `curl -fsSL ... | sudo bash -s -- ...`
SOURCE_FILE="${BASH_SOURCE[0]:-}"
LOCAL_SCRIPT_DIR=""
LOCAL_REPO_ROOT=""
TEMP_WORK_DIR=""

if [[ -n "$SOURCE_FILE" && -f "$SOURCE_FILE" ]]; then
  _cand_dir="$(cd "$(dirname "$SOURCE_FILE")" && pwd)"
  _cand_root="$(cd "${_cand_dir}/../.." && pwd)"
  if [[ -f "${_cand_root}/package.json" && -f "${_cand_dir}/units/planefs.service" ]]; then
    LOCAL_SCRIPT_DIR="${_cand_dir}"
    LOCAL_REPO_ROOT="${_cand_root}"
  fi
fi

cleanup_temp() {
  if [[ -n "${TEMP_WORK_DIR}" && -d "${TEMP_WORK_DIR}" ]]; then
    rm -rf "${TEMP_WORK_DIR}"
  fi
}
trap cleanup_temp EXIT

PROFILE="minimal"
PROXY="none"
DOMAIN=""
BIND_IP="127.0.0.1"
BIND_IP_EXPLICIT=0
INSTALL_DIR="/opt/planefs"
DATA_DIR="/var/lib/planefs"
ENV_FILE="/etc/planefs/planefs.env"

VERSION="${PLANEFS_VERSION:-latest}"
GH_REPO="${PLANEFS_GITHUB_REPO:-ariqpradipa/PlaneFS}"
BUILD_FROM_SOURCE=0
REPO_URL="${PLANEFS_REPO_URL:-https://github.com/ariqpradipa/PlaneFS.git}"
REPO_REF="${PLANEFS_REF:-main}"
SKIP_BUILD=0
DRY_RUN=0

# Optional Local Telegram Bot API Server (--local, unlocks 64–512 MiB chunks up to 2,000 MiB!)
LOCAL_BOT_API=0
BUILD_LOCAL_BOT_API=0
TG_API_ID="${TELEGRAM_API_ID:-}"
TG_API_HASH="${TELEGRAM_API_HASH:-}"
CHUNK_SIZE_MB=64
LOCAL_BOT_API_MODE="none" # resolved: native | container | pending

# Resolved paths populated during install_prebuilt_release or build_and_install_from_source
BUNDLE_SYSTEMD_DIR=""
BUNDLE_SMB_TEMPLATE=""
RESOLVED_VERSION=""
GATEWAY_BIND_IP=""
SMB_INTERFACES=""

usage() {
  cat <<'EOF'
PlaneFS Bare-Metal VM Installer & Upgrader (systemd & Alpine OpenRC — Zero Docker)

By default, downloads SHA-256 verified pre-built binaries from GitHub Releases so target
VMs need NO Bun, Node, pnpm, Rust/Cargo, or git. Re-running the installer upgrades binaries
atomically while preserving /etc/planefs/planefs.env and /var/lib/planefs.

Usage:
  install.sh [options]

Options:
  --profile <minimal|fullstack>  Deployment profile (default: minimal)
                                   minimal:   Single standalone planefs-server + SQLite WAL (~65-100 MB RAM)
                                              Serves S3, WebDAV, Streaming, MCP & Console UI
                                   fullstack: Adds pre-built Rust planefs-engine, planefs-gateway
                                              (NFSv3+TLS & iSCSI+NVMe WAL), planefs-mount (FUSE3),
                                              and native Samba SMB 3.1.1 (~130-220 MB RAM)
  --version <latest|vX.Y.Z>      GitHub Release tag to install/upgrade (default: latest)
  --github-repo <owner/repo>     GitHub repo hosting releases (default: ariqpradipa/PlaneFS)
  --build-from-source            Opt-in: compile locally from source instead of downloading releases
  --repo <git-url>               Git URL when using --build-from-source (default: https://github.com/ariqpradipa/PlaneFS.git)
  --ref <branch-or-tag>          Git branch/tag when using --build-from-source (default: main)
  --skip-build                   With --build-from-source: reuse already-built artifacts in local checkout
  --domain <hostname>            Public HTTPS domain (e.g. storage.example.com)
  --proxy <none|caddy|nginx>     Install reverse proxy template (default: none)
  --bind-ip <ip>                 Bind IP for NFS/SMB/iSCSI (default: 127.0.0.1 — use LAN/WireGuard/Tailscale!)
  --install-dir <path>           Static asset root (default: /opt/planefs)
  --data-dir <path>              Persistent data/WAL root (default: /var/lib/planefs)
  --local-bot-api                Enable Local Telegram Bot API Server (--local on 127.0.0.1:8081)
                                   Unlocks 64–512 MiB chunks (up to 2,000 MiB) & direct disk reads!
                                   Downloads SHA-256 verified pre-built static binary from GitHub Releases
                                   (zero Docker, zero Podman, zero compiling on the VM!), uses native apk
                                   on Alpine, or falls back to --build-local-bot-api / Podman / Docker.
  --tg-api-id <id>               Telegram API ID from https://my.telegram.org (with --local-bot-api)
  --tg-api-hash <hash>           Telegram API Hash from https://my.telegram.org (with --local-bot-api)
  --chunk-size-mb <16..512>      Chunk size in MiB when --local-bot-api is enabled (default: 64)
  --build-local-bot-api          Opt-in: compile tdlib/telegram-bot-api from source via CMake
  --dry-run                      Print detected OS/arch/libc & exact planned steps without modifying the system
  -h, --help                     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --github-repo) GH_REPO="${2:-}"; shift 2 ;;
    --build-from-source) BUILD_FROM_SOURCE=1; shift ;;
    --repo) REPO_URL="${2:-}"; shift 2 ;;
    --ref) REPO_REF="${2:-}"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --proxy) PROXY="${2:-}"; shift 2 ;;
    --bind-ip) BIND_IP="${2:-}"; BIND_IP_EXPLICIT=1; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:-}"; shift 2 ;;
    --local-bot-api) LOCAL_BOT_API=1; shift ;;
    --build-local-bot-api) LOCAL_BOT_API=1; BUILD_LOCAL_BOT_API=1; shift ;;
    --tg-api-id) TG_API_ID="${2:-}"; shift 2 ;;
    --tg-api-hash) TG_API_HASH="${2:-}"; shift 2 ;;
    --chunk-size-mb) CHUNK_SIZE_MB="${2:-64}"; shift 2 ;;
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

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "$raw" in
    x86_64|amd64) echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *) echo "unsupported:${raw}" ;;
  esac
}

detect_libc() {
  if [[ "$DISTRO" == "alpine" ]]; then
    echo "musl"
    return 0
  fi
  if command -v ldd >/dev/null 2>&1; then
    if ldd --version 2>&1 | grep -qi 'musl'; then
      echo "musl"
      return 0
    fi
  fi
  echo "glibc"
}

DISTRO="$(detect_distro)"
INIT_SYS="$(detect_init)"
ARCH="$(detect_arch)"
LIBC="$(detect_libc)"
INSTALL_MODE="prebuilt-release"
if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
  INSTALL_MODE="build-from-source"
fi

log "Detected distro: ${DISTRO} | init: ${INIT_SYS} | arch: ${ARCH} | libc: ${LIBC}"
log "Mode: ${INSTALL_MODE} | Profile: ${PROFILE} | Proxy: ${PROXY} | Gateway Bind IP: ${BIND_IP}"

if [[ "$DISTRO" == "nixos" ]]; then
  nix_domain="null"
  if [[ -n "$DOMAIN" ]]; then
    nix_domain="\"${DOMAIN}\""
  fi
  nix_script_dir="${LOCAL_SCRIPT_DIR:-/opt/planefs/deploy/systemd}"
  cat <<EOF

NixOS detected! NixOS uses declarative configuration rather than imperative systemd scripts.
Import the included PlaneFS NixOS module directly in your /etc/nixos/configuration.nix or flake.nix:

  imports = [ ${nix_script_dir}/nixos/module.nix ];

  services.planefs = {
    enable = true;
    profile = "${PROFILE}";
    # Use pre-built release binaries (set serverBin = null to run from sourceDir with pkgs.bun):
    serverBin = "/usr/local/bin/planefs-server";
    webDistDir = "${INSTALL_DIR}/web-dist";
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

if [[ "$BUILD_FROM_SOURCE" -eq 0 && "$ARCH" == unsupported:* ]]; then
  echo "ERROR: Pre-built Linux release binaries are published for x86_64 and aarch64 (detected '${ARCH#unsupported:}')." >&2
  echo "       Re-run with --build-from-source to compile natively on this architecture." >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run this installer as root (sudo) or pass --dry-run to preview." >&2
  exit 1
fi

ensure_temp_dir() {
  if [[ -z "$TEMP_WORK_DIR" ]]; then
    TEMP_WORK_DIR="$(mktemp -d /tmp/planefs-install.XXXXXX)"
  fi
}

compute_sha256() {
  local target_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target_file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target_file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$target_file" | awk '{print tolower($NF)}'
  else
    echo "ERROR: Neither sha256sum, shasum, nor openssl is installed to verify SHA-256 checksums." >&2
    exit 1
  fi
}

verify_sha256() {
  local checksums_file="$1"
  local asset_name="$2"
  local downloaded_file="$3"
  local expected actual

  expected="$(awk -v name="$asset_name" '
    {
      fname = $2
      sub(/^\*/, "", fname)
      sub(/^\.\//, "", fname)
      if (fname == name) {
        print tolower($1)
        exit
      }
    }
  ' "$checksums_file")"

  if [[ -z "$expected" ]]; then
    echo "ERROR: Checksum entry for '${asset_name}' not found in SHA256SUMS.txt — aborting fail-closed!" >&2
    exit 1
  fi

  actual="$(compute_sha256 "$downloaded_file")"
  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: SHA-256 verification FAILED for '${asset_name}'!" >&2
    echo "  Expected: ${expected}" >&2
    echo "  Actual:   ${actual}" >&2
    exit 1
  fi
  log "SHA-256 verified OK: ${asset_name} (${actual:0:16}...)"
}

atomic_install_bin() {
  local src="$1"
  local dest="$2"
  local dir base tmp_dest
  dir="$(dirname "$dest")"
  base="$(basename "$dest")"
  tmp_dest="${dir}/.${base}.new.$$"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] atomic install -m 0755 '${src}' -> '${dest}'"
    return 0
  fi
  mkdir -p "$dir"
  install -m 0755 "$src" "$tmp_dest"
  mv -f "$tmp_dest" "$dest"
}

atomic_install_web_dist() {
  local src_dir="$1"
  local dest_dir="${INSTALL_DIR}/web-dist"
  local stage_dir="${INSTALL_DIR}/.web-dist.new.$$"
  local old_dir="${INSTALL_DIR}/.web-dist.old.$$"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] atomic replace '${dest_dir}' from '${src_dir}'"
    return 0
  fi
  mkdir -p "${INSTALL_DIR}"
  rm -rf "$stage_dir" "$old_dir"
  mkdir -p "$stage_dir"
  cp -R "${src_dir}/." "${stage_dir}/"
  chown -R planefs:planefs "$stage_dir"
  if [[ -d "$dest_dir" ]]; then
    mv "$dest_dir" "$old_dir"
  fi
  mv "$stage_dir" "$dest_dir"
  rm -rf "$old_dir"
}

install_os_packages() {
  local extra_pkgs=()
  case "$DISTRO" in
    debian)
      extra_pkgs=(ca-certificates curl openssl tar)
      if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
        extra_pkgs+=(unzip git rsync)
        if [[ "$PROFILE" == "fullstack" ]]; then
          extra_pkgs+=(build-essential pkg-config libfuse3-dev)
        fi
      fi
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(fuse3 ffmpeg samba samba-vfs-modules smbclient python3)
      fi
      if [[ "$PROXY" == "caddy" ]]; then extra_pkgs+=(caddy); fi
      if [[ "$PROXY" == "nginx" ]]; then extra_pkgs+=(nginx); fi
      run "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ${extra_pkgs[*]}"
      ;;
    arch)
      extra_pkgs=(ca-certificates curl openssl tar)
      if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
        extra_pkgs+=(unzip git rsync)
        if [[ "$PROFILE" == "fullstack" ]]; then
          extra_pkgs+=(base-devel pkgconf)
        fi
      fi
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(fuse3 ffmpeg samba python)
      fi
      if [[ "$PROXY" == "caddy" ]]; then extra_pkgs+=(caddy); fi
      if [[ "$PROXY" == "nginx" ]]; then extra_pkgs+=(nginx); fi
      run "pacman -Sy --noconfirm --needed ${extra_pkgs[*]}"
      ;;
    rhel)
      extra_pkgs=(ca-certificates curl openssl tar)
      if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
        extra_pkgs+=(unzip git rsync)
        if [[ "$PROFILE" == "fullstack" ]]; then
          extra_pkgs+=(gcc make pkgconf-pkg-config fuse3-devel)
        fi
      fi
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(fuse3 samba samba-client python3)
      fi
      if [[ "$PROXY" == "caddy" ]]; then extra_pkgs+=(caddy); fi
      if [[ "$PROXY" == "nginx" ]]; then extra_pkgs+=(nginx); fi
      run "dnf install -y ${extra_pkgs[*]}"
      ;;
    suse)
      extra_pkgs=(ca-certificates curl openssl tar)
      if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
        extra_pkgs+=(unzip git rsync)
        if [[ "$PROFILE" == "fullstack" ]]; then
          extra_pkgs+=(gcc make pkg-config fuse3-devel)
        fi
      fi
      if [[ "$PROFILE" == "fullstack" ]]; then
        extra_pkgs+=(fuse3 ffmpeg samba samba-client python3)
      fi
      if [[ "$PROXY" == "caddy" ]]; then extra_pkgs+=(caddy); fi
      if [[ "$PROXY" == "nginx" ]]; then extra_pkgs+=(nginx); fi
      run "zypper --non-interactive install ${extra_pkgs[*]}"
      ;;
    alpine)
      # Minimal Alpine uses native musl planefs-server (ZERO gcompat needed!)
      extra_pkgs=(ca-certificates curl openssl tar bash)
      if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
        extra_pkgs+=(unzip git rsync gcompat libstdc++)
        if [[ "$PROFILE" == "fullstack" ]]; then
          extra_pkgs+=(build-base pkgconf fuse3-dev)
        fi
      fi
      if [[ "$PROFILE" == "fullstack" ]]; then
        # Pre-built Rust binaries link glibc; gcompat enables them natively on Alpine
        # (use --build-from-source for native musl Rust compilation).
        extra_pkgs+=(gcompat libgcc fuse3 ffmpeg samba samba-client python3 shadow)
      fi
      if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
        extra_pkgs+=(telegram-bot-api)
      fi
      if [[ "$PROXY" == "caddy" ]]; then extra_pkgs+=(caddy); fi
      if [[ "$PROXY" == "nginx" ]]; then extra_pkgs+=(nginx); fi
      run "apk add --no-cache ${extra_pkgs[*]}"
      ;;
    *)
      log "Unknown distro '${DISTRO}': skipping OS package installation. Ensure curl, openssl, tar (and fuse3/samba/ffmpeg/python3 for fullstack) are installed."
      ;;
  esac
}

ensure_bun_for_source_build() {
  if command -v bun >/dev/null 2>&1; then
    local bun_path
    bun_path="$(command -v bun)"
    if [[ "$bun_path" != "/usr/local/bin/bun" ]]; then
      run "ln -sf '${bun_path}' /usr/local/bin/bun"
    fi
    log "Using existing Bun at ${bun_path}"
    return 0
  fi
  log "Installing Bun toolchain into /usr/local/bin/bun (for --build-from-source)..."
  run "BUN_INSTALL=/usr/local curl -fsSL https://bun.sh/install | bash"
}

ensure_rust_for_source_build() {
  if [[ "$PROFILE" != "fullstack" ]]; then
    return 0
  fi
  if command -v cargo >/dev/null 2>&1; then
    log "Using existing Cargo at $(command -v cargo)"
    return 0
  fi
  log "Installing Rust stable toolchain (for --build-from-source --profile fullstack)..."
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
  run "mkdir -p '${INSTALL_DIR}' '${DATA_DIR}/data' '${DATA_DIR}/cache/gateway' '${DATA_DIR}/wal' '${DATA_DIR}/tls' '${DATA_DIR}/telegram-bot-api/tmp' /etc/planefs /var/log/planefs"
  run "chown -R planefs:planefs '${DATA_DIR}' /var/log/planefs"
  run "chmod 0750 '${DATA_DIR}' '${DATA_DIR}/telegram-bot-api' /etc/planefs"
  if [[ "$PROFILE" == "fullstack" ]]; then
    run "mkdir -p /srv/planefs /var/cache/planefs-smb"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] ensure 'user_allow_other' is enabled in /etc/fuse.conf"
    else
      if [[ ! -f /etc/fuse.conf ]]; then
        printf 'user_allow_other\n' > /etc/fuse.conf
        chmod 0644 /etc/fuse.conf
      elif ! grep -qE '^[[:space:]]*user_allow_other([[:space:]]|$)' /etc/fuse.conf; then
        printf '\nuser_allow_other\n' >> /etc/fuse.conf
      fi
    fi
  fi
}

resolve_release_version() {
  if [[ "$VERSION" != "latest" ]]; then
    RESOLVED_VERSION="$VERSION"
    log "Using pinned release tag: ${RESOLVED_VERSION}"
    return 0
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    RESOLVED_VERSION="<latest-tag>"
    log "Will resolve latest GitHub Release tag from https://github.com/${GH_REPO}/releases/latest"
    return 0
  fi

  log "Resolving latest GitHub Release tag for ${GH_REPO}..."

  # 1. Zero-rate-limit HTTP redirect lookup first
  local effective_url tag=""
  effective_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${GH_REPO}/releases/latest" 2>/dev/null || true)"
  if [[ "$effective_url" == *"/releases/tag/"* ]]; then
    tag="${effective_url##*/releases/tag/}"
    tag="${tag%%\?*}"
    tag="${tag%/}"
  fi

  # 2. Fallback to GitHub Releases API (supports optional GITHUB_TOKEN)
  if [[ -z "$tag" ]]; then
    local api_json=""
    if [[ -n "${GITHUB_TOKEN:-}" ]]; then
      api_json="$(curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "https://api.github.com/repos/${GH_REPO}/releases/latest" 2>/dev/null || true)"
    else
      api_json="$(curl -fsSL -H "Accept: application/vnd.github+json" "https://api.github.com/repos/${GH_REPO}/releases/latest" 2>/dev/null || true)"
    fi
    tag="$(printf '%s\n' "$api_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  fi

  if [[ -z "$tag" ]]; then
    cat >&2 <<EOF
ERROR: Could not find a published GitHub Release for ${GH_REPO}.
  Options:
    1. Publish a release tag first (e.g. git tag v0.6.0 && git push origin v0.6.0)
    2. Pin a specific release tag:   --version v0.6.0
    3. Compile locally on this VM:   --build-from-source
EOF
    exit 1
  fi

  RESOLVED_VERSION="$tag"
  log "Resolved latest release tag: ${RESOLVED_VERSION}"
}

install_prebuilt_release() {
  resolve_release_version

  local server_suffix="linux-${ARCH}"
  if [[ "$LIBC" == "musl" ]]; then
    server_suffix="linux-${ARCH}-musl"
  fi
  local server_asset="planefs-server-${RESOLVED_VERSION}-${server_suffix}.tar.gz"
  local rust_asset="planefs-rust-${RESOLVED_VERSION}-linux-${ARCH}.tar.gz"
  local tbapi_asset="planefs-telegram-bot-api-${RESOLVED_VERSION}-linux-${ARCH}.tar.gz"
  local base_url="https://github.com/${GH_REPO}/releases/download/${RESOLVED_VERSION}"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] download ${base_url}/SHA256SUMS.txt"
    echo "[dry-run] download & SHA-256 verify ${base_url}/${server_asset}"
    echo "[dry-run] atomic install /usr/local/bin/planefs-server & /usr/local/bin/planefs"
    echo "[dry-run] atomic extract Console SPA -> ${INSTALL_DIR}/web-dist"
    if [[ "$PROFILE" == "fullstack" ]]; then
      echo "[dry-run] download & SHA-256 verify ${base_url}/${rust_asset}"
      echo "[dry-run] atomic install /usr/local/bin/planefs-{engine,gateway,mount,sync-smb}"
    fi
    if [[ "$LOCAL_BOT_API" -eq 1 && "$BUILD_LOCAL_BOT_API" -eq 0 && "$DISTRO" != "alpine" ]]; then
      echo "[dry-run] download & SHA-256 verify ${base_url}/${tbapi_asset}"
      echo "[dry-run] atomic install /usr/local/bin/telegram-bot-api (pre-built static binary — zero Docker/Podman)"
      LOCAL_BOT_API_MODE="native"
    fi
    BUNDLE_SYSTEMD_DIR="${LOCAL_SCRIPT_DIR:-<release-bundle>/deploy/systemd}"
    BUNDLE_SMB_TEMPLATE="<release-bundle>/deploy/docker/smb/smb.conf.template"
    return 0
  fi

  ensure_temp_dir
  local dl_dir="${TEMP_WORK_DIR}/downloads"
  local extract_dir="${TEMP_WORK_DIR}/extract"
  mkdir -p "$dl_dir" "$extract_dir"

  log "Downloading SHA256SUMS.txt for ${RESOLVED_VERSION}..."
  curl -fL --retry 3 --retry-delay 2 -sS "${base_url}/SHA256SUMS.txt" -o "${dl_dir}/SHA256SUMS.txt"

  log "Downloading ${server_asset}..."
  curl -fL --retry 3 --retry-delay 2 -sS "${base_url}/${server_asset}" -o "${dl_dir}/${server_asset}"
  verify_sha256 "${dl_dir}/SHA256SUMS.txt" "${server_asset}" "${dl_dir}/${server_asset}"

  tar -xzf "${dl_dir}/${server_asset}" -C "$extract_dir"
  local server_bundle="${extract_dir}/planefs-server-${RESOLVED_VERSION}-${server_suffix}"
  if [[ ! -x "${server_bundle}/bin/planefs-server" ]]; then
    echo "ERROR: Expected executable '${server_bundle}/bin/planefs-server' inside ${server_asset}." >&2
    exit 1
  fi

  log "Atomically installing /usr/local/bin/planefs-server, /usr/local/bin/planefs, and ${INSTALL_DIR}/web-dist..."
  atomic_install_bin "${server_bundle}/bin/planefs-server" "/usr/local/bin/planefs-server"
  if [[ -x "${server_bundle}/bin/planefs" ]]; then
    atomic_install_bin "${server_bundle}/bin/planefs" "/usr/local/bin/planefs"
  fi
  atomic_install_web_dist "${server_bundle}/web-dist"

  cp "${server_bundle}/deploy/docker/smb/smb.conf.template" "${INSTALL_DIR}/smb.conf.template"
  printf '%s\n' "${RESOLVED_VERSION}" > "${INSTALL_DIR}/VERSION"
  chown planefs:planefs "${INSTALL_DIR}/VERSION" "${INSTALL_DIR}/smb.conf.template"

  BUNDLE_SYSTEMD_DIR="${server_bundle}/deploy/systemd"
  BUNDLE_SMB_TEMPLATE="${INSTALL_DIR}/smb.conf.template"

  if [[ "$PROFILE" == "fullstack" ]]; then
    log "Downloading pre-built Rust binaries (${rust_asset})..."
    curl -fL --retry 3 --retry-delay 2 -sS "${base_url}/${rust_asset}" -o "${dl_dir}/${rust_asset}"
    verify_sha256 "${dl_dir}/SHA256SUMS.txt" "${rust_asset}" "${dl_dir}/${rust_asset}"

    tar -xzf "${dl_dir}/${rust_asset}" -C "$extract_dir"
    local rust_bundle="${extract_dir}/planefs-rust-${RESOLVED_VERSION}-linux-${ARCH}"
    local rust_bin_dir="${rust_bundle}/bin"
    if [[ ! -d "$rust_bin_dir" ]]; then
      rust_bin_dir="${rust_bundle}"
    fi

    atomic_install_bin "${rust_bin_dir}/planefs-engine" "/usr/local/bin/planefs-engine"
    atomic_install_bin "${rust_bin_dir}/planefs-gateway" "/usr/local/bin/planefs-gateway"
    atomic_install_bin "${rust_bin_dir}/planefs-mount" "/usr/local/bin/planefs-mount"
    atomic_install_bin "${server_bundle}/deploy/docker/smb/sync-smb.py" "/usr/local/bin/planefs-sync-smb"
  fi

  if [[ "$LOCAL_BOT_API" -eq 1 && "$BUILD_LOCAL_BOT_API" -eq 0 && "$DISTRO" != "alpine" ]]; then
    if grep -qE "[[:space:]]\*?${tbapi_asset}\$" "${dl_dir}/SHA256SUMS.txt"; then
      log "Downloading pre-built static Local Telegram Bot API Server (${tbapi_asset})..."
      curl -fL --retry 3 --retry-delay 2 -sS "${base_url}/${tbapi_asset}" -o "${dl_dir}/${tbapi_asset}"
      verify_sha256 "${dl_dir}/SHA256SUMS.txt" "${tbapi_asset}" "${dl_dir}/${tbapi_asset}"

      tar -xzf "${dl_dir}/${tbapi_asset}" -C "$extract_dir"
      local tbapi_bundle="${extract_dir}/planefs-telegram-bot-api-${RESOLVED_VERSION}-linux-${ARCH}"
      local tbapi_bin="${tbapi_bundle}/bin/telegram-bot-api"
      if [[ ! -x "$tbapi_bin" ]]; then
        echo "ERROR: Expected executable '${tbapi_bin}' inside ${tbapi_asset}." >&2
        exit 1
      fi
      atomic_install_bin "$tbapi_bin" "/usr/local/bin/telegram-bot-api"
      printf '%s\n' "${RESOLVED_VERSION}" > "${INSTALL_DIR}/LOCAL_BOT_API_MANAGED"
      chown planefs:planefs "${INSTALL_DIR}/LOCAL_BOT_API_MANAGED"
      LOCAL_BOT_API_MODE="native"
      log "Installed pre-built static /usr/local/bin/telegram-bot-api (zero Docker, zero compiling!)"
    else
      log "NOTE: Release ${RESOLVED_VERSION} does not include ${tbapi_asset}; falling back to local runtime detection."
    fi
  fi
}

build_and_install_from_source() {
  ensure_bun_for_source_build
  ensure_rust_for_source_build

  local src_root="${LOCAL_REPO_ROOT}"
  if [[ -z "$src_root" ]]; then
    log "Cloning ${REPO_URL} (${REPO_REF}) for local source build..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
      src_root="/tmp/planefs-src"
      echo "[dry-run] git clone --depth 1 --branch '${REPO_REF}' '${REPO_URL}' '${src_root}'"
    else
      ensure_temp_dir
      src_root="${TEMP_WORK_DIR}/src"
      git clone --depth 1 --branch "${REPO_REF}" "${REPO_URL}" "${src_root}"
    fi
  else
    log "Building from local checkout at ${src_root}"
  fi

  BUNDLE_SYSTEMD_DIR="${src_root}/deploy/systemd"
  BUNDLE_SMB_TEMPLATE="${INSTALL_DIR}/smb.conf.template"
  RESOLVED_VERSION="source-${REPO_REF}"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] cd '${src_root}' && /usr/local/bin/bun install"
    echo "[dry-run] cd '${src_root}/apps/web' && /usr/local/bin/bun run build"
    echo "[dry-run] /usr/local/bin/bun build '${src_root}/apps/server/src/index.ts' --compile --outfile /usr/local/bin/planefs-server"
    echo "[dry-run] /usr/local/bin/bun build '${src_root}/apps/cli/src/index.ts' --compile --outfile /usr/local/bin/planefs"
    echo "[dry-run] atomic replace '${INSTALL_DIR}/web-dist' from '${src_root}/apps/web/dist'"
    if [[ "$PROFILE" == "fullstack" ]]; then
      echo "[dry-run] cargo build --release --manifest-path '${src_root}/apps/engine-rs/Cargo.toml' --features fuse --bin planefs-engine --bin planefs-gateway --bin planefs-mount"
      echo "[dry-run] atomic install /usr/local/bin/planefs-{engine,gateway,mount,sync-smb}"
    fi
    return 0
  fi

  ensure_temp_dir
  local out_dir="${TEMP_WORK_DIR}/built"
  mkdir -p "$out_dir"

  if [[ "$SKIP_BUILD" -eq 0 ]]; then
    log "Installing JS workspace dependencies & building Console SPA..."
    (cd "$src_root" && /usr/local/bin/bun install --frozen-lockfile || /usr/local/bin/bun install)
    (cd "${src_root}/apps/web" && /usr/local/bin/bun run build)
  fi

  log "Compiling standalone /usr/local/bin/planefs-server & /usr/local/bin/planefs..."
  (cd "$src_root" && /usr/local/bin/bun build apps/server/src/index.ts --compile --outfile "${out_dir}/planefs-server")
  (cd "$src_root" && /usr/local/bin/bun build apps/cli/src/index.ts --compile --outfile "${out_dir}/planefs")

  atomic_install_bin "${out_dir}/planefs-server" "/usr/local/bin/planefs-server"
  atomic_install_bin "${out_dir}/planefs" "/usr/local/bin/planefs"
  atomic_install_web_dist "${src_root}/apps/web/dist"
  cp "${src_root}/deploy/docker/smb/smb.conf.template" "${INSTALL_DIR}/smb.conf.template"
  printf '%s\n' "${RESOLVED_VERSION}" > "${INSTALL_DIR}/VERSION"
  chown planefs:planefs "${INSTALL_DIR}/VERSION" "${INSTALL_DIR}/smb.conf.template"

  if [[ "$PROFILE" == "fullstack" ]]; then
    if [[ "$SKIP_BUILD" -eq 0 ]]; then
      log "Building native Rust release binaries (planefs-engine, planefs-gateway, planefs-mount --features fuse)..."
      cargo build --release --manifest-path "${src_root}/apps/engine-rs/Cargo.toml" --features fuse \
        --bin planefs-engine --bin planefs-gateway --bin planefs-mount
    fi
    atomic_install_bin "${src_root}/apps/engine-rs/target/release/planefs-engine" "/usr/local/bin/planefs-engine"
    atomic_install_bin "${src_root}/apps/engine-rs/target/release/planefs-gateway" "/usr/local/bin/planefs-gateway"
    atomic_install_bin "${src_root}/apps/engine-rs/target/release/planefs-mount" "/usr/local/bin/planefs-mount"
    atomic_install_bin "${src_root}/deploy/docker/smb/sync-smb.py" "/usr/local/bin/planefs-sync-smb"
  fi
}

upsert_env_var() {
  local key="$1"
  local value="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] set ${key} in ${ENV_FILE}"
    return 0
  fi
  if grep -qE "^#?[[:space:]]*${key}=" "$ENV_FILE"; then
    local tmp_env="${ENV_FILE}.tmp.$$"
    awk -v k="$key" -v v="$value" '
      BEGIN { done = 0 }
      !done && $0 ~ "^#?[[:space:]]*" k "=" {
        print k "=" v
        done = 1
        next
      }
      { print }
      END {
        if (!done) print k "=" v
      }
    ' "$ENV_FILE" > "$tmp_env"
    mv -f "$tmp_env" "$ENV_FILE"
  else
    printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
  fi
  chown planefs:planefs "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
}

prepare_local_bot_api_runtime() {
  if [[ "$LOCAL_BOT_API" -eq 0 ]]; then
    return 0
  fi

  # Clamp --chunk-size-mb cleanly to [16, 512]
  if ! [[ "$CHUNK_SIZE_MB" =~ ^[0-9]+$ ]] || [[ "$CHUNK_SIZE_MB" -lt 16 ]] || [[ "$CHUNK_SIZE_MB" -gt 512 ]]; then
    CHUNK_SIZE_MB=64
  fi

  if [[ "$LOCAL_BOT_API_MODE" == "native" ]]; then
    return 0
  fi

  if [[ "$BUILD_LOCAL_BOT_API" -eq 0 ]] && (command -v telegram-bot-api >/dev/null 2>&1 || [[ -x /usr/local/bin/telegram-bot-api ]]); then
    LOCAL_BOT_API_MODE="native"
    log "Local Telegram Bot API binary detected ($(command -v telegram-bot-api || echo /usr/local/bin/telegram-bot-api))"
    return 0
  fi

  if [[ "$DISTRO" == "alpine" ]]; then
    LOCAL_BOT_API_MODE="native"
    log "Alpine Linux: native telegram-bot-api package enabled via apk"
    return 0
  fi

  if [[ "$BUILD_LOCAL_BOT_API" -eq 1 ]]; then
    LOCAL_BOT_API_MODE="native"
    log "Compiling official tdlib/telegram-bot-api from source into /usr/local/bin/telegram-bot-api..."
    case "$DISTRO" in
      debian) run "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git make cmake g++ libssl-dev zlib1g-dev gperf" ;;
      arch)   run "pacman -Sy --noconfirm --needed git base-devel cmake openssl zlib gperf" ;;
      rhel)   run "dnf install -y git make cmake gcc-c++ openssl-devel zlib-devel gperf" ;;
      suse)   run "zypper --non-interactive install git make cmake gcc-c++ libopenssl-devel zlib-devel gperf" ;;
    esac
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] git clone --recursive https://github.com/tdlib/telegram-bot-api.git && cmake build -> /usr/local/bin/telegram-bot-api"
      return 0
    fi
    ensure_temp_dir
    local build_src="${TEMP_WORK_DIR}/telegram-bot-api"
    git clone --depth 1 --recursive https://github.com/tdlib/telegram-bot-api.git "$build_src"
    mkdir -p "${build_src}/build"
    (
      cd "${build_src}/build"
      cmake -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local ..
      cmake --build . --target install -j"$(nproc 2>/dev/null || echo 2)"
    )
    return 0
  fi

  if command -v podman >/dev/null 2>&1 || command -v docker >/dev/null 2>&1; then
    LOCAL_BOT_API_MODE="container"
    local rt
    rt="$(command -v podman || command -v docker)"
    log "Using lightweight $(basename "$rt") unit for Local Bot API Server (aiogram/telegram-bot-api:latest bound to 127.0.0.1:8081)"
    return 0
  fi

  LOCAL_BOT_API_MODE="pending"
  log "WARNING: No native 'telegram-bot-api' binary (or podman/docker) found on ${DISTRO}."
  log "         Unit & env config will still be installed. To finish setup, either:"
  log "         (a) Upgrade to the latest PlaneFS release (bundles static pre-built telegram-bot-api), OR"
  log "         (b) Re-run with --build-local-bot-api (compiles official tdlib/telegram-bot-api from source), OR"
  log "         (c) Install podman/docker and re-run with --local-bot-api."
}

resolve_bind_addresses() {
  # Samba skips POINTOPOINT interface names (e.g. `wg0`, `tailscale0`) because they lack IFF_BROADCAST
  # (`not adding non-broadcast interface wg0`). Always resolve into explicit IP/CIDR + 127.0.0.1/8 for Samba,
  # and a bare IP for Rust `PLANEFS_GATEWAY_HOST`.
  local spec="$BIND_IP"
  local bare_ip=""
  local smb_cidr=""

  if [[ "$spec" == */* ]]; then
    bare_ip="${spec%%/*}"
    smb_cidr="$spec"
  elif [[ "$spec" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    bare_ip="$spec"
    if command -v ip >/dev/null 2>&1; then
      smb_cidr="$(ip -o -4 addr show 2>/dev/null | awk -v ip="$bare_ip" '$4 ~ ("^" ip "/") {print $4; exit}' || true)"
    fi
    smb_cidr="${smb_cidr:-${bare_ip}/32}"
  elif [[ "$spec" == *:* ]]; then
    bare_ip="$spec"
    smb_cidr="${bare_ip}/128"
  else
    # Network interface name (e.g. wg0, tailscale0, eth1)
    if command -v ip >/dev/null 2>&1; then
      smb_cidr="$(ip -o -4 addr show dev "$spec" 2>/dev/null | awk '{print $4; exit}' || true)"
    fi
    if [[ -n "$smb_cidr" ]]; then
      bare_ip="${smb_cidr%%/*}"
    else
      bare_ip="$spec"
      smb_cidr="$spec"
    fi
  fi

  GATEWAY_BIND_IP="${bare_ip:-127.0.0.1}"
  if [[ "$bare_ip" == "127.0.0.1" || "$smb_cidr" == "127.0.0.1/8" || "$smb_cidr" == "127.0.0.1/32" ]]; then
    SMB_INTERFACES="127.0.0.1/8"
  else
    SMB_INTERFACES="${smb_cidr} 127.0.0.1/8"
  fi
}

provision_env_file() {
  resolve_bind_addresses
  local chunk_bytes=$(( CHUNK_SIZE_MB * 1024 * 1024 ))
  if [[ -f "$ENV_FILE" ]]; then
    log "Preserving existing ${ENV_FILE}"
    # Smoothly migrate older source-checkout PLANEFS_WEB_DIST path if present
    if [[ "$DRY_RUN" -eq 0 ]] && grep -q "^PLANEFS_WEB_DIST=${INSTALL_DIR}/apps/web/dist$" "$ENV_FILE"; then
      if [[ ! -d "${INSTALL_DIR}/apps/web/dist" && -d "${INSTALL_DIR}/web-dist" ]]; then
        log "Migrating PLANEFS_WEB_DIST in ${ENV_FILE} -> ${INSTALL_DIR}/web-dist"
        sed -i.bak "s|^PLANEFS_WEB_DIST=${INSTALL_DIR}/apps/web/dist$|PLANEFS_WEB_DIST=${INSTALL_DIR}/web-dist|" "$ENV_FILE"
        rm -f "${ENV_FILE}.bak"
        chown planefs:planefs "$ENV_FILE"
        chmod 0600 "$ENV_FILE"
      fi
    fi
    if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
      log "Configuring Local Telegram Bot API settings in existing ${ENV_FILE}..."
      upsert_env_var "TELEGRAM_API_BASE" "http://127.0.0.1:8081"
      upsert_env_var "PLANEFS_MAX_CHUNK_BYTES" "${chunk_bytes}"
      upsert_env_var "TELEGRAM_LOCAL_FILES_DIR" "${DATA_DIR}/telegram-bot-api:/var/lib/telegram-bot-api:/tmp/telegram-bot-api"
      upsert_env_var "TELEGRAM_LOCAL_PORT" "8081"
      upsert_env_var "TELEGRAM_LOCAL_STAT_PORT" "8082"
      if [[ -n "$TG_API_ID" ]]; then upsert_env_var "TELEGRAM_API_ID" "${TG_API_ID}"; fi
      if [[ -n "$TG_API_HASH" ]]; then upsert_env_var "TELEGRAM_API_HASH" "${TG_API_HASH}"; fi
    fi
    if [[ "$PROFILE" == "fullstack" && "$DRY_RUN" -eq 0 ]]; then
      # Backfill missing gateway sync/slab-key env vars smoothly on upgrade without clobbering user edits
      if ! grep -qE '^PLANEFS_SYNC_BUNDLE=' "$ENV_FILE"; then
        upsert_env_var "PLANEFS_SYNC_BUNDLE" "true"
      fi
      if ! grep -qE '^PLANEFS_URL=' "$ENV_FILE"; then
        upsert_env_var "PLANEFS_URL" "http://127.0.0.1:9000"
      fi
      if ! grep -qE '^PLANEFS_CACHE_DIR=' "$ENV_FILE"; then
        upsert_env_var "PLANEFS_CACHE_DIR" "${DATA_DIR}/cache/gateway"
      fi
      if ! grep -qE '^PLANEFS_ISCSI_SLAB_KEY=' "$ENV_FILE"; then
        upsert_env_var "PLANEFS_ISCSI_SLAB_KEY" "$(openssl rand -hex 32)"
      fi
    fi
    return 0
  fi

  local auth_secret master_key iscsi_slab_key auth_url s3_domains engine_line tg_base tg_chunk_line tg_dirs_line tg_id_line tg_hash_line
  if [[ "$DRY_RUN" -eq 1 ]]; then
    auth_secret="<generated-256bit-hex>"
    master_key="<generated-256bit-hex>"
    iscsi_slab_key="<generated-256bit-hex>"
  else
    auth_secret="$(openssl rand -hex 32)"
    master_key="$(openssl rand -hex 32)"
    iscsi_slab_key="$(openssl rand -hex 32)"
  fi
  auth_url="${DOMAIN:+https://${DOMAIN}}"
  auth_url="${auth_url:-http://localhost:9000}"
  s3_domains="${DOMAIN:-localhost:9000}"
  engine_line="$([[ "$PROFILE" == "fullstack" ]] && echo "PLANEFS_ENGINE_URL=http://127.0.0.1:8080" || echo "# PLANEFS_ENGINE_URL=http://127.0.0.1:8080")"
  if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
    tg_base="http://127.0.0.1:8081"
    tg_chunk_line="PLANEFS_MAX_CHUNK_BYTES=${chunk_bytes}"
    tg_dirs_line="TELEGRAM_LOCAL_FILES_DIR=${DATA_DIR}/telegram-bot-api:/var/lib/telegram-bot-api:/tmp/telegram-bot-api"
    tg_id_line="TELEGRAM_API_ID=${TG_API_ID}"
    tg_hash_line="TELEGRAM_API_HASH=${TG_API_HASH}"
  else
    tg_base="https://api.telegram.org"
    tg_chunk_line="# PLANEFS_MAX_CHUNK_BYTES=67108864"
    tg_dirs_line="# TELEGRAM_LOCAL_FILES_DIR=${DATA_DIR}/telegram-bot-api:/var/lib/telegram-bot-api:/tmp/telegram-bot-api"
    tg_id_line="# TELEGRAM_API_ID="
    tg_hash_line="# TELEGRAM_API_HASH="
  fi

  log "Provisioning fresh 256-bit secrets in ${ENV_FILE} (mode 0600)..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] write ${ENV_FILE} (BETTER_AUTH_URL=${auth_url}, TELEGRAM_API_BASE=${tg_base}, PLANEFS_GATEWAY_HOST=${GATEWAY_BIND_IP})"
    return 0
  fi

  umask 0077
  cat > "$ENV_FILE" <<EOF
NODE_ENV=production
PLANEFS_DEPLOYMENT_PROFILE=systemd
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
PLANEFS_WEB_DIST=${INSTALL_DIR}/web-dist
PLANEFS_TRANSPORT_MODE=telegram
PLANEFS_PASSWORD_ALGO=pbkdf2
PLANEFS_REQUIRE_ENV_SECRETS=1

${engine_line}
PLANEFS_ENGINE_HOST=127.0.0.1
PLANEFS_ENGINE_PORT=8080
PLANEFS_ENGINE_MODE=telegram
PLANEFS_JWKS_URL=http://127.0.0.1:9000/_planefs/api/auth/jwks
TELEGRAM_API_BASE=${tg_base}
${tg_id_line}
${tg_hash_line}
TELEGRAM_LOCAL_PORT=8081
TELEGRAM_LOCAL_STAT_PORT=8082
TELEGRAM_VERBOSITY=1
${tg_chunk_line}
${tg_dirs_line}
PLANEFS_MAX_BODY_BYTES=536870912
RUST_LOG=planefs_engine=info,planefs_gateway=info

PLANEFS_API_URL=http://127.0.0.1:9000
PLANEFS_URL=http://127.0.0.1:9000
PLANEFS_GATEWAY_TOKEN=
PLANEFS_SYNC_BUNDLE=true
PLANEFS_GATEWAY_HOST=${GATEWAY_BIND_IP}
PLANEFS_GATEWAY_HEALTH_PORT=8090
PLANEFS_GATEWAY_CACHE_DIR=${DATA_DIR}/cache/gateway
PLANEFS_CACHE_DIR=${DATA_DIR}/cache/gateway
PLANEFS_ENABLE_NFS=$([[ "$PROFILE" == "fullstack" ]] && echo "true" || echo "false")
PLANEFS_NFS_PORT=2049
PLANEFS_ENABLE_PORTMAP=false
PLANEFS_PORTMAP_PORT=111
PLANEFS_ENABLE_ISCSI=$([[ "$PROFILE" == "fullstack" ]] && echo "true" || echo "false")
PLANEFS_ISCSI_PORT=3260
PLANEFS_ISCSI_WAL_DIR=${DATA_DIR}/wal
PLANEFS_ISCSI_SLAB_KEY=${iscsi_slab_key}
PLANEFS_SMB_WORKGROUP=PLANEFS
PLANEFS_SMB_MIN_PROTOCOL=SMB3_00
PLANEFS_SMB_ENCRYPT=required
PLANEFS_SMB_PORTS="445 1445"
PLANEFS_SMB_SYNC_INTERVAL=15
PLANEFS_SMB_QUIC=0
PLANEFS_MOUNT_CACHE_MODE=writes
PLANEFS_MAX_READAHEAD_MB=32
# Optional cap on uncommitted FUSE/NFS staging bytes on disk (0 = unlimited, e.g. 8589934592 for 8 GiB):
# PLANEFS_MAX_CACHE_BYTES=0
EOF
  chown planefs:planefs "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
}

configure_native_samba() {
  if [[ "$PROFILE" != "fullstack" ]]; then
    return 0
  fi
  if [[ -f /etc/samba/smb.conf && "$BIND_IP_EXPLICIT" -eq 0 ]]; then
    log "Preserving existing /etc/samba/smb.conf during upgrade (pass --bind-ip to regenerate)"
    return 0
  fi
  resolve_bind_addresses
  log "Configuring hardened native Samba SMB 3.1.1 (/etc/samba/smb.conf, interfaces=${SMB_INTERFACES})..."
  run "mkdir -p /etc/samba && touch /etc/samba/shares.conf"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    sed \
      -e "s|\${PLANEFS_SMB_WORKGROUP}|PLANEFS|g" \
      -e "s|\${PLANEFS_SMB_SERVER_STRING}|PlaneFS SMB 3.1.1 Gateway|g" \
      -e "s|\${PLANEFS_SMB_MIN_PROTOCOL}|SMB3_00|g" \
      -e "s|\${PLANEFS_SMB_ENCRYPT}|required|g" \
      -e "s|\${PLANEFS_SMB_PORTS}|445 1445|g" \
      -e "s|\${PLANEFS_SMB_VETO_FILES}|/._*/.DS_Store/Thumbs.db/desktop.ini/|g" \
      -e "s|\${PLANEFS_SMB_LOG_LEVEL}|1|g" \
      -e "s|\${PLANEFS_SMB_SHARES_CONF}|/etc/samba/shares.conf|g" \
      -e "s|\${PLANEFS_SMB_QUIC_BLOCK}|    interfaces = ${SMB_INTERFACES}\n    bind interfaces only = yes|g" \
      "${BUNDLE_SMB_TEMPLATE}" > /etc/samba/smb.conf
  else
    echo "[dry-run] render /etc/samba/smb.conf with interfaces = ${SMB_INTERFACES} (CIDR-safe for WireGuard/Tailscale POINTOPOINT)"
  fi
}

install_services() {
  local has_tg_creds=0
  if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
    if [[ -n "$TG_API_ID" && -n "$TG_API_HASH" ]]; then
      has_tg_creds=1
    elif [[ "$DRY_RUN" -eq 0 && -f "$ENV_FILE" ]] && grep -qE '^TELEGRAM_API_ID=[0-9]+' "$ENV_FILE" && grep -qE '^TELEGRAM_API_HASH=.+' "$ENV_FILE"; then
      has_tg_creds=1
    fi
  fi

  if [[ "$INIT_SYS" == "systemd" ]]; then
    log "Installing hardened systemd units into /etc/systemd/system/..."
    run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs.service' /etc/systemd/system/planefs.service"
    if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
      if [[ "$LOCAL_BOT_API_MODE" == "container" ]]; then
        run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-local-bot-api-container.service' /etc/systemd/system/planefs-local-bot-api.service"
      else
        run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-local-bot-api.service' /etc/systemd/system/planefs-local-bot-api.service"
      fi
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-local-bot-api-gc.service' /etc/systemd/system/planefs-local-bot-api-gc.service"
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-local-bot-api-gc.timer' /etc/systemd/system/planefs-local-bot-api-gc.timer"
    fi
    if [[ "$PROFILE" == "fullstack" ]]; then
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-engine.service' /etc/systemd/system/planefs-engine.service"
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-gateway.service' /etc/systemd/system/planefs-gateway.service"
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-smb-sync.service' /etc/systemd/system/planefs-smb-sync.service"
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-fullstack.target' /etc/systemd/system/planefs-fullstack.target"
    fi
    run "systemctl daemon-reload"
    if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
      run "systemctl enable --now planefs-local-bot-api-gc.timer"
      if [[ "$LOCAL_BOT_API_MODE" != "pending" && "$has_tg_creds" -eq 1 ]]; then
        run "systemctl enable planefs-local-bot-api.service && systemctl restart planefs-local-bot-api.service"
      else
        log "Local Bot API service installed at /etc/systemd/system/planefs-local-bot-api.service (not started yet — set TELEGRAM_API_ID & TELEGRAM_API_HASH in ${ENV_FILE}, then run: sudo systemctl enable --now planefs-local-bot-api)"
      fi
    fi
    if [[ "$PROFILE" == "fullstack" ]]; then
      run "systemctl enable planefs-engine.service planefs.service planefs-gateway.service planefs-smb-sync.service"
      run "systemctl restart planefs-engine.service planefs.service"
      run "systemctl enable --now smbd.service 2>/dev/null || systemctl enable --now smb.service 2>/dev/null || true"
      run "systemctl restart planefs-gateway.service planefs-smb-sync.service"
    else
      run "systemctl enable planefs.service && systemctl restart planefs.service"
    fi
  elif [[ "$INIT_SYS" == "openrc" ]]; then
    log "Installing native Alpine OpenRC services into /etc/init.d/..."
    if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
      run "install -m 0755 '${BUNDLE_SYSTEMD_DIR}/openrc/planefs-local-bot-api.initd' /etc/init.d/planefs-local-bot-api"
      if [[ "$has_tg_creds" -eq 1 ]]; then
        run "rc-update add planefs-local-bot-api default && rc-service planefs-local-bot-api restart"
      else
        log "OpenRC service /etc/init.d/planefs-local-bot-api installed (set TELEGRAM_API_ID & TELEGRAM_API_HASH in ${ENV_FILE}, then run: rc-update add planefs-local-bot-api default && rc-service planefs-local-bot-api start)"
      fi
    fi
    run "install -m 0755 '${BUNDLE_SYSTEMD_DIR}/openrc/planefs.initd' /etc/init.d/planefs"
    run "rc-update add planefs default && rc-service planefs restart"
    if [[ "$PROFILE" == "fullstack" ]]; then
      run "install -m 0755 '${BUNDLE_SYSTEMD_DIR}/openrc/planefs-engine.initd' /etc/init.d/planefs-engine"
      run "install -m 0755 '${BUNDLE_SYSTEMD_DIR}/openrc/planefs-gateway.initd' /etc/init.d/planefs-gateway"
      run "install -m 0755 '${BUNDLE_SYSTEMD_DIR}/openrc/planefs-smb-sync.initd' /etc/init.d/planefs-smb-sync"
      run "rc-update add planefs-engine default && rc-service planefs-engine restart"
      run "rc-update add samba default 2>/dev/null || true"
      run "rc-service samba restart 2>/dev/null || true"
      run "rc-update add planefs-gateway default && rc-service planefs-gateway restart"
      run "rc-update add planefs-smb-sync default && rc-service planefs-smb-sync restart"
    fi
  else
    log "No systemd or OpenRC detected; unit templates are under ${BUNDLE_SYSTEMD_DIR}/units and ${BUNDLE_SYSTEMD_DIR}/openrc."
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
      sed "s|storage\.example\.com|${host_label}|g" "${BUNDLE_SYSTEMD_DIR}/proxy/Caddyfile.example" > /etc/caddy/Caddyfile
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
    if [[ -d /etc/nginx/sites-available ]]; then
      nginx_dir="/etc/nginx/sites-available"
    fi
    if [[ "$DRY_RUN" -eq 0 ]]; then
      sed "s|storage\.example\.com|${host_label}|g" "${BUNDLE_SYSTEMD_DIR}/proxy/nginx.conf.example" > "${nginx_dir}/planefs.conf"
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
create_user_and_dirs
if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
  build_and_install_from_source
else
  install_prebuilt_release
fi
prepare_local_bot_api_runtime
provision_env_file
configure_native_samba
install_services
configure_proxy

PUBLIC_BASE="http://localhost:9000"
if [[ -n "$DOMAIN" ]]; then
  PUBLIC_BASE="https://${DOMAIN}"
fi

cat <<EOF

====================================================================
PlaneFS Bare-Metal (${PROFILE} | ${INSTALL_MODE} | ${RESOLVED_VERSION}) ready!
====================================================================
  Binaries:     /usr/local/bin/planefs-server, /usr/local/bin/planefs
  Console UI:   ${PUBLIC_BASE}/_planefs/
  WebDAV Root:  ${PUBLIC_BASE}/_planefs/dav/
  S3 Endpoint:  ${PUBLIC_BASE}/
  Config File:  ${ENV_FILE} (mode 0600 — BACK UP MASTER_ENCRYPTION_KEY!)
$(if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
  echo "  Local BotAPI: http://127.0.0.1:8081 (${LOCAL_BOT_API_MODE}, ${CHUNK_SIZE_MB} MiB chunks, hourly cache GC)"
fi)

Next steps:
  1. Open Console UI -> create Super Admin -> configure Telegram Bot + Channel.
  2. $([[ "$PROFILE" == "fullstack" ]] && echo "Mint an instance_admin API token (pfs_mgmt_...) in Console -> Access & Keys, set PLANEFS_GATEWAY_TOKEN in ${ENV_FILE}, and restart planefs-gateway & planefs-smb-sync." || echo "To upgrade later, just re-run this installer (downloads & verifies the latest GitHub Release atomically).")
$(if [[ "$LOCAL_BOT_API" -eq 1 ]]; then
  echo "  3. If migrating existing bots from api.telegram.org, click 'Migrate to Local Bot API (Cloud logOut)' in Console -> Telegram -> Bot Pool (or run: planefs telegram logout-cloud)."
fi)
EOF
