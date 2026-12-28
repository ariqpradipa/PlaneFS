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
#   sudo ./deploy/systemd/install.sh --version v0.3.1 --profile minimal --domain storage.example.com --proxy caddy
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

# Resolved paths populated during install_prebuilt_release or build_and_install_from_source
BUNDLE_SYSTEMD_DIR=""
BUNDLE_SMB_TEMPLATE=""
RESOLVED_VERSION=""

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
    1. Publish a release tag first (e.g. git tag v0.3.1 && git push origin v0.3.1)
    2. Pin a specific release tag:   --version v0.3.1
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

provision_env_file() {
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
    return 0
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
    echo "[dry-run] write ${ENV_FILE} (BETTER_AUTH_URL=${auth_url}, PLANEFS_WEB_DIST=${INSTALL_DIR}/web-dist, PLANEFS_GATEWAY_HOST=${BIND_IP})"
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
TELEGRAM_API_BASE=https://api.telegram.org
# Optional Local Bot API Server tuning (public api.telegram.org is always clamped to 16 MiB):
# PLANEFS_MAX_CHUNK_BYTES=67108864
# TELEGRAM_LOCAL_FILES_DIR=/var/lib/telegram-bot-api:/tmp/telegram-bot-api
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
  if [[ -f /etc/samba/smb.conf && "$BIND_IP_EXPLICIT" -eq 0 ]]; then
    log "Preserving existing /etc/samba/smb.conf during upgrade (pass --bind-ip to regenerate)"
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
      "${BUNDLE_SMB_TEMPLATE}" > /etc/samba/smb.conf
  else
    echo "[dry-run] render /etc/samba/smb.conf bound strictly to ${BIND_IP} + lo"
  fi
}

install_services() {
  if [[ "$INIT_SYS" == "systemd" ]]; then
    log "Installing hardened systemd units into /etc/systemd/system/..."
    run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs.service' /etc/systemd/system/planefs.service"
    if [[ "$PROFILE" == "fullstack" ]]; then
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-engine.service' /etc/systemd/system/planefs-engine.service"
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-gateway.service' /etc/systemd/system/planefs-gateway.service"
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-smb-sync.service' /etc/systemd/system/planefs-smb-sync.service"
      run "install -m 0644 '${BUNDLE_SYSTEMD_DIR}/units/planefs-fullstack.target' /etc/systemd/system/planefs-fullstack.target"
    fi
    run "systemctl daemon-reload"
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

Next steps:
  1. Open Console UI -> create Super Admin -> configure Telegram Bot + Channel.
  2. $([[ "$PROFILE" == "fullstack" ]] && echo "Mint an instance_admin API token (pfs_mgmt_...) in Console -> Access & Keys, set PLANEFS_GATEWAY_TOKEN in ${ENV_FILE}, and restart planefs-gateway & planefs-smb-sync." || echo "To upgrade later, just re-run this installer (downloads & verifies the latest GitHub Release atomically).")
EOF
