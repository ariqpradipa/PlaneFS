//! `planefs-gateway` multi-protocol enterprise storage gateway daemon.
//!
//! Runs configurable combinations of:
//! - Pure-Rust Single-Port NFSv3 (+ optional RFC 9289 TLS 1.3 / mTLS + optional PORTMAP v2)
//! - Pure-Rust Tokio iSCSI Target (mandatory NVMe WAL + Log-Structured CoW PFENC1 Slabs + Mutual CHAP)
//! - Lightweight HTTP `/health` & `/metrics` observability server
//! - Config sourced from CLI/env, JSON file (`--config`), OR PlaneFS `/_planefs/api/v1/gateways/sync-bundle`!

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use clap::Parser;
use ipnet::IpNet;
use planefs_engine::crypto::normalize_master_key;
use planefs_engine::iscsi::{
    BlockStoreConfig, ChapCredentials, CowPfencBlockStore, IscsiTargetConfig, IscsiTargetServer,
    MemorySlabBackend, PlaneFsHttpSlabBackend, SlabBackend, TargetLunConfig,
};
use planefs_engine::nfs::{
    build_nfs_tls_server_config, spawn_portmap_server, NfsServer, NfsServerConfig,
};
use planefs_engine::vfs::backend::{
    MemoryVfsBackend, PlaneFsHttpBackend, PlaneFsHttpBackendConfig, VfsBackend,
};
use planefs_engine::vfs::{CacheMode, PlaneFsVfs, VfsConfig};
use serde::Deserialize;
use serde_json::json;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "planefs-gateway",
    version,
    about = "PlaneFS Unified Multi-Protocol Storage Gateway (NFSv3+TLS, PORTMAP, iSCSI+PFENC1 WAL)"
)]
struct Args {
    /// Optional JSON config file specifying NFS exports and iSCSI LUNs
    #[arg(long, env = "PLANEFS_GATEWAY_CONFIG")]
    config: Option<PathBuf>,

    /// PlaneFS control-plane URL (for HTTP backend & optional /_planefs/api/v1/gateways/sync-bundle).
    /// Reads PLANEFS_URL or falls back to PLANEFS_API_URL.
    #[arg(long, visible_alias = "api-url", env = "PLANEFS_URL")]
    url: Option<String>,

    /// Scoped gateway Bearer token.
    /// Reads PLANEFS_TOKEN or falls back to PLANEFS_GATEWAY_TOKEN.
    #[arg(long, env = "PLANEFS_TOKEN", default_value = "")]
    token: String,

    /// Fetch gateway exports/LUNs dynamically from `/_planefs/api/v1/gateways/sync-bundle`
    #[arg(long, env = "PLANEFS_SYNC_BUNDLE", default_value_t = false)]
    sync_bundle: bool,

    /// Default gateway bind host when using Docker Compose enable/port env vars
    #[arg(long, env = "PLANEFS_GATEWAY_HOST", default_value = "0.0.0.0")]
    gateway_host: String,

    /// Enable NFSv3 server using PLANEFS_GATEWAY_HOST:PLANEFS_NFS_PORT (Docker Compose convenience)
    #[arg(long, env = "PLANEFS_ENABLE_NFS", default_value_t = false)]
    enable_nfs: bool,

    /// Default NFS port when using --enable-nfs
    #[arg(long, env = "PLANEFS_NFS_PORT", default_value_t = 2049)]
    nfs_port: u16,

    /// Enable optional PORTMAP v2 responder using PLANEFS_GATEWAY_HOST:PLANEFS_PORTMAP_PORT
    #[arg(long, env = "PLANEFS_ENABLE_PORTMAP", default_value_t = false)]
    enable_portmap: bool,

    /// Default PORTMAP port when using --enable-portmap
    #[arg(long, env = "PLANEFS_PORTMAP_PORT", default_value_t = 111)]
    portmap_port: u16,

    /// Enable iSCSI target using PLANEFS_GATEWAY_HOST:PLANEFS_ISCSI_PORT (Docker Compose convenience)
    #[arg(long, env = "PLANEFS_ENABLE_ISCSI", default_value_t = false)]
    enable_iscsi: bool,

    /// Default iSCSI port when using --enable-iscsi
    #[arg(long, env = "PLANEFS_ISCSI_PORT", default_value_t = 3260)]
    iscsi_port: u16,

    /// Directory for per-LUN NVMe WAL files when syncing multiple LUNs
    #[arg(long, env = "PLANEFS_ISCSI_WAL_DIR")]
    iscsi_wal_dir: Option<PathBuf>,

    /// NFSv3 + MOUNTv3 single-port bind address (e.g. 0.0.0.0:2049)
    #[arg(long, env = "PLANEFS_NFS_BIND")]
    nfs_bind: Option<SocketAddr>,

    /// NFSv3 export path (e.g. /media)
    #[arg(long, env = "PLANEFS_NFS_EXPORT", default_value = "/planefs")]
    nfs_export: String,

    /// NFSv3 backing PlaneFS bucket
    #[arg(long, env = "PLANEFS_NFS_BUCKET", default_value = "default")]
    nfs_bucket: String,

    /// NFSv3 read-only export
    #[arg(long, env = "PLANEFS_NFS_READ_ONLY", default_value_t = false)]
    nfs_read_only: bool,

    /// NFSv3 RFC 9289 TLS server certificate PEM path
    #[arg(long, env = "PLANEFS_NFS_TLS_CERT")]
    nfs_tls_cert: Option<PathBuf>,

    /// NFSv3 RFC 9289 TLS server private key PEM path
    #[arg(long, env = "PLANEFS_NFS_TLS_KEY")]
    nfs_tls_key: Option<PathBuf>,

    /// Optional mTLS client CA PEM path for NFSv3 RFC 9289
    #[arg(long, env = "PLANEFS_NFS_TLS_CA")]
    nfs_tls_ca: Option<PathBuf>,

    /// Optional PORTMAP v2 TCP/UDP bind address (e.g. 0.0.0.0:111)
    #[arg(long, env = "PLANEFS_PORTMAP_BIND")]
    portmap_bind: Option<SocketAddr>,

    /// iSCSI target bind address (e.g. 0.0.0.0:3260)
    #[arg(long, env = "PLANEFS_ISCSI_BIND")]
    iscsi_bind: Option<SocketAddr>,

    /// iSCSI target IQN
    #[arg(
        long,
        env = "PLANEFS_ISCSI_IQN",
        default_value = "iqn.2026-01.io.planefs:lun0"
    )]
    iscsi_iqn: String,

    /// iSCSI LUN identifier
    #[arg(long, env = "PLANEFS_ISCSI_LUN_ID", default_value = "lun0")]
    iscsi_lun_id: String,

    /// iSCSI LUN virtual size in MiB
    #[arg(long, env = "PLANEFS_ISCSI_SIZE_MIB", default_value_t = 1024)]
    iscsi_size_mib: u64,

    /// iSCSI LUN logical sector size in bytes (512 or 4096)
    #[arg(long, env = "PLANEFS_ISCSI_SECTOR_SIZE", default_value_t = 512)]
    iscsi_sector_size: u32,

    /// Mandatory local NVMe WAL file path for RW iSCSI LUN
    #[arg(long, env = "PLANEFS_ISCSI_WAL_PATH")]
    iscsi_wal_path: Option<PathBuf>,

    /// Optional iSCSI CHAP username (initiator auth)
    #[arg(long, env = "PLANEFS_ISCSI_CHAP_USER")]
    iscsi_chap_user: Option<String>,

    /// Optional iSCSI CHAP secret (initiator auth)
    #[arg(long, env = "PLANEFS_ISCSI_CHAP_SECRET")]
    iscsi_chap_secret: Option<String>,

    /// Optional Mutual CHAP target username
    #[arg(long, env = "PLANEFS_ISCSI_MUTUAL_USER")]
    iscsi_mutual_user: Option<String>,

    /// Optional Mutual CHAP target secret
    #[arg(long, env = "PLANEFS_ISCSI_MUTUAL_SECRET")]
    iscsi_mutual_secret: Option<String>,

    /// Slab encryption key material (64 hex chars or passphrase; never logs).
    /// Falls back to MASTER_ENCRYPTION_KEY if unset; fails closed unless PLANEFS_ALLOW_INSECURE_DEV=1.
    #[arg(long, env = "PLANEFS_ISCSI_SLAB_KEY")]
    iscsi_slab_key: Option<String>,

    /// Local cache/staging root directory (falls back to PLANEFS_GATEWAY_CACHE_DIR)
    #[arg(long, env = "PLANEFS_CACHE_DIR")]
    cache_dir: Option<PathBuf>,

    /// Maximum uncommitted NFS staging cache bytes on disk (0 = unlimited)
    #[arg(long, env = "PLANEFS_MAX_CACHE_BYTES", default_value_t = 0)]
    max_cache_bytes: u64,

    /// Maximum in-RAM NFS sequential read-ahead cache in MiB
    #[arg(long, env = "PLANEFS_MAX_READAHEAD_MB", default_value_t = 32)]
    max_readahead_mb: usize,

    /// Force synchronous remote upload on NFS COMMIT3/FILE_SYNC instead of non-blocking async writeback
    #[arg(long, env = "PLANEFS_SYNC_FLUSH", default_value_t = false)]
    sync_flush: bool,

    /// Post-write settle delay in milliseconds for async NFS writeback
    #[arg(long, env = "PLANEFS_WRITEBACK_DELAY_MS", default_value_t = 1500)]
    writeback_delay_ms: u64,

    /// Override POSIX directory mode exposed over NFSv3 in octal (defaults to 0777 RW / 0555 RO)
    #[arg(long, env = "PLANEFS_NFS_DIR_MODE", value_parser = parse_octal_mode)]
    nfs_dir_mode: Option<u32>,

    /// Override POSIX file mode exposed over NFSv3 in octal (defaults to 0666 RW / 0444 RO)
    #[arg(long, env = "PLANEFS_NFS_FILE_MODE", value_parser = parse_octal_mode)]
    nfs_file_mode: Option<u32>,

    /// Lightweight admin HTTP bind address for `/health` and `/metrics`
    #[arg(long, env = "PLANEFS_ADMIN_BIND")]
    admin_bind: Option<SocketAddr>,

    /// Admin health HTTP port fallback (used with PLANEFS_GATEWAY_HOST in Docker Compose)
    #[arg(long, env = "PLANEFS_GATEWAY_HEALTH_PORT", default_value_t = 8090)]
    health_port: u16,
}

fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
    u32::from_str_radix(trimmed, 8)
        .map(|m| m & 0o7777)
        .map_err(|_| format!("invalid octal mode '{raw}' (expected e.g. 0777 or 0666)"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlPlaneSyncBundle {
    #[serde(default)]
    generated_at: Option<String>,
    #[serde(default)]
    nfs_exports: Vec<ControlPlaneNfsExport>,
    #[serde(default)]
    iscsi_luns: Vec<ControlPlaneIscsiLun>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlPlaneNfsExport {
    export_path: String,
    bucket: String,
    #[serde(default)]
    organization_id: Option<String>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    portmap_compat: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlPlaneIscsiLun {
    id: String,
    iqn: String,
    bucket: String,
    size_bytes: u64,
    #[serde(default)]
    logical_block_size: Option<u32>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    allowed_initiator_iqns: Vec<String>,
    #[serde(default)]
    allowed_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    chap_credentials: Vec<ControlPlaneChapCred>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlPlaneChapCred {
    username: String,
    initiator_secret: String,
    #[serde(default)]
    target_secret: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
struct GatewayBundleConfig {
    #[serde(default)]
    nfs: Option<NfsBundleConfig>,
    #[serde(default)]
    iscsi_luns: Vec<IscsiLunBundleConfig>,
}

#[derive(Debug, Deserialize)]
struct NfsBundleConfig {
    bind: SocketAddr,
    export_path: String,
    bucket: String,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    portmap_bind: Option<SocketAddr>,
}

#[derive(Debug, Deserialize)]
struct IscsiLunBundleConfig {
    target_iqn: String,
    lun_id: String,
    bucket: String,
    size_mib: u64,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    sector_size: Option<u32>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    wal_path: Option<PathBuf>,
    #[serde(default)]
    chap_user: Option<String>,
    #[serde(default)]
    chap_secret: Option<String>,
    #[serde(default)]
    mutual_user: Option<String>,
    #[serde(default)]
    mutual_secret: Option<String>,
    #[serde(default)]
    allowed_initiators: Vec<String>,
    #[serde(default)]
    allowed_cidrs: Vec<String>,
}

struct GatewayMetricsState {
    started_at: Instant,
    nfs_addr: Option<SocketAddr>,
    portmap_addr: Option<SocketAddr>,
    iscsi_addr: Option<SocketAddr>,
    nfs_tls_enabled: bool,
    luns: Vec<Arc<CowPfencBlockStore>>,
}

async fn admin_health(State(st): State<Arc<GatewayMetricsState>>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "service": "planefs-gateway",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": st.started_at.elapsed().as_secs(),
        "nfs_listen": st.nfs_addr.map(|a| a.to_string()),
        "nfs_tls_enabled": st.nfs_tls_enabled,
        "portmap_listen": st.portmap_addr.map(|a| a.to_string()),
        "iscsi_listen": st.iscsi_addr.map(|a| a.to_string()),
        "iscsi_luns_count": st.luns.len(),
    }))
}

async fn admin_metrics(State(st): State<Arc<GatewayMetricsState>>) -> impl IntoResponse {
    let mut lun_telemetry = Vec::with_capacity(st.luns.len());
    for lun in &st.luns {
        lun_telemetry.push(lun.telemetry().await);
    }
    Json(json!({
        "uptime_secs": st.started_at.elapsed().as_secs(),
        "iscsi_luns": lun_telemetry,
    }))
}

async fn fetch_sync_bundle(
    url: &str,
    token: &str,
    default_nfs_bind: Option<SocketAddr>,
    default_portmap_bind: Option<SocketAddr>,
    wal_dir: Option<&PathBuf>,
) -> Result<GatewayBundleConfig, String> {
    let endpoint = format!(
        "{}/_planefs/api/v1/gateways/sync-bundle",
        url.trim_end_matches('/')
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(&endpoint)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| format!("failed to fetch sync-bundle: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "sync-bundle endpoint returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    let raw = resp
        .text()
        .await
        .map_err(|e| format!("failed to read sync-bundle body: {e}"))?;

    // Prefer Control Plane GatewaySyncBundleDTO (camelCase: generatedAt, nfsExports, iscsiLuns)
    if let Ok(cp) = serde_json::from_str::<ControlPlaneSyncBundle>(&raw) {
        if cp.generated_at.is_some() || !cp.nfs_exports.is_empty() || !cp.iscsi_luns.is_empty() {
            let mut out = GatewayBundleConfig::default();
            if let (Some(bind), Some(exp)) = (
                default_nfs_bind,
                cp.nfs_exports.into_iter().find(|e| e.enabled),
            ) {
                out.nfs = Some(NfsBundleConfig {
                    bind,
                    export_path: exp.export_path,
                    bucket: exp.bucket,
                    tenant_id: exp.organization_id,
                    read_only: exp.read_only,
                    portmap_bind: if exp.portmap_compat {
                        default_portmap_bind
                    } else {
                        None
                    },
                });
            }
            for lun in cp.iscsi_luns.into_iter().filter(|l| l.enabled) {
                let first_chap = lun.chap_credentials.into_iter().next();
                let wal_path = if lun.read_only {
                    None
                } else {
                    wal_dir.map(|d| d.join(format!("{}.wal", lun.id)))
                };
                out.iscsi_luns.push(IscsiLunBundleConfig {
                    target_iqn: lun.iqn,
                    lun_id: lun.id,
                    bucket: lun.bucket,
                    size_mib: (lun.size_bytes / (1024 * 1024)).max(16),
                    size_bytes: Some(lun.size_bytes),
                    sector_size: lun.logical_block_size,
                    read_only: lun.read_only,
                    wal_path,
                    chap_user: first_chap.as_ref().map(|c| c.username.clone()),
                    chap_secret: first_chap.as_ref().map(|c| c.initiator_secret.clone()),
                    mutual_user: first_chap.as_ref().map(|c| c.username.clone()),
                    mutual_secret: first_chap.and_then(|c| c.target_secret),
                    allowed_initiators: lun.allowed_initiator_iqns,
                    allowed_cidrs: lun.allowed_cidrs,
                });
            }
            return Ok(out);
        }
    }

    serde_json::from_str::<GatewayBundleConfig>(&raw)
        .map_err(|e| format!("invalid sync-bundle JSON: {e}"))
}

async fn fetch_sync_bundle_with_retry(
    url: &str,
    token: &str,
    default_nfs_bind: Option<SocketAddr>,
    default_portmap_bind: Option<SocketAddr>,
    wal_dir: Option<&PathBuf>,
) -> Result<GatewayBundleConfig, String> {
    let mut last_err = String::new();
    for attempt in 1..=10 {
        match fetch_sync_bundle(
            url,
            token,
            default_nfs_bind,
            default_portmap_bind,
            wal_dir,
        )
        .await
        {
            Ok(bundle) => return Ok(bundle),
            Err(e) => {
                last_err = e;
                // Don't retry on hard auth failures (401/403)
                if last_err.contains("HTTP 401") || last_err.contains("HTTP 403") {
                    break;
                }
                if attempt < 10 {
                    let delay_ms = (500 * attempt).min(2_000) as u64;
                    warn!(
                        attempt,
                        delay_ms,
                        error = %last_err,
                        "control-plane sync-bundle not ready yet; retrying"
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
    Err(last_err)
}

fn resolve_iscsi_slab_key(cli_key: Option<&str>) -> Result<String, String> {
    if let Some(k) = cli_key.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(k.to_string());
    }
    if let Ok(mk) = std::env::var("MASTER_ENCRYPTION_KEY") {
        let trimmed = mk.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if std::env::var("PLANEFS_ALLOW_INSECURE_DEV").ok().as_deref() == Some("1") {
        warn!("PLANEFS_ISCSI_SLAB_KEY unset; using insecure dev fallback because PLANEFS_ALLOW_INSECURE_DEV=1");
        return Ok("planefs-gateway-dev-slab-key".to_string());
    }
    Err(
        "PLANEFS_ISCSI_SLAB_KEY (or MASTER_ENCRYPTION_KEY) is required for iSCSI PFENC1 slab encryption. Refusing to start with a hardcoded dev key!"
            .to_string(),
    )
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("planefs_gateway=info,planefs_engine=info")),
        )
        .init();

    let args = Args::parse();
    let effective_url = args
        .url
        .clone()
        .or_else(|| std::env::var("PLANEFS_API_URL").ok().filter(|s| !s.trim().is_empty()));
    let effective_token = if !args.token.trim().is_empty() {
        args.token.clone()
    } else {
        std::env::var("PLANEFS_GATEWAY_TOKEN").unwrap_or_default()
    };
    let effective_cache_dir = args
        .cache_dir
        .clone()
        .or_else(|| std::env::var("PLANEFS_GATEWAY_CACHE_DIR").ok().filter(|s| !s.trim().is_empty()).map(PathBuf::from));
    let effective_nfs_bind = args.nfs_bind.or_else(|| {
        if args.enable_nfs {
            format!("{}:{}", args.gateway_host, args.nfs_port).parse().ok()
        } else {
            None
        }
    });
    let effective_portmap_bind = args.portmap_bind.or_else(|| {
        if args.enable_portmap {
            format!("{}:{}", args.gateway_host, args.portmap_port).parse().ok()
        } else {
            None
        }
    });
    let effective_iscsi_bind = args.iscsi_bind.or_else(|| {
        if args.enable_iscsi {
            format!("{}:{}", args.gateway_host, args.iscsi_port).parse().ok()
        } else {
            None
        }
    });
    let effective_admin_bind: SocketAddr = args.admin_bind.unwrap_or_else(|| {
        format!("{}:{}", args.gateway_host, args.health_port)
            .parse()
            .unwrap_or_else(|_| "0.0.0.0:8090".parse().expect("valid default admin bind"))
    });
    let effective_wal_path = args.iscsi_wal_path.clone().or_else(|| {
        args.iscsi_wal_dir
            .as_ref()
            .map(|d| d.join(format!("{}.wal", args.iscsi_lun_id)))
    });

    let cache_root = effective_cache_dir
        .unwrap_or_else(|| std::env::temp_dir().join("planefs-gateway-cache"));
    std::fs::create_dir_all(&cache_root)?;
    if let Some(ref wd) = args.iscsi_wal_dir {
        std::fs::create_dir_all(wd)?;
    }

    let should_sync = args.sync_bundle
        || (args.config.is_none() && effective_url.is_some() && !effective_token.is_empty());

    let mut bundle = if let Some(ref cfg_path) = args.config {
        let raw = std::fs::read_to_string(cfg_path)?;
        serde_json::from_str::<GatewayBundleConfig>(&raw)?
    } else if should_sync {
        if effective_token.trim().is_empty() {
            warn!("PLANEFS_SYNC_BUNDLE is enabled, but PLANEFS_TOKEN / PLANEFS_GATEWAY_TOKEN is empty; skipping protocol listeners until a scoped instance_admin token is configured");
            GatewayBundleConfig::default()
        } else {
            let url = effective_url
                .as_deref()
                .ok_or("--url / PLANEFS_API_URL is required with --sync-bundle")?;
            match fetch_sync_bundle_with_retry(
                url,
                &effective_token,
                effective_nfs_bind,
                effective_portmap_bind,
                args.iscsi_wal_dir.as_ref(),
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    warn!(error = %e, "sync-bundle fetch failed after retries; refusing to fabricate insecure default exports/LUNs");
                    GatewayBundleConfig::default()
                }
            }
        }
    } else {
        GatewayBundleConfig::default()
    };

    // Merge static CLI/env defaults ONLY when NOT running in control-plane sync-bundle mode
    // (prevents fabricating phantom bucket="default" NFS exports or unauthenticated iSCSI lun0!).
    if !should_sync {
        if bundle.nfs.is_none() {
            if let Some(nfs_bind) = effective_nfs_bind {
                bundle.nfs = Some(NfsBundleConfig {
                    bind: nfs_bind,
                    export_path: args.nfs_export.clone(),
                    bucket: args.nfs_bucket.clone(),
                    tenant_id: Some("gateway".to_string()),
                    read_only: args.nfs_read_only,
                    portmap_bind: effective_portmap_bind,
                });
            }
        }

        if effective_iscsi_bind.is_some()
            && bundle.iscsi_luns.is_empty()
            && effective_wal_path.is_some()
        {
            bundle.iscsi_luns.push(IscsiLunBundleConfig {
                target_iqn: args.iscsi_iqn.clone(),
                lun_id: args.iscsi_lun_id.clone(),
                bucket: args.nfs_bucket.clone(),
                size_mib: args.iscsi_size_mib,
                size_bytes: None,
                sector_size: Some(args.iscsi_sector_size),
                read_only: false,
                wal_path: effective_wal_path.clone(),
                chap_user: args.iscsi_chap_user.clone(),
                chap_secret: args.iscsi_chap_secret.clone(),
                mutual_user: args.iscsi_mutual_user.clone(),
                mutual_secret: args.iscsi_mutual_secret.clone(),
                allowed_initiators: Vec::new(),
                allowed_cidrs: Vec::new(),
            });
        }
    } else {
        if effective_nfs_bind.is_some() && bundle.nfs.is_none() {
            info!("NFS enabled, but 0 enabled NFS exports in control-plane sync-bundle");
        }
        if effective_iscsi_bind.is_some() && bundle.iscsi_luns.is_empty() {
            info!("iSCSI enabled, but 0 enabled iSCSI LUNs in control-plane sync-bundle");
        }
    }

    let mut active_vfs: Option<Arc<PlaneFsVfs>> = None;
    let mut nfs_handle = None;
    let mut portmap_handle = None;
    let mut nfs_tls_enabled = false;

    // 1. Optional NFSv3 (+ RFC 9289 TLS + PORTMAP v2)
    if let Some(nfs_cfg) = bundle.nfs {
        let vfs_backend: Arc<dyn VfsBackend> = if let Some(ref base_url) = effective_url {
            Arc::new(PlaneFsHttpBackend::new(PlaneFsHttpBackendConfig {
                base_url: base_url.clone(),
                bearer_token: effective_token.clone(),
                bucket: nfs_cfg.bucket.clone(),
                timeout: Duration::from_secs(300),
            })?)
        } else {
            Arc::new(MemoryVfsBackend::new())
        };

        let mut vcfg = VfsConfig::with_staging_dir(&nfs_cfg.bucket, cache_root.join("nfs-vfs"));
        vcfg.read_only = nfs_cfg.read_only;
        vcfg.cache_mode = CacheMode::Writes;
        vcfg.max_staging_bytes = args.max_cache_bytes;
        vcfg.max_readahead_cache_bytes = args.max_readahead_mb.max(1) * 1024 * 1024;
        vcfg.async_writeback = !args.sync_flush;
        vcfg.writeback_delay = Duration::from_millis(args.writeback_delay_ms);
        vcfg.dir_mode = args
            .nfs_dir_mode
            .unwrap_or(if nfs_cfg.read_only { 0o555 } else { 0o777 });
        vcfg.file_mode = args
            .nfs_file_mode
            .unwrap_or(if nfs_cfg.read_only { 0o444 } else { 0o666 });
        vcfg.force_mode_bits = true;
        let vfs = Arc::new(PlaneFsVfs::open(vfs_backend, vcfg)?);

        let mut scfg = NfsServerConfig::new(
            nfs_cfg.bind,
            &nfs_cfg.export_path,
            nfs_cfg.tenant_id.as_deref().unwrap_or("default"),
            &nfs_cfg.bucket,
        );
        scfg.read_only = nfs_cfg.read_only;

        if let (Some(ref cert_p), Some(ref key_p)) = (&args.nfs_tls_cert, &args.nfs_tls_key) {
            let cert_pem = std::fs::read(cert_p)?;
            let key_pem = std::fs::read(key_p)?;
            let ca_pem = match &args.nfs_tls_ca {
                Some(p) => Some(std::fs::read(p)?),
                None => None,
            };
            scfg.tls_config = Some(build_nfs_tls_server_config(
                &cert_pem,
                &key_pem,
                ca_pem.as_deref(),
            )?);
            nfs_tls_enabled = true;
        }

        let handle = NfsServer::new(Arc::clone(&vfs), scfg).spawn().await?;
        let nfs_port = handle.local_addr.port();

        // Event-driven bounded-concurrency async writeback pool drains COMMIT3/UNSTABLE writes
        // cleanly without ever stalling NFSv3 RPC replies on multi-GB Telegram uploads!
        let _vfs_flusher = vfs.spawn_writeback_worker();

        if let Some(pmap_addr) = nfs_cfg.portmap_bind {
            let pm = spawn_portmap_server(pmap_addr, Some(pmap_addr), nfs_port).await?;
            info!(tcp = %pm.tcp_addr, nfs_port, "PORTMAP v2 responder active");
            portmap_handle = Some(pm);
        }

        active_vfs = Some(vfs);
        nfs_handle = Some(handle);
    }

    // 2. Optional iSCSI Target (Mandatory NVMe WAL + CoW PFENC1 Slabs)
    let mut iscsi_stores: Vec<Arc<CowPfencBlockStore>> = Vec::new();
    let mut iscsi_handle = None;
    if let Some(iscsi_bind) = effective_iscsi_bind {
        if !bundle.iscsi_luns.is_empty() {
            let raw_slab_key = resolve_iscsi_slab_key(args.iscsi_slab_key.as_deref())?;
            let slab_dek = normalize_master_key(&raw_slab_key);
            let mut target_luns = Vec::new();

            for lun in bundle.iscsi_luns {
                let slab_backend: Arc<dyn SlabBackend> = if let Some(ref base_url) = effective_url {
                    let http = Arc::new(PlaneFsHttpBackend::new(PlaneFsHttpBackendConfig {
                        base_url: base_url.clone(),
                        bearer_token: effective_token.clone(),
                        bucket: lun.bucket.clone(),
                        timeout: Duration::from_secs(300),
                    })?);
                    Arc::new(PlaneFsHttpSlabBackend::new(http))
                } else {
                    Arc::new(MemorySlabBackend::new())
                };

                let total_size_bytes = lun
                    .size_bytes
                    .filter(|&b| b > 0)
                    .unwrap_or_else(|| lun.size_mib * 1024 * 1024);
                let mut bcfg = BlockStoreConfig::new(
                    &lun.lun_id,
                    total_size_bytes,
                    lun.wal_path.clone(),
                    slab_dek,
                );
                if let Some(ss) = lun.sector_size {
                    if ss >= 512 && (65_536u32).is_multiple_of(ss) {
                        bcfg.sector_size = ss;
                    } else {
                        warn!(
                            lun = %lun.lun_id,
                            requested_sector_size = ss,
                            "ignoring unsupported logicalBlockSize; falling back to 512"
                        );
                    }
                }
                bcfg.read_only = lun.read_only;
                bcfg.bucket_id = lun.bucket.clone();

                let store = Arc::new(CowPfencBlockStore::open(bcfg, slab_backend)?);
                iscsi_stores.push(Arc::clone(&store));

                let chap = match (lun.chap_user, lun.chap_secret) {
                    (Some(u), Some(s)) => Some(ChapCredentials {
                        initiator_username: u,
                        initiator_secret: s,
                        mutual_username: lun.mutual_user,
                        mutual_secret: lun.mutual_secret,
                    }),
                    _ => None,
                };
                let allowed_cidrs: Vec<IpNet> = lun
                    .allowed_cidrs
                    .iter()
                    .filter_map(|c| c.parse::<IpNet>().ok())
                    .collect();

                target_luns.push(TargetLunConfig {
                    target_iqn: lun.target_iqn,
                    store,
                    chap,
                    allowed_initiators: lun.allowed_initiators,
                    allowed_cidrs,
                });
            }

            let handle = IscsiTargetServer::new(IscsiTargetConfig {
                bind_addr: iscsi_bind,
                advertise_addr: None,
                targets: target_luns,
            })
            .spawn()
            .await?;
            iscsi_handle = Some(handle);

            // Periodic background iSCSI slab flusher keeps dirty RAM & local NVMe WAL bounded
            // during continuous VM/block writes while SCSI WRITE/SYNC_CACHE stay < 1 ms!
            let bg_luns = iscsi_stores.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(5));
                loop {
                    interval.tick().await;
                    for lun in &bg_luns {
                        if lun.is_read_only() {
                            continue;
                        }
                        if let Err(e) = lun.flush_if_needed(16 * 1024 * 1024, 0.5).await {
                            warn!(
                                lun = %lun.lun_id(),
                                error = %e,
                                "background iSCSI slab flush failed; will retry"
                            );
                        }
                    }
                }
            });
        }
    }

    // 3. Lightweight Admin HTTP `/health` & `/metrics`
    let metrics_state = Arc::new(GatewayMetricsState {
        started_at: Instant::now(),
        nfs_addr: nfs_handle.as_ref().map(|h| h.local_addr),
        portmap_addr: portmap_handle.as_ref().map(|h| h.tcp_addr),
        iscsi_addr: iscsi_handle.as_ref().map(|h| h.local_addr),
        nfs_tls_enabled,
        luns: iscsi_stores.clone(),
    });

    let admin_app = Router::new()
        .route("/health", get(admin_health))
        .route("/metrics", get(admin_metrics))
        .with_state(metrics_state);

    let admin_listener = tokio::net::TcpListener::bind(effective_admin_bind).await?;
    info!(addr = %admin_listener.local_addr()?, "planefs-gateway admin HTTP listening");

    axum::serve(admin_listener, admin_app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    // Clean shutdown: flush VFS dirty cache and quiesce all iSCSI LUNs to RPO=0!
    info!("draining planefs-gateway: flushing VFS & quiescing iSCSI LUNs (RPO=0)");
    if let Some(vfs) = active_vfs {
        if let Err(e) = vfs.flush_all().await {
            warn!(error = %e, "VFS flush_all failed during shutdown");
        }
    }
    for lun in &iscsi_stores {
        if let Err(e) = lun.flush_and_quiesce().await {
            warn!(lun = %lun.lun_id(), error = %e, "iSCSI flush_and_quiesce failed");
        }
    }
    if let Some(h) = nfs_handle {
        h.shutdown();
    }
    if let Some(h) = portmap_handle {
        h.shutdown();
    }
    if let Some(h) = iscsi_handle {
        h.shutdown();
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
