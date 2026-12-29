//! `planefs-mount` CLI: mounts a PlaneFS bucket locally via native FUSE3 (`--features fuse`)
//! OR zero-kext NFSv3 loopback (`127.0.0.1:0` — default on Apple Silicon macOS and fallback
//! whenever `/dev/fuse` is absent).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use planefs_engine::fuse_adapter::{fuse_availability, FuseMountOptions};
use planefs_engine::nfs::{NfsServer, NfsServerConfig};
use planefs_engine::vfs::backend::{
    MemoryVfsBackend, PlaneFsHttpBackend, PlaneFsHttpBackendConfig, VfsBackend,
};
use planefs_engine::vfs::{CacheMode, PlaneFsVfs, VfsConfig};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendArg {
    Auto,
    Fuse,
    #[value(name = "nfs-loopback")]
    NfsLoopback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CacheModeArg {
    Full,
    Writes,
    Off,
}

impl From<CacheModeArg> for CacheMode {
    fn from(v: CacheModeArg) -> Self {
        match v {
            CacheModeArg::Full => CacheMode::Full,
            CacheModeArg::Writes => CacheMode::Writes,
            CacheModeArg::Off => CacheMode::Off,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "planefs-mount",
    version,
    about = "Mount a PlaneFS bucket locally via FUSE3 or zero-kext NFSv3 loopback"
)]
struct Args {
    /// PlaneFS server base URL (e.g. https://planefs.example.com).
    /// Reads PLANEFS_URL or falls back to PLANEFS_API_URL.
    #[arg(long, visible_alias = "api-url", env = "PLANEFS_URL")]
    url: Option<String>,

    /// Scoped PlaneFS API Bearer token (never requires MASTER_ENCRYPTION_KEY or bot tokens).
    /// Reads PLANEFS_TOKEN or falls back to PLANEFS_GATEWAY_TOKEN.
    #[arg(long, env = "PLANEFS_TOKEN")]
    token: Option<String>,

    /// PlaneFS bucket name to mount
    #[arg(long, env = "PLANEFS_BUCKET")]
    bucket: String,

    /// Local mountpoint directory
    #[arg(long, env = "PLANEFS_MOUNTPOINT")]
    mountpoint: PathBuf,

    /// Mount transport backend: auto, fuse, or nfs-loopback
    #[arg(long, value_enum, default_value_t = BackendArg::Auto)]
    backend: BackendArg,

    /// Local write-back & prefetch cache mode: full, writes, or off
    #[arg(long, value_enum, default_value_t = CacheModeArg::Writes)]
    cache_mode: CacheModeArg,

    /// Local staging + WAL directory
    #[arg(long, env = "PLANEFS_CACHE_DIR")]
    cache_dir: Option<PathBuf>,

    /// Maximum uncommitted staging cache bytes on disk (0 = unlimited; returns ENOSPC when exceeded)
    #[arg(long, env = "PLANEFS_MAX_CACHE_BYTES", default_value_t = 0)]
    max_cache_bytes: u64,

    /// Maximum in-RAM sequential media read-ahead cache in MiB
    #[arg(long, env = "PLANEFS_MAX_READAHEAD_MB", default_value_t = 32)]
    max_readahead_mb: usize,

    /// Mount read-only
    #[arg(long, default_value_t = false)]
    read_only: bool,

    /// Allow non-root users (e.g. Samba smbd authenticated users) to access the FUSE3 mount
    #[arg(long, env = "PLANEFS_ALLOW_OTHER", default_value_t = false)]
    allow_other: bool,

    /// Override POSIX owner UID for mounted inodes (defaults to current euid)
    #[arg(long, env = "PLANEFS_UID")]
    uid: Option<u32>,

    /// Override POSIX owner GID for mounted inodes (defaults to current egid)
    #[arg(long, env = "PLANEFS_GID")]
    gid: Option<u32>,

    /// Override POSIX directory mode in octal (e.g. 0777 for multi-user Samba gateway, 0755 for personal)
    #[arg(long, env = "PLANEFS_DIR_MODE", value_parser = parse_octal_mode)]
    dir_mode: Option<u32>,

    /// Override POSIX file mode in octal (e.g. 0666 for multi-user Samba gateway, 0644 for personal)
    #[arg(long, env = "PLANEFS_FILE_MODE", value_parser = parse_octal_mode)]
    file_mode: Option<u32>,

    /// Force synchronous remote upload during FUSE flush()/release()/fsync() instead of non-blocking
    /// async writeback (not recommended for Samba/SMB3 due to multi-minute CIFS echo timeouts)
    #[arg(long, env = "PLANEFS_SYNC_FLUSH", default_value_t = false)]
    sync_flush: bool,

    /// Post-close settle delay in milliseconds before async writeback uploads a closed file
    #[arg(long, env = "PLANEFS_WRITEBACK_DELAY_MS", default_value_t = 1500)]
    writeback_delay_ms: u64,

    /// Do not invoke OS mount_nfs/mount automatically (only bind loopback server & print command)
    #[arg(long, default_value_t = false)]
    no_os_mount: bool,

    /// Use ephemeral in-memory backend instead of PlaneFS HTTP (for local testing)
    #[arg(long, default_value_t = false)]
    memory: bool,
}

fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
    u32::from_str_radix(trimmed, 8)
        .map(|m| m & 0o7777)
        .map_err(|_| format!("invalid octal mode '{raw}' (expected e.g. 0777 or 0666)"))
}

fn current_uid_gid() -> (u32, u32) {
    #[cfg(unix)]
    unsafe {
        (libc::geteuid() as u32, libc::getegid() as u32)
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

fn resolve_backend(requested: BackendArg) -> BackendArg {
    let avail = fuse_availability();
    match requested {
        BackendArg::Auto => {
            if cfg!(target_os = "macos") {
                // Zero-kext Apple Silicon support via native macOS NFSv3 client!
                BackendArg::NfsLoopback
            } else if avail.compiled_with_fuse && avail.device_available {
                BackendArg::Fuse
            } else {
                BackendArg::NfsLoopback
            }
        }
        BackendArg::Fuse => {
            if avail.compiled_with_fuse && avail.device_available {
                BackendArg::Fuse
            } else {
                warn!(
                    compiled = avail.compiled_with_fuse,
                    dev_fuse = avail.device_available,
                    "FUSE requested but unavailable; falling back to nfs-loopback"
                );
                BackendArg::NfsLoopback
            }
        }
        BackendArg::NfsLoopback => BackendArg::NfsLoopback,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("planefs_mount=info,planefs_engine=info")),
        )
        .init();

    let args = Args::parse();
    let resolved_url = args
        .url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("PLANEFS_API_URL").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "http://127.0.0.1:9000".to_string());
    let resolved_token = args
        .token
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("PLANEFS_GATEWAY_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_default();

    let cache_dir = args.cache_dir.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("planefs-mount-{}", args.bucket))
    });
    std::fs::create_dir_all(&cache_dir)?;

    let vfs_backend: Arc<dyn VfsBackend> = if args.memory {
        Arc::new(MemoryVfsBackend::new())
    } else {
        Arc::new(PlaneFsHttpBackend::new(PlaneFsHttpBackendConfig {
            base_url: resolved_url,
            bearer_token: resolved_token,
            bucket: args.bucket.clone(),
            timeout: Duration::from_secs(300),
        })?)
    };

    let (cur_uid, cur_gid) = current_uid_gid();
    let mut vfs_cfg = VfsConfig::with_staging_dir(&args.bucket, cache_dir.clone());
    vfs_cfg.read_only = args.read_only;
    vfs_cfg.cache_mode = args.cache_mode.into();
    vfs_cfg.max_staging_bytes = args.max_cache_bytes;
    vfs_cfg.max_readahead_cache_bytes = args.max_readahead_mb.max(1) * 1024 * 1024;
    // Non-blocking async writeback prevents multi-GB FUSE/SMB/NFS writes from freezing the
    // single-threaded FUSE loop or tripping CIFS SMB2_ECHO heartbeats (rc -112).
    vfs_cfg.async_writeback = !args.sync_flush && vfs_cfg.cache_mode != CacheMode::Off;
    vfs_cfg.writeback_delay = Duration::from_millis(args.writeback_delay_ms);
    vfs_cfg.default_uid = args.uid.unwrap_or(cur_uid);
    vfs_cfg.default_gid = args.gid.unwrap_or(cur_gid);
    vfs_cfg.force_owner = args.uid.is_some() || args.gid.is_some();
    vfs_cfg.dir_mode = args.dir_mode.unwrap_or_else(|| {
        if args.read_only {
            0o555
        } else if args.allow_other {
            0o777
        } else {
            0o755
        }
    });
    vfs_cfg.file_mode = args.file_mode.unwrap_or_else(|| {
        if args.read_only {
            0o444
        } else if args.allow_other {
            0o666
        } else {
            0o644
        }
    });
    vfs_cfg.force_mode_bits =
        args.allow_other || args.dir_mode.is_some() || args.file_mode.is_some();
    // Clean unmount runs `destroy() -> flush_all()`. Any uncommitted staged files found on startup
    // belong to an aborted/killed prior mount session and must be cleaned up rather than uploaded truncated.
    vfs_cfg.discard_uncommitted_on_open = true;
    let vfs = Arc::new(PlaneFsVfs::open(vfs_backend, vfs_cfg)?);

    let effective = resolve_backend(args.backend);
    info!(
        bucket = %args.bucket,
        mountpoint = %args.mountpoint.display(),
        backend = ?effective,
        cache_mode = ?args.cache_mode,
        async_writeback = vfs.config().async_writeback,
        writeback_delay_ms = args.writeback_delay_ms,
        dir_mode = format_args!("{:04o}", vfs.config().dir_mode),
        file_mode = format_args!("{:04o}", vfs.config().file_mode),
        max_cache_bytes = args.max_cache_bytes,
        max_readahead_mb = args.max_readahead_mb,
        read_only = args.read_only,
        allow_other = args.allow_other,
        "starting planefs-mount"
    );

    match effective {
        BackendArg::Fuse => {
            #[cfg(feature = "fuse")]
            {
                std::fs::create_dir_all(&args.mountpoint)?;
                let mut opts = FuseMountOptions::new(
                    args.mountpoint.clone(),
                    format!("planefs:{}", args.bucket),
                );
                opts.read_only = args.read_only;
                opts.allow_other = args.allow_other;
                let flusher = vfs.spawn_writeback_worker();
                let handle = tokio::runtime::Handle::current();
                let vfs_clone = Arc::clone(&vfs);
                let mount_res = tokio::task::spawn_blocking(move || {
                    planefs_engine::fuse_adapter::native::mount_fuse(vfs_clone, handle, opts)
                })
                .await?;
                flusher.abort();
                mount_res?;
            }
            #[cfg(not(feature = "fuse"))]
            {
                let _ = FuseMountOptions::new(
                    args.mountpoint.clone(),
                    format!("planefs:{}", args.bucket),
                );
                unreachable!("resolve_backend falls back to NfsLoopback when fuse feature is off");
            }
        }
        BackendArg::NfsLoopback | BackendArg::Auto => {
            run_nfs_loopback(vfs, &args.bucket, &args.mountpoint, args.read_only, args.no_os_mount)
                .await?;
        }
    }

    Ok(())
}

async fn run_nfs_loopback(
    vfs: Arc<PlaneFsVfs>,
    bucket: &str,
    mountpoint: &PathBuf,
    read_only: bool,
    no_os_mount: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let export_path = format!("/{bucket}");
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut cfg = NfsServerConfig::new(bind, &export_path, "local", bucket);
    cfg.read_only = read_only;

    let server = NfsServer::new(Arc::clone(&vfs), cfg);
    let handle = server.spawn().await?;
    let port = handle.local_addr.port();

    let ro_opt = if read_only { ",ro" } else { "" };
    let mount_hint = if cfg!(target_os = "macos") {
        format!(
            "mount_nfs -o vers=3,tcp,port={port},mountport={port},nolocks,noresvport{ro_opt} 127.0.0.1:{export_path} {}",
            mountpoint.display()
        )
    } else {
        format!(
            "mount -t nfs -o vers=3,proto=tcp,port={port},mountport={port},nolock{ro_opt} 127.0.0.1:{export_path} {}",
            mountpoint.display()
        )
    };

    println!("PlaneFS NFSv3 Loopback Ready");
    println!("  Listen:     {}", handle.local_addr);
    println!("  Export:     127.0.0.1:{export_path}");
    println!("  Mountpoint: {}", mountpoint.display());
    println!("  Command:    {mount_hint}");

    let mut mounted_by_us = false;
    if !no_os_mount {
        std::fs::create_dir_all(mountpoint)?;
        let status = if cfg!(target_os = "macos") {
            Command::new("mount_nfs")
                .args([
                    "-o",
                    &format!("vers=3,tcp,port={port},mountport={port},nolocks,noresvport{ro_opt}"),
                    &format!("127.0.0.1:{export_path}"),
                ])
                .arg(mountpoint)
                .status()
        } else {
            Command::new("mount")
                .args([
                    "-t",
                    "nfs",
                    "-o",
                    &format!("vers=3,proto=tcp,port={port},mountport={port},nolock{ro_opt}"),
                    &format!("127.0.0.1:{export_path}"),
                ])
                .arg(mountpoint)
                .status()
        };

        match status {
            Ok(s) if s.success() => {
                mounted_by_us = true;
                info!(mountpoint = %mountpoint.display(), "mounted PlaneFS via NFSv3 loopback");
            }
            Ok(s) => {
                warn!(code = ?s.code(), "OS mount exited non-zero; loopback server stays active so you can mount manually");
            }
            Err(e) => {
                warn!(error = %e, "could not execute OS mount command; loopback server stays active");
            }
        }
    }

    // Event-driven bounded-concurrency async writeback worker pool
    let flusher = vfs.spawn_writeback_worker();

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; flushing PlaneFS VFS cache and unmounting");

    flusher.abort();
    if let Err(e) = vfs.flush_all().await {
        warn!(error = %e, "error flushing VFS dirty cache during shutdown");
    }

    if mounted_by_us {
        let _ = Command::new("umount").arg(mountpoint).status();
    }

    handle.shutdown();
    Ok(())
}

async fn wait_for_shutdown_signal() {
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
