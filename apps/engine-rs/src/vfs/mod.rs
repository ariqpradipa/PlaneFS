//! Unified PlaneFS Virtual File System core shared across FUSE, NFSv3, and gateways.

pub mod backend;
pub mod cache;
pub mod inode;
pub mod prefetch;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore};

use crate::vfs::backend::{ByteRangePatch, CancelToken, VfsBackend};
use crate::vfs::cache::{is_ephemeral_temp_name, uncovered_ranges, SparseWriteBackCache};
use crate::vfs::inode::{InodeAttr, InodeDefaults, InodeTable, SetAttrReq, Timestamp, ROOT_INO};
use crate::vfs::prefetch::MediaAdaptivePrefetcher;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    RegularFile,
    Symlink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMode {
    Full,
    Writes,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Unstable,
    DataSync,
    FileSync,
}

#[derive(Debug, Clone)]
pub struct ObjectStat {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime: Timestamp,
    pub etag: Option<String>,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime: Timestamp,
    pub etag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VfsDirEntry {
    pub name: String,
    pub attr: InodeAttr,
}

#[derive(Debug, Clone, Copy)]
pub struct FsStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
    pub total_files: u64,
    pub free_files: u64,
    pub block_size: u32,
}

#[derive(Debug, Error)]
pub enum VfsError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("is a directory: {0}")]
    IsDirectory(String),
    #[error("not a directory: {0}")]
    NotDirectory(String),
    #[error("directory not empty: {0}")]
    NotEmpty(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("read-only filesystem")]
    ReadOnly,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("invalid handle")]
    InvalidHandle,
    #[error("stale handle")]
    StaleHandle,
    #[error("rate limited (retry after {retry_after_secs}s): {message}")]
    RateLimited {
        retry_after_secs: u64,
        message: String,
    },
    #[error("no space left in staging cache: {0}")]
    NoSpace(String),
    #[error("upload cancelled")]
    Cancelled,
    #[error("I/O error: {0}")]
    Io(String),
    #[error("backend error: {0}")]
    Backend(String),
}

pub type VfsResult<T> = Result<T, VfsError>;

#[derive(Debug, Clone)]
pub struct VfsConfig {
    pub bucket: String,
    pub read_only: bool,
    pub cache_mode: CacheMode,
    pub staging_dir: PathBuf,
    pub dir_cache_ttl: Duration,
    pub flush_debounce: Duration,
    pub max_readahead_cache_bytes: usize,
    /// Optional cap (in bytes) on total uncommitted staged payloads on disk (`0` = unlimited).
    /// When exceeded, `write()` returns `VfsError::NoSpace` (`ENOSPC`) cleanly and marks the
    /// inode failed so `commit()` aborts instead of filling the host root disk or committing a truncated object.
    pub max_staging_bytes: u64,
    /// When `true` (used by FUSE mounts), discard uncommitted crash-abandoned staged files on startup
    /// instead of uploading partial pre-crash writes or leaving orphaned `.stage` files on disk.
    pub discard_uncommitted_on_open: bool,
    /// When `true` (default for production `planefs-mount` & `planefs-gateway` daemons), FUSE
    /// `flush()`/`release()`/`fsync()`/`rename()` (for locally staged files) and NFS `COMMIT3`
    /// `fdatasync` the local stage + WAL in `< 1 ms` and enqueue remote upload to the background
    /// writeback worker pool so `fuser`, `smbd`, and NFSv3 RPCs NEVER stall on multi-GB uploads.
    pub async_writeback: bool,
    /// Post-close settle delay before background upload starts in `async_writeback` mode
    /// (lets `.partial~ -> .mkv` renames, quick rollback `unlink()`, or immediate reopen happen locally).
    pub writeback_delay: Duration,
    /// Maximum concurrent background uploads (bounds peak RAM on low-memory edge VPS hosts).
    pub max_concurrent_uploads: usize,
    /// Default POSIX owner UID for synthetic S3/VFS inodes.
    pub default_uid: u32,
    /// Default POSIX owner GID for synthetic S3/VFS inodes.
    pub default_gid: u32,
    /// Default POSIX directory permission mode (masked read-only when `read_only` is true).
    pub dir_mode: u32,
    /// Default POSIX file permission mode (masked read-only when `read_only` is true).
    pub file_mode: u32,
    /// When `true` (e.g. `--allow-other` SMB/NFS gateway mounts), enforce at least `dir_mode`/`file_mode`
    /// bits on created/chmodded inodes so non-root Samba/NFS users pass userspace access checks.
    pub force_mode_bits: bool,
    /// When `true`, keep `default_uid`/`default_gid` on all inodes regardless of caller UID/GID.
    pub force_owner: bool,
}

impl VfsConfig {
    pub fn with_staging_dir(bucket: impl Into<String>, staging_dir: PathBuf) -> Self {
        Self {
            bucket: bucket.into(),
            read_only: false,
            cache_mode: CacheMode::Writes,
            staging_dir,
            dir_cache_ttl: Duration::from_secs(5),
            flush_debounce: Duration::from_secs(2),
            max_readahead_cache_bytes: prefetch::MAX_BUFFERED_AHEAD as usize,
            max_staging_bytes: 0,
            discard_uncommitted_on_open: false,
            async_writeback: false,
            writeback_delay: Duration::from_millis(1500),
            max_concurrent_uploads: 2,
            default_uid: 0,
            default_gid: 0,
            dir_mode: 0o755,
            file_mode: 0o644,
            force_mode_bits: false,
            force_owner: false,
        }
    }
}

struct ActiveUploadGuard<'a> {
    map: &'a std::sync::Mutex<HashMap<u64, CancelToken>>,
    ino: u64,
    token: CancelToken,
}

impl Drop for ActiveUploadGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap();
        if guard.get(&self.ino).is_some_and(|t| t.same_token(&self.token)) {
            guard.remove(&self.ino);
        }
    }
}

struct VfsState {
    inodes: InodeTable,
    cache: SparseWriteBackCache,
    prefetcher: MediaAdaptivePrefetcher,
    dir_synced_at: HashMap<u64, Instant>,
}

pub struct PlaneFsVfs {
    backend: Arc<dyn VfsBackend>,
    config: VfsConfig,
    state: Arc<Mutex<VfsState>>,
    /// Per-inode async lock serializing remote mutations (`commit`, `rename`, `remove`) so
    /// background writeback flushes can never race with `RENAME` / `REMOVE` / `COMMIT`
    /// and leave orphaned zombie objects in S3/Telegram.
    inode_io_locks: std::sync::Mutex<HashMap<u64, Arc<Mutex<()>>>>,
    /// Cooperative cancellation tokens for active in-flight uploads so `remove()`, `O_TRUNC`,
    /// or `rename()` on a locally staged file abort obsolete multipart uploads in `< 50 ms`.
    active_uploads: std::sync::Mutex<HashMap<u64, CancelToken>>,
    /// Wakes `spawn_writeback_worker()` immediately when a file closes or `fsync`/`COMMIT3` arrives.
    writeback_notify: Arc<Notify>,
    /// Bounds concurrent multi-MiB upload commits so simultaneous large file transfers cannot
    /// stack unbounded part buffers in RAM on low-memory edge VPS hosts.
    upload_semaphore: Arc<Semaphore>,
}

impl PlaneFsVfs {
    fn inode_io_lock(&self, ino: u64) -> Arc<Mutex<()>> {
        let mut map = self.inode_io_locks.lock().unwrap();
        Arc::clone(map.entry(ino).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    fn cleanup_inode_io_lock(&self, ino: u64) {
        let mut map = self.inode_io_locks.lock().unwrap();
        map.remove(&ino);
    }

    fn cancel_active_upload(&self, ino: u64) {
        let map = self.active_uploads.lock().unwrap();
        if let Some(tok) = map.get(&ino) {
            tok.cancel();
        }
    }

    fn register_active_upload(&self, ino: u64) -> ActiveUploadGuard<'_> {
        let token = CancelToken::new();
        {
            let mut map = self.active_uploads.lock().unwrap();
            if let Some(prev) = map.insert(ino, token.clone()) {
                prev.cancel();
            }
        }
        ActiveUploadGuard {
            map: &self.active_uploads,
            ino,
            token,
        }
    }

    fn async_writeback_active(&self) -> bool {
        self.config.async_writeback && self.config.cache_mode != CacheMode::Off
    }

    pub fn open(backend: Arc<dyn VfsBackend>, config: VfsConfig) -> VfsResult<Self> {
        let mut cache =
            SparseWriteBackCache::open_with_limit(&config.staging_dir, config.max_staging_bytes)?;
        let inode_defaults = InodeDefaults {
            uid: config.default_uid,
            gid: config.default_gid,
            dir_mode: config.dir_mode,
            file_mode: config.file_mode,
            force_mode_bits: config.force_mode_bits,
            force_owner: config.force_owner,
            read_only: config.read_only,
        };
        let mut inodes = InodeTable::with_defaults(inode_defaults);
        if config.discard_uncommitted_on_open {
            let discarded = cache.discard_all()?;
            if discarded > 0 {
                tracing::warn!(
                    bucket = %config.bucket,
                    discarded,
                    "discarded uncommitted staged file(s) from prior unclean shutdown"
                );
            }
        } else {
            // Rehydrate inodes for valid WAL-recovered dirty staged objects and re-key cache
            // entries so inode numbers stay aligned with the fresh `InodeTable` (discarding any
            // entry whose stage payload was lost in a crash).
            let now = Timestamp::now();
            let recovered = cache.all_staged();
            let mut rekeys: Vec<(u64, u64)> = Vec::new();
            let mut to_discard: Vec<u64> = Vec::new();
            for staged in recovered {
                if staged.write_failed || staged.path.is_empty() {
                    to_discard.push(staged.ino);
                    continue;
                }
                match inodes.ensure_path(
                    &staged.path,
                    EntryKind::RegularFile,
                    staged.logical_size,
                    now,
                    None,
                ) {
                    Ok(attr) => {
                        if attr.ino != staged.ino {
                            rekeys.push((staged.ino, attr.ino));
                        }
                    }
                    Err(_) => to_discard.push(staged.ino),
                }
            }
            for ino in to_discard {
                let _ = cache.discard(ino);
            }
            // Re-key via collision-free temporary high inodes first if sets overlap
            if !rekeys.is_empty() {
                let temp_base = u64::MAX - (rekeys.len() as u64) - 16;
                for (idx, (old_ino, _)) in rekeys.iter().enumerate() {
                    let _ = cache.rekey_inode(*old_ino, temp_base + idx as u64);
                }
                for (idx, (_, new_ino)) in rekeys.iter().enumerate() {
                    let _ = cache.rekey_inode(temp_base + idx as u64, *new_ino);
                }
            }
        }
        let max_conc = config.max_concurrent_uploads.max(1);
        let prefetcher = MediaAdaptivePrefetcher::new(config.max_readahead_cache_bytes);
        Ok(Self {
            backend,
            config,
            state: Arc::new(Mutex::new(VfsState {
                inodes,
                cache,
                prefetcher,
                dir_synced_at: HashMap::new(),
            })),
            inode_io_locks: std::sync::Mutex::new(HashMap::new()),
            active_uploads: std::sync::Mutex::new(HashMap::new()),
            writeback_notify: Arc::new(Notify::new()),
            upload_semaphore: Arc::new(Semaphore::new(max_conc)),
        })
    }

    pub fn config(&self) -> &VfsConfig {
        &self.config
    }

    pub fn root_ino(&self) -> u64 {
        ROOT_INO
    }

    pub async fn verify_handle(&self, ino: u64, generation: u32) -> VfsResult<InodeAttr> {
        let state = self.state.lock().await;
        let mut attr = state.inodes.verify_generation(ino, generation)?;
        if let Some(staged) = state.cache.get_staged(ino) {
            attr.size = staged.logical_size;
        }
        Ok(attr)
    }

    pub async fn getattr(&self, ino: u64) -> VfsResult<InodeAttr> {
        let state = self.state.lock().await;
        let mut attr = state
            .inodes
            .get(ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        if let Some(staged) = state.cache.get_staged(ino) {
            attr.size = staged.logical_size;
        }
        Ok(attr)
    }

    pub async fn setattr(&self, ino: u64, req: SetAttrReq) -> VfsResult<InodeAttr> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        let mut state = self.state.lock().await;
        let current = state
            .inodes
            .get(ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        let path = state
            .inodes
            .path_of(ino)
            .ok_or(VfsError::StaleHandle)?;

        if let Some(new_size) = req.size {
            if current.kind == EntryKind::Directory {
                return Err(VfsError::IsDirectory(path));
            }
            // Abort any obsolete in-flight background upload before truncating/resizing!
            self.cancel_active_upload(ino);
            let base_size = state
                .cache
                .get_staged(ino)
                .map(|s| s.logical_size)
                .unwrap_or(current.size);
            state
                .cache
                .stage_truncate(ino, &path, base_size, new_size, true)?;
            state.prefetcher.invalidate(ino);
        }

        state.inodes.set_attr(ino, &req)
    }

    async fn refresh_dir_if_needed(&self, dir_ino: u64, force: bool) -> VfsResult<()> {
        let (dir_path, should_refresh) = {
            let state = self.state.lock().await;
            let entry = state
                .inodes
                .get(dir_ino)
                .ok_or_else(|| VfsError::NotFound(format!("inode {dir_ino}")))?;
            if entry.kind != EntryKind::Directory {
                return Err(VfsError::NotDirectory(format!("inode {dir_ino}")));
            }
            let path = state.inodes.path_of(dir_ino).ok_or(VfsError::StaleHandle)?;
            let fresh = !force
                && state
                    .dir_synced_at
                    .get(&dir_ino)
                    .map(|t| t.elapsed() < self.config.dir_cache_ttl)
                    .unwrap_or(false);
            (path, !fresh)
        };

        if !should_refresh {
            return Ok(());
        }

        let remote_entries = self.backend.list_dir(&dir_path).await?;
        let mut state = self.state.lock().await;
        for item in remote_entries {
            let child = state.inodes.upsert_child(
                dir_ino,
                &item.name,
                item.kind,
                item.size,
                item.mtime,
                item.etag,
            )?;
            // Preserve dirty staged size if this inode currently has uncommitted writes
            if let Some(staged_size) = state.cache.get_staged(child.ino).map(|s| s.logical_size) {
                let _ = state.inodes.update_size_and_mtime(
                    child.ino,
                    staged_size,
                    child.mtime,
                    None,
                );
            }
        }
        state.dir_synced_at.insert(dir_ino, Instant::now());
        Ok(())
    }

    pub async fn lookup(&self, parent_ino: u64, name: &str) -> VfsResult<InodeAttr> {
        if name == "." {
            return self.getattr(parent_ino).await;
        }
        if name == ".." {
            let parent = {
                let state = self.state.lock().await;
                state.inodes.parent_of(parent_ino).unwrap_or(ROOT_INO)
            };
            return self.getattr(parent).await;
        }

        // Fast path: already in inode table
        {
            let state = self.state.lock().await;
            if let Some(mut attr) = state.inodes.lookup(parent_ino, name) {
                if let Some(staged) = state.cache.get_staged(attr.ino) {
                    attr.size = staged.logical_size;
                }
                return Ok(attr);
            }
        }

        // Check backend directly for this path
        let child_path = {
            let state = self.state.lock().await;
            let p_attr = state
                .inodes
                .get(parent_ino)
                .ok_or_else(|| VfsError::NotFound(format!("inode {parent_ino}")))?;
            if p_attr.kind != EntryKind::Directory {
                return Err(VfsError::NotDirectory(format!("inode {parent_ino}")));
            }
            let p_path = state
                .inodes
                .path_of(parent_ino)
                .ok_or(VfsError::StaleHandle)?;
            if p_path.is_empty() {
                name.to_string()
            } else {
                format!("{p_path}/{name}")
            }
        };

        let stat = self.backend.stat(&child_path).await?;
        let mut state = self.state.lock().await;
        let attr = state.inodes.upsert_child(
            parent_ino,
            name,
            stat.kind,
            stat.size,
            stat.mtime,
            stat.etag,
        )?;
        Ok(attr)
    }

    pub async fn readdir(&self, dir_ino: u64) -> VfsResult<Vec<VfsDirEntry>> {
        self.refresh_dir_if_needed(dir_ino, false).await?;
        let state = self.state.lock().await;
        let children = state.inodes.children_of(dir_ino);
        let mut out = Vec::with_capacity(children.len());
        for (name, mut attr) in children {
            if let Some(staged) = state.cache.get_staged(attr.ino) {
                attr.size = staged.logical_size;
            }
            out.push(VfsDirEntry { name, attr });
        }
        Ok(out)
    }

    pub async fn open_inode(&self, ino: u64) -> VfsResult<u32> {
        self.open_inode_mode(ino, true).await
    }

    pub async fn open_inode_mode(&self, ino: u64, writable: bool) -> VfsResult<u32> {
        let mut state = self.state.lock().await;
        state.inodes.open_with_write(ino, writable)
    }

    pub async fn release(&self, ino: u64) -> VfsResult<()> {
        self.release_handle(ino, true).await
    }

    pub async fn release_handle(&self, ino: u64, writable: bool) -> VfsResult<()> {
        let (remaining_writers, purge, is_dirty, ephemeral_only, write_failed) = {
            let mut state = self.state.lock().await;
            let (_rem, purge) = state.inodes.release_with_write(ino, writable)?;
            let rem_writers = state.inodes.write_open_count(ino);
            let (dirty, eph, wf) = state
                .cache
                .get_staged(ino)
                .map(|s| (s.is_dirty(), s.ephemeral_only, s.write_failed))
                .unwrap_or((false, false, false));
            (rem_writers, purge, dirty, eph, wf)
        };

        if purge {
            self.cancel_active_upload(ino);
            let mut state = self.state.lock().await;
            let _ = state.cache.discard(ino);
            state.prefetcher.invalidate(ino);
            self.cleanup_inode_io_lock(ino);
        } else if remaining_writers == 0 && (is_dirty || write_failed) {
            if write_failed {
                self.cancel_active_upload(ino);
                let mut state = self.state.lock().await;
                let _ = state.cache.discard(ino);
                state.prefetcher.invalidate(ino);
            } else if self.async_writeback_active() {
                // Non-blocking writeback: local fdatasync (< 1 ms) + schedule background upload!
                let mut state = self.state.lock().await;
                let _ = state.cache.sync_inode(ino);
                if !ephemeral_only {
                    state.cache.schedule_upload(ino, self.config.writeback_delay);
                    drop(state);
                    self.writeback_notify.notify_one();
                }
            } else if !ephemeral_only {
                let _ = self.commit(ino).await;
            }
        }
        Ok(())
    }

    /// Handle-aware FUSE `flush()` entrypoint:
    /// - If a prior local write failed (`write_failed`), aborts & discards staged state immediately
    ///   and returns an error to `close()` instead of uploading a truncated object.
    /// - In `async_writeback` mode (default for `planefs-mount`), performs a sub-millisecond local
    ///   `fdatasync` of `objs/<ino>.stage` + `wal.log` and schedules background upload once the last
    ///   writer handle flushes, ensuring single-threaded `fuser` and `smbd` NEVER stall past CIFS
    ///   heartbeats (`SMB2_ECHO` / `rc -112`).
    /// - In synchronous mode (`--sync-flush` / unit tests), commits synchronously when `write_open_count <= 1`.
    pub async fn flush_handle(&self, ino: u64) -> VfsResult<InodeAttr> {
        let (write_open_count, is_dirty, ephemeral_only, write_failed) = {
            let state = self.state.lock().await;
            let woc = state.inodes.write_open_count(ino);
            let (dirty, eph, wf) = state
                .cache
                .get_staged(ino)
                .map(|s| (s.is_dirty(), s.ephemeral_only, s.write_failed))
                .unwrap_or((false, false, false));
            (woc, dirty, eph, wf)
        };
        if write_failed {
            self.cancel_active_upload(ino);
            let mut state = self.state.lock().await;
            let _ = state.cache.discard(ino);
            state.prefetcher.invalidate(ino);
            return Err(VfsError::Io(
                "aborted flush after prior staging write failure".into(),
            ));
        }
        if self.async_writeback_active() {
            let mut state = self.state.lock().await;
            state.cache.sync_inode(ino)?;
            if write_open_count <= 1 && is_dirty && !ephemeral_only {
                state.cache.schedule_upload(ino, self.config.writeback_delay);
                drop(state);
                self.writeback_notify.notify_one();
            } else {
                drop(state);
            }
            return self.getattr(ino).await;
        }
        if write_open_count <= 1 {
            self.commit(ino).await
        } else {
            {
                let mut state = self.state.lock().await;
                state.cache.sync_inode(ino)?;
            }
            self.getattr(ino).await
        }
    }

    /// Protocol-aware `fsync()` (FUSE) and `COMMIT3` (NFSv3) durability barrier:
    /// - In `async_writeback` mode: `fdatasync`s `objs/<ino>.stage` + `wal.log` in `< 1 ms` and wakes
    ///   the background writeback pool immediately (zero multi-minute RPC/SMB stalls!).
    /// - In synchronous mode: commits directly to the remote backend.
    pub async fn fsync(&self, ino: u64) -> VfsResult<InodeAttr> {
        self.commit_for_protocol(ino).await
    }

    pub async fn commit_for_protocol(&self, ino: u64) -> VfsResult<InodeAttr> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        let (is_dirty, ephemeral_only, write_failed, write_open_count) = {
            let state = self.state.lock().await;
            let woc = state.inodes.write_open_count(ino);
            let (dirty, eph, wf) = state
                .cache
                .get_staged(ino)
                .map(|s| (s.is_dirty(), s.ephemeral_only, s.write_failed))
                .unwrap_or((false, false, false));
            (dirty, eph, wf, woc)
        };
        if write_failed {
            self.cancel_active_upload(ino);
            let mut state = self.state.lock().await;
            let _ = state.cache.discard(ino);
            state.prefetcher.invalidate(ino);
            return Err(VfsError::Io(
                "aborted commit after prior staging write failure".into(),
            ));
        }
        if self.async_writeback_active() {
            let mut state = self.state.lock().await;
            state.cache.sync_inode(ino)?;
            if is_dirty && !ephemeral_only && write_open_count == 0 {
                state.cache.schedule_upload(ino, Duration::ZERO);
                drop(state);
                self.writeback_notify.notify_one();
            } else {
                drop(state);
            }
            return self.getattr(ino).await;
        }
        self.commit(ino).await
    }

    pub async fn read(&self, ino: u64, offset: u64, len: u32) -> VfsResult<(Vec<u8>, bool)> {
        let (path, file_size, created_locally) = {
            let state = self.state.lock().await;
            let attr = state
                .inodes
                .get(ino)
                .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
            if attr.kind == EntryKind::Directory {
                return Err(VfsError::IsDirectory(format!("inode {ino}")));
            }
            let path = state.inodes.path_of(ino).ok_or(VfsError::StaleHandle)?;
            let (sz, local_only) = match state.cache.get_staged(ino) {
                Some(s) => (s.logical_size, s.created_locally),
                None => (attr.size, false),
            };
            (path, sz, local_only)
        };

        if offset >= file_size || len == 0 {
            return Ok((Vec::new(), offset >= file_size));
        }

        let to_read = (len as u64).min(file_size - offset) as usize;
        let req_end = offset + to_read as u64;
        let mut buf = vec![0u8; to_read];

        // 1. Overlay any locally staged dirty bytes first
        let covered = {
            let state = self.state.lock().await;
            state
                .cache
                .read_dirty_overlay(ino, offset, to_read, &mut buf)?
        };
        let missing = uncovered_ranges(offset..req_end, &covered);

        // 2. Fill clean gaps from read-ahead cache or backend (unless file is purely local)
        if !missing.is_empty() && !created_locally {
            let decision = {
                let mut state = self.state.lock().await;
                state
                    .prefetcher
                    .plan_read(ino, offset, to_read as u64, file_size)
            };

            let mut need_remote = Vec::new();
            {
                let state = self.state.lock().await;
                for gap in &missing {
                    let gap_len = (gap.end - gap.start) as usize;
                    if let Some(hit) = state.prefetcher.lookup_cached(ino, gap.start, gap_len) {
                        let dst_start = (gap.start - offset) as usize;
                        buf[dst_start..dst_start + gap_len].copy_from_slice(&hit);
                    } else {
                        need_remote.push(gap.clone());
                    }
                }
            }

            if !need_remote.is_empty() {
                // Fetch planned range (covering requested gaps)
                let fetch_start = decision
                    .fetch_range
                    .start
                    .min(need_remote.first().unwrap().start);
                let fetch_end = decision
                    .fetch_range
                    .end
                    .max(need_remote.last().unwrap().end)
                    .min(file_size);
                let fetch_len = fetch_end.saturating_sub(fetch_start);
                let fetched = self.backend.read_range(&path, fetch_start, fetch_len).await?;

                for gap in &need_remote {
                    let rel_start = (gap.start - fetch_start) as usize;
                    let rel_end = (gap.end - fetch_start) as usize;
                    let dst_start = (gap.start - offset) as usize;
                    if rel_start < fetched.len() {
                        let avail_end = rel_end.min(fetched.len());
                        let copy_len = avail_end - rel_start;
                        buf[dst_start..dst_start + copy_len]
                            .copy_from_slice(&fetched[rel_start..avail_end]);
                    }
                }

                if self.config.cache_mode != CacheMode::Off && !fetched.is_empty() {
                    let mut state = self.state.lock().await;
                    state.prefetcher.insert_segment(ino, fetch_start, fetched);
                }

                // Trigger non-blocking background prefetch when adaptive prefetcher recommends one
                if self.config.cache_mode != CacheMode::Off {
                    if let Some(pf_range) = decision.prefetch_range {
                        let pf_len = pf_range.end.saturating_sub(pf_range.start);
                        if pf_len > 0 {
                            let backend = Arc::clone(&self.backend);
                            let state_arc = Arc::clone(&self.state);
                            let pf_path = path.clone();
                            tokio::spawn(async move {
                                if let Ok(data) =
                                    backend.read_range(&pf_path, pf_range.start, pf_len).await
                                {
                                    if !data.is_empty() {
                                        let mut st = state_arc.lock().await;
                                        st.prefetcher.insert_segment(ino, pf_range.start, data);
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }

        let eof = req_end >= file_size;
        Ok((buf, eof))
    }

    pub async fn write(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        sync_mode: SyncMode,
    ) -> VfsResult<(usize, InodeAttr)> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        // Abort any obsolete in-flight background upload of stale bytes for this inode!
        self.cancel_active_upload(ino);
        let sync_wal = matches!(sync_mode, SyncMode::DataSync | SyncMode::FileSync);
        let (attr, write_open_count, ephemeral_only) = {
            let mut state = self.state.lock().await;
            let current = state
                .inodes
                .get(ino)
                .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
            if current.kind == EntryKind::Directory {
                return Err(VfsError::IsDirectory(format!("inode {ino}")));
            }
            let path = state.inodes.path_of(ino).ok_or(VfsError::StaleHandle)?;
            let base_size = state
                .cache
                .get_staged(ino)
                .map(|s| s.logical_size)
                .unwrap_or(current.size);
            let new_size = state
                .cache
                .stage_write(ino, &path, base_size, offset, data, sync_wal)?;
            state.prefetcher.invalidate(ino);
            let eph = state
                .cache
                .get_staged(ino)
                .map(|s| s.ephemeral_only)
                .unwrap_or(false);
            let woc = state.inodes.write_open_count(ino);
            let updated = state
                .inodes
                .update_size_and_mtime(ino, new_size, Timestamp::now(), None)?;
            (updated, woc, eph)
        };

        if self.config.cache_mode == CacheMode::Off {
            let committed = self.commit(ino).await?;
            return Ok((data.len(), committed));
        }

        if sync_mode == SyncMode::FileSync {
            if self.async_writeback_active() {
                if write_open_count == 0 && !ephemeral_only {
                    {
                        let mut state = self.state.lock().await;
                        state.cache.schedule_upload(ino, self.config.writeback_delay);
                    }
                    self.writeback_notify.notify_one();
                }
            } else {
                let committed = self.commit(ino).await?;
                return Ok((data.len(), committed));
            }
        }

        Ok((data.len(), attr))
    }

    pub async fn commit(&self, ino: u64) -> VfsResult<InodeAttr> {
        let io_lock = self.inode_io_lock(ino);
        let _io_guard = io_lock.lock().await;
        self.commit_locked(ino, None).await
    }

    async fn commit_with_permit(
        &self,
        ino: u64,
        permit: OwnedSemaphorePermit,
    ) -> VfsResult<InodeAttr> {
        let io_lock = self.inode_io_lock(ino);
        let _io_guard = io_lock.lock().await;
        self.commit_locked(ino, Some(permit)).await
    }

    async fn commit_locked(
        &self,
        ino: u64,
        held_permit: Option<OwnedSemaphorePermit>,
    ) -> VfsResult<InodeAttr> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        let upload_guard = self.register_active_upload(ino);
        let cancel_tok = upload_guard.token.clone();

        let (
            path,
            needs_base,
            is_dirty,
            ephemeral_only,
            write_failed,
            logical_size,
            dirty_ranges,
            stage_path,
            remote_size,
            edit_seq,
        ) = {
            let mut state = self.state.lock().await;
            let attr = state
                .inodes
                .get(ino)
                .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
            if attr.kind != EntryKind::RegularFile {
                return Ok(attr);
            }
            let path = state.inodes.path_of(ino).ok_or(VfsError::StaleHandle)?;
            let Some(staged) = state.cache.get_staged(ino) else {
                return Ok(attr);
            };
            let snap = (
                path,
                state.cache.needs_base_for_flush(ino),
                staged.is_dirty(),
                staged.ephemeral_only,
                staged.write_failed,
                staged.logical_size,
                staged.dirty_ranges.clone(),
                state.cache.stage_file_path(ino),
                attr.size,
                staged.edit_seq,
            );
            // Flush any coalesced WriteMeta record before reading stage_path for upload
            if snap.2 && !snap.3 && !snap.4 {
                state.cache.sync_inode(ino)?;
            }
            snap
        };

        if write_failed {
            // Never finalize/upload a truncated or corrupted object after a prior write/cache failure!
            let mut state = self.state.lock().await;
            let _ = state.cache.discard(ino);
            state.prefetcher.invalidate(ino);
            return Err(VfsError::Io(format!(
                "aborted commit of '{}' after prior staging write failure",
                path
            )));
        }

        if !is_dirty {
            return self.getattr(ino).await;
        }

        if ephemeral_only {
            // Keep transient editor/OS temp files local & WAL-synced; don't churn Telegram!
            {
                let mut state = self.state.lock().await;
                state.cache.sync_inode(ino)?;
            }
            return self.getattr(ino).await;
        }

        let _owned_permit = match held_permit {
            Some(p) => p,
            None => tokio::select! {
                _ = cancel_tok.cancelled() => return Err(VfsError::Cancelled),
                res = Arc::clone(&self.upload_semaphore).acquire_owned() => {
                    res.map_err(|_| VfsError::Io("upload semaphore closed".into()))?
                }
            },
        };
        if cancel_tok.is_cancelled() {
            return Err(VfsError::Cancelled);
        }

        let stat = if needs_base {
            // Zero-Download Chunk-Spliced Partial Update / Append / Truncate!
            // Streams ONE <= 4 MiB batch at a time directly from `objs/<ino>.stage` to
            // `patch_object()` and drops each batch immediately, keeping peak RAM strictly O(4 MiB)
            // even for multi-GB partial updates!
            const MAX_PATCH_BATCH_BYTES: usize = 4 * 1024 * 1024;
            let mut remaining_dirty_bytes: u64 =
                dirty_ranges.iter().map(|r| r.end.saturating_sub(r.start)).sum();

            if remaining_dirty_bytes == 0 {
                // Pure truncate or sparse resize with no dirty payload bytes
                tokio::select! {
                    _ = cancel_tok.cancelled() => return Err(VfsError::Cancelled),
                    res = self.backend.patch_object(&path, logical_size, Vec::new(), None) => res?,
                }
            } else {
                let mut known_size = remote_size;
                let mut last_stat: Option<ObjectStat> = None;
                let mut cur_batch: Vec<ByteRangePatch> = Vec::new();
                let mut cur_bytes: usize = 0;

                for range in &dirty_ranges {
                    let mut pos = range.start;
                    while pos < range.end {
                        if cancel_tok.is_cancelled() {
                            return Err(VfsError::Cancelled);
                        }
                        let room = MAX_PATCH_BATCH_BYTES.saturating_sub(cur_bytes);
                        let take = ((range.end - pos) as usize).min(room);
                        let slice = {
                            let state = self.state.lock().await;
                            state.cache.read_staged_slice(ino, pos, take)?
                        };
                        cur_batch.push(ByteRangePatch {
                            offset: pos,
                            data: slice,
                        });
                        cur_bytes += take;
                        pos += take as u64;
                        remaining_dirty_bytes = remaining_dirty_bytes.saturating_sub(take as u64);

                        if cur_bytes >= MAX_PATCH_BATCH_BYTES || remaining_dirty_bytes == 0 {
                            let batch = std::mem::take(&mut cur_batch);
                            cur_bytes = 0;
                            let batch_max_end = batch
                                .iter()
                                .map(|p| p.offset.saturating_add(p.data.len() as u64))
                                .max()
                                .unwrap_or(0);
                            let batch_new_size = if remaining_dirty_bytes == 0 {
                                logical_size
                            } else {
                                known_size.max(batch_max_end).min(logical_size)
                            };
                            let st = tokio::select! {
                                _ = cancel_tok.cancelled() => return Err(VfsError::Cancelled),
                                res = self.backend.patch_object(&path, batch_new_size, batch, None) => res?,
                            };
                            known_size = st.size;
                            last_stat = Some(st);
                        }
                    }
                }
                last_stat.unwrap()
            }
        } else if logical_size > 4 * 1024 * 1024 {
            // Constant-RAM streaming S3 Multipart Upload straight from local staging file on disk!
            // Respects `cancel_tok` per-part & pre-complete and aborts multipart on cancel/error!
            self.backend
                .put_object_from_file_cancellable(
                    &path,
                    &stage_path,
                    logical_size,
                    None,
                    Some(cancel_tok.clone()),
                )
                .await?
        } else {
            // Small brand-new or full-overwrite file (<= 4 MiB) -> fast single PUT
            let payload = {
                let state = self.state.lock().await;
                state.cache.materialize_bytes(ino, None)?
            };
            tokio::select! {
                _ = cancel_tok.cancelled() => return Err(VfsError::Cancelled),
                res = self.backend.put_object(&path, payload, None) => res?,
            }
        };

        // Note: once the remote upload has succeeded, ALWAYS run `mark_committed_if_seq` (which
        // clears `created_locally = false` if newer edits arrived) so a concurrent `remove()`
        // waiting on `inode_io_lock` sees that the remote key exists and deletes it cleanly!
        let mut state = self.state.lock().await;
        let fully_committed = state.cache.mark_committed_if_seq(ino, edit_seq)?;
        state.prefetcher.invalidate(ino);
        if fully_committed {
            state
                .inodes
                .update_size_and_mtime(ino, stat.size, stat.mtime, stat.etag)
        } else {
            // Newer uncommitted writes arrived while uploading; keep live staged size!
            let mut attr = state
                .inodes
                .get(ino)
                .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
            if let Some(staged) = state.cache.get_staged(ino) {
                attr.size = staged.logical_size;
            }
            Ok(attr)
        }
    }

    pub async fn create(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        exclusive: bool,
    ) -> VfsResult<InodeAttr> {
        self.create_as(
            parent_ino,
            name,
            mode,
            self.config.default_uid,
            self.config.default_gid,
            exclusive,
        )
        .await
    }

    pub async fn create_as(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        exclusive: bool,
    ) -> VfsResult<InodeAttr> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }

        if !exclusive {
            if let Ok(existing) = self.lookup(parent_ino, name).await {
                if existing.kind == EntryKind::Directory {
                    return Err(VfsError::IsDirectory(name.to_string()));
                }
                return Ok(existing);
            }
        } else if self.lookup(parent_ino, name).await.is_ok() {
            return Err(VfsError::AlreadyExists(name.to_string()));
        }

        let (attr, path) = {
            let mut state = self.state.lock().await;
            let attr = state.inodes.create_child_with_owner(
                parent_ino,
                name,
                EntryKind::RegularFile,
                mode,
                uid,
                gid,
                None,
            )?;
            let path = state.inodes.path_of(attr.ino).ok_or(VfsError::StaleHandle)?;
            state.cache.stage_create(attr.ino, &path, true)?;
            (attr, path)
        };

        // For non-temp files in Off cache mode, materialize empty object immediately
        if self.config.cache_mode == CacheMode::Off && !is_ephemeral_temp_name(&path) {
            let _ = self.commit(attr.ino).await?;
        }
        Ok(attr)
    }

    pub async fn mkdir(&self, parent_ino: u64, name: &str, mode: u32) -> VfsResult<InodeAttr> {
        self.mkdir_as(
            parent_ino,
            name,
            mode,
            self.config.default_uid,
            self.config.default_gid,
        )
        .await
    }

    pub async fn mkdir_as(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> VfsResult<InodeAttr> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        if self.lookup(parent_ino, name).await.is_ok() {
            return Err(VfsError::AlreadyExists(name.to_string()));
        }

        let (attr, path) = {
            let mut state = self.state.lock().await;
            let attr = state.inodes.create_child_with_owner(
                parent_ino,
                name,
                EntryKind::Directory,
                mode,
                uid,
                gid,
                None,
            )?;
            let path = state.inodes.path_of(attr.ino).ok_or(VfsError::StaleHandle)?;
            (attr, path)
        };

        self.backend.mkdir(&path).await?;
        Ok(attr)
    }

    pub async fn symlink(
        &self,
        parent_ino: u64,
        name: &str,
        target: &str,
    ) -> VfsResult<InodeAttr> {
        self.symlink_as(
            parent_ino,
            name,
            target,
            self.config.default_uid,
            self.config.default_gid,
        )
        .await
    }

    pub async fn symlink_as(
        &self,
        parent_ino: u64,
        name: &str,
        target: &str,
        uid: u32,
        gid: u32,
    ) -> VfsResult<InodeAttr> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        let mut state = self.state.lock().await;
        state.inodes.create_child_with_owner(
            parent_ino,
            name,
            EntryKind::Symlink,
            0o777,
            uid,
            gid,
            Some(target.to_string()),
        )
    }

    pub async fn readlink(&self, ino: u64) -> VfsResult<String> {
        let state = self.state.lock().await;
        state.inodes.get_symlink_target(ino)
    }

    pub async fn remove(&self, parent_ino: u64, name: &str) -> VfsResult<()> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        // Ensure inode table knows about remote object if not yet cached
        let target = self.lookup(parent_ino, name).await?;

        // Immediately cancel any in-flight background upload for this inode so `unlink()`
        // aborts multipart uploads (`uploads/abort`) and finishes in < 50 ms instead of waiting
        // minutes for an obsolete upload to finish!
        self.cancel_active_upload(target.ino);

        // Serialize against any in-flight commit()/rename() on this inode so an older upload
        // can never complete AFTER unlink and re-create a zombie object in S3/Telegram!
        let io_lock = self.inode_io_lock(target.ino);
        let (ino, path, removed_now, was_local_only) = {
            let _io_guard = io_lock.lock().await;
            let (ino, path, removed_now, was_local_only) = {
                let mut state = self.state.lock().await;
                let (ino, path, removed_now) = state.inodes.unlink(parent_ino, name)?;
                let was_local_only = state
                    .cache
                    .get_staged(ino)
                    .map(|s| s.created_locally)
                    .unwrap_or(false);
                if removed_now {
                    let _ = state.cache.discard(ino);
                    state.prefetcher.invalidate(ino);
                }
                (ino, path, removed_now, was_local_only)
            };

            if !was_local_only {
                match self.backend.delete_object(&path).await {
                    Ok(()) | Err(VfsError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            (ino, path, removed_now, was_local_only)
        };
        if removed_now {
            self.cleanup_inode_io_lock(ino);
        }
        let _ = (path, was_local_only);
        Ok(())
    }

    pub async fn rmdir(&self, parent_ino: u64, name: &str) -> VfsResult<()> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        let target = self.lookup(parent_ino, name).await?;
        if target.kind != EntryKind::Directory {
            return Err(VfsError::NotDirectory(name.to_string()));
        }
        // Refresh remote children to verify truly empty
        self.refresh_dir_if_needed(target.ino, true).await?;

        let (dir_ino, path) = {
            let mut state = self.state.lock().await;
            state.inodes.rmdir(parent_ino, name)?
        };
        // Delete trailing-slash 0-byte `application/x-directory` marker and surface real backend errors
        match self.backend.delete_object(&format!("{path}/")).await {
            Ok(()) | Err(VfsError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        match self.backend.delete_object(&path).await {
            Ok(()) | Err(VfsError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        self.cleanup_inode_io_lock(dir_ino);
        Ok(())
    }

    /// O(1) rename preserving `(ino, generation)` so active NFSv3 filehandles never see `ESTALE`!
    pub async fn rename(
        &self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> VfsResult<InodeAttr> {
        if self.config.read_only {
            return Err(VfsError::ReadOnly);
        }
        let src_attr = self.lookup(old_parent, old_name).await?;

        if src_attr.kind == EntryKind::RegularFile {
            // If this is a brand-new locally staged file whose upload already started at `old_path`,
            // cancel that upload first so we re-upload directly to `new_path` without stalling rename()!
            let is_local_only_now = {
                let state = self.state.lock().await;
                state
                    .cache
                    .get_staged(src_attr.ino)
                    .map(|s| s.created_locally)
                    .unwrap_or(false)
            };
            if is_local_only_now {
                self.cancel_active_upload(src_attr.ino);
            }
        }

        // Serialize against any in-flight commit()/remove() on this inode!
        let io_lock = self.inode_io_lock(src_attr.ino);
        let _io_guard = io_lock.lock().await;

        let old_path = {
            let state = self.state.lock().await;
            state
                .inodes
                .path_of(src_attr.ino)
                .ok_or(VfsError::StaleHandle)?
        };

        // Ensure destination parent exists
        let new_path = {
            let state = self.state.lock().await;
            let p_path = state
                .inodes
                .path_of(new_parent)
                .ok_or(VfsError::StaleHandle)?;
            if p_path.is_empty() {
                new_name.to_string()
            } else {
                format!("{p_path}/{new_name}")
            }
        };

        if old_path == new_path {
            return Ok(src_attr);
        }

        // If an existing remote file has uncommitted dirty changes (e.g., partial write or truncate),
        // flush at `old_path` FIRST so `patch_object` splices the existing remote object before we
        // perform the O(1) zero-copy rename (`copy_object(old -> new)` + `delete_object(old)`).
        if src_attr.kind == EntryKind::RegularFile {
            let needs_pre_commit = {
                let state = self.state.lock().await;
                state
                    .cache
                    .get_staged(src_attr.ino)
                    .map(|s| s.is_dirty() && !s.created_locally && !s.ephemeral_only)
                    .unwrap_or(false)
            };
            if needs_pre_commit {
                self.commit_locked(src_attr.ino, None).await?;
            }
        }

        // Update inode table & staged cache atomically first (preserving ino & generation!)
        let (moved_attr, was_dirty, was_local_only) = {
            let mut state = self.state.lock().await;
            let (moved, replaced) = state
                .inodes
                .rename(old_parent, old_name, new_parent, new_name)?;
            if let Some(rep) = replaced {
                self.cancel_active_upload(rep.ino);
                let _ = state.cache.discard(rep.ino);
                state.prefetcher.invalidate(rep.ino);
            }
            let (dirty, local_only) = match state.cache.get_staged(moved.ino) {
                Some(s) => (s.is_dirty(), s.created_locally),
                None => (false, false),
            };
            if moved.kind == EntryKind::Directory {
                let updated_children = state.cache.stage_rename_prefix(&old_path, &new_path, true)?;
                for child_ino in updated_children {
                    state.prefetcher.invalidate(child_ino);
                }
                state.dir_synced_at.remove(&old_parent);
                state.dir_synced_at.remove(&new_parent);
                state.dir_synced_at.remove(&moved.ino);
            } else {
                state.cache.stage_rename(moved.ino, &new_path, true)?;
                state.prefetcher.invalidate(moved.ino);
            }
            (moved, dirty, local_only)
        };

        // Sync rename to backend (NEVER silently swallow non-NotFound delete errors!)
        if moved_attr.kind == EntryKind::RegularFile {
            if was_dirty {
                if !is_ephemeral_temp_name(&new_path) {
                    if self.async_writeback_active() && was_local_only {
                        // Fast non-blocking rename of locally staged `.partial~` -> `.mkv`!
                        // Enqueue directly to the background writeback pool so FUSE/SMB never freezes!
                        {
                            let mut state = self.state.lock().await;
                            state.cache.sync_inode(moved_attr.ino)?;
                            state
                                .cache
                                .schedule_upload(moved_attr.ino, self.config.writeback_delay);
                        }
                        self.writeback_notify.notify_one();
                    } else {
                        let _ = self.commit_locked(moved_attr.ino, None).await?;
                        if !was_local_only {
                            match self.backend.delete_object(&old_path).await {
                                Ok(()) | Err(VfsError::NotFound(_)) => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
            } else {
                // Pure O(1) server-side zero-copy rename!
                self.backend.copy_object(&old_path, &new_path).await?;
                match self.backend.delete_object(&old_path).await {
                    Ok(()) | Err(VfsError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        } else if moved_attr.kind == EntryKind::Directory {
            // Instant O(1) server-side metadata-only non-empty folder/prefix rename!
            match self.backend.rename_prefix(&old_path, &new_path).await {
                Ok(_) => {}
                Err(VfsError::NotFound(_)) => {
                    // Empty virtual directory with no remote objects yet -> create destination marker
                    let _ = self.backend.mkdir(&new_path).await;
                }
                Err(e) => return Err(e),
            }
        }

        Ok(moved_attr)
    }

    pub async fn statfs(&self) -> VfsResult<FsStats> {
        let state = self.state.lock().await;
        let used_files = state.inodes.inode_count() as u64;
        // Virtual practically unlimited storage capacity (1 PiB reported)
        const ONE_PIB: u64 = 1024 * 1024 * 1024 * 1024 * 1024;
        Ok(FsStats {
            total_bytes: ONE_PIB,
            free_bytes: ONE_PIB,
            avail_bytes: ONE_PIB,
            total_files: 100_000_000,
            free_files: 100_000_000u64.saturating_sub(used_files),
            block_size: 65_536,
        })
    }

    pub async fn flush_all(&self) -> VfsResult<()> {
        let inos: Vec<u64> = {
            let state = self.state.lock().await;
            state
                .cache
                .all_staged()
                .into_iter()
                .filter(|s| s.is_dirty() && !s.ephemeral_only && !s.write_failed)
                .map(|s| s.ino)
                .collect()
        };
        for ino in inos {
            match self.commit(ino).await {
                Ok(_) | Err(VfsError::Cancelled) | Err(VfsError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut state = self.state.lock().await;
        state.cache.sync_wal()?;
        Ok(())
    }

    pub async fn flush_debounced(&self) -> VfsResult<usize> {
        let ready: Vec<u64> = {
            let state = self.state.lock().await;
            state
                .cache
                .dirty_inodes_ready(self.config.flush_debounce)
                .into_iter()
                // Never prematurely commit an actively open writer handle mid-transfer!
                // Read-only handles (e.g. MediaInfo/Plex reading newly written files) and stateless
                // NFSv3 (`write_open_count == 0`) proceed cleanly.
                .filter(|&ino| state.inodes.write_open_count(ino) == 0)
                .collect()
        };
        let mut flushed = 0usize;
        for ino in ready {
            match self.commit(ino).await {
                Ok(_) => flushed += 1,
                Err(VfsError::Cancelled) => {}
                Err(VfsError::RateLimited {
                    retry_after_secs,
                    message,
                }) => {
                    let mut state = self.state.lock().await;
                    let fails = state
                        .cache
                        .record_upload_failure(ino, Duration::from_secs(retry_after_secs.max(1)));
                    tracing::warn!(
                        ino,
                        fails,
                        retry_after_secs,
                        %message,
                        "background VFS upload rate-limited; backing off"
                    );
                }
                Err(e) => {
                    let mut state = self.state.lock().await;
                    let prev_fails = state
                        .cache
                        .get_staged(ino)
                        .map(|s| s.consecutive_failures)
                        .unwrap_or(0);
                    let backoff_secs = (2u64).saturating_pow(prev_fails.min(5)).min(60);
                    let fails = state
                        .cache
                        .record_upload_failure(ino, Duration::from_secs(backoff_secs));
                    tracing::warn!(
                        ino,
                        fails,
                        backoff_secs,
                        error = %e,
                        "background VFS upload failed; will retry with exponential backoff"
                    );
                }
            }
        }
        Ok(flushed)
    }

    /// Spawns a responsive, bounded-concurrency async writeback worker pool.
    /// Wakes immediately on `writeback_notify` (when handles close, `.partial~` renames finish,
    /// or `fsync`/`COMMIT3` runs) or at the earliest scheduled deadline, uploading up to
    /// `max_concurrent_uploads` files in parallel without ever blocking FUSE/SMB/NFS metadata ops!
    pub fn spawn_writeback_worker(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let vfs = Arc::clone(self);
        let in_flight: Arc<std::sync::Mutex<HashSet<u64>>> =
            Arc::new(std::sync::Mutex::new(HashSet::new()));

        tokio::spawn(async move {
            loop {
                let (ready, next_due) = {
                    let state = vfs.state.lock().await;
                    let active = in_flight.lock().unwrap();
                    let (candidates, due) =
                        state.cache.dirty_inodes_schedule(vfs.config.flush_debounce);
                    let eligible: Vec<u64> = candidates
                        .into_iter()
                        .filter(|&ino| {
                            state.inodes.write_open_count(ino) == 0 && !active.contains(&ino)
                        })
                        .collect();
                    (eligible, due)
                };

                for ino in ready {
                    let permit = match Arc::clone(&vfs.upload_semaphore).acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    {
                        let mut active = in_flight.lock().unwrap();
                        if !active.insert(ino) {
                            drop(permit);
                            continue;
                        }
                    }
                    let task_vfs = Arc::clone(&vfs);
                    let task_in_flight = Arc::clone(&in_flight);
                    tokio::spawn(async move {
                        let res = task_vfs.commit_with_permit(ino, permit).await;
                        match res {
                            Ok(_) => {}
                            Err(VfsError::Cancelled) | Err(VfsError::NotFound(_)) => {}
                            Err(VfsError::RateLimited {
                                retry_after_secs,
                                message,
                            }) => {
                                let mut state = task_vfs.state.lock().await;
                                let fails = state.cache.record_upload_failure(
                                    ino,
                                    Duration::from_secs(retry_after_secs.max(1)),
                                );
                                tracing::warn!(
                                    ino,
                                    fails,
                                    retry_after_secs,
                                    %message,
                                    "async writeback upload rate-limited; scheduling retry"
                                );
                            }
                            Err(e) => {
                                let mut state = task_vfs.state.lock().await;
                                let prev_fails = state
                                    .cache
                                    .get_staged(ino)
                                    .map(|s| s.consecutive_failures)
                                    .unwrap_or(0);
                                let backoff_secs =
                                    (2u64).saturating_pow(prev_fails.min(5)).min(60);
                                let fails = state.cache.record_upload_failure(
                                    ino,
                                    Duration::from_secs(backoff_secs),
                                );
                                tracing::warn!(
                                    ino,
                                    fails,
                                    backoff_secs,
                                    error = %e,
                                    "async writeback upload failed; scheduling exponential backoff retry"
                                );
                            }
                        }
                        {
                            let mut active = task_in_flight.lock().unwrap();
                            active.remove(&ino);
                        }
                        task_vfs.writeback_notify.notify_one();
                    });
                }

                let sleep_dur = match next_due {
                    Some(due) => due
                        .saturating_duration_since(Instant::now())
                        .clamp(Duration::from_millis(20), Duration::from_secs(1)),
                    None => Duration::from_secs(1),
                };
                tokio::select! {
                    _ = vfs.writeback_notify.notified() => {}
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        })
    }
}
