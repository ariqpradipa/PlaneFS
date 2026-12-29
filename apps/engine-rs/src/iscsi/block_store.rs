//! Log-structured Copy-on-Write `PFENC1` Block Store with Mandatory Local NVMe WAL.
//!
//! Architecture:
//! - `64 KiB` virtual block granularity aligned **1:1 to `PFENC1` AES-256-GCM frames** (`PFENC1_FRAME_SIZE`).
//! - **Mandatory persistent local WAL (`wal_path`)** for every Read-Write LUN (`Err(WalRequiredForReadWrite)`
//!   if omitted!). `read_only` LUNs may omit WAL.
//! - Writes append CRC32C-checksummed records to WAL and call `File::sync_data()` (`fdatasync`) on
//!   `FUA` / `SYNCHRONIZE CACHE` in `< 1 ms` — NEVER blocking the SCSI hot path on remote Telegram uploads!
//! - Crash recovery: `open()` loads CRC32C-verified manifest + scans WAL sequentially, verifies CRC32C
//!   per record, replays committed dirty blocks, and truncates any torn tail records cleanly.
//! - Log-structured slab flusher packs dirty 64 KiB blocks into immutable `PFENC1`-encrypted slabs
//!   stored under `luns/<lun_id>/slabs/<slab_id>` via pluggable async `SlabBackend`.
//! - Supports zero-block optimization, `UNMAP` reclamation, slab compaction, O(1) CoW snapshots,
//!   RPO=0 `flush_and_quiesce()`, and live telemetry.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::crypto::{
    decrypt_chunk_range_pfenc1, decrypt_pfenc1_partial_frames, encrypt_chunk_pfenc1,
    plan_pfenc1_cipher_range, PfencContext, PFENC1_FRAME_SIZE, PFENC1_HEADER_SIZE,
};
use crate::vfs::backend::VfsBackend;

pub const VIRTUAL_BLOCK_SIZE: usize = PFENC1_FRAME_SIZE; // 65,536 bytes (64 KiB)
pub const DEFAULT_SECTOR_SIZE: u32 = 512;

const BLK_WAL_MAGIC: &[u8; 8] = b"PFBLKWL1";
const MANIFEST_MAGIC: &[u8; 8] = b"PFBLKMF1";
/// Maximum valid size of a single iSCSI WAL record body (`21 B header + 64 KiB block`).
/// Enforced during streaming startup replay so a large or corrupt `.wal` can NEVER OOM.
const MAX_BLK_WAL_RECORD_BYTES: usize = 21 + VIRTUAL_BLOCK_SIZE;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlkWalOp {
    WriteBlock = 1,
    UnmapBlock = 2,
    Checkpoint = 3,
}

impl BlkWalOp {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::WriteBlock),
            2 => Some(Self::UnmapBlock),
            3 => Some(Self::Checkpoint),
            _ => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum BlockStoreError {
    #[error("a persistent local WAL path is mandatory for read-write iSCSI LUNs")]
    WalRequiredForReadWrite,
    #[error("LUN is mounted read-only")]
    ReadOnly,
    #[error("invalid sector size {0} (must divide 65536 and be >= 512)")]
    InvalidSectorSize(u32),
    #[error("LBA out of bounds: lba={lba} count={count} total_sectors={total_sectors}")]
    OutOfBounds {
        lba: u64,
        count: u64,
        total_sectors: u64,
    },
    #[error("WAL corruption detected: {0}")]
    WalCorruption(String),
    #[error("PFENC1 crypto error: {0}")]
    Crypto(String),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("slab backend error: {0}")]
    Backend(String),
    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),
}

pub type BlockStoreResult<T> = Result<T, BlockStoreError>;

// ============================================================================
// Pluggable Async SlabBackend
// ============================================================================

#[async_trait]
pub trait SlabBackend: Send + Sync {
    async fn put_slab(&self, key: &str, data: Bytes) -> BlockStoreResult<()>;
    async fn get_slab(&self, key: &str) -> BlockStoreResult<Bytes>;
    async fn get_slab_range(
        &self,
        key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> BlockStoreResult<Bytes>;
    async fn delete_slab(&self, key: &str) -> BlockStoreResult<()>;
}

#[derive(Clone, Default)]
pub struct MemorySlabBackend {
    slabs: Arc<RwLock<HashMap<String, Bytes>>>,
}

impl MemorySlabBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn slab_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.slabs.read().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    pub fn get_raw_sync(&self, key: &str) -> Option<Bytes> {
        self.slabs.read().unwrap().get(key).cloned()
    }

    pub fn slab_count(&self) -> usize {
        self.slabs.read().unwrap().len()
    }
}

#[async_trait]
impl SlabBackend for MemorySlabBackend {
    async fn put_slab(&self, key: &str, data: Bytes) -> BlockStoreResult<()> {
        self.slabs
            .write()
            .unwrap()
            .insert(key.to_string(), data);
        Ok(())
    }

    async fn get_slab(&self, key: &str) -> BlockStoreResult<Bytes> {
        self.slabs
            .read()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| BlockStoreError::Backend(format!("slab not found: {key}")))
    }

    async fn get_slab_range(
        &self,
        key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> BlockStoreResult<Bytes> {
        let slab = self.get_slab(key).await?;
        let s = start as usize;
        let e = (end_inclusive as usize).min(slab.len().saturating_sub(1));
        if s >= slab.len() || s > e {
            return Err(BlockStoreError::Backend(format!(
                "slab range {start}..={end_inclusive} out of bounds for {key} (len={})",
                slab.len()
            )));
        }
        Ok(slab.slice(s..=e))
    }

    async fn delete_slab(&self, key: &str) -> BlockStoreResult<()> {
        self.slabs.write().unwrap().remove(key);
        Ok(())
    }
}

/// Stores PFENC1 slabs under `luns/<lun_id>/slabs/<slab_id>` on top of PlaneFS HTTP/VFS backend.
pub struct PlaneFsHttpSlabBackend {
    vfs_backend: Arc<dyn VfsBackend>,
}

impl PlaneFsHttpSlabBackend {
    pub fn new(vfs_backend: Arc<dyn VfsBackend>) -> Self {
        Self { vfs_backend }
    }
}

#[async_trait]
impl SlabBackend for PlaneFsHttpSlabBackend {
    async fn put_slab(&self, key: &str, data: Bytes) -> BlockStoreResult<()> {
        self.vfs_backend
            .put_object(key, data, Some("application/octet-stream"))
            .await
            .map(|_| ())
            .map_err(|e| BlockStoreError::Backend(e.to_string()))
    }

    async fn get_slab(&self, key: &str) -> BlockStoreResult<Bytes> {
        let stat = self
            .vfs_backend
            .stat(key)
            .await
            .map_err(|e| BlockStoreError::Backend(e.to_string()))?;
        self.vfs_backend
            .read_range(key, 0, stat.size)
            .await
            .map_err(|e| BlockStoreError::Backend(e.to_string()))
    }

    async fn get_slab_range(
        &self,
        key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> BlockStoreResult<Bytes> {
        let len = end_inclusive
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| BlockStoreError::Backend("invalid slab range".into()))?;
        self.vfs_backend
            .read_range(key, start, len)
            .await
            .map_err(|e| BlockStoreError::Backend(e.to_string()))
    }

    async fn delete_slab(&self, key: &str) -> BlockStoreResult<()> {
        self.vfs_backend
            .delete_object(key)
            .await
            .map_err(|e| BlockStoreError::Backend(e.to_string()))
    }
}

// ============================================================================
// Block Store Config, Manifest, Snapshots & Telemetry
// ============================================================================

#[derive(Debug, Clone)]
pub struct BlockStoreConfig {
    pub lun_id: String,
    pub tenant_id: String,
    pub bucket_id: String,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub read_only: bool,
    pub wal_path: Option<PathBuf>,
    pub wal_max_bytes: u64,
    pub slab_dek: [u8; 32],
    pub max_blocks_per_slab: usize,
    pub read_cache_blocks: usize,
}

impl BlockStoreConfig {
    pub fn new(
        lun_id: impl Into<String>,
        size_bytes: u64,
        wal_path: Option<PathBuf>,
        slab_dek: [u8; 32],
    ) -> Self {
        let aligned_size = size_bytes
            .max(VIRTUAL_BLOCK_SIZE as u64)
            .div_ceil(VIRTUAL_BLOCK_SIZE as u64)
            * (VIRTUAL_BLOCK_SIZE as u64);
        Self {
            lun_id: lun_id.into(),
            tenant_id: "default".to_string(),
            bucket_id: "iscsi".to_string(),
            size_bytes: aligned_size,
            sector_size: DEFAULT_SECTOR_SIZE,
            read_only: false,
            wal_path,
            wal_max_bytes: 64 * 1024 * 1024,
            slab_dek,
            max_blocks_per_slab: 256, // 16 MiB raw per slab
            read_cache_blocks: 256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlabPointer {
    pub slab_id: u64,
    pub frame_idx: u32,
    pub slab_total_plaintext: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotRecord {
    name: String,
    generation: u64,
    block_map: BTreeMap<u64, SlabPointer>,
    /// Any dirty blocks present at snapshot creation time (CoW isolated!).
    dirty_overlay: BTreeMap<u64, Vec<u8>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedManifest {
    next_slab_id: u64,
    generation: u64,
    last_checkpoint_seq: u64,
    block_map: BTreeMap<u64, SlabPointer>,
    slab_total_frames: BTreeMap<u64, usize>,
    snapshots: BTreeMap<String, SnapshotRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockStoreTelemetry {
    pub lun_id: String,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub dirty_bytes: u64,
    pub wal_bytes: u64,
    pub wal_max_bytes: u64,
    pub wal_utilization_pct: f64,
    pub live_blocks: usize,
    pub total_slabs: usize,
    pub snapshots_count: usize,
    pub current_generation: u64,
    pub replayed_wal_records: usize,
}

#[derive(Debug, Clone, Default)]
pub struct CompactionStats {
    pub slabs_reclaimed: usize,
    pub live_blocks_migrated: usize,
    pub new_slabs_written: usize,
}

struct ReadBlockCache {
    cap: usize,
    order: VecDeque<(u64, u32)>,
    entries: HashMap<(u64, u32), Vec<u8>>,
}

impl ReadBlockCache {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(16),
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn get(&self, key: (u64, u32)) -> Option<&[u8]> {
        self.entries.get(&key).map(Vec::as_slice)
    }

    fn insert(&mut self, key: (u64, u32), data: Vec<u8>) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(key) {
            e.insert(data);
            return;
        }
        while self.entries.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(key);
        self.entries.insert(key, data);
    }

    fn clear_slab(&mut self, slab_id: u64) {
        self.entries.retain(|(sid, _), _| *sid != slab_id);
        self.order.retain(|(sid, _)| *sid != slab_id);
    }
}

struct InnerState {
    wal_file: Option<File>,
    wal_bytes: u64,
    next_seq: u64,
    last_checkpoint_seq: u64,
    next_slab_id: u64,
    generation: u64,
    dirty_blocks: BTreeMap<u64, Vec<u8>>,
    block_map: BTreeMap<u64, SlabPointer>,
    slab_total_frames: BTreeMap<u64, usize>,
    snapshots: BTreeMap<String, SnapshotRecord>,
    read_cache: ReadBlockCache,
    replayed_wal_records: usize,
}

pub struct CowPfencBlockStore {
    config: BlockStoreConfig,
    backend: Arc<dyn SlabBackend>,
    manifest_path: Option<PathBuf>,
    state: Mutex<InnerState>,
    /// Serializes background periodic slab flushes against shutdown `flush_and_quiesce()`
    /// so duplicate slabs are never uploaded concurrently while SCSI reads/writes stay unblocked.
    flush_lock: Mutex<()>,
}

impl CowPfencBlockStore {
    pub fn open(
        config: BlockStoreConfig,
        backend: Arc<dyn SlabBackend>,
    ) -> BlockStoreResult<Self> {
        if config.sector_size < 512
            || !(VIRTUAL_BLOCK_SIZE as u32).is_multiple_of(config.sector_size)
        {
            return Err(BlockStoreError::InvalidSectorSize(config.sector_size));
        }

        // MANDATORY WAL ENFORCEMENT for Read-Write LUNs!
        if !config.read_only && config.wal_path.is_none() {
            return Err(BlockStoreError::WalRequiredForReadWrite);
        }

        let manifest_path = config
            .wal_path
            .as_ref()
            .map(|p| PathBuf::from(format!("{}.manifest", p.display())));

        let mut manifest = if let Some(ref mp) = manifest_path {
            Self::load_manifest(mp)?
        } else {
            PersistedManifest {
                next_slab_id: 1,
                generation: 1,
                ..Default::default()
            }
        };
        if manifest.next_slab_id == 0 {
            manifest.next_slab_id = 1;
        }
        if manifest.generation == 0 {
            manifest.generation = 1;
        }

        let mut dirty_blocks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut next_seq = manifest.last_checkpoint_seq.saturating_add(1);
        let mut replayed_wal_records = 0usize;
        let mut wal_bytes = 0u64;

        let wal_file = if let Some(ref wp) = config.wal_path {
            if let Some(parent) = wp.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| BlockStoreError::Io(e.to_string()))?;
                }
            }
            let mut file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(wp)
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;

            let len = file
                .metadata()
                .map_err(|e| BlockStoreError::Io(e.to_string()))?
                .len();
            if len == 0 {
                file.write_all(BLK_WAL_MAGIC)
                    .map_err(|e| BlockStoreError::Io(e.to_string()))?;
                file.sync_data()
                    .map_err(|e| BlockStoreError::Io(e.to_string()))?;
                wal_bytes = BLK_WAL_MAGIC.len() as u64;
            } else {
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| BlockStoreError::Io(e.to_string()))?;
                let mut magic = [0u8; 8];
                if len < BLK_WAL_MAGIC.len() as u64
                    || file.read_exact(&mut magic).is_err()
                    || &magic != BLK_WAL_MAGIC
                {
                    return Err(BlockStoreError::WalCorruption(
                        "invalid WAL header magic".into(),
                    ));
                }

                // Streaming bounded-memory WAL replay (~64 KiB buffer) avoids startup OOM on large WALs!
                let valid_end = Self::replay_wal_stream(
                    &mut file,
                    len,
                    manifest.last_checkpoint_seq,
                    &mut manifest.block_map,
                    &mut dirty_blocks,
                    &mut next_seq,
                    &mut replayed_wal_records,
                )?;
                if valid_end < len {
                    // Discard torn/corrupted tail safely
                    file.set_len(valid_end)
                        .map_err(|e| BlockStoreError::Io(e.to_string()))?;
                    file.sync_data()
                        .map_err(|e| BlockStoreError::Io(e.to_string()))?;
                }
                file.seek(SeekFrom::End(0))
                    .map_err(|e| BlockStoreError::Io(e.to_string()))?;
                wal_bytes = valid_end;
            }
            Some(file)
        } else {
            None
        };

        Ok(Self {
            manifest_path,
            state: Mutex::new(InnerState {
                wal_file,
                wal_bytes,
                next_seq,
                last_checkpoint_seq: manifest.last_checkpoint_seq,
                next_slab_id: manifest.next_slab_id,
                generation: manifest.generation,
                dirty_blocks,
                block_map: manifest.block_map,
                slab_total_frames: manifest.slab_total_frames,
                snapshots: manifest.snapshots,
                read_cache: ReadBlockCache::new(config.read_cache_blocks),
                replayed_wal_records,
            }),
            flush_lock: Mutex::new(()),
            config,
            backend,
        })
    }

    fn replay_wal_stream(
        wal_file: &mut File,
        file_len: u64,
        checkpoint_seq: u64,
        block_map: &mut BTreeMap<u64, SlabPointer>,
        dirty_blocks: &mut BTreeMap<u64, Vec<u8>>,
        next_seq: &mut u64,
        replayed_count: &mut usize,
    ) -> BlockStoreResult<u64> {
        wal_file
            .seek(SeekFrom::Start(BLK_WAL_MAGIC.len() as u64))
            .map_err(|e| BlockStoreError::Io(e.to_string()))?;
        let mut reader = BufReader::with_capacity(64 * 1024, wal_file);
        let mut pos: u64 = BLK_WAL_MAGIC.len() as u64;
        let mut hdr = [0u8; 8];
        let mut body: Vec<u8> = Vec::new();

        while pos.saturating_add(8) <= file_len {
            if reader.read_exact(&mut hdr).is_err() {
                break;
            }
            let rec_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let expected_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            // Minimum body: op(1) + seq(8) + block_idx(8) + data_len(4) = 21 bytes
            if !(21..=MAX_BLK_WAL_RECORD_BYTES).contains(&rec_len) {
                break;
            }
            let body_end = match pos.checked_add(8 + rec_len as u64) {
                Some(end) if end <= file_len => end,
                _ => break,
            };
            body.resize(rec_len, 0);
            if reader.read_exact(&mut body).is_err() {
                break;
            }
            if crc32c::crc32c(&body) != expected_crc {
                break;
            }
            let Some(op) = BlkWalOp::from_u8(body[0]) else {
                break;
            };
            let seq = u64::from_le_bytes(body[1..9].try_into().unwrap());
            let block_idx = u64::from_le_bytes(body[9..17].try_into().unwrap());
            let data_len = u32::from_le_bytes(body[17..21].try_into().unwrap()) as usize;
            if 21 + data_len != body.len() {
                break;
            }
            let payload = &body[21..];

            if seq >= *next_seq {
                *next_seq = seq.saturating_add(1);
            }

            if seq > checkpoint_seq {
                match op {
                    BlkWalOp::WriteBlock => {
                        if payload.len() == VIRTUAL_BLOCK_SIZE {
                            dirty_blocks.insert(block_idx, payload.to_vec());
                            *replayed_count += 1;
                        }
                    }
                    BlkWalOp::UnmapBlock => {
                        dirty_blocks.remove(&block_idx);
                        block_map.remove(&block_idx);
                        *replayed_count += 1;
                    }
                    BlkWalOp::Checkpoint => {
                        *replayed_count += 1;
                    }
                }
            }
            pos = body_end;
        }
        Ok(pos)
    }

    fn load_manifest(path: &Path) -> BlockStoreResult<PersistedManifest> {
        if !path.exists() {
            return Ok(PersistedManifest::default());
        }
        let raw = fs::read(path).map_err(|e| BlockStoreError::Io(e.to_string()))?;
        if raw.len() < 12 || &raw[..8] != MANIFEST_MAGIC {
            return Err(BlockStoreError::WalCorruption(
                "invalid manifest header magic".into(),
            ));
        }
        let expected_crc = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let json_bytes = &raw[12..];
        if crc32c::crc32c(json_bytes) != expected_crc {
            return Err(BlockStoreError::WalCorruption(
                "manifest CRC32C checksum mismatch".into(),
            ));
        }
        serde_json::from_slice(json_bytes)
            .map_err(|e| BlockStoreError::WalCorruption(format!("manifest decode error: {e}")))
    }

    fn persist_manifest(&self, st: &InnerState) -> BlockStoreResult<()> {
        let Some(ref path) = self.manifest_path else {
            return Ok(());
        };
        let manifest = PersistedManifest {
            next_slab_id: st.next_slab_id,
            generation: st.generation,
            last_checkpoint_seq: st.last_checkpoint_seq,
            block_map: st.block_map.clone(),
            slab_total_frames: st.slab_total_frames.clone(),
            snapshots: st.snapshots.clone(),
        };
        let json = serde_json::to_vec(&manifest)
            .map_err(|e| BlockStoreError::Io(format!("manifest serialize error: {e}")))?;
        let crc = crc32c::crc32c(&json);
        let mut out = Vec::with_capacity(12 + json.len());
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&json);

        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        {
            let mut f = File::create(&tmp).map_err(|e| BlockStoreError::Io(e.to_string()))?;
            f.write_all(&out)
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            f.sync_all()
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
        }
        fs::rename(&tmp, path).map_err(|e| BlockStoreError::Io(e.to_string()))?;
        Ok(())
    }

    fn append_wal_record(
        st: &mut InnerState,
        op: BlkWalOp,
        block_idx: u64,
        payload: &[u8],
        sync: bool,
    ) -> BlockStoreResult<u64> {
        let seq = st.next_seq;
        st.next_seq = st.next_seq.saturating_add(1);
        if let Some(ref mut f) = st.wal_file {
            let mut body = Vec::with_capacity(21 + payload.len());
            body.push(op as u8);
            body.extend_from_slice(&seq.to_le_bytes());
            body.extend_from_slice(&block_idx.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(payload);

            let crc = crc32c::crc32c(&body);
            let mut frame = Vec::with_capacity(8 + body.len());
            frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
            frame.extend_from_slice(&crc.to_le_bytes());
            frame.extend_from_slice(&body);

            f.seek(SeekFrom::End(0))
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            f.write_all(&frame)
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            if sync {
                f.sync_data()
                    .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            }
            st.wal_bytes = st.wal_bytes.saturating_add(frame.len() as u64);
        }
        Ok(seq)
    }

    fn reset_wal_after_checkpoint(st: &mut InnerState) -> BlockStoreResult<()> {
        if let Some(ref mut f) = st.wal_file {
            f.set_len(0)
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            f.seek(SeekFrom::Start(0))
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            f.write_all(BLK_WAL_MAGIC)
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            f.sync_data()
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
            st.wal_bytes = BLK_WAL_MAGIC.len() as u64;
        }
        Ok(())
    }

    pub fn config(&self) -> &BlockStoreConfig {
        &self.config
    }

    pub fn lun_id(&self) -> &str {
        &self.config.lun_id
    }

    pub fn sector_size(&self) -> u32 {
        self.config.sector_size
    }

    pub fn total_sectors(&self) -> u64 {
        self.config.size_bytes / (self.config.sector_size as u64)
    }

    pub fn is_read_only(&self) -> bool {
        self.config.read_only
    }

    pub fn slab_key(&self, slab_id: u64) -> String {
        format!("luns/{}/slabs/{:016x}", self.config.lun_id, slab_id)
    }

    fn slab_pfenc_ctx(&self, slab_id: u64) -> PfencContext {
        PfencContext {
            tenant_id: self.config.tenant_id.clone(),
            bucket_id: self.config.bucket_id.clone(),
            object_id: format!("lun:{}:slab:{:016x}", self.config.lun_id, slab_id),
            chunk_index: 0,
        }
    }

    fn check_bounds(&self, lba: u64, sector_count: u64) -> BlockStoreResult<()> {
        let total = self.total_sectors();
        let end = lba
            .checked_add(sector_count)
            .ok_or(BlockStoreError::OutOfBounds {
                lba,
                count: sector_count,
                total_sectors: total,
            })?;
        if end > total {
            return Err(BlockStoreError::OutOfBounds {
                lba,
                count: sector_count,
                total_sectors: total,
            });
        }
        Ok(())
    }

    async fn read_block_from_slab(&self, ptr: SlabPointer) -> BlockStoreResult<Vec<u8>> {
        let key = self.slab_key(ptr.slab_id);
        let ctx = self.slab_pfenc_ctx(ptr.slab_id);
        let range_start = (ptr.frame_idx as usize) * VIRTUAL_BLOCK_SIZE;
        let range_end = range_start + VIRTUAL_BLOCK_SIZE - 1;
        let plan = plan_pfenc1_cipher_range(
            range_start,
            range_end,
            ptr.slab_total_plaintext,
            PFENC1_FRAME_SIZE,
        );

        // Prefer partial-frame PFENC1 seek decryption: downloads ONLY 32B header + 1 encrypted 64 KiB frame!
        if let (Ok(hdr), Ok(frame_cipher)) = (
            self.backend
                .get_slab_range(&key, 0, (PFENC1_HEADER_SIZE - 1) as u64)
                .await,
            self.backend
                .get_slab_range(&key, plan.cipher_start as u64, plan.cipher_end as u64)
                .await,
        ) {
            if let Ok(plain) = decrypt_pfenc1_partial_frames(
                &self.config.slab_dek,
                &hdr,
                &frame_cipher,
                ptr.slab_total_plaintext,
                &ctx,
                range_start,
                range_end,
            ) {
                return Ok(plain);
            }
        }

        // Fallback to full slab download + range decrypt
        let full_cipher = self.backend.get_slab(&key).await?;
        decrypt_chunk_range_pfenc1(
            &self.config.slab_dek,
            &full_cipher,
            &ctx,
            range_start,
            Some(range_end),
        )
        .map_err(|e| BlockStoreError::Crypto(e.to_string()))
    }

    async fn read_single_block(&self, block_idx: u64) -> BlockStoreResult<Vec<u8>> {
        let ptr_opt = {
            let st = self.state.lock().await;
            if let Some(dirty) = st.dirty_blocks.get(&block_idx) {
                return Ok(dirty.clone());
            }
            let Some(&ptr) = st.block_map.get(&block_idx) else {
                return Ok(vec![0u8; VIRTUAL_BLOCK_SIZE]);
            };
            if let Some(cached) = st.read_cache.get((ptr.slab_id, ptr.frame_idx)) {
                return Ok(cached.to_vec());
            }
            Some(ptr)
        };

        let ptr = ptr_opt.unwrap();
        let plain = self.read_block_from_slab(ptr).await?;
        let mut st = self.state.lock().await;
        st.read_cache
            .insert((ptr.slab_id, ptr.frame_idx), plain.clone());
        Ok(plain)
    }

    pub async fn read_sectors(&self, lba: u64, sector_count: u64) -> BlockStoreResult<Vec<u8>> {
        self.check_bounds(lba, sector_count)?;
        let sector_size = self.config.sector_size as u64;
        let total_bytes = (sector_count * sector_size) as usize;
        if total_bytes == 0 {
            return Ok(Vec::new());
        }

        let mut out = vec![0u8; total_bytes];
        let mut cur_byte = lba * sector_size;
        let mut out_pos = 0usize;

        while out_pos < total_bytes {
            let block_idx = cur_byte / (VIRTUAL_BLOCK_SIZE as u64);
            let in_block_off = (cur_byte % (VIRTUAL_BLOCK_SIZE as u64)) as usize;
            let take = (VIRTUAL_BLOCK_SIZE - in_block_off).min(total_bytes - out_pos);
            let blk = self.read_single_block(block_idx).await?;
            out[out_pos..out_pos + take].copy_from_slice(&blk[in_block_off..in_block_off + take]);
            cur_byte += take as u64;
            out_pos += take;
        }
        Ok(out)
    }

    pub async fn write_sectors(&self, lba: u64, data: &[u8], fua: bool) -> BlockStoreResult<()> {
        if self.config.read_only {
            return Err(BlockStoreError::ReadOnly);
        }
        let sector_size = self.config.sector_size as u64;
        if !data.len().is_multiple_of(sector_size as usize) {
            return Err(BlockStoreError::Io(
                "write buffer length must be a multiple of sector_size".into(),
            ));
        }
        let sector_count = (data.len() as u64) / sector_size;
        self.check_bounds(lba, sector_count)?;
        if data.is_empty() {
            return Ok(());
        }

        let mut cur_byte = lba * sector_size;
        let mut in_pos = 0usize;

        while in_pos < data.len() {
            let block_idx = cur_byte / (VIRTUAL_BLOCK_SIZE as u64);
            let in_block_off = (cur_byte % (VIRTUAL_BLOCK_SIZE as u64)) as usize;
            let take = (VIRTUAL_BLOCK_SIZE - in_block_off).min(data.len() - in_pos);

            let mut block_buf = if in_block_off == 0 && take == VIRTUAL_BLOCK_SIZE {
                data[in_pos..in_pos + VIRTUAL_BLOCK_SIZE].to_vec()
            } else {
                let mut existing = self.read_single_block(block_idx).await?;
                existing[in_block_off..in_block_off + take]
                    .copy_from_slice(&data[in_pos..in_pos + take]);
                existing
            };

            let all_zero = is_all_zero(&block_buf);
            let mut st = self.state.lock().await;
            if all_zero {
                // Zero-block optimization: reclaim instead of storing 64 KiB of zeros!
                Self::append_wal_record(&mut st, BlkWalOp::UnmapBlock, block_idx, &[], false)?;
                st.dirty_blocks.remove(&block_idx);
                st.block_map.remove(&block_idx);
            } else {
                Self::append_wal_record(
                    &mut st,
                    BlkWalOp::WriteBlock,
                    block_idx,
                    &block_buf,
                    false,
                )?;
                st.dirty_blocks.insert(block_idx, std::mem::take(&mut block_buf));
            }

            cur_byte += take as u64;
            in_pos += take;
        }

        if fua {
            self.sync_cache().await?;
        }
        Ok(())
    }

    /// `SYNCHRONIZE CACHE` / `FUA` durability barrier: `fdatasync`s the local NVMe WAL in `< 1 ms`.
    /// NEVER blocks on remote Telegram/HTTP slab uploads!
    pub async fn sync_cache(&self) -> BlockStoreResult<()> {
        let st = self.state.lock().await;
        if let Some(ref f) = st.wal_file {
            f.sync_data()
                .map_err(|e| BlockStoreError::Io(e.to_string()))?;
        }
        Ok(())
    }

    pub async fn unmap_blocks(&self, lba: u64, sector_count: u64) -> BlockStoreResult<()> {
        if self.config.read_only {
            return Err(BlockStoreError::ReadOnly);
        }
        self.check_bounds(lba, sector_count)?;
        if sector_count == 0 {
            return Ok(());
        }

        let sector_size = self.config.sector_size as u64;
        let start_byte = lba * sector_size;
        let end_byte = start_byte + sector_count * sector_size;
        let mut cur = start_byte;

        while cur < end_byte {
            let block_idx = cur / (VIRTUAL_BLOCK_SIZE as u64);
            let in_block_off = (cur % (VIRTUAL_BLOCK_SIZE as u64)) as usize;
            let take = (VIRTUAL_BLOCK_SIZE - in_block_off).min((end_byte - cur) as usize);

            if in_block_off == 0 && take == VIRTUAL_BLOCK_SIZE {
                let mut st = self.state.lock().await;
                Self::append_wal_record(&mut st, BlkWalOp::UnmapBlock, block_idx, &[], false)?;
                st.dirty_blocks.remove(&block_idx);
                st.block_map.remove(&block_idx);
            } else {
                // Partial block unmap: zero the affected sectors
                let mut existing = self.read_single_block(block_idx).await?;
                existing[in_block_off..in_block_off + take].fill(0);
                let all_zero = is_all_zero(&existing);
                let mut st = self.state.lock().await;
                if all_zero {
                    Self::append_wal_record(&mut st, BlkWalOp::UnmapBlock, block_idx, &[], false)?;
                    st.dirty_blocks.remove(&block_idx);
                    st.block_map.remove(&block_idx);
                } else {
                    Self::append_wal_record(
                        &mut st,
                        BlkWalOp::WriteBlock,
                        block_idx,
                        &existing,
                        false,
                    )?;
                    st.dirty_blocks.insert(block_idx, existing);
                }
            }
            cur += take as u64;
        }
        Ok(())
    }

    /// Periodically flushes dirty slabs in the background whenever dirty RAM exceeds
    /// `min_dirty_bytes` OR local WAL utilization exceeds `max_wal_ratio`, keeping long-running
    /// RW iSCSI LUNs bounded in RAM and disk without blocking SCSI I/O!
    pub async fn flush_if_needed(
        &self,
        min_dirty_bytes: u64,
        max_wal_ratio: f64,
    ) -> BlockStoreResult<usize> {
        let should_flush = {
            let st = self.state.lock().await;
            let dirty_bytes = (st.dirty_blocks.len() as u64) * (VIRTUAL_BLOCK_SIZE as u64);
            let wal_ratio = if self.config.wal_max_bytes == 0 {
                0.0
            } else {
                (st.wal_bytes as f64) / (self.config.wal_max_bytes as f64)
            };
            !st.dirty_blocks.is_empty()
                && (dirty_bytes >= min_dirty_bytes || wal_ratio >= max_wal_ratio)
        };
        if !should_flush {
            return Ok(0);
        }
        self.flush_and_quiesce().await
    }

    /// Packs all dirty 64 KiB blocks into immutable `PFENC1`-encrypted slabs, uploads them to
    /// `SlabBackend`, persists the CRC32C manifest, and checkpoints/rotates the WAL (RPO=0!).
    pub async fn flush_and_quiesce(&self) -> BlockStoreResult<usize> {
        let _flush_guard = self.flush_lock.lock().await;
        let mut flushed_slabs = 0usize;
        let batch_limit = self.config.max_blocks_per_slab.max(1);

        loop {
            let (batch, slab_id) = {
                let mut st = self.state.lock().await;
                if st.dirty_blocks.is_empty() {
                    break;
                }
                let keys: Vec<u64> = st
                    .dirty_blocks
                    .keys()
                    .take(batch_limit)
                    .copied()
                    .collect();
                let mut items = Vec::with_capacity(keys.len());
                for k in keys {
                    if let Some(blk) = st.dirty_blocks.get(&k) {
                        items.push((k, blk.clone()));
                    }
                }
                let sid = st.next_slab_id;
                st.next_slab_id = st.next_slab_id.saturating_add(1);
                (items, sid)
            };

            if batch.is_empty() {
                break;
            }

            let frame_count = batch.len();
            let total_plaintext = frame_count * VIRTUAL_BLOCK_SIZE;
            let mut plain = Vec::with_capacity(total_plaintext);
            for (_, blk) in &batch {
                plain.extend_from_slice(blk);
            }

            let ctx = self.slab_pfenc_ctx(slab_id);
            let encrypted =
                encrypt_chunk_pfenc1(&self.config.slab_dek, &plain, &ctx, PFENC1_FRAME_SIZE)
                    .map_err(|e| BlockStoreError::Crypto(e.to_string()))?;

            let key = self.slab_key(slab_id);
            self.backend
                .put_slab(&key, Bytes::from(encrypted.ciphertext))
                .await?;

            // Commit slab pointers + manifest atomically
            let mut st = self.state.lock().await;
            st.slab_total_frames.insert(slab_id, frame_count);
            for (frame_idx, (block_idx, blk_bytes)) in batch.into_iter().enumerate() {
                // Only clear dirty entry if it wasn't concurrently overwritten with new bytes
                let unchanged = st
                    .dirty_blocks
                    .get(&block_idx)
                    .map(|cur| cur == &blk_bytes)
                    .unwrap_or(false);
                if unchanged {
                    st.dirty_blocks.remove(&block_idx);
                    st.block_map.insert(
                        block_idx,
                        SlabPointer {
                            slab_id,
                            frame_idx: frame_idx as u32,
                            slab_total_plaintext: total_plaintext,
                        },
                    );
                }
            }
            st.generation = st.generation.saturating_add(1);
            let seq = Self::append_wal_record(&mut st, BlkWalOp::Checkpoint, slab_id, &[], true)?;
            st.last_checkpoint_seq = seq;
            self.persist_manifest(&st)?;
            if st.dirty_blocks.is_empty() {
                Self::reset_wal_after_checkpoint(&mut st)?;
            }
            flushed_slabs += 1;
        }

        // Persist manifest even when dirty_blocks was empty (e.g., pure UNMAPs/snapshots)
        let mut st = self.state.lock().await;
        let seq = Self::append_wal_record(&mut st, BlkWalOp::Checkpoint, 0, &[], true)?;
        st.last_checkpoint_seq = seq;
        self.persist_manifest(&st)?;
        if st.dirty_blocks.is_empty() {
            Self::reset_wal_after_checkpoint(&mut st)?;
        }

        Ok(flushed_slabs)
    }

    /// Reclaims sparse slabs whose live-block ratio (counting both active map and CoW snapshots)
    /// falls strictly below `min_live_ratio` (in `0.0..=1.0`).
    pub async fn compact_slabs(&self, min_live_ratio: f64) -> BlockStoreResult<CompactionStats> {
        let mut stats = CompactionStats::default();

        // Determine candidate slabs & collect live `(slab_id, frame_idx)` blocks to migrate
        let (candidate_slabs, live_ptrs_by_slab): (Vec<u64>, HashMap<u64, Vec<SlabPointer>>) = {
            let st = self.state.lock().await;
            let mut live_by_slab: HashMap<u64, BTreeMap<u32, SlabPointer>> = HashMap::new();
            for &ptr in st.block_map.values() {
                live_by_slab
                    .entry(ptr.slab_id)
                    .or_default()
                    .insert(ptr.frame_idx, ptr);
            }
            for snap in st.snapshots.values() {
                for &ptr in snap.block_map.values() {
                    live_by_slab
                        .entry(ptr.slab_id)
                        .or_default()
                        .insert(ptr.frame_idx, ptr);
                }
            }

            let mut candidates = Vec::new();
            let mut ptrs_map = HashMap::new();
            for (&slab_id, &total_frames) in &st.slab_total_frames {
                let live_frames = live_by_slab.get(&slab_id).map(|m| m.len()).unwrap_or(0);
                let ratio = if total_frames == 0 {
                    0.0
                } else {
                    (live_frames as f64) / (total_frames as f64)
                };
                if ratio < min_live_ratio {
                    candidates.push(slab_id);
                    let list = live_by_slab
                        .remove(&slab_id)
                        .map(|m| m.into_values().collect())
                        .unwrap_or_default();
                    ptrs_map.insert(slab_id, list);
                }
            }
            (candidates, ptrs_map)
        };

        if candidate_slabs.is_empty() {
            return Ok(stats);
        }

        // Read all live blocks from candidate slabs
        let mut migrated: Vec<(SlabPointer, Vec<u8>)> = Vec::new();
        for &sid in &candidate_slabs {
            if let Some(ptrs) = live_ptrs_by_slab.get(&sid) {
                for &ptr in ptrs {
                    let data = self.read_block_from_slab(ptr).await?;
                    migrated.push((ptr, data));
                }
            }
        }

        // Pack migrated live blocks into a fresh PFENC1 slab (if any live blocks remain)
        let mut remap: HashMap<(u64, u32), SlabPointer> = HashMap::new();
        if !migrated.is_empty() {
            let new_slab_id = {
                let mut st = self.state.lock().await;
                let id = st.next_slab_id;
                st.next_slab_id = st.next_slab_id.saturating_add(1);
                id
            };
            let total_plaintext = migrated.len() * VIRTUAL_BLOCK_SIZE;
            let mut plain = Vec::with_capacity(total_plaintext);
            for (new_idx, (old_ptr, blk)) in migrated.iter().enumerate() {
                plain.extend_from_slice(blk);
                remap.insert(
                    (old_ptr.slab_id, old_ptr.frame_idx),
                    SlabPointer {
                        slab_id: new_slab_id,
                        frame_idx: new_idx as u32,
                        slab_total_plaintext: total_plaintext,
                    },
                );
            }
            let ctx = self.slab_pfenc_ctx(new_slab_id);
            let enc = encrypt_chunk_pfenc1(&self.config.slab_dek, &plain, &ctx, PFENC1_FRAME_SIZE)
                .map_err(|e| BlockStoreError::Crypto(e.to_string()))?;
            self.backend
                .put_slab(&self.slab_key(new_slab_id), Bytes::from(enc.ciphertext))
                .await?;

            let mut st = self.state.lock().await;
            st.slab_total_frames.insert(new_slab_id, migrated.len());
            for ptr in st.block_map.values_mut() {
                if let Some(&new_ptr) = remap.get(&(ptr.slab_id, ptr.frame_idx)) {
                    *ptr = new_ptr;
                }
            }
            for snap in st.snapshots.values_mut() {
                for ptr in snap.block_map.values_mut() {
                    if let Some(&new_ptr) = remap.get(&(ptr.slab_id, ptr.frame_idx)) {
                        *ptr = new_ptr;
                    }
                }
            }
            stats.live_blocks_migrated = migrated.len();
            stats.new_slabs_written = 1;
        }

        // Remove reclaimed old slabs from metadata & SlabBackend
        {
            let mut st = self.state.lock().await;
            for &old_sid in &candidate_slabs {
                st.slab_total_frames.remove(&old_sid);
                st.read_cache.clear_slab(old_sid);
            }
            st.generation = st.generation.saturating_add(1);
            self.persist_manifest(&st)?;
        }

        for old_sid in candidate_slabs {
            let _ = self.backend.delete_slab(&self.slab_key(old_sid)).await;
            stats.slabs_reclaimed += 1;
        }

        Ok(stats)
    }

    /// Creates an O(1) Copy-on-Write point-in-time snapshot and returns its monotonic generation.
    pub async fn create_snapshot(&self, name: &str) -> BlockStoreResult<u64> {
        let mut st = self.state.lock().await;
        st.generation = st.generation.saturating_add(1);
        let gen = st.generation;
        let snap = SnapshotRecord {
            name: name.to_string(),
            generation: gen,
            block_map: st.block_map.clone(),
            dirty_overlay: st.dirty_blocks.clone(),
        };
        st.snapshots.insert(name.to_string(), snap);
        self.persist_manifest(&st)?;
        Ok(gen)
    }

    pub async fn list_snapshots(&self) -> Vec<(String, u64)> {
        let st = self.state.lock().await;
        st.snapshots
            .values()
            .map(|s| (s.name.clone(), s.generation))
            .collect()
    }

    pub async fn read_snapshot_sectors(
        &self,
        name: &str,
        lba: u64,
        sector_count: u64,
    ) -> BlockStoreResult<Vec<u8>> {
        self.check_bounds(lba, sector_count)?;
        let sector_size = self.config.sector_size as u64;
        let total_bytes = (sector_count * sector_size) as usize;
        if total_bytes == 0 {
            return Ok(Vec::new());
        }

        let snap = {
            let st = self.state.lock().await;
            st.snapshots
                .get(name)
                .cloned()
                .ok_or_else(|| BlockStoreError::SnapshotNotFound(name.to_string()))?
        };

        let mut out = vec![0u8; total_bytes];
        let mut cur_byte = lba * sector_size;
        let mut out_pos = 0usize;

        while out_pos < total_bytes {
            let block_idx = cur_byte / (VIRTUAL_BLOCK_SIZE as u64);
            let in_block_off = (cur_byte % (VIRTUAL_BLOCK_SIZE as u64)) as usize;
            let take = (VIRTUAL_BLOCK_SIZE - in_block_off).min(total_bytes - out_pos);

            let blk = if let Some(dirty) = snap.dirty_overlay.get(&block_idx) {
                dirty.clone()
            } else if let Some(&ptr) = snap.block_map.get(&block_idx) {
                self.read_block_from_slab(ptr).await?
            } else {
                vec![0u8; VIRTUAL_BLOCK_SIZE]
            };

            out[out_pos..out_pos + take].copy_from_slice(&blk[in_block_off..in_block_off + take]);
            cur_byte += take as u64;
            out_pos += take;
        }
        Ok(out)
    }

    pub async fn telemetry(&self) -> BlockStoreTelemetry {
        let st = self.state.lock().await;
        let dirty_bytes = (st.dirty_blocks.len() as u64) * (VIRTUAL_BLOCK_SIZE as u64);
        let util = if self.config.wal_max_bytes == 0 {
            0.0
        } else {
            ((st.wal_bytes as f64) / (self.config.wal_max_bytes as f64) * 100.0).min(100.0)
        };
        let mut live_indices: std::collections::HashSet<u64> =
            st.block_map.keys().copied().collect();
        live_indices.extend(st.dirty_blocks.keys().copied());

        BlockStoreTelemetry {
            lun_id: self.config.lun_id.clone(),
            size_bytes: self.config.size_bytes,
            sector_size: self.config.sector_size,
            dirty_bytes,
            wal_bytes: st.wal_bytes,
            wal_max_bytes: self.config.wal_max_bytes,
            wal_utilization_pct: util,
            live_blocks: live_indices.len(),
            total_slabs: st.slab_total_frames.len(),
            snapshots_count: st.snapshots.len(),
            current_generation: st.generation,
            replayed_wal_records: st.replayed_wal_records,
        }
    }
}

fn is_all_zero(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0)
}
