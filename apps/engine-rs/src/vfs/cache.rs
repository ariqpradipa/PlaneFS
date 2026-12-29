//! Sparse write-back cache with CRC32C-framed crash-recoverable WAL (`wal.log`).
//!
//! Absorbs random-offset writes, `SetEndOfFile` sparse pre-allocation, and OS/editor
//! temp-file churn (`~WRL*.tmp`, `.DS_Store`, `*.swp`, etc.) locally; coalesces dirty
//! byte ranges; persists via `File::sync_data()` (`fdatasync`); and deterministically
//! replays uncommitted WAL records across restarts/crashes.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::vfs::{VfsError, VfsResult};

const WAL_MAGIC: &[u8; 8] = b"PFWAL001";
/// Hard upper bound on any single WAL record payload during streaming replay.
/// Prevents a corrupted/oversized `rec_len` header (or legacy multi-GB WAL) from
/// ever triggering an OOM allocation on startup.
const MAX_WAL_RECORD_BYTES: usize = 16 * 1024 * 1024;
/// Compact `wal.log` back to the 8-byte header once all staged objects are committed/discarded
/// and the WAL exceeds 64 KiB.
const WAL_COMPACT_THRESHOLD_BYTES: u64 = 64 * 1024;
/// Coalesce contiguous `SyncMode::Unstable` `WriteMeta` WAL appends up to 4 MiB per record.
/// Shrinks `wal.log` on a 4 GiB transfer from ~149 MiB (900k tiny frames) down to ~170 KiB!
const WAL_META_COALESCE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum number of open `objs/<ino>.stage` file descriptors cached for hot writes.
const MAX_OPEN_STAGE_FILES: usize = 64;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalOp {
    /// Legacy inline-payload write record (retained for backward-compatible startup replay).
    Write = 1,
    Truncate = 2,
    Commit = 3,
    Delete = 4,
    Rename = 5,
    Create = 6,
    /// Metadata-only write intent record: payload is an 8-byte LE `u64` write length,
    /// while raw file bytes live solely in `objs/<ino>.stage` (zero 2x WAL disk amplification).
    WriteMeta = 7,
}

impl WalOp {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Write),
            2 => Some(Self::Truncate),
            3 => Some(Self::Commit),
            4 => Some(Self::Delete),
            5 => Some(Self::Rename),
            6 => Some(Self::Create),
            7 => Some(Self::WriteMeta),
            _ => None,
        }
    }
}

fn classify_io_error(err: std::io::Error) -> VfsError {
    if err.raw_os_error() == Some(libc::ENOSPC) {
        VfsError::NoSpace(err.to_string())
    } else {
        VfsError::Io(err.to_string())
    }
}

fn additional_bytes_for_range(existing: &[Range<u64>], new_range: &Range<u64>) -> u64 {
    if new_range.start >= new_range.end {
        return 0;
    }
    let mut added = new_range.end - new_range.start;
    for r in existing {
        if r.end <= new_range.start {
            continue;
        }
        if r.start >= new_range.end {
            break;
        }
        let overlap_start = r.start.max(new_range.start);
        let overlap_end = r.end.min(new_range.end);
        added = added.saturating_sub(overlap_end.saturating_sub(overlap_start));
    }
    added
}

/// Identifies transient OS/editor temp files that should be absorbed locally rather than
/// causing excessive remote chunk uploads before rename/close.
pub fn is_ephemeral_temp_name(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    if base.is_empty() {
        return false;
    }
    base == ".DS_Store"
        || base == "Thumbs.db"
        || base == "desktop.ini"
        || base.starts_with("._")
        || base.starts_with("~$")
        || base.starts_with(".~lock.")
        || base.starts_with(".Spotlight-")
        || base.starts_with(".Trashes")
        || (base.starts_with("~WRL") && base.ends_with(".tmp"))
        || base.ends_with(".swp")
        || base.ends_with(".swx")
        || base.ends_with(".crdownload")
        || base.ends_with(".part")
        || base.ends_with(".partial~")
}

#[derive(Debug, Clone)]
pub struct StagedObject {
    pub ino: u64,
    pub path: String,
    pub logical_size: u64,
    pub dirty_ranges: Vec<Range<u64>>,
    /// Coalesced byte ranges actually written to `objs/<ino>.stage` (excludes sparse `SetEndOfFile` holes).
    pub written_ranges: Vec<Range<u64>>,
    pub created_locally: bool,
    /// True once truncated to 0 bytes (`O_TRUNC`), meaning no untouched bytes from any prior remote
    /// object remain even though `created_locally` stays false so `remove()` still deletes remote keys.
    pub truncated_to_zero: bool,
    pub size_changed: bool,
    pub ephemeral_only: bool,
    /// Set when a local stage write/truncate fails (e.g. `ENOSPC` / cache cap / crash payload loss)
    /// so `commit()` aborts & discards instead of uploading a truncated/corrupt object to S3.
    pub write_failed: bool,
    pub edit_seq: u64,
    pub last_modified: Instant,
    /// When set in async-writeback mode, earliest time the background writeback worker should
    /// begin uploading this inode (supports post-close settle delay for `.partial~` renames /
    /// quick rollbacks as well as immediate upload on explicit `fsync`/`COMMIT3`).
    pub ready_for_upload_at: Option<Instant>,
    /// Exponential retry backoff deadline after a transient backend failure (e.g. Telegram FloodWait / 5xx).
    pub retry_after: Option<Instant>,
    pub consecutive_failures: u32,
}

impl StagedObject {
    pub fn is_dirty(&self) -> bool {
        !self.dirty_ranges.is_empty() || self.created_locally || self.size_changed
    }

    pub fn dirty_bytes(&self) -> u64 {
        self.dirty_ranges.iter().map(|r| r.end - r.start).sum()
    }

    pub fn written_bytes(&self) -> u64 {
        self.written_ranges.iter().map(|r| r.end - r.start).sum()
    }
}

#[derive(Debug, Clone, Default)]
pub struct WalRecoveryStats {
    pub replayed_records: usize,
    pub recovered_inodes: usize,
    pub truncated_tail_bytes: u64,
    pub cleaned_orphan_stage_files: usize,
}

pub struct SparseWriteBackCache {
    staging_dir: PathBuf,
    objs_dir: PathBuf,
    wal_path: PathBuf,
    wal_file: File,
    staged: HashMap<u64, StagedObject>,
    /// Cached open file handles for active `objs/<ino>.stage` writers (avoids ~1M open/close syscalls on multi-GB copies).
    open_stage_files: HashMap<u64, File>,
    /// Coalesced contiguous `WriteMeta` range per inode not yet appended to `wal.log`.
    pending_wal_writes: HashMap<u64, Range<u64>>,
    max_staging_bytes: u64,
    recovery_stats: WalRecoveryStats,
}

impl SparseWriteBackCache {
    pub fn open(staging_dir: impl AsRef<Path>) -> VfsResult<Self> {
        Self::open_with_limit(staging_dir, 0)
    }

    pub fn open_with_limit(
        staging_dir: impl AsRef<Path>,
        max_staging_bytes: u64,
    ) -> VfsResult<Self> {
        let staging_dir = staging_dir.as_ref().to_path_buf();
        let objs_dir = staging_dir.join("objs");
        fs::create_dir_all(&objs_dir).map_err(classify_io_error)?;

        let wal_path = staging_dir.join("wal.log");
        let mut wal_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&wal_path)
            .map_err(classify_io_error)?;

        let file_len = wal_file
            .metadata()
            .map_err(classify_io_error)?
            .len();

        let mut staged: HashMap<u64, StagedObject> = HashMap::new();
        let mut recovery_stats = WalRecoveryStats::default();

        if file_len == 0 {
            wal_file.write_all(WAL_MAGIC).map_err(classify_io_error)?;
            wal_file.sync_data().map_err(classify_io_error)?;
        } else {
            wal_file
                .seek(SeekFrom::Start(0))
                .map_err(classify_io_error)?;
            let mut magic = [0u8; 8];
            let header_valid = file_len >= WAL_MAGIC.len() as u64
                && wal_file.read_exact(&mut magic).is_ok()
                && &magic == WAL_MAGIC;

            if !header_valid {
                // Reset corrupt/uninitialized header safely
                wal_file.set_len(0).map_err(classify_io_error)?;
                wal_file
                    .seek(SeekFrom::Start(0))
                    .map_err(classify_io_error)?;
                wal_file.write_all(WAL_MAGIC).map_err(classify_io_error)?;
                wal_file.sync_data().map_err(classify_io_error)?;
                recovery_stats.truncated_tail_bytes = file_len;
            } else {
                let valid_end = Self::replay_wal_stream(
                    &mut wal_file,
                    file_len,
                    &objs_dir,
                    &mut staged,
                    &mut recovery_stats,
                )?;
                if valid_end < file_len {
                    recovery_stats.truncated_tail_bytes = file_len - valid_end;
                    wal_file.set_len(valid_end).map_err(classify_io_error)?;
                    wal_file.sync_data().map_err(classify_io_error)?;
                }
                if staged.is_empty() && valid_end > WAL_MAGIC.len() as u64 {
                    // Compact empty WAL back to 8-byte header on startup
                    wal_file.set_len(0).map_err(classify_io_error)?;
                    wal_file
                        .seek(SeekFrom::Start(0))
                        .map_err(classify_io_error)?;
                    wal_file.write_all(WAL_MAGIC).map_err(classify_io_error)?;
                    wal_file.sync_data().map_err(classify_io_error)?;
                }
                wal_file
                    .seek(SeekFrom::End(0))
                    .map_err(classify_io_error)?;
            }
        }

        // Verify that every recovered inode with non-sparse `written_ranges` has its backing
        // `objs/<ino>.stage` file intact on disk; if a hard crash dropped stage payload bytes,
        // flag `write_failed = true` so `commit()` never uploads silent zeros to S3.
        for entry in staged.values_mut() {
            let max_written_end = entry
                .written_ranges
                .iter()
                .map(|r| r.end)
                .max()
                .unwrap_or(0);
            if max_written_end > 0 {
                let stage_path = Self::stage_file_path_for(&objs_dir, entry.ino);
                let disk_len = fs::metadata(&stage_path).map(|m| m.len()).unwrap_or(0);
                if disk_len < max_written_end {
                    entry.write_failed = true;
                }
            }
        }

        // Sweep any orphaned `objs/*.stage` files not referenced by `staged` (e.g. post-crash).
        if let Ok(entries) = fs::read_dir(&objs_dir) {
            for dir_entry in entries.flatten() {
                let path = dir_entry.path();
                if let Some(stem) = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|s| s.strip_suffix(".stage"))
                {
                    if let Ok(ino) = stem.parse::<u64>() {
                        if !staged.contains_key(&ino) && fs::remove_file(&path).is_ok() {
                            recovery_stats.cleaned_orphan_stage_files += 1;
                        }
                    }
                }
            }
        }

        recovery_stats.recovered_inodes = staged.len();

        Ok(Self {
            staging_dir,
            objs_dir,
            wal_path,
            wal_file,
            staged,
            open_stage_files: HashMap::new(),
            pending_wal_writes: HashMap::new(),
            max_staging_bytes,
            recovery_stats,
        })
    }

    /// Streams CRC32C-framed WAL records directly from disk using a bounded reusable buffer
    /// (`<= MAX_WAL_RECORD_BYTES`), preventing startup OOM/SIGABRT even on multi-GB legacy WALs.
    fn replay_wal_stream(
        wal_file: &mut File,
        file_len: u64,
        objs_dir: &Path,
        staged: &mut HashMap<u64, StagedObject>,
        stats: &mut WalRecoveryStats,
    ) -> VfsResult<u64> {
        wal_file
            .seek(SeekFrom::Start(WAL_MAGIC.len() as u64))
            .map_err(classify_io_error)?;
        let mut reader = BufReader::with_capacity(64 * 1024, wal_file);
        let mut pos: u64 = WAL_MAGIC.len() as u64;
        let mut hdr = [0u8; 8];
        let mut body: Vec<u8> = Vec::new();

        while pos.saturating_add(8) <= file_len {
            if reader.read_exact(&mut hdr).is_err() {
                break;
            }
            let rec_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let expected_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

            // Minimum body: op(1) + ino(8) + offset(8) + payload_len(4) + path_len(2) = 23 bytes
            if !(23..=MAX_WAL_RECORD_BYTES).contains(&rec_len) {
                break; // Corrupt/oversized or truncated tail record
            }
            let body_end = match pos.checked_add(8 + rec_len as u64) {
                Some(end) if end <= file_len => end,
                _ => break, // Torn tail record
            };

            body.resize(rec_len, 0);
            if reader.read_exact(&mut body).is_err() {
                break;
            }
            if crc32c::crc32c(&body) != expected_crc {
                break; // Corrupted/torn tail record
            }

            let Some(op) = WalOp::from_u8(body[0]) else {
                break;
            };
            let ino = u64::from_le_bytes(body[1..9].try_into().unwrap());
            let offset = u64::from_le_bytes(body[9..17].try_into().unwrap());
            let payload_len = u32::from_le_bytes(body[17..21].try_into().unwrap()) as usize;
            let path_len = u16::from_le_bytes(body[21..23].try_into().unwrap()) as usize;
            if 23usize
                .checked_add(path_len)
                .and_then(|n| n.checked_add(payload_len))
                != Some(body.len())
            {
                break;
            }
            if op == WalOp::WriteMeta && payload_len != 8 {
                break;
            }
            let path_str = match std::str::from_utf8(&body[23..23 + path_len]) {
                Ok(s) => s.to_string(),
                Err(_) => break,
            };
            let payload = &body[23 + path_len..];

            Self::apply_wal_record(objs_dir, staged, op, ino, offset, &path_str, payload)?;
            stats.replayed_records += 1;
            pos = body_end;
        }
        Ok(pos)
    }

    fn apply_wal_record(
        objs_dir: &Path,
        staged: &mut HashMap<u64, StagedObject>,
        op: WalOp,
        ino: u64,
        offset: u64,
        path_str: &str,
        payload: &[u8],
    ) -> VfsResult<()> {
        match op {
            WalOp::Create => {
                let entry = staged.entry(ino).or_insert_with(|| StagedObject {
                    ino,
                    path: path_str.to_string(),
                    logical_size: 0,
                    dirty_ranges: Vec::new(),
                    written_ranges: Vec::new(),
                    created_locally: true,
                    truncated_to_zero: false,
                    size_changed: false,
                    ephemeral_only: is_ephemeral_temp_name(path_str),
                    write_failed: false,
                    edit_seq: 0,
                    last_modified: Instant::now(),
                    ready_for_upload_at: None,
                    retry_after: None,
                    consecutive_failures: 0,
                });
                entry.path = path_str.to_string();
                entry.logical_size = 0;
                entry.dirty_ranges.clear();
                entry.written_ranges.clear();
                entry.created_locally = true;
                entry.truncated_to_zero = false;
                entry.write_failed = false;
                entry.ephemeral_only = is_ephemeral_temp_name(path_str);
                entry.edit_seq = entry.edit_seq.wrapping_add(1);
                entry.last_modified = Instant::now();
            }
            WalOp::Write => {
                // Legacy inline-payload write record (backward-compatible replay)
                let stage_path = Self::stage_file_path_for(objs_dir, ino);
                let mut f = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(&stage_path)
                    .map_err(classify_io_error)?;
                f.seek(SeekFrom::Start(offset)).map_err(classify_io_error)?;
                f.write_all(payload).map_err(classify_io_error)?;

                let end = offset.saturating_add(payload.len() as u64);
                let entry = staged.entry(ino).or_insert_with(|| StagedObject {
                    ino,
                    path: path_str.to_string(),
                    logical_size: end,
                    dirty_ranges: Vec::new(),
                    written_ranges: Vec::new(),
                    created_locally: false,
                    truncated_to_zero: false,
                    size_changed: false,
                    ephemeral_only: is_ephemeral_temp_name(path_str),
                    write_failed: false,
                    edit_seq: 0,
                    last_modified: Instant::now(),
                    ready_for_upload_at: None,
                    retry_after: None,
                    consecutive_failures: 0,
                });
                if !path_str.is_empty() {
                    entry.path = path_str.to_string();
                    entry.ephemeral_only = is_ephemeral_temp_name(path_str);
                }
                if end > entry.logical_size {
                    entry.logical_size = end;
                }
                if !payload.is_empty() {
                    insert_and_coalesce_range(&mut entry.dirty_ranges, offset..end);
                    insert_and_coalesce_range(&mut entry.written_ranges, offset..end);
                }
                entry.edit_seq = entry.edit_seq.wrapping_add(1);
                entry.last_modified = Instant::now();
            }
            WalOp::WriteMeta => {
                // Metadata-only write intent: bytes are already written directly to `objs/<ino>.stage`.
                let write_len = if payload.len() == 8 {
                    u64::from_le_bytes(payload.try_into().unwrap())
                } else {
                    return Err(VfsError::Io("malformed WriteMeta WAL record".into()));
                };
                let end = offset.saturating_add(write_len);
                let entry = staged.entry(ino).or_insert_with(|| StagedObject {
                    ino,
                    path: path_str.to_string(),
                    logical_size: end,
                    dirty_ranges: Vec::new(),
                    written_ranges: Vec::new(),
                    created_locally: false,
                    truncated_to_zero: false,
                    size_changed: false,
                    ephemeral_only: is_ephemeral_temp_name(path_str),
                    write_failed: false,
                    edit_seq: 0,
                    last_modified: Instant::now(),
                    ready_for_upload_at: None,
                    retry_after: None,
                    consecutive_failures: 0,
                });
                if !path_str.is_empty() {
                    entry.path = path_str.to_string();
                    entry.ephemeral_only = is_ephemeral_temp_name(path_str);
                }
                if end > entry.logical_size {
                    entry.logical_size = end;
                }
                if write_len > 0 {
                    insert_and_coalesce_range(&mut entry.dirty_ranges, offset..end);
                    insert_and_coalesce_range(&mut entry.written_ranges, offset..end);
                }
                entry.edit_seq = entry.edit_seq.wrapping_add(1);
                entry.last_modified = Instant::now();
            }
            WalOp::Truncate => {
                let new_size = offset;
                let stage_path = Self::stage_file_path_for(objs_dir, ino);
                let f = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(&stage_path)
                    .map_err(classify_io_error)?;
                let cur_file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                if new_size < cur_file_len {
                    f.set_len(new_size).map_err(classify_io_error)?;
                }
                let entry = staged.entry(ino).or_insert_with(|| StagedObject {
                    ino,
                    path: path_str.to_string(),
                    logical_size: new_size,
                    dirty_ranges: Vec::new(),
                    written_ranges: Vec::new(),
                    created_locally: false,
                    truncated_to_zero: new_size == 0,
                    size_changed: true,
                    ephemeral_only: is_ephemeral_temp_name(path_str),
                    write_failed: false,
                    edit_seq: 0,
                    last_modified: Instant::now(),
                    ready_for_upload_at: None,
                    retry_after: None,
                    consecutive_failures: 0,
                });
                let old_size = entry.logical_size;
                entry.logical_size = new_size;
                if new_size < old_size {
                    // Clip dirty & written ranges beyond new_size
                    for ranges in [&mut entry.dirty_ranges, &mut entry.written_ranges] {
                        ranges.retain_mut(|r| {
                            if r.start >= new_size {
                                false
                            } else {
                                if r.end > new_size {
                                    r.end = new_size;
                                }
                                r.start < r.end
                            }
                        });
                    }
                } else if new_size > old_size {
                    // Sparse pre-allocation: mark extended region dirty without materializing zeros on disk
                    insert_and_coalesce_range(&mut entry.dirty_ranges, old_size..new_size);
                }
                if new_size == 0 {
                    // Track full truncation separately from `created_locally` so `remove()` STILL
                    // deletes existing remote keys while `needs_base_for_flush()` knows zero old bytes survive.
                    entry.truncated_to_zero = true;
                    entry.write_failed = false;
                }
                entry.size_changed = true;
                entry.edit_seq = entry.edit_seq.wrapping_add(1);
                entry.last_modified = Instant::now();
            }
            WalOp::Rename => {
                if let Some(entry) = staged.get_mut(&ino) {
                    entry.path = path_str.to_string();
                    entry.ephemeral_only = is_ephemeral_temp_name(path_str);
                    entry.edit_seq = entry.edit_seq.wrapping_add(1);
                    entry.last_modified = Instant::now();
                }
            }
            WalOp::Commit | WalOp::Delete => {
                staged.remove(&ino);
                let stage_path = Self::stage_file_path_for(objs_dir, ino);
                let _ = fs::remove_file(stage_path);
            }
        }
        Ok(())
    }

    fn stage_file_path_for(objs_dir: &Path, ino: u64) -> PathBuf {
        objs_dir.join(format!("{ino}.stage"))
    }

    fn append_wal(
        &mut self,
        op: WalOp,
        ino: u64,
        offset: u64,
        path_str: &str,
        payload: &[u8],
        sync: bool,
    ) -> VfsResult<()> {
        let path_bytes = path_str.as_bytes();
        if path_bytes.len() > u16::MAX as usize {
            return Err(VfsError::InvalidArgument("path too long for WAL".into()));
        }
        let body_len = 23 + path_bytes.len() + payload.len();
        let mut body = Vec::with_capacity(body_len);
        body.push(op as u8);
        body.extend_from_slice(&ino.to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        body.extend_from_slice(path_bytes);
        body.extend_from_slice(payload);

        let crc = crc32c::crc32c(&body);
        let mut frame = Vec::with_capacity(8 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(&body);

        self.wal_file
            .seek(SeekFrom::End(0))
            .map_err(|e| VfsError::Io(e.to_string()))?;
        self.wal_file
            .write_all(&frame)
            .map_err(|e| VfsError::Io(e.to_string()))?;
        if sync {
            self.wal_file
                .sync_data()
                .map_err(|e| VfsError::Io(e.to_string()))?;
        }
        Ok(())
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    pub fn recovery_stats(&self) -> &WalRecoveryStats {
        &self.recovery_stats
    }

    pub fn sync_wal(&mut self) -> VfsResult<()> {
        self.flush_all_pending_wal_writes()?;
        for f in self.open_stage_files.values() {
            f.sync_data().map_err(classify_io_error)?;
        }
        self.wal_file.sync_data().map_err(classify_io_error)
    }

    /// Flushes any coalesced `WriteMeta` range and calls `fdatasync` on both `objs/<ino>.stage`
    /// and `wal.log` for a single inode (sub-millisecond local durability barrier).
    pub fn sync_inode(&mut self, ino: u64) -> VfsResult<()> {
        self.flush_pending_wal_write(ino, false)?;
        if let Some(f) = self.open_stage_files.get(&ino) {
            f.sync_data().map_err(classify_io_error)?;
        }
        self.wal_file.sync_data().map_err(classify_io_error)
    }

    fn flush_pending_wal_write(&mut self, ino: u64, sync: bool) -> VfsResult<()> {
        let Some(range) = self.pending_wal_writes.remove(&ino) else {
            return Ok(());
        };
        if range.end <= range.start {
            return Ok(());
        }
        let Some(path) = self.staged.get(&ino).map(|s| s.path.clone()) else {
            return Ok(());
        };
        let len_payload = (range.end - range.start).to_le_bytes();
        self.append_wal(WalOp::WriteMeta, ino, range.start, &path, &len_payload, sync)
    }

    fn flush_all_pending_wal_writes(&mut self) -> VfsResult<()> {
        let inos: Vec<u64> = self.pending_wal_writes.keys().copied().collect();
        for ino in inos {
            self.flush_pending_wal_write(ino, false)?;
        }
        Ok(())
    }

    fn close_stage_handle(&mut self, ino: u64) {
        self.open_stage_files.remove(&ino);
    }

    fn get_or_open_stage_file(&mut self, ino: u64) -> std::io::Result<&mut File> {
        if !self.open_stage_files.contains_key(&ino) {
            if self.open_stage_files.len() >= MAX_OPEN_STAGE_FILES {
                if let Some(&evict_ino) = self.open_stage_files.keys().next() {
                    if let Some(old_f) = self.open_stage_files.remove(&evict_ino) {
                        let _ = old_f.sync_data();
                    }
                }
            }
            let stage_path = Self::stage_file_path_for(&self.objs_dir, ino);
            let f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&stage_path)?;
            self.open_stage_files.insert(ino, f);
        }
        Ok(self.open_stage_files.get_mut(&ino).expect("just inserted"))
    }

    pub fn stage_create(&mut self, ino: u64, path: &str, sync: bool) -> VfsResult<()> {
        self.pending_wal_writes.remove(&ino);
        self.close_stage_handle(ino);
        self.append_wal(WalOp::Create, ino, 0, path, &[], sync)?;
        Self::apply_wal_record(&self.objs_dir, &mut self.staged, WalOp::Create, ino, 0, path, &[])
    }

    pub fn total_staged_bytes(&self) -> u64 {
        self.staged.values().map(StagedObject::written_bytes).sum()
    }

    pub fn stage_write(
        &mut self,
        ino: u64,
        path: &str,
        base_size: u64,
        offset: u64,
        data: &[u8],
        sync: bool,
    ) -> VfsResult<u64> {
        self.staged.entry(ino).or_insert_with(|| StagedObject {
            ino,
            path: path.to_string(),
            logical_size: base_size,
            dirty_ranges: Vec::new(),
            written_ranges: Vec::new(),
            created_locally: false,
            truncated_to_zero: false,
            size_changed: false,
            ephemeral_only: is_ephemeral_temp_name(path),
            write_failed: false,
            edit_seq: 0,
            last_modified: Instant::now(),
            ready_for_upload_at: None,
            retry_after: None,
            consecutive_failures: 0,
        });

        let end = offset.saturating_add(data.len() as u64);
        if self.max_staging_bytes > 0 && !data.is_empty() {
            let added = self
                .staged
                .get(&ino)
                .map(|s| additional_bytes_for_range(&s.written_ranges, &(offset..end)))
                .unwrap_or(data.len() as u64);
            if self.total_staged_bytes().saturating_add(added) > self.max_staging_bytes {
                if let Some(entry) = self.staged.get_mut(&ino) {
                    entry.write_failed = true;
                }
                return Err(VfsError::NoSpace(format!(
                    "staging cache limit ({} bytes) exceeded while writing '{}' (+{} bytes)",
                    self.max_staging_bytes, path, added
                )));
            }
        }

        // Write raw payload directly to cached `objs/<ino>.stage` FD FIRST (zero open/close churn),
        // then coalesce contiguous `WalOp::WriteMeta` intents up to `WAL_META_COALESCE_BYTES` (4 MiB)
        // so a 4 GiB transfer produces ~170 KiB of WAL instead of ~149 MiB!
        if !data.is_empty() {
            let write_res: std::io::Result<()> = (|| {
                let f = self.get_or_open_stage_file(ino)?;
                f.seek(SeekFrom::Start(offset))?;
                f.write_all(data)?;
                if sync {
                    f.sync_data()?;
                }
                Ok(())
            })();
            if let Err(err) = write_res {
                self.close_stage_handle(ino);
                if let Some(entry) = self.staged.get_mut(&ino) {
                    entry.write_failed = true;
                }
                return Err(classify_io_error(err));
            }
        }

        let len_payload = (data.len() as u64).to_le_bytes();
        // Update in-memory staged metadata first
        Self::apply_wal_record(
            &self.objs_dir,
            &mut self.staged,
            WalOp::WriteMeta,
            ino,
            offset,
            path,
            &len_payload,
        )?;
        if let Some(entry) = self.staged.get_mut(&ino) {
            // New writes invalidate any pending upload schedule/retry until writer finishes
            entry.ready_for_upload_at = None;
            entry.retry_after = None;
            entry.consecutive_failures = 0;
        }

        if !data.is_empty() {
            let mut flush_now = sync;
            if let Some(pending) = self.pending_wal_writes.get_mut(&ino) {
                if offset <= pending.end && end >= pending.start {
                    // Contiguous or overlapping with buffered WriteMeta -> coalesce in RAM!
                    pending.start = pending.start.min(offset);
                    pending.end = pending.end.max(end);
                    if pending.end.saturating_sub(pending.start) >= WAL_META_COALESCE_BYTES {
                        flush_now = true;
                    }
                } else {
                    // Non-contiguous seek write: flush prior buffered range first, then track new one
                    if let Err(err) = self.flush_pending_wal_write(ino, false) {
                        if let Some(entry) = self.staged.get_mut(&ino) {
                            entry.write_failed = true;
                        }
                        return Err(err);
                    }
                    self.pending_wal_writes.insert(ino, offset..end);
                    if (end - offset) >= WAL_META_COALESCE_BYTES {
                        flush_now = true;
                    }
                }
            } else {
                self.pending_wal_writes.insert(ino, offset..end);
                if (end - offset) >= WAL_META_COALESCE_BYTES {
                    flush_now = true;
                }
            }
            if flush_now {
                if let Err(err) = self.flush_pending_wal_write(ino, sync) {
                    if let Some(entry) = self.staged.get_mut(&ino) {
                        entry.write_failed = true;
                    }
                    return Err(err);
                }
            }
        } else if sync {
            if let Err(err) = self.flush_pending_wal_write(ino, true) {
                if let Some(entry) = self.staged.get_mut(&ino) {
                    entry.write_failed = true;
                }
                return Err(err);
            }
        }

        Ok(self
            .staged
            .get(&ino)
            .map(|s| s.logical_size)
            .unwrap_or(base_size))
    }

    pub fn stage_truncate(
        &mut self,
        ino: u64,
        path: &str,
        base_size: u64,
        new_size: u64,
        sync: bool,
    ) -> VfsResult<()> {
        self.staged.entry(ino).or_insert_with(|| StagedObject {
            ino,
            path: path.to_string(),
            logical_size: base_size,
            dirty_ranges: Vec::new(),
            written_ranges: Vec::new(),
            created_locally: false,
            truncated_to_zero: false,
            size_changed: false,
            ephemeral_only: is_ephemeral_temp_name(path),
            write_failed: false,
            edit_seq: 0,
            last_modified: Instant::now(),
            ready_for_upload_at: None,
            retry_after: None,
            consecutive_failures: 0,
        });
        if let Err(err) = self.flush_pending_wal_write(ino, false) {
            if let Some(entry) = self.staged.get_mut(&ino) {
                entry.write_failed = true;
            }
            return Err(err);
        }
        self.close_stage_handle(ino);
        if let Err(err) = self.append_wal(WalOp::Truncate, ino, new_size, path, &[], sync) {
            if let Some(entry) = self.staged.get_mut(&ino) {
                entry.write_failed = true;
            }
            return Err(err);
        }
        if let Err(err) = Self::apply_wal_record(
            &self.objs_dir,
            &mut self.staged,
            WalOp::Truncate,
            ino,
            new_size,
            path,
            &[],
        ) {
            if let Some(entry) = self.staged.get_mut(&ino) {
                entry.write_failed = true;
            }
            return Err(err);
        }
        if let Some(entry) = self.staged.get_mut(&ino) {
            entry.ready_for_upload_at = None;
            entry.retry_after = None;
            entry.consecutive_failures = 0;
        }
        Ok(())
    }

    pub fn stage_rename(&mut self, ino: u64, new_path: &str, sync: bool) -> VfsResult<()> {
        if self.staged.contains_key(&ino) {
            self.flush_pending_wal_write(ino, false)?;
            self.append_wal(WalOp::Rename, ino, 0, new_path, &[], sync)?;
            Self::apply_wal_record(
                &self.objs_dir,
                &mut self.staged,
                WalOp::Rename,
                ino,
                0,
                new_path,
                &[],
            )?;
        }
        Ok(())
    }

    /// Rewrites staged paths for any uncommitted dirty files residing under a renamed directory prefix.
    pub fn stage_rename_prefix(
        &mut self,
        old_prefix: &str,
        new_prefix: &str,
        sync: bool,
    ) -> VfsResult<Vec<u64>> {
        let old_p = format!("{}/", old_prefix.trim_matches('/'));
        let new_p = format!("{}/", new_prefix.trim_matches('/'));
        let updates: Vec<(u64, String)> = self
            .staged
            .values()
            .filter_map(|s| {
                s.path
                    .strip_prefix(&old_p)
                    .map(|rel| (s.ino, format!("{new_p}{rel}")))
            })
            .collect();

        let mut updated_inos = Vec::with_capacity(updates.len());
        for (ino, new_path) in updates {
            self.stage_rename(ino, &new_path, sync)?;
            updated_inos.push(ino);
        }
        Ok(updated_inos)
    }

    pub fn stage_file_path(&self, ino: u64) -> PathBuf {
        Self::stage_file_path_for(&self.objs_dir, ino)
    }

    /// Reads an exact byte slice `[offset, offset + len)` from the local sparse staging file,
    /// zero-filling any sparse `SetEndOfFile` hole past physical EOF without loading the whole file.
    pub fn read_staged_slice(&self, ino: u64, offset: u64, len: usize) -> VfsResult<Bytes> {
        let mut out = vec![0u8; len];
        if len == 0 {
            return Ok(Bytes::new());
        }
        let stage_path = Self::stage_file_path_for(&self.objs_dir, ino);
        if let Ok(mut f) = OpenOptions::new().read(true).open(&stage_path) {
            let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
            if offset < file_len {
                let to_read = ((file_len - offset) as usize).min(len);
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                let mut filled = 0usize;
                while filled < to_read {
                    let n = f
                        .read(&mut out[filled..to_read])
                        .map_err(|e| VfsError::Io(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
            }
        }
        Ok(Bytes::from(out))
    }

    pub fn mark_committed_if_seq(&mut self, ino: u64, expected_seq: u64) -> VfsResult<bool> {
        let Some(current_seq) = self.staged.get(&ino).map(|s| s.edit_seq) else {
            return Ok(true);
        };
        if current_seq == expected_seq {
            self.mark_committed(ino)?;
            Ok(true)
        } else {
            // Newer local writes/truncates arrived while the upload was in flight:
            // preserve those newer edits, but record that the object now exists remotely
            // so subsequent remove()/rename() never skip remote cleanup.
            if let Some(entry) = self.staged.get_mut(&ino) {
                entry.created_locally = false;
            }
            Ok(false)
        }
    }

    fn maybe_compact_wal(&mut self) -> VfsResult<()> {
        if self.staged.is_empty() {
            let wal_len = self.wal_file.metadata().map(|m| m.len()).unwrap_or(0);
            if wal_len > WAL_COMPACT_THRESHOLD_BYTES {
                self.wal_file.set_len(0).map_err(classify_io_error)?;
                self.wal_file
                    .seek(SeekFrom::Start(0))
                    .map_err(classify_io_error)?;
                self.wal_file
                    .write_all(WAL_MAGIC)
                    .map_err(classify_io_error)?;
                self.wal_file.sync_data().map_err(classify_io_error)?;
            }
        }
        Ok(())
    }

    pub fn mark_committed(&mut self, ino: u64) -> VfsResult<()> {
        self.pending_wal_writes.remove(&ino);
        self.close_stage_handle(ino);
        if self.staged.contains_key(&ino) {
            self.append_wal(WalOp::Commit, ino, 0, "", &[], true)?;
            Self::apply_wal_record(
                &self.objs_dir,
                &mut self.staged,
                WalOp::Commit,
                ino,
                0,
                "",
                &[],
            )?;
        }
        self.maybe_compact_wal()
    }

    pub fn discard(&mut self, ino: u64) -> VfsResult<()> {
        self.pending_wal_writes.remove(&ino);
        self.close_stage_handle(ino);
        if self.staged.contains_key(&ino) {
            self.append_wal(WalOp::Delete, ino, 0, "", &[], true)?;
            Self::apply_wal_record(
                &self.objs_dir,
                &mut self.staged,
                WalOp::Delete,
                ino,
                0,
                "",
                &[],
            )?;
        }
        self.maybe_compact_wal()
    }

    /// Discards all uncommitted staged entries, removes all `objs/*.stage` files,
    /// and resets `wal.log` cleanly back to the 8-byte header.
    pub fn discard_all(&mut self) -> VfsResult<usize> {
        let count = self.staged.len();
        let inos: Vec<u64> = self.staged.keys().copied().collect();
        self.pending_wal_writes.clear();
        self.open_stage_files.clear();
        self.staged.clear();
        for ino in inos {
            let _ = fs::remove_file(Self::stage_file_path_for(&self.objs_dir, ino));
        }
        self.wal_file.set_len(0).map_err(classify_io_error)?;
        self.wal_file
            .seek(SeekFrom::Start(0))
            .map_err(classify_io_error)?;
        self.wal_file
            .write_all(WAL_MAGIC)
            .map_err(classify_io_error)?;
        self.wal_file.sync_data().map_err(classify_io_error)?;
        Ok(count)
    }

    /// Re-keys a recovered staged inode (and renames its `objs/<ino>.stage` file) to match
    /// a newly assigned inode number in a freshly initialized `InodeTable`.
    pub fn rekey_inode(&mut self, old_ino: u64, new_ino: u64) -> VfsResult<()> {
        if old_ino == new_ino {
            return Ok(());
        }
        self.close_stage_handle(old_ino);
        self.close_stage_handle(new_ino);
        if let Some(pending) = self.pending_wal_writes.remove(&old_ino) {
            self.pending_wal_writes.insert(new_ino, pending);
        }
        let Some(mut entry) = self.staged.remove(&old_ino) else {
            return Ok(());
        };
        let old_path = Self::stage_file_path_for(&self.objs_dir, old_ino);
        let new_path = Self::stage_file_path_for(&self.objs_dir, new_ino);
        if old_path.exists() {
            fs::rename(&old_path, &new_path).map_err(classify_io_error)?;
        }
        entry.ino = new_ino;
        self.staged.insert(new_ino, entry);
        Ok(())
    }

    pub fn schedule_upload(&mut self, ino: u64, delay: Duration) {
        if let Some(entry) = self.staged.get_mut(&ino) {
            let target = Instant::now() + delay;
            entry.ready_for_upload_at = Some(match entry.ready_for_upload_at {
                Some(prev) => prev.min(target),
                None => target,
            });
            entry.retry_after = None;
        }
    }

    pub fn record_upload_failure(&mut self, ino: u64, retry_delay: Duration) -> u32 {
        if let Some(entry) = self.staged.get_mut(&ino) {
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.retry_after = Some(Instant::now() + retry_delay);
            entry.consecutive_failures
        } else {
            0
        }
    }

    pub fn get_staged(&self, ino: u64) -> Option<&StagedObject> {
        self.staged.get(&ino)
    }

    pub fn all_staged(&self) -> Vec<StagedObject> {
        self.staged.values().cloned().collect()
    }

    /// Returns inodes eligible for background upload right now, plus the earliest future
    /// deadline (if any pending inode is waiting on `ready_for_upload_at`, `retry_after`,
    /// or `debounce`) so the async writeback worker can sleep precisely without busy-polling.
    pub fn dirty_inodes_schedule(&self, debounce: Duration) -> (Vec<u64>, Option<Instant>) {
        let now = Instant::now();
        let mut ready = Vec::new();
        let mut next_due: Option<Instant> = None;

        for s in self.staged.values() {
            if !s.is_dirty() || s.ephemeral_only || s.write_failed {
                continue;
            }
            let base_due = s
                .ready_for_upload_at
                .unwrap_or_else(|| s.last_modified + debounce);
            let effective_due = match s.retry_after {
                Some(retry_at) => base_due.max(retry_at),
                None => base_due,
            };
            if now >= effective_due {
                ready.push(s.ino);
            } else {
                next_due = Some(match next_due {
                    Some(prev) => prev.min(effective_due),
                    None => effective_due,
                });
            }
        }
        ready.sort_unstable();
        (ready, next_due)
    }

    pub fn dirty_inodes_ready(&self, debounce: Duration) -> Vec<u64> {
        self.dirty_inodes_schedule(debounce).0
    }

    /// Reads bytes from the local sparse staging file for `offset..offset+len`.
    /// Returns `(staged_buf_opt, dirty_subranges_covering_request)`.
    /// Any offset inside `dirty_ranges` that lies past the physical staging file length reads as zero
    /// (sparse `SetEndOfFile` hole).
    pub fn read_dirty_overlay(
        &self,
        ino: u64,
        offset: u64,
        len: usize,
        out_buf: &mut [u8],
    ) -> VfsResult<Vec<Range<u64>>> {
        let Some(staged) = self.staged.get(&ino) else {
            return Ok(Vec::new());
        };
        if len == 0 || offset >= staged.logical_size {
            return Ok(Vec::new());
        }
        let req_end = offset
            .saturating_add(len as u64)
            .min(staged.logical_size);
        let stage_path = Self::stage_file_path_for(&self.objs_dir, ino);
        let mut file_opt = OpenOptions::new().read(true).open(&stage_path).ok();
        let file_len = file_opt
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map(|m| m.len())
            .unwrap_or(0);

        let mut covered = Vec::new();
        for range in &staged.dirty_ranges {
            let start = range.start.max(offset);
            let end = range.end.min(req_end);
            if start >= end {
                continue;
            }
            let buf_start = (start - offset) as usize;
            let buf_end = (end - offset) as usize;
            // Default zero-fill handles sparse holes beyond physical staging file
            out_buf[buf_start..buf_end].fill(0);

            if start < file_len {
                if let Some(f) = file_opt.as_mut() {
                    let read_end = end.min(file_len);
                    let to_read = (read_end - start) as usize;
                    f.seek(SeekFrom::Start(start))
                        .map_err(|e| VfsError::Io(e.to_string()))?;
                    let mut filled = 0usize;
                    while filled < to_read {
                        let n = f
                            .read(&mut out_buf[buf_start + filled..buf_start + to_read])
                            .map_err(|e| VfsError::Io(e.to_string()))?;
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                }
            }
            covered.push(start..end);
        }
        Ok(covered)
    }

    /// Materializes the complete object bytes by combining `base_bytes` (if any clean holes exist)
    /// with all dirty ranges and sparse zero-fill up to `logical_size`.
    pub fn materialize_bytes(&self, ino: u64, base_bytes: Option<&[u8]>) -> VfsResult<Bytes> {
        let staged = self
            .staged
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("staged inode {ino}")))?;
        let total = staged.logical_size as usize;
        let mut out = vec![0u8; total];

        if let Some(base) = base_bytes {
            let copy_len = base.len().min(total);
            out[..copy_len].copy_from_slice(&base[..copy_len]);
        }

        let _ = self.read_dirty_overlay(ino, 0, total, &mut out)?;
        Ok(Bytes::from(out))
    }

    pub fn needs_base_for_flush(&self, ino: u64) -> bool {
        let Some(staged) = self.staged.get(&ino) else {
            return false;
        };
        if staged.created_locally || staged.truncated_to_zero || staged.logical_size == 0 {
            return false;
        }
        // If a single dirty range covers 0..logical_size, no base read is needed
        !(staged.dirty_ranges.len() == 1
            && staged.dirty_ranges[0].start == 0
            && staged.dirty_ranges[0].end >= staged.logical_size)
    }
}

impl Drop for SparseWriteBackCache {
    fn drop(&mut self) {
        let _ = self.flush_all_pending_wal_writes();
    }
}

pub fn insert_and_coalesce_range(ranges: &mut Vec<Range<u64>>, new_range: Range<u64>) {
    if new_range.start >= new_range.end {
        return;
    }
    ranges.push(new_range);
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        if let Some(last) = merged.last_mut() {
            if r.start <= last.end {
                if r.end > last.end {
                    last.end = r.end;
                }
                continue;
            }
        }
        merged.push(r);
    }
    *ranges = merged;
}

/// Computes missing subranges within `req` not covered by sorted `covered` ranges.
pub fn uncovered_ranges(req: Range<u64>, covered: &[Range<u64>]) -> Vec<Range<u64>> {
    if req.start >= req.end {
        return Vec::new();
    }
    let mut missing = Vec::new();
    let mut cursor = req.start;
    for r in covered {
        if r.end <= cursor {
            continue;
        }
        if r.start >= req.end {
            break;
        }
        if r.start > cursor {
            missing.push(cursor..r.start.min(req.end));
        }
        cursor = cursor.max(r.end.min(req.end));
        if cursor >= req.end {
            break;
        }
    }
    if cursor < req.end {
        missing.push(cursor..req.end);
    }
    missing
}
