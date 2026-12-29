//! Sparse write-back cache with CRC32C-framed crash-recoverable WAL (`wal.log`).
//!
//! Absorbs random-offset writes, `SetEndOfFile` sparse pre-allocation, and OS/editor
//! temp-file churn (`~WRL*.tmp`, `.DS_Store`, `*.swp`, etc.) locally; coalesces dirty
//! byte ranges; persists via `File::sync_data()` (`fdatasync`); and deterministically
//! replays uncommitted WAL records across restarts/crashes.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::vfs::{VfsError, VfsResult};

const WAL_MAGIC: &[u8; 8] = b"PFWAL001";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalOp {
    Write = 1,
    Truncate = 2,
    Commit = 3,
    Delete = 4,
    Rename = 5,
    Create = 6,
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
            _ => None,
        }
    }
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
}

#[derive(Debug, Clone)]
pub struct StagedObject {
    pub ino: u64,
    pub path: String,
    pub logical_size: u64,
    pub dirty_ranges: Vec<Range<u64>>,
    pub created_locally: bool,
    pub size_changed: bool,
    pub ephemeral_only: bool,
    pub edit_seq: u64,
    pub last_modified: Instant,
}

impl StagedObject {
    pub fn is_dirty(&self) -> bool {
        !self.dirty_ranges.is_empty() || self.created_locally || self.size_changed
    }

    pub fn dirty_bytes(&self) -> u64 {
        self.dirty_ranges.iter().map(|r| r.end - r.start).sum()
    }
}

#[derive(Debug, Clone, Default)]
pub struct WalRecoveryStats {
    pub replayed_records: usize,
    pub recovered_inodes: usize,
    pub truncated_tail_bytes: u64,
}

pub struct SparseWriteBackCache {
    staging_dir: PathBuf,
    objs_dir: PathBuf,
    wal_path: PathBuf,
    wal_file: File,
    staged: HashMap<u64, StagedObject>,
    recovery_stats: WalRecoveryStats,
}

impl SparseWriteBackCache {
    pub fn open(staging_dir: impl AsRef<Path>) -> VfsResult<Self> {
        let staging_dir = staging_dir.as_ref().to_path_buf();
        let objs_dir = staging_dir.join("objs");
        fs::create_dir_all(&objs_dir).map_err(|e| VfsError::Io(e.to_string()))?;

        let wal_path = staging_dir.join("wal.log");
        let mut wal_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&wal_path)
            .map_err(|e| VfsError::Io(e.to_string()))?;

        let file_len = wal_file
            .metadata()
            .map_err(|e| VfsError::Io(e.to_string()))?
            .len();

        let mut staged: HashMap<u64, StagedObject> = HashMap::new();
        let mut recovery_stats = WalRecoveryStats::default();

        if file_len == 0 {
            wal_file
                .write_all(WAL_MAGIC)
                .map_err(|e| VfsError::Io(e.to_string()))?;
            wal_file
                .sync_data()
                .map_err(|e| VfsError::Io(e.to_string()))?;
        } else {
            let mut buf = Vec::with_capacity(file_len as usize);
            wal_file
                .seek(SeekFrom::Start(0))
                .map_err(|e| VfsError::Io(e.to_string()))?;
            wal_file
                .read_to_end(&mut buf)
                .map_err(|e| VfsError::Io(e.to_string()))?;

            if buf.len() < WAL_MAGIC.len() || &buf[..8] != WAL_MAGIC {
                // Reset corrupt/uninitialized header safely
                wal_file
                    .set_len(0)
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                wal_file
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                wal_file
                    .write_all(WAL_MAGIC)
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                wal_file
                    .sync_data()
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                recovery_stats.truncated_tail_bytes = file_len;
            } else {
                let valid_end = Self::replay_wal_bytes(
                    &buf,
                    &objs_dir,
                    &mut staged,
                    &mut recovery_stats,
                )?;
                if (valid_end as u64) < file_len {
                    recovery_stats.truncated_tail_bytes = file_len - (valid_end as u64);
                    wal_file
                        .set_len(valid_end as u64)
                        .map_err(|e| VfsError::Io(e.to_string()))?;
                    wal_file
                        .sync_data()
                        .map_err(|e| VfsError::Io(e.to_string()))?;
                }
                wal_file
                    .seek(SeekFrom::End(0))
                    .map_err(|e| VfsError::Io(e.to_string()))?;
            }
        }

        recovery_stats.recovered_inodes = staged.len();

        Ok(Self {
            staging_dir,
            objs_dir,
            wal_path,
            wal_file,
            staged,
            recovery_stats,
        })
    }

    fn replay_wal_bytes(
        buf: &[u8],
        objs_dir: &Path,
        staged: &mut HashMap<u64, StagedObject>,
        stats: &mut WalRecoveryStats,
    ) -> VfsResult<usize> {
        let mut pos = WAL_MAGIC.len();
        while pos + 8 <= buf.len() {
            let rec_len =
                u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
            let expected_crc =
                u32::from_le_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
            let body_start = pos + 8;
            let body_end = match body_start.checked_add(rec_len) {
                Some(end) if end <= buf.len() => end,
                _ => break, // Torn tail record
            };
            let body = &buf[body_start..body_end];
            if crc32c::crc32c(body) != expected_crc {
                break; // Corrupted/torn tail record
            }
            // Minimum body: op(1) + ino(8) + offset(8) + payload_len(4) + path_len(2) = 23 bytes
            if body.len() < 23 {
                break;
            }
            let Some(op) = WalOp::from_u8(body[0]) else {
                break;
            };
            let ino = u64::from_le_bytes(body[1..9].try_into().unwrap());
            let offset = u64::from_le_bytes(body[9..17].try_into().unwrap());
            let payload_len = u32::from_le_bytes(body[17..21].try_into().unwrap()) as usize;
            let path_len = u16::from_le_bytes(body[21..23].try_into().unwrap()) as usize;
            if 23 + path_len + payload_len != body.len() {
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
                    created_locally: true,
                    size_changed: false,
                    ephemeral_only: is_ephemeral_temp_name(path_str),
                    edit_seq: 0,
                    last_modified: Instant::now(),
                });
                entry.path = path_str.to_string();
                entry.created_locally = true;
                entry.ephemeral_only = is_ephemeral_temp_name(path_str);
                entry.edit_seq = entry.edit_seq.wrapping_add(1);
                entry.last_modified = Instant::now();
            }
            WalOp::Write => {
                let stage_path = Self::stage_file_path_for(objs_dir, ino);
                let mut f = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(&stage_path)
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                f.write_all(payload)
                    .map_err(|e| VfsError::Io(e.to_string()))?;

                let end = offset.saturating_add(payload.len() as u64);
                let entry = staged.entry(ino).or_insert_with(|| StagedObject {
                    ino,
                    path: path_str.to_string(),
                    logical_size: end,
                    dirty_ranges: Vec::new(),
                    created_locally: false,
                    size_changed: false,
                    ephemeral_only: is_ephemeral_temp_name(path_str),
                    edit_seq: 0,
                    last_modified: Instant::now(),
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
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                let cur_file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                if new_size < cur_file_len {
                    f.set_len(new_size)
                        .map_err(|e| VfsError::Io(e.to_string()))?;
                }
                let entry = staged.entry(ino).or_insert_with(|| StagedObject {
                    ino,
                    path: path_str.to_string(),
                    logical_size: new_size,
                    dirty_ranges: Vec::new(),
                    created_locally: false,
                    size_changed: true,
                    ephemeral_only: is_ephemeral_temp_name(path_str),
                    edit_seq: 0,
                    last_modified: Instant::now(),
                });
                let old_size = entry.logical_size;
                entry.logical_size = new_size;
                if new_size < old_size {
                    // Clip dirty ranges beyond new_size
                    entry.dirty_ranges.retain_mut(|r| {
                        if r.start >= new_size {
                            false
                        } else {
                            if r.end > new_size {
                                r.end = new_size;
                            }
                            r.start < r.end
                        }
                    });
                } else if new_size > old_size {
                    // Sparse pre-allocation: mark extended region dirty without materializing zeros on disk
                    insert_and_coalesce_range(&mut entry.dirty_ranges, old_size..new_size);
                }
                entry.size_changed = true;
                // NOTE: Do NOT flip `created_locally = true` when `new_size == 0`!
                // If an existing remote object is truncated to 0 and then unlinked before commit,
                // `remove()` MUST still delete the remote object (`needs_base_for_flush()` already
                // handles `logical_size == 0` and full-file dirty range coverage cleanly).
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

    pub fn sync_wal(&self) -> VfsResult<()> {
        self.wal_file
            .sync_data()
            .map_err(|e| VfsError::Io(e.to_string()))
    }

    pub fn stage_create(&mut self, ino: u64, path: &str, sync: bool) -> VfsResult<()> {
        self.append_wal(WalOp::Create, ino, 0, path, &[], sync)?;
        Self::apply_wal_record(&self.objs_dir, &mut self.staged, WalOp::Create, ino, 0, path, &[])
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
            created_locally: false,
            size_changed: false,
            ephemeral_only: is_ephemeral_temp_name(path),
            edit_seq: 0,
            last_modified: Instant::now(),
        });
        self.append_wal(WalOp::Write, ino, offset, path, data, sync)?;
        Self::apply_wal_record(
            &self.objs_dir,
            &mut self.staged,
            WalOp::Write,
            ino,
            offset,
            path,
            data,
        )?;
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
            created_locally: false,
            size_changed: false,
            ephemeral_only: is_ephemeral_temp_name(path),
            edit_seq: 0,
            last_modified: Instant::now(),
        });
        self.append_wal(WalOp::Truncate, ino, new_size, path, &[], sync)?;
        Self::apply_wal_record(
            &self.objs_dir,
            &mut self.staged,
            WalOp::Truncate,
            ino,
            new_size,
            path,
            &[],
        )
    }

    pub fn stage_rename(&mut self, ino: u64, new_path: &str, sync: bool) -> VfsResult<()> {
        if self.staged.contains_key(&ino) {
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

    pub fn mark_committed(&mut self, ino: u64) -> VfsResult<()> {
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
        // Compact WAL when no dirty objects remain
        if self.staged.is_empty() {
            let wal_len = self.wal_file.metadata().map(|m| m.len()).unwrap_or(0);
            if wal_len > 1024 * 1024 {
                self.wal_file
                    .set_len(0)
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                self.wal_file
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                self.wal_file
                    .write_all(WAL_MAGIC)
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                self.wal_file
                    .sync_data()
                    .map_err(|e| VfsError::Io(e.to_string()))?;
            }
        }
        Ok(())
    }

    pub fn discard(&mut self, ino: u64) -> VfsResult<()> {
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
        Ok(())
    }

    pub fn get_staged(&self, ino: u64) -> Option<&StagedObject> {
        self.staged.get(&ino)
    }

    pub fn all_staged(&self) -> Vec<StagedObject> {
        self.staged.values().cloned().collect()
    }

    pub fn dirty_inodes_ready(&self, debounce: Duration) -> Vec<u64> {
        let now = Instant::now();
        self.staged
            .values()
            .filter(|s| {
                s.is_dirty()
                    && !s.ephemeral_only
                    && now.saturating_duration_since(s.last_modified) >= debounce
            })
            .map(|s| s.ino)
            .collect()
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
        if staged.created_locally || staged.logical_size == 0 {
            return false;
        }
        // If a single dirty range covers 0..logical_size, no base read is needed
        !(staged.dirty_ranges.len() == 1
            && staged.dirty_ranges[0].start == 0
            && staged.dirty_ranges[0].end >= staged.logical_size)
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
