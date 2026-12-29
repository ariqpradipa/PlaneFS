//! Stable monotonic inode table decoupled from mutable object paths.
//!
//! Because `(ino, generation)` is independent of path, `RENAME` atomically updates
//! `(parent_ino, name)` in-place without invalidating existing NFSv3 filehandles
//! (zero `ESTALE`). Supports virtual directory synthesis, POSIX attributes,
//! symlinks, extended attributes, and open-unlinked reference counting.

use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vfs::{EntryKind, VfsError, VfsResult};

pub const ROOT_INO: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    pub secs: u64,
    pub nsecs: u32,
}

impl Timestamp {
    pub fn now() -> Self {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: d.as_secs(),
                nsecs: d.subsec_nanos(),
            },
            Err(_) => Self { secs: 0, nsecs: 0 },
        }
    }

    pub fn from_secs(secs: u64) -> Self {
        Self { secs, nsecs: 0 }
    }

    pub fn to_system_time(self) -> SystemTime {
        UNIX_EPOCH + std::time::Duration::new(self.secs, self.nsecs)
    }

    pub fn from_system_time(st: SystemTime) -> Self {
        match st.duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: d.as_secs(),
                nsecs: d.subsec_nanos(),
            },
            Err(_) => Self { secs: 0, nsecs: 0 },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InodeAttr {
    pub ino: u64,
    pub generation: u32,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SetAttrReq {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<Timestamp>,
    pub mtime: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InodeDefaults {
    pub uid: u32,
    pub gid: u32,
    pub dir_mode: u32,
    pub file_mode: u32,
    pub force_mode_bits: bool,
    pub force_owner: bool,
    pub read_only: bool,
}

impl Default for InodeDefaults {
    fn default() -> Self {
        Self {
            uid: 0,
            gid: 0,
            dir_mode: 0o755,
            file_mode: 0o644,
            force_mode_bits: false,
            force_owner: false,
            read_only: false,
        }
    }
}

impl InodeDefaults {
    pub fn effective_dir_mode(&self) -> u32 {
        let m = self.dir_mode & 0o7777;
        if self.read_only { m & !0o222 } else { m }
    }

    pub fn effective_file_mode(&self) -> u32 {
        let m = self.file_mode & 0o7777;
        if self.read_only { m & !0o222 } else { m }
    }

    fn apply_mode(&self, kind: EntryKind, requested_mode: u32) -> u32 {
        let base = match kind {
            EntryKind::Directory => self.effective_dir_mode(),
            EntryKind::RegularFile => self.effective_file_mode(),
            EntryKind::Symlink => 0o777,
        };
        let mut m = if self.force_mode_bits && kind != EntryKind::Symlink {
            (requested_mode & 0o7777) | base
        } else {
            requested_mode & 0o7777
        };
        if self.read_only && kind != EntryKind::Symlink {
            m &= !0o222;
        }
        m
    }
}

#[derive(Debug, Clone)]
struct InodeEntry {
    ino: u64,
    generation: u32,
    parent_ino: u64,
    name: String,
    kind: EntryKind,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime: Timestamp,
    mtime: Timestamp,
    ctime: Timestamp,
    etag: Option<String>,
    symlink_target: Option<String>,
    xattrs: BTreeMap<String, Vec<u8>>,
    open_handles: u32,
    write_handles: u32,
    unlinked: bool,
}

impl InodeEntry {
    fn to_attr(&self) -> InodeAttr {
        InodeAttr {
            ino: self.ino,
            generation: self.generation,
            kind: self.kind,
            size: self.size,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            etag: self.etag.clone(),
        }
    }
}

pub struct InodeTable {
    next_ino: u64,
    next_gen: u32,
    defaults: InodeDefaults,
    by_ino: HashMap<u64, InodeEntry>,
    by_parent_name: HashMap<(u64, String), u64>,
}

impl Default for InodeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl InodeTable {
    pub fn new() -> Self {
        Self::with_defaults(InodeDefaults::default())
    }

    pub fn with_defaults(defaults: InodeDefaults) -> Self {
        let now = Timestamp::now();
        let root = InodeEntry {
            ino: ROOT_INO,
            generation: 1,
            parent_ino: ROOT_INO,
            name: String::new(),
            kind: EntryKind::Directory,
            size: 4096,
            mode: defaults.effective_dir_mode(),
            uid: defaults.uid,
            gid: defaults.gid,
            nlink: 2,
            atime: now,
            mtime: now,
            ctime: now,
            etag: None,
            symlink_target: None,
            xattrs: BTreeMap::new(),
            open_handles: 0,
            write_handles: 0,
            unlinked: false,
        };
        let mut by_ino = HashMap::new();
        by_ino.insert(ROOT_INO, root);
        Self {
            next_ino: ROOT_INO + 1,
            next_gen: 2,
            defaults,
            by_ino,
            by_parent_name: HashMap::new(),
        }
    }

    fn alloc_id(&mut self) -> (u64, u32) {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        (ino, gen)
    }

    pub fn get(&self, ino: u64) -> Option<InodeAttr> {
        self.by_ino.get(&ino).map(InodeEntry::to_attr)
    }

    pub fn verify_generation(&self, ino: u64, generation: u32) -> VfsResult<InodeAttr> {
        let entry = self.by_ino.get(&ino).ok_or(VfsError::StaleHandle)?;
        if entry.generation != generation {
            return Err(VfsError::StaleHandle);
        }
        Ok(entry.to_attr())
    }

    pub fn parent_of(&self, ino: u64) -> Option<u64> {
        self.by_ino.get(&ino).map(|e| e.parent_ino)
    }

    pub fn name_of(&self, ino: u64) -> Option<&str> {
        self.by_ino.get(&ino).map(|e| e.name.as_str())
    }

    pub fn is_unlinked(&self, ino: u64) -> bool {
        self.by_ino.get(&ino).map(|e| e.unlinked).unwrap_or(true)
    }

    pub fn open_count(&self, ino: u64) -> u32 {
        self.by_ino.get(&ino).map(|e| e.open_handles).unwrap_or(0)
    }

    pub fn write_open_count(&self, ino: u64) -> u32 {
        self.by_ino.get(&ino).map(|e| e.write_handles).unwrap_or(0)
    }

    /// Reconstructs the relative object key (without leading slash) by walking up to `ROOT_INO`.
    pub fn path_of(&self, ino: u64) -> Option<String> {
        if ino == ROOT_INO {
            return Some(String::new());
        }
        let mut parts = Vec::new();
        let mut cur = ino;
        let mut guard = 0usize;
        while cur != ROOT_INO {
            guard += 1;
            if guard > 1024 {
                return None;
            }
            let entry = self.by_ino.get(&cur)?;
            parts.push(entry.name.as_str());
            if entry.parent_ino == cur {
                break;
            }
            cur = entry.parent_ino;
        }
        parts.reverse();
        Some(parts.join("/"))
    }

    pub fn lookup(&self, parent_ino: u64, name: &str) -> Option<InodeAttr> {
        if name == "." {
            return self.get(parent_ino);
        }
        if name == ".." {
            let p = self.parent_of(parent_ino)?;
            return self.get(p);
        }
        let ino = *self.by_parent_name.get(&(parent_ino, name.to_string()))?;
        self.get(ino)
    }

    pub fn children_of(&self, parent_ino: u64) -> Vec<(String, InodeAttr)> {
        let mut out: Vec<(String, InodeAttr)> = self
            .by_parent_name
            .iter()
            .filter_map(|((p, name), ino)| {
                if *p == parent_ino {
                    self.by_ino.get(ino).map(|e| (name.clone(), e.to_attr()))
                } else {
                    None
                }
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Upserts a child entry under `parent_ino`, keeping `(ino, generation)` stable if it already exists.
    pub fn upsert_child(
        &mut self,
        parent_ino: u64,
        name: &str,
        kind: EntryKind,
        size: u64,
        mtime: Timestamp,
        etag: Option<String>,
    ) -> VfsResult<InodeAttr> {
        if !self.by_ino.contains_key(&parent_ino) {
            return Err(VfsError::NotFound(format!("parent inode {parent_ino}")));
        }
        if let Some(&existing_ino) = self.by_parent_name.get(&(parent_ino, name.to_string())) {
            if let Some(entry) = self.by_ino.get_mut(&existing_ino) {
                if entry.kind == kind {
                    entry.size = size;
                    entry.mtime = mtime;
                    if etag.is_some() {
                        entry.etag = etag;
                    }
                    return Ok(entry.to_attr());
                }
            }
        }

        let (ino, generation) = self.alloc_id();
        let mode = match kind {
            EntryKind::Directory => self.defaults.effective_dir_mode(),
            EntryKind::RegularFile => self.defaults.effective_file_mode(),
            EntryKind::Symlink => 0o777,
        };
        let nlink = if kind == EntryKind::Directory { 2 } else { 1 };
        let entry = InodeEntry {
            ino,
            generation,
            parent_ino,
            name: name.to_string(),
            kind,
            size,
            mode,
            uid: self.defaults.uid,
            gid: self.defaults.gid,
            nlink,
            atime: mtime,
            mtime,
            ctime: mtime,
            etag,
            symlink_target: None,
            xattrs: BTreeMap::new(),
            open_handles: 0,
            write_handles: 0,
            unlinked: false,
        };
        let attr = entry.to_attr();
        self.by_ino.insert(ino, entry);
        self.by_parent_name.insert((parent_ino, name.to_string()), ino);
        if kind == EntryKind::Directory {
            if let Some(parent) = self.by_ino.get_mut(&parent_ino) {
                parent.nlink = parent.nlink.saturating_add(1);
            }
        }
        Ok(attr)
    }

    /// Synthesizes any missing intermediate virtual directories for `rel_path` and upserts the leaf node.
    pub fn ensure_path(
        &mut self,
        rel_path: &str,
        kind: EntryKind,
        size: u64,
        mtime: Timestamp,
        etag: Option<String>,
    ) -> VfsResult<InodeAttr> {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return self.get(ROOT_INO).ok_or(VfsError::StaleHandle);
        }
        let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        let mut cur_parent = ROOT_INO;
        for (idx, seg) in segments.iter().enumerate() {
            let is_leaf = idx + 1 == segments.len();
            if is_leaf {
                return self.upsert_child(cur_parent, seg, kind, size, mtime, etag);
            } else {
                let dir_attr =
                    self.upsert_child(cur_parent, seg, EntryKind::Directory, 4096, mtime, None)?;
                cur_parent = dir_attr.ino;
            }
        }
        self.get(cur_parent).ok_or(VfsError::StaleHandle)
    }

    pub fn create_child(
        &mut self,
        parent_ino: u64,
        name: &str,
        kind: EntryKind,
        mode: u32,
        symlink_target: Option<String>,
    ) -> VfsResult<InodeAttr> {
        self.create_child_with_owner(
            parent_ino,
            name,
            kind,
            mode,
            self.defaults.uid,
            self.defaults.gid,
            symlink_target,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_child_with_owner(
        &mut self,
        parent_ino: u64,
        name: &str,
        kind: EntryKind,
        mode: u32,
        uid: u32,
        gid: u32,
        symlink_target: Option<String>,
    ) -> VfsResult<InodeAttr> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(VfsError::InvalidArgument(format!("invalid entry name '{name}'")));
        }
        let parent = self
            .by_ino
            .get(&parent_ino)
            .ok_or_else(|| VfsError::NotFound(format!("parent inode {parent_ino}")))?;
        if parent.kind != EntryKind::Directory {
            return Err(VfsError::NotDirectory(format!("inode {parent_ino}")));
        }
        if self
            .by_parent_name
            .contains_key(&(parent_ino, name.to_string()))
        {
            return Err(VfsError::AlreadyExists(name.to_string()));
        }

        let (ino, generation) = self.alloc_id();
        let now = Timestamp::now();
        let size = match (&kind, &symlink_target) {
            (EntryKind::Directory, _) => 4096,
            (EntryKind::Symlink, Some(t)) => t.len() as u64,
            _ => 0,
        };
        let nlink = if kind == EntryKind::Directory { 2 } else { 1 };
        let effective_mode = self.defaults.apply_mode(kind, mode);
        let (effective_uid, effective_gid) = if self.defaults.force_owner {
            (self.defaults.uid, self.defaults.gid)
        } else {
            (uid, gid)
        };
        let entry = InodeEntry {
            ino,
            generation,
            parent_ino,
            name: name.to_string(),
            kind,
            size,
            mode: effective_mode,
            uid: effective_uid,
            gid: effective_gid,
            nlink,
            atime: now,
            mtime: now,
            ctime: now,
            etag: None,
            symlink_target,
            xattrs: BTreeMap::new(),
            open_handles: 0,
            write_handles: 0,
            unlinked: false,
        };
        let attr = entry.to_attr();
        self.by_ino.insert(ino, entry);
        self.by_parent_name.insert((parent_ino, name.to_string()), ino);
        if let Some(p) = self.by_ino.get_mut(&parent_ino) {
            p.mtime = now;
            p.ctime = now;
            if kind == EntryKind::Directory {
                p.nlink = p.nlink.saturating_add(1);
            }
        }
        Ok(attr)
    }

    pub fn set_attr(&mut self, ino: u64, req: &SetAttrReq) -> VfsResult<InodeAttr> {
        let defaults = self.defaults;
        let entry = self
            .by_ino
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        let now = Timestamp::now();
        if let Some(mode) = req.mode {
            entry.mode = defaults.apply_mode(entry.kind, mode);
        }
        if !defaults.force_owner {
            if let Some(uid) = req.uid {
                entry.uid = uid;
            }
            if let Some(gid) = req.gid {
                entry.gid = gid;
            }
        }
        if let Some(size) = req.size {
            if entry.kind == EntryKind::Directory {
                return Err(VfsError::IsDirectory(entry.name.clone()));
            }
            entry.size = size;
            entry.mtime = now;
        }
        if let Some(atime) = req.atime {
            entry.atime = atime;
        }
        if let Some(mtime) = req.mtime {
            entry.mtime = mtime;
        }
        entry.ctime = now;
        Ok(entry.to_attr())
    }

    pub fn update_size_and_mtime(
        &mut self,
        ino: u64,
        size: u64,
        mtime: Timestamp,
        etag: Option<String>,
    ) -> VfsResult<InodeAttr> {
        let entry = self
            .by_ino
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        entry.size = size;
        entry.mtime = mtime;
        entry.ctime = mtime;
        if etag.is_some() {
            entry.etag = etag;
        }
        Ok(entry.to_attr())
    }

    pub fn get_symlink_target(&self, ino: u64) -> VfsResult<String> {
        let entry = self
            .by_ino
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        if entry.kind != EntryKind::Symlink {
            return Err(VfsError::InvalidArgument(format!("inode {ino} is not a symlink")));
        }
        entry
            .symlink_target
            .clone()
            .ok_or_else(|| VfsError::Io("missing symlink target".into()))
    }

    /// Atomically renames `(old_parent, old_name)` -> `(new_parent, new_name)` keeping `(ino, generation)` intact!
    /// Returns `(moved_attr, replaced_target_if_any)`.
    pub fn rename(
        &mut self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> VfsResult<(InodeAttr, Option<InodeAttr>)> {
        if new_name.is_empty() || new_name == "." || new_name == ".." || new_name.contains('/') {
            return Err(VfsError::InvalidArgument(format!("invalid target name '{new_name}'")));
        }
        let src_ino = *self
            .by_parent_name
            .get(&(old_parent, old_name.to_string()))
            .ok_or_else(|| VfsError::NotFound(old_name.to_string()))?;

        let dst_parent = self
            .by_ino
            .get(&new_parent)
            .ok_or_else(|| VfsError::NotFound(format!("parent inode {new_parent}")))?;
        if dst_parent.kind != EntryKind::Directory {
            return Err(VfsError::NotDirectory(format!("inode {new_parent}")));
        }

        if old_parent == new_parent && old_name == new_name {
            let attr = self.get(src_ino).ok_or(VfsError::StaleHandle)?;
            return Ok((attr, None));
        }

        let src_kind = self
            .by_ino
            .get(&src_ino)
            .ok_or(VfsError::StaleHandle)?
            .kind;

        // Prevent moving a directory into its own descendant
        if src_kind == EntryKind::Directory {
            let mut walk = new_parent;
            while walk != ROOT_INO {
                if walk == src_ino {
                    return Err(VfsError::InvalidArgument(
                        "cannot move directory into itself".into(),
                    ));
                }
                walk = match self.by_ino.get(&walk) {
                    Some(e) => e.parent_ino,
                    None => break,
                };
            }
        }

        // Check destination collision
        let mut replaced_attr = None;
        if let Some(&dst_ino) = self.by_parent_name.get(&(new_parent, new_name.to_string())) {
            if dst_ino == src_ino {
                let attr = self.get(src_ino).ok_or(VfsError::StaleHandle)?;
                return Ok((attr, None));
            }
            let dst_kind = self
                .by_ino
                .get(&dst_ino)
                .ok_or(VfsError::StaleHandle)?
                .kind;
            if dst_kind == EntryKind::Directory {
                if src_kind != EntryKind::Directory {
                    return Err(VfsError::IsDirectory(new_name.to_string()));
                }
                if self.has_children(dst_ino) {
                    return Err(VfsError::NotEmpty(new_name.to_string()));
                }
            } else if src_kind == EntryKind::Directory {
                return Err(VfsError::NotDirectory(new_name.to_string()));
            }
            self.by_parent_name.remove(&(new_parent, new_name.to_string()));
            if let Some(dst_entry) = self.by_ino.get_mut(&dst_ino) {
                dst_entry.unlinked = true;
                dst_entry.nlink = dst_entry.nlink.saturating_sub(1);
                replaced_attr = Some(dst_entry.to_attr());
                if dst_entry.open_handles == 0 {
                    self.by_ino.remove(&dst_ino);
                }
            }
            if dst_kind == EntryKind::Directory {
                if let Some(np) = self.by_ino.get_mut(&new_parent) {
                    np.nlink = np.nlink.saturating_sub(1);
                }
            }
        }

        let now = Timestamp::now();
        self.by_parent_name.remove(&(old_parent, old_name.to_string()));
        self.by_parent_name
            .insert((new_parent, new_name.to_string()), src_ino);

        if let Some(entry) = self.by_ino.get_mut(&src_ino) {
            entry.parent_ino = new_parent;
            entry.name = new_name.to_string();
            entry.ctime = now;
        }
        if old_parent != new_parent && src_kind == EntryKind::Directory {
            if let Some(op) = self.by_ino.get_mut(&old_parent) {
                op.nlink = op.nlink.saturating_sub(1);
                op.mtime = now;
                op.ctime = now;
            }
            if let Some(np) = self.by_ino.get_mut(&new_parent) {
                np.nlink = np.nlink.saturating_add(1);
                np.mtime = now;
                np.ctime = now;
            }
        } else {
            if let Some(op) = self.by_ino.get_mut(&old_parent) {
                op.mtime = now;
                op.ctime = now;
            }
            if let Some(np) = self.by_ino.get_mut(&new_parent) {
                np.mtime = now;
                np.ctime = now;
            }
        }

        let attr = self.get(src_ino).ok_or(VfsError::StaleHandle)?;
        Ok((attr, replaced_attr))
    }

    pub fn has_children(&self, dir_ino: u64) -> bool {
        self.by_parent_name.keys().any(|(p, _)| *p == dir_ino)
    }

    /// Unlinks a non-directory entry. If open file handles exist, keeps inode alive until last release.
    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> VfsResult<(u64, String, bool)> {
        let ino = *self
            .by_parent_name
            .get(&(parent_ino, name.to_string()))
            .ok_or_else(|| VfsError::NotFound(name.to_string()))?;
        let path = self.path_of(ino).unwrap_or_else(|| name.to_string());
        let entry = self.by_ino.get(&ino).ok_or(VfsError::StaleHandle)?;
        if entry.kind == EntryKind::Directory {
            return Err(VfsError::IsDirectory(name.to_string()));
        }

        self.by_parent_name.remove(&(parent_ino, name.to_string()));
        let now = Timestamp::now();
        if let Some(p) = self.by_ino.get_mut(&parent_ino) {
            p.mtime = now;
            p.ctime = now;
        }

        let removed_now = if let Some(e) = self.by_ino.get_mut(&ino) {
            e.unlinked = true;
            e.nlink = e.nlink.saturating_sub(1);
            e.ctime = now;
            if e.open_handles == 0 {
                self.by_ino.remove(&ino);
                true
            } else {
                false
            }
        } else {
            true
        };

        Ok((ino, path, removed_now))
    }

    pub fn rmdir(&mut self, parent_ino: u64, name: &str) -> VfsResult<(u64, String)> {
        let ino = *self
            .by_parent_name
            .get(&(parent_ino, name.to_string()))
            .ok_or_else(|| VfsError::NotFound(name.to_string()))?;
        let path = self.path_of(ino).unwrap_or_else(|| name.to_string());
        let entry = self.by_ino.get(&ino).ok_or(VfsError::StaleHandle)?;
        if entry.kind != EntryKind::Directory {
            return Err(VfsError::NotDirectory(name.to_string()));
        }
        if self.has_children(ino) {
            return Err(VfsError::NotEmpty(name.to_string()));
        }
        self.by_parent_name.remove(&(parent_ino, name.to_string()));
        self.by_ino.remove(&ino);
        let now = Timestamp::now();
        if let Some(p) = self.by_ino.get_mut(&parent_ino) {
            p.nlink = p.nlink.saturating_sub(1);
            p.mtime = now;
            p.ctime = now;
        }
        Ok((ino, path))
    }

    pub fn open(&mut self, ino: u64) -> VfsResult<u32> {
        self.open_with_write(ino, true)
    }

    pub fn open_with_write(&mut self, ino: u64, writable: bool) -> VfsResult<u32> {
        let entry = self
            .by_ino
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        entry.open_handles = entry.open_handles.saturating_add(1);
        if writable {
            entry.write_handles = entry.write_handles.saturating_add(1);
        }
        Ok(entry.open_handles)
    }

    /// Decrements open handle refcount. Returns `(remaining_handles, should_purge_unlinked)`.
    pub fn release(&mut self, ino: u64) -> VfsResult<(u32, bool)> {
        self.release_with_write(ino, true)
    }

    /// Decrements open handle refcount (and write-handle refcount when `writable` is true).
    /// Returns `(remaining_handles, should_purge_unlinked)`.
    pub fn release_with_write(&mut self, ino: u64, writable: bool) -> VfsResult<(u32, bool)> {
        let (remaining, purge) = {
            let entry = self
                .by_ino
                .get_mut(&ino)
                .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
            entry.open_handles = entry.open_handles.saturating_sub(1);
            if writable {
                entry.write_handles = entry.write_handles.saturating_sub(1);
            }
            (entry.open_handles, entry.unlinked && entry.open_handles == 0)
        };
        if purge {
            self.by_ino.remove(&ino);
        }
        Ok((remaining, purge))
    }

    pub fn set_xattr(&mut self, ino: u64, key: String, value: Vec<u8>) -> VfsResult<()> {
        let entry = self
            .by_ino
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        entry.xattrs.insert(key, value);
        entry.ctime = Timestamp::now();
        Ok(())
    }

    pub fn get_xattr(&self, ino: u64, key: &str) -> VfsResult<Option<Vec<u8>>> {
        let entry = self
            .by_ino
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        Ok(entry.xattrs.get(key).cloned())
    }

    pub fn list_xattrs(&self, ino: u64) -> VfsResult<Vec<String>> {
        let entry = self
            .by_ino
            .get(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        Ok(entry.xattrs.keys().cloned().collect())
    }

    pub fn remove_xattr(&mut self, ino: u64, key: &str) -> VfsResult<()> {
        let entry = self
            .by_ino
            .get_mut(&ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        entry.xattrs.remove(key);
        entry.ctime = Timestamp::now();
        Ok(())
    }

    pub fn inode_count(&self) -> usize {
        self.by_ino.len()
    }
}
