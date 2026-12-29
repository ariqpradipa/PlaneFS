//! Optional FUSE3 filesystem adapter (`--features fuse`) over `PlaneFsVfs`.
//!
//! Always exports OS-independent `FuseMountOptions` and availability helpers so default builds
//! compile cleanly on macOS arm64 and Linux x86_64/arm64 with ZERO C `libfuse` headers.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::Duration;

const MAX_XATTRS_PER_INODE: usize = 64;
const MAX_XATTR_VALUE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrError {
    NotFound,
    AlreadyExists,
    TooLarge,
}

/// Thread-safe bounded in-memory extended-attribute store keyed by inode.
/// Enables Samba `vfs_streams_xattr`, `vfs_fruit` (macOS/iOS 18+ Finder), `store dos attributes`,
/// and Linux `mv`/`cp -a` on FUSE3 mounts without returning `ENOTSUP` (`Operation not supported`)
/// or leaving behind `.::TMPNAME:...` artifacts.
#[derive(Debug, Default)]
pub struct InodeXattrStore {
    inner: RwLock<HashMap<u64, BTreeMap<String, Vec<u8>>>>,
}

impl InodeXattrStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(
        &self,
        ino: u64,
        name: &str,
        value: &[u8],
        create_only: bool,
        replace_only: bool,
    ) -> Result<(), XattrError> {
        if value.len() > MAX_XATTR_VALUE_BYTES {
            return Err(XattrError::TooLarge);
        }
        let mut guard = self.inner.write().unwrap();
        let map = guard.entry(ino).or_default();
        let exists = map.contains_key(name);
        if create_only && exists {
            return Err(XattrError::AlreadyExists);
        }
        if replace_only && !exists {
            return Err(XattrError::NotFound);
        }
        if !exists && map.len() >= MAX_XATTRS_PER_INODE {
            return Err(XattrError::TooLarge);
        }
        map.insert(name.to_string(), value.to_vec());
        Ok(())
    }

    pub fn get(&self, ino: u64, name: &str) -> Option<Vec<u8>> {
        let guard = self.inner.read().unwrap();
        guard.get(&ino).and_then(|m| m.get(name).cloned())
    }

    pub fn list_nul_delimited(&self, ino: u64) -> Vec<u8> {
        let guard = self.inner.read().unwrap();
        let Some(map) = guard.get(&ino) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for name in map.keys() {
            out.extend_from_slice(name.as_bytes());
            out.push(0);
        }
        out
    }

    pub fn remove(&self, ino: u64, name: &str) -> Result<(), XattrError> {
        let mut guard = self.inner.write().unwrap();
        let Some(map) = guard.get_mut(&ino) else {
            return Err(XattrError::NotFound);
        };
        if map.remove(name).is_none() {
            return Err(XattrError::NotFound);
        }
        if map.is_empty() {
            guard.remove(&ino);
        }
        Ok(())
    }

    pub fn clear_inode(&self, ino: u64) {
        self.inner.write().unwrap().remove(&ino);
    }
}

#[derive(Debug, Clone)]
pub struct FuseMountOptions {
    pub mountpoint: PathBuf,
    pub fs_name: String,
    pub read_only: bool,
    pub allow_other: bool,
    pub keep_cache: bool,
    pub attr_ttl: Duration,
    pub entry_ttl: Duration,
}

impl FuseMountOptions {
    pub fn new(mountpoint: PathBuf, fs_name: impl Into<String>) -> Self {
        Self {
            mountpoint,
            fs_name: fs_name.into(),
            read_only: false,
            allow_other: false,
            keep_cache: true,
            attr_ttl: Duration::from_secs(1),
            entry_ttl: Duration::from_secs(1),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseAvailability {
    pub compiled_with_fuse: bool,
    pub device_available: bool,
}

pub fn fuse_availability() -> FuseAvailability {
    FuseAvailability {
        compiled_with_fuse: cfg!(feature = "fuse"),
        device_available: std::path::Path::new("/dev/fuse").exists(),
    }
}

#[cfg(feature = "fuse")]
pub mod native {
    use std::ffi::OsStr;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use fuser::{
        FileAttr, FileType, Filesystem, KernelConfig, MountOption, ReplyAttr, ReplyCreate,
        ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite,
        ReplyXattr, Request, TimeOrNow,
    };
    use tokio::runtime::Handle;
    use tracing::info;

    /// Linux FUSE ABI `FOPEN_KEEP_CACHE` flag (`1 << 1`): keep kernel page cache across open().
    pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;

    /// Lowest bit of FUSE file handle (`fh`) records whether the handle was opened for writing,
    /// allowing `release()` to decrement `write_handles` accurately while readers stay open.
    const FH_WRITABLE_BIT: u64 = 1;

    fn encode_fh(ino: u64, writable: bool) -> u64 {
        (ino << 1) | u64::from(writable)
    }

    fn fh_is_writable(fh: u64) -> bool {
        (fh & FH_WRITABLE_BIT) != 0
    }

    use crate::fuse_adapter::{FuseMountOptions, InodeXattrStore, XattrError};
    use crate::vfs::inode::{InodeAttr, SetAttrReq, Timestamp};
    use crate::vfs::{EntryKind, PlaneFsVfs, SyncMode, VfsError};

    fn map_err(e: VfsError) -> libc::c_int {
        match e {
            VfsError::NotFound(_) => libc::ENOENT,
            VfsError::AlreadyExists(_) => libc::EEXIST,
            VfsError::IsDirectory(_) => libc::EISDIR,
            VfsError::NotDirectory(_) => libc::ENOTDIR,
            VfsError::NotEmpty(_) => libc::ENOTEMPTY,
            VfsError::PermissionDenied(_) => libc::EACCES,
            VfsError::ReadOnly => libc::EROFS,
            VfsError::InvalidArgument(_) => libc::EINVAL,
            VfsError::InvalidHandle | VfsError::StaleHandle => libc::ESTALE,
            VfsError::RateLimited { .. } => libc::EAGAIN,
            VfsError::NoSpace(_) => libc::ENOSPC,
            VfsError::Cancelled => libc::ECANCELED,
            VfsError::Io(_) | VfsError::Backend(_) => libc::EIO,
        }
    }

    fn to_file_type(kind: EntryKind) -> FileType {
        match kind {
            EntryKind::Directory => FileType::Directory,
            EntryKind::RegularFile => FileType::RegularFile,
            EntryKind::Symlink => FileType::Symlink,
        }
    }

    fn to_file_attr(attr: &InodeAttr) -> FileAttr {
        FileAttr {
            ino: attr.ino,
            size: attr.size,
            blocks: attr.size.div_ceil(512),
            atime: attr.atime.to_system_time(),
            mtime: attr.mtime.to_system_time(),
            ctime: attr.ctime.to_system_time(),
            crtime: attr.ctime.to_system_time(),
            kind: to_file_type(attr.kind),
            perm: (attr.mode & 0o7777) as u16,
            nlink: attr.nlink,
            uid: attr.uid,
            gid: attr.gid,
            rdev: 0,
            blksize: 65_536,
            flags: 0,
        }
    }

    pub struct PlaneFsFuse {
        vfs: Arc<PlaneFsVfs>,
        rt: Handle,
        opts: FuseMountOptions,
        xattrs: InodeXattrStore,
    }

    impl PlaneFsFuse {
        pub fn new(vfs: Arc<PlaneFsVfs>, rt: Handle, opts: FuseMountOptions) -> Self {
            Self {
                vfs,
                rt,
                opts,
                xattrs: InodeXattrStore::new(),
            }
        }

        fn ttl(&self) -> Duration {
            self.opts.attr_ttl
        }
    }

    impl Filesystem for PlaneFsFuse {
        fn init(
            &mut self,
            _req: &Request<'_>,
            config: &mut KernelConfig,
        ) -> Result<(), libc::c_int> {
            // Request up to 1 MiB FUSE write & readahead buffers (enabled via fuser abi-7-28
            // FUSE_BIG_WRITES | FUSE_MAX_PAGES | FUSE_ASYNC_READ) to eliminate 4 KiB write splits.
            let _ = config.set_max_write(1024 * 1024);
            let _ = config.set_max_readahead(1024 * 1024);
            info!(
                fs_name = %self.opts.fs_name,
                allow_other = self.opts.allow_other,
                read_only = self.opts.read_only,
                "FUSE3 session initialized (big writes & async read enabled)"
            );
            Ok(())
        }

        fn destroy(&mut self) {
            let _ = self.rt.block_on(self.vfs.flush_all());
        }

        fn forget(&mut self, _req: &Request<'_>, ino: u64, _nlookup: u64) {
            if self.rt.block_on(self.vfs.getattr(ino)).is_err() {
                self.xattrs.clear_inode(ino);
            }
        }

        fn access(&mut self, _req: &Request<'_>, ino: u64, mask: i32, reply: ReplyEmpty) {
            if self.opts.read_only && (mask & libc::W_OK) != 0 {
                reply.error(libc::EROFS);
                return;
            }
            match self.rt.block_on(self.vfs.getattr(ino)) {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn setxattr(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            name: &OsStr,
            value: &[u8],
            flags: i32,
            _position: u32,
            reply: ReplyEmpty,
        ) {
            if self.opts.read_only {
                reply.error(libc::EROFS);
                return;
            }
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            let create_only = (flags & libc::XATTR_CREATE) != 0;
            let replace_only = (flags & libc::XATTR_REPLACE) != 0;
            match self
                .xattrs
                .set(ino, name_str, value, create_only, replace_only)
            {
                Ok(()) => reply.ok(),
                Err(XattrError::AlreadyExists) => reply.error(libc::EEXIST),
                Err(XattrError::NotFound) => reply.error(libc::ENODATA),
                Err(XattrError::TooLarge) => reply.error(libc::ENOSPC),
            }
        }

        fn getxattr(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            name: &OsStr,
            size: u32,
            reply: ReplyXattr,
        ) {
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            let Some(val) = self.xattrs.get(ino, name_str) else {
                reply.error(libc::ENODATA);
                return;
            };
            if size == 0 {
                reply.size(val.len() as u32);
            } else if (size as usize) < val.len() {
                reply.error(libc::ERANGE);
            } else {
                reply.data(&val);
            }
        }

        fn listxattr(&mut self, _req: &Request<'_>, ino: u64, size: u32, reply: ReplyXattr) {
            let names = self.xattrs.list_nul_delimited(ino);
            if size == 0 {
                reply.size(names.len() as u32);
            } else if (size as usize) < names.len() {
                reply.error(libc::ERANGE);
            } else {
                reply.data(&names);
            }
        }

        fn removexattr(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            name: &OsStr,
            reply: ReplyEmpty,
        ) {
            if self.opts.read_only {
                reply.error(libc::EROFS);
                return;
            }
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            match self.xattrs.remove(ino, name_str) {
                Ok(()) => reply.ok(),
                Err(XattrError::NotFound) => reply.error(libc::ENODATA),
                Err(_) => reply.error(libc::EIO),
            }
        }

        fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            match self.rt.block_on(self.vfs.lookup(parent, name_str)) {
                Ok(attr) => reply.entry(&self.opts.entry_ttl, &to_file_attr(&attr), attr.generation as u64),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
            match self.rt.block_on(self.vfs.getattr(ino)) {
                Ok(attr) => reply.attr(&self.ttl(), &to_file_attr(&attr)),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn setattr(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            mode: Option<u32>,
            uid: Option<u32>,
            gid: Option<u32>,
            size: Option<u64>,
            atime: Option<TimeOrNow>,
            mtime: Option<TimeOrNow>,
            _ctime: Option<SystemTime>,
            _fh: Option<u64>,
            _crtime: Option<SystemTime>,
            _chgtime: Option<SystemTime>,
            _bkuptime: Option<SystemTime>,
            _flags: Option<u32>,
            reply: ReplyAttr,
        ) {
            let to_ts = |t: TimeOrNow| match t {
                TimeOrNow::SpecificTime(st) => Timestamp::from_system_time(st),
                TimeOrNow::Now => Timestamp::now(),
            };
            let req = SetAttrReq {
                mode,
                uid,
                gid,
                size,
                atime: atime.map(to_ts),
                mtime: mtime.map(to_ts),
            };
            match self.rt.block_on(self.vfs.setattr(ino, req)) {
                Ok(attr) => reply.attr(&self.ttl(), &to_file_attr(&attr)),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
            match self.rt.block_on(self.vfs.readlink(ino)) {
                Ok(target) => reply.data(target.as_bytes()),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn mkdir(
            &mut self,
            req: &Request<'_>,
            parent: u64,
            name: &OsStr,
            mode: u32,
            _umask: u32,
            reply: ReplyEntry,
        ) {
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            match self
                .rt
                .block_on(self.vfs.mkdir_as(parent, name_str, mode, req.uid(), req.gid()))
            {
                Ok(attr) => reply.entry(&self.opts.entry_ttl, &to_file_attr(&attr), attr.generation as u64),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            match self.rt.block_on(self.vfs.remove(parent, name_str)) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            match self.rt.block_on(self.vfs.rmdir(parent, name_str)) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn symlink(
            &mut self,
            req: &Request<'_>,
            parent: u64,
            link_name: &OsStr,
            target: &Path,
            reply: ReplyEntry,
        ) {
            let (Some(name_str), Some(target_str)) = (link_name.to_str(), target.to_str()) else {
                reply.error(libc::EINVAL);
                return;
            };
            match self.rt.block_on(self.vfs.symlink_as(
                parent,
                name_str,
                target_str,
                req.uid(),
                req.gid(),
            )) {
                Ok(attr) => reply.entry(&self.opts.entry_ttl, &to_file_attr(&attr), attr.generation as u64),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn rename(
            &mut self,
            _req: &Request<'_>,
            parent: u64,
            name: &OsStr,
            newparent: u64,
            newname: &OsStr,
            _flags: u32,
            reply: ReplyEmpty,
        ) {
            let (Some(old_str), Some(new_str)) = (name.to_str(), newname.to_str()) else {
                reply.error(libc::EINVAL);
                return;
            };
            match self
                .rt
                .block_on(self.vfs.rename(parent, old_str, newparent, new_str))
            {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
            let acc = flags & libc::O_ACCMODE;
            let writable =
                acc == libc::O_WRONLY || acc == libc::O_RDWR || (flags & libc::O_TRUNC) != 0;
            match self.rt.block_on(self.vfs.open_inode_mode(ino, writable)) {
                Ok(_) => {
                    let open_flags = if self.opts.keep_cache {
                        FOPEN_KEEP_CACHE
                    } else {
                        0
                    };
                    reply.opened(encode_fh(ino, writable), open_flags);
                }
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn read(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            _fh: u64,
            offset: i64,
            size: u32,
            _flags: i32,
            _lock_owner: Option<u64>,
            reply: ReplyData,
        ) {
            if offset < 0 {
                reply.error(libc::EINVAL);
                return;
            }
            match self.rt.block_on(self.vfs.read(ino, offset as u64, size)) {
                Ok((data, _eof)) => reply.data(&data),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn write(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            _fh: u64,
            offset: i64,
            data: &[u8],
            _write_flags: u32,
            _flags: i32,
            _lock_owner: Option<u64>,
            reply: ReplyWrite,
        ) {
            if offset < 0 {
                reply.error(libc::EINVAL);
                return;
            }
            match self
                .rt
                .block_on(self.vfs.write(ino, offset as u64, data, SyncMode::Unstable))
            {
                Ok((written, _)) => reply.written(written as u32),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn flush(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            _fh: u64,
            _lock_owner: u64,
            reply: ReplyEmpty,
        ) {
            match self.rt.block_on(self.vfs.flush_handle(ino)) {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn release(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            fh: u64,
            _flags: i32,
            _lock_owner: Option<u64>,
            _flush: bool,
            reply: ReplyEmpty,
        ) {
            match self
                .rt
                .block_on(self.vfs.release_handle(ino, fh_is_writable(fh)))
            {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn fsync(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            _fh: u64,
            _datasync: bool,
            reply: ReplyEmpty,
        ) {
            match self.rt.block_on(self.vfs.fsync(ino)) {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn readdir(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            _fh: u64,
            offset: i64,
            mut reply: ReplyDirectory,
        ) {
            let entries = match self.rt.block_on(self.vfs.readdir(ino)) {
                Ok(e) => e,
                Err(e) => {
                    reply.error(map_err(e));
                    return;
                }
            };
            let mut full = Vec::with_capacity(entries.len() + 2);
            full.push((ino, FileType::Directory, ".".to_string()));
            full.push((ino, FileType::Directory, "..".to_string()));
            for item in entries {
                full.push((item.attr.ino, to_file_type(item.attr.kind), item.name));
            }
            for (idx, (entry_ino, kind, name)) in full.into_iter().enumerate().skip(offset as usize)
            {
                if reply.add(entry_ino, (idx + 1) as i64, kind, &name) {
                    break;
                }
            }
            reply.ok();
        }

        fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
            match self.rt.block_on(self.vfs.statfs()) {
                Ok(s) => {
                    let bsize = s.block_size as u64;
                    reply.statfs(
                        s.total_bytes / bsize,
                        s.free_bytes / bsize,
                        s.avail_bytes / bsize,
                        s.total_files,
                        s.free_files,
                        s.block_size,
                        255,
                        s.block_size,
                    );
                }
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn create(
            &mut self,
            req: &Request<'_>,
            parent: u64,
            name: &OsStr,
            mode: u32,
            _umask: u32,
            flags: i32,
            reply: ReplyCreate,
        ) {
            let Some(name_str) = name.to_str() else {
                reply.error(libc::EINVAL);
                return;
            };
            let excl = (flags & libc::O_EXCL) != 0;
            match self.rt.block_on(self.vfs.create_as(
                parent,
                name_str,
                mode,
                req.uid(),
                req.gid(),
                excl,
            )) {
                Ok(attr) => {
                    let _ = self.rt.block_on(self.vfs.open_inode_mode(attr.ino, true));
                    let open_flags = if self.opts.keep_cache {
                        FOPEN_KEEP_CACHE
                    } else {
                        0
                    };
                    reply.created(
                        &self.opts.entry_ttl,
                        &to_file_attr(&attr),
                        attr.generation as u64,
                        encode_fh(attr.ino, true),
                        open_flags,
                    );
                }
                Err(e) => reply.error(map_err(e)),
            }
        }
    }

    pub fn mount_fuse(
        vfs: Arc<PlaneFsVfs>,
        rt: Handle,
        opts: FuseMountOptions,
    ) -> std::io::Result<()> {
        let mut mount_opts = vec![MountOption::FSName(opts.fs_name.clone())];
        if opts.read_only {
            mount_opts.push(MountOption::RO);
        }
        if opts.allow_other {
            // Gateway/multi-user mount (e.g. Samba smbd serving authenticated non-root SMB users):
            // grant kernel allow_other and delegate access control to PlaneFS/Samba instead of
            // DefaultPermissions against uid=0 synthetic S3 inodes.
            mount_opts.push(MountOption::AllowOther);
        } else {
            mount_opts.push(MountOption::DefaultPermissions);
        }
        let mountpoint = opts.mountpoint.clone();
        let fs = PlaneFsFuse::new(vfs, rt, opts);
        fuser::mount2(fs, &mountpoint, &mount_opts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xattr_store_supports_samba_dos_attributes_streams_and_flags() {
        let store = InodeXattrStore::new();
        assert_eq!(store.get(42, "user.DOSATTRIB"), None);
        assert!(store.list_nul_delimited(42).is_empty());

        // XATTR_REPLACE fails when absent
        assert_eq!(
            store.set(42, "user.DOSATTRIB", b"0x20", false, true),
            Err(XattrError::NotFound)
        );
        // XATTR_CREATE succeeds once, then rejects duplicates
        store
            .set(42, "user.DOSATTRIB", b"0x20", true, false)
            .unwrap();
        assert_eq!(
            store.set(42, "user.DOSATTRIB", b"0x21", true, false),
            Err(XattrError::AlreadyExists)
        );
        // Replace updates cleanly
        store
            .set(42, "user.DOSATTRIB", b"0x21", false, true)
            .unwrap();
        assert_eq!(store.get(42, "user.DOSATTRIB"), Some(b"0x21".to_vec()));

        // AppleDouble / streams_xattr listing returns NUL-delimited sorted names
        store
            .set(42, "user.DosStream.AFP_AfpInfo:$DATA", b"afp", false, false)
            .unwrap();
        let listed = store.list_nul_delimited(42);
        assert_eq!(
            listed,
            b"user.DOSATTRIB\0user.DosStream.AFP_AfpInfo:$DATA\0".to_vec()
        );

        // Remove & clear work cleanly
        store.remove(42, "user.DOSATTRIB").unwrap();
        assert_eq!(store.remove(42, "user.DOSATTRIB"), Err(XattrError::NotFound));
        store.clear_inode(42);
        assert!(store.list_nul_delimited(42).is_empty());
    }
}
