//! Optional FUSE3 filesystem adapter (`--features fuse`) over `PlaneFsVfs`.
//!
//! Always exports OS-independent `FuseMountOptions` and availability helpers so default builds
//! compile cleanly on macOS arm64 and Linux x86_64/arm64 with ZERO C `libfuse` headers.

use std::path::PathBuf;
use std::time::Duration;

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
        FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData,
        ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
        TimeOrNow,
    };
    use tokio::runtime::Handle;

    /// Linux FUSE ABI `FOPEN_KEEP_CACHE` flag (`1 << 1`): keep kernel page cache across open().
    pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;

    use crate::fuse_adapter::FuseMountOptions;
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
    }

    impl PlaneFsFuse {
        pub fn new(vfs: Arc<PlaneFsVfs>, rt: Handle, opts: FuseMountOptions) -> Self {
            Self { vfs, rt, opts }
        }

        fn ttl(&self) -> Duration {
            self.opts.attr_ttl
        }
    }

    impl Filesystem for PlaneFsFuse {
        fn destroy(&mut self) {
            let _ = self.rt.block_on(self.vfs.flush_all());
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
            _req: &Request<'_>,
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
            match self.rt.block_on(self.vfs.mkdir(parent, name_str, mode)) {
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
            _req: &Request<'_>,
            parent: u64,
            link_name: &OsStr,
            target: &Path,
            reply: ReplyEntry,
        ) {
            let (Some(name_str), Some(target_str)) = (link_name.to_str(), target.to_str()) else {
                reply.error(libc::EINVAL);
                return;
            };
            match self
                .rt
                .block_on(self.vfs.symlink(parent, name_str, target_str))
            {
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

        fn open(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
            match self.rt.block_on(self.vfs.open_inode(ino)) {
                Ok(_) => {
                    let open_flags = if self.opts.keep_cache {
                        FOPEN_KEEP_CACHE
                    } else {
                        0
                    };
                    reply.opened(ino, open_flags);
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
            match self.rt.block_on(self.vfs.commit(ino)) {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(map_err(e)),
            }
        }

        fn release(
            &mut self,
            _req: &Request<'_>,
            ino: u64,
            _fh: u64,
            _flags: i32,
            _lock_owner: Option<u64>,
            _flush: bool,
            reply: ReplyEmpty,
        ) {
            match self.rt.block_on(self.vfs.release(ino)) {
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
            match self.rt.block_on(self.vfs.commit(ino)) {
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
            _req: &Request<'_>,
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
            match self
                .rt
                .block_on(self.vfs.create(parent, name_str, mode, excl))
            {
                Ok(attr) => {
                    let _ = self.rt.block_on(self.vfs.open_inode(attr.ino));
                    let open_flags = if self.opts.keep_cache {
                        FOPEN_KEEP_CACHE
                    } else {
                        0
                    };
                    reply.created(
                        &self.opts.entry_ttl,
                        &to_file_attr(&attr),
                        attr.generation as u64,
                        attr.ino,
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
        let mut mount_opts = vec![
            MountOption::FSName(opts.fs_name.clone()),
            MountOption::DefaultPermissions,
        ];
        if opts.read_only {
            mount_opts.push(MountOption::RO);
        }
        if opts.allow_other {
            mount_opts.push(MountOption::AllowOther);
        }
        let mountpoint = opts.mountpoint.clone();
        let fs = PlaneFsFuse::new(vfs, rt, opts);
        fuser::mount2(fs, &mountpoint, &mount_opts)
    }
}
