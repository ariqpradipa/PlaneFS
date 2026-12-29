//! Pure-Rust Single-Port Multiplexed NFSv3 (RFC 1813) + MOUNT v3 + RFC 9289 RPC-with-TLS Server.
//!
//! Features:
//! - Single TCP port multiplexing BOTH `MOUNT v3 (100005)` and `NFS v3 (100003)`
//! - 46-byte HMAC-SHA256-128 authenticated stateless filehandles (`NFS3ERR_BADHANDLE` on tamper)
//! - RFC 9289 `AUTH_TLS (7)` -> `"STARTTLS"` seamless in-place `tokio-rustls` TLS 1.3 upgrade
//! - Boot-unique 8-byte `writeverf3` for `WRITE` / `COMMIT` crash consistency
//! - Full mapping of `VfsError::RateLimited` (Telegram FloodWait) -> `NFS3ERR_JUKEBOX (10008)`
//! - `FSINFO` advertising `1 MiB` rtmax/wtmax and `64 KiB` dtpref

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::nfs::filehandle::{FileHandleKey, FileHandlePayload};
use crate::nfs::rpc::{
    encode_reply_accepted, encode_reply_auth_denied, encode_reply_prog_mismatch, read_rpc_record,
    write_rpc_record, OpaqueAuth, RpcCall, ACCEPT_GARBAGE_ARGS, ACCEPT_PROC_UNAVAIL,
    ACCEPT_PROG_UNAVAIL, ACCEPT_SUCCESS, AUTH_NONE, AUTH_SYS, AUTH_TLS, AUTH_TOOWEAK, PROG_MOUNT,
    PROG_NFS,
};
use crate::nfs::xdr::{XdrDecoder, XdrEncoder, XdrResult};
use crate::vfs::inode::{InodeAttr, SetAttrReq, Timestamp};
use crate::vfs::{EntryKind, PlaneFsVfs, SyncMode, VfsError};

// NFSv3 Status Codes (RFC 1813 §2.6)
pub const NFS3_OK: u32 = 0;
pub const NFS3ERR_PERM: u32 = 1;
pub const NFS3ERR_NOENT: u32 = 2;
pub const NFS3ERR_IO: u32 = 5;
pub const NFS3ERR_ACCES: u32 = 13;
pub const NFS3ERR_EXIST: u32 = 17;
pub const NFS3ERR_NOTDIR: u32 = 20;
pub const NFS3ERR_ISDIR: u32 = 21;
pub const NFS3ERR_INVAL: u32 = 22;
pub const NFS3ERR_NOSPC: u32 = 28;
pub const NFS3ERR_ROFS: u32 = 30;
pub const NFS3ERR_NOTEMPTY: u32 = 66;
pub const NFS3ERR_STALE: u32 = 70;
pub const NFS3ERR_BADHANDLE: u32 = 10001;
pub const NFS3ERR_NOTSUPP: u32 = 10004;
pub const NFS3ERR_JUKEBOX: u32 = 10008;

// MOUNT v3 Status Codes
pub const MNT3_OK: u32 = 0;
pub const MNT3ERR_NOENT: u32 = 2;
pub const MNT3ERR_ACCES: u32 = 13;

// NFSv3 Procedures
pub const NFSPROC3_NULL: u32 = 0;
pub const NFSPROC3_GETATTR: u32 = 1;
pub const NFSPROC3_SETATTR: u32 = 2;
pub const NFSPROC3_LOOKUP: u32 = 3;
pub const NFSPROC3_ACCESS: u32 = 4;
pub const NFSPROC3_READLINK: u32 = 5;
pub const NFSPROC3_READ: u32 = 6;
pub const NFSPROC3_WRITE: u32 = 7;
pub const NFSPROC3_CREATE: u32 = 8;
pub const NFSPROC3_MKDIR: u32 = 9;
pub const NFSPROC3_SYMLINK: u32 = 10;
pub const NFSPROC3_REMOVE: u32 = 12;
pub const NFSPROC3_RMDIR: u32 = 13;
pub const NFSPROC3_RENAME: u32 = 14;
pub const NFSPROC3_READDIR: u32 = 16;
pub const NFSPROC3_READDIRPLUS: u32 = 17;
pub const NFSPROC3_FSSTAT: u32 = 18;
pub const NFSPROC3_FSINFO: u32 = 19;
pub const NFSPROC3_PATHCONF: u32 = 20;
pub const NFSPROC3_COMMIT: u32 = 21;

// MOUNT v3 Procedures
pub const MOUNTPROC3_NULL: u32 = 0;
pub const MOUNTPROC3_MNT: u32 = 1;
pub const MOUNTPROC3_DUMP: u32 = 2;
pub const MOUNTPROC3_UMNT: u32 = 3;
pub const MOUNTPROC3_UMNTALL: u32 = 4;
pub const MOUNTPROC3_EXPORT: u32 = 5;

// ACCESS bits
const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;
const ACCESS3_MODIFY: u32 = 0x0004;
const ACCESS3_EXTEND: u32 = 0x0008;
const ACCESS3_DELETE: u32 = 0x0010;
const ACCESS3_EXECUTE: u32 = 0x0020;

// FSINFO properties
const FSF3_LINK: u32 = 0x0001;
const FSF3_SYMLINK: u32 = 0x0002;
const FSF3_HOMOGENEOUS: u32 = 0x0008;
const FSF3_CANSETTIME: u32 = 0x0010;

pub const NFS3_MAX_IO_BYTES: u32 = 1024 * 1024; // 1 MiB rtmax/wtmax
pub const NFS3_DTPREF_BYTES: u32 = 64 * 1024; // 64 KiB dtpref

#[derive(Clone)]
pub struct NfsServerConfig {
    pub bind_addr: SocketAddr,
    pub export_path: String,
    pub tenant_id: String,
    pub bucket_id: String,
    pub fh_secret: [u8; 32],
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
    pub require_tls: bool,
    pub read_only: bool,
}

impl NfsServerConfig {
    pub fn new(
        bind_addr: SocketAddr,
        export_path: impl Into<String>,
        tenant_id: impl Into<String>,
        bucket_id: impl Into<String>,
    ) -> Self {
        let mut fh_secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut fh_secret);
        Self {
            bind_addr,
            export_path: export_path.into(),
            tenant_id: tenant_id.into(),
            bucket_id: bucket_id.into(),
            fh_secret,
            tls_config: None,
            require_tls: false,
            read_only: false,
        }
    }
}

pub struct NfsServerHandle {
    pub local_addr: SocketAddr,
    pub write_verifier: [u8; 8],
    shutdown_tx: watch::Sender<bool>,
}

impl NfsServerHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct NfsServerState {
    vfs: Arc<PlaneFsVfs>,
    fh_key: FileHandleKey,
    export_path: String,
    write_verifier: [u8; 8],
    tls_acceptor: Option<TlsAcceptor>,
    require_tls: bool,
    read_only: bool,
    active_mounts: Mutex<HashSet<(String, String)>>,
}

pub struct NfsServer {
    state: Arc<NfsServerState>,
    bind_addr: SocketAddr,
}

impl NfsServer {
    pub fn new(vfs: Arc<PlaneFsVfs>, config: NfsServerConfig) -> Self {
        let mut write_verifier = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut write_verifier);
        let fh_key = FileHandleKey::new(config.fh_secret, &config.tenant_id, &config.bucket_id);
        let tls_acceptor = config.tls_config.map(TlsAcceptor::from);
        let export_path = if config.export_path.starts_with('/') {
            config.export_path
        } else {
            format!("/{}", config.export_path)
        };
        let state = Arc::new(NfsServerState {
            vfs,
            fh_key,
            export_path,
            write_verifier,
            tls_acceptor,
            require_tls: config.require_tls,
            read_only: config.read_only,
            active_mounts: Mutex::new(HashSet::new()),
        });
        Self {
            state,
            bind_addr: config.bind_addr,
        }
    }

    pub async fn spawn(self) -> std::io::Result<NfsServerHandle> {
        let listener = TcpListener::bind(self.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let write_verifier = self.state.write_verifier;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let state = self.state;

        info!(
            %local_addr,
            export = %state.export_path,
            tls_enabled = state.tls_acceptor.is_some(),
            "planefs NFSv3+MOUNTv3 server listening"
        );

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer)) => {
                                let st = Arc::clone(&state);
                                tokio::spawn(async move {
                                    if let Err(e) = handle_tcp_connection(stream, peer, st).await {
                                        debug!(%peer, error = %e, "NFS client connection ended");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "NFS TCP accept error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(NfsServerHandle {
            local_addr,
            write_verifier,
            shutdown_tx,
        })
    }
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<NfsServerState>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);

    // Plaintext RPC loop; seamlessly upgrades in-place to TLS 1.3 upon RFC 9289 AUTH_TLS probe.
    while let Some(raw) = read_rpc_record(&mut stream).await? {
        let call = match RpcCall::decode(&raw) {
            Ok(c) => c,
            Err(_) => continue,
        };

        // RFC 9289: NULL procedure with cred flavor AUTH_TLS (7) negotiates STARTTLS upgrade!
        if call.proc == 0 && call.cred.flavor == AUTH_TLS {
            if let Some(acceptor) = state.tls_acceptor.clone() {
                let reply = encode_reply_accepted(
                    call.xid,
                    &OpaqueAuth::starttls(),
                    ACCEPT_SUCCESS,
                    &[],
                );
                write_rpc_record(&mut stream, &reply).await?;
                debug!(%peer, "upgrading ONC-RPC connection via RFC 9289 STARTTLS");
                let mut tls_stream = acceptor.accept(stream).await?;
                return serve_rpc_stream(&mut tls_stream, peer, &state, true).await;
            } else {
                // RFC 9289 §4.1: TLS unavailable -> reply with AUTH_NONE empty verifier
                let reply = encode_reply_accepted(
                    call.xid,
                    &OpaqueAuth::none(),
                    ACCEPT_SUCCESS,
                    &[],
                );
                write_rpc_record(&mut stream, &reply).await?;
                continue;
            }
        }

        if state.require_tls && call.proc != 0 {
            let reply = encode_reply_auth_denied(call.xid, AUTH_TOOWEAK);
            write_rpc_record(&mut stream, &reply).await?;
            continue;
        }

        let reply = dispatch_rpc(&state, peer, call).await;
        write_rpc_record(&mut stream, &reply).await?;
    }

    Ok(())
}

async fn serve_rpc_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    state: &NfsServerState,
    _is_tls: bool,
) -> std::io::Result<()> {
    while let Some(raw) = read_rpc_record(stream).await? {
        let call = match RpcCall::decode(&raw) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let reply = dispatch_rpc(state, peer, call).await;
        write_rpc_record(stream, &reply).await?;
    }
    Ok(())
}

async fn dispatch_rpc(state: &NfsServerState, peer: SocketAddr, call: RpcCall) -> Vec<u8> {
    match call.prog {
        PROG_MOUNT => {
            if call.vers != 3 {
                return encode_reply_prog_mismatch(call.xid, 3, 3);
            }
            dispatch_mount_v3(state, peer, call).await
        }
        PROG_NFS => {
            if call.vers != 3 {
                return encode_reply_prog_mismatch(call.xid, 3, 3);
            }
            dispatch_nfs_v3(state, call).await
        }
        _ => encode_reply_accepted(call.xid, &OpaqueAuth::none(), ACCEPT_PROG_UNAVAIL, &[]),
    }
}

// ============================================================================
// MOUNT v3 (100005)
// ============================================================================

async fn dispatch_mount_v3(state: &NfsServerState, peer: SocketAddr, call: RpcCall) -> Vec<u8> {
    let mut enc = XdrEncoder::new();
    match call.proc {
        MOUNTPROC3_NULL => {}
        MOUNTPROC3_MNT => {
            let mut dec = XdrDecoder::new(&call.payload);
            let Ok(dirpath) = dec.read_string() else {
                return encode_reply_accepted(
                    call.xid,
                    &OpaqueAuth::none(),
                    ACCEPT_GARBAGE_ARGS,
                    &[],
                );
            };
            let normalized = if dirpath.is_empty() || dirpath == "/" {
                "/".to_string()
            } else {
                format!("/{}", dirpath.trim_matches('/'))
            };
            let expected = format!("/{}", state.export_path.trim_matches('/'));
            if normalized != expected && normalized != "/" && state.export_path != "/" {
                enc.write_u32(MNT3ERR_NOENT);
            } else if let Ok(root_attr) = state.vfs.getattr(state.vfs.root_ino()).await {
                let fh = state
                    .fh_key
                    .encode(root_attr.kind, root_attr.ino, root_attr.generation);
                state
                    .active_mounts
                    .lock()
                    .await
                    .insert((peer.ip().to_string(), normalized));
                enc.write_u32(MNT3_OK);
                enc.write_opaque(&fh);
                // auth_flavors< >
                enc.write_u32(2);
                enc.write_u32(AUTH_SYS);
                enc.write_u32(AUTH_NONE);
            } else {
                enc.write_u32(MNT3ERR_ACCES);
            }
        }
        MOUNTPROC3_DUMP => {
            let mounts = state.active_mounts.lock().await;
            for (host, dir) in mounts.iter() {
                enc.write_bool(true);
                enc.write_string(host);
                enc.write_string(dir);
            }
            enc.write_bool(false);
        }
        MOUNTPROC3_UMNT => {
            let mut dec = XdrDecoder::new(&call.payload);
            if let Ok(dirpath) = dec.read_string() {
                let normalized = format!("/{}", dirpath.trim_matches('/'));
                state
                    .active_mounts
                    .lock()
                    .await
                    .remove(&(peer.ip().to_string(), normalized));
            }
        }
        MOUNTPROC3_UMNTALL => {
            let ip = peer.ip().to_string();
            state
                .active_mounts
                .lock()
                .await
                .retain(|(host, _)| host != &ip);
        }
        MOUNTPROC3_EXPORT => {
            enc.write_bool(true); // exportnode follows
            enc.write_string(&state.export_path);
            enc.write_bool(false); // empty groups list => everyone allowed
            enc.write_bool(false); // end of exports list
        }
        _ => {
            return encode_reply_accepted(
                call.xid,
                &OpaqueAuth::none(),
                ACCEPT_PROC_UNAVAIL,
                &[],
            );
        }
    }
    encode_reply_accepted(call.xid, &OpaqueAuth::none(), ACCEPT_SUCCESS, enc.as_slice())
}

// ============================================================================
// NFS v3 (100003)
// ============================================================================

async fn dispatch_nfs_v3(state: &NfsServerState, call: RpcCall) -> Vec<u8> {
    let mut dec = XdrDecoder::new(&call.payload);
    let mut enc = XdrEncoder::new();

    let result: XdrResult<()> = match call.proc {
        NFSPROC3_NULL => Ok(()),
        NFSPROC3_GETATTR => handle_getattr(state, &mut dec, &mut enc).await,
        NFSPROC3_SETATTR => handle_setattr(state, &mut dec, &mut enc).await,
        NFSPROC3_LOOKUP => handle_lookup(state, &mut dec, &mut enc).await,
        NFSPROC3_ACCESS => handle_access(state, &mut dec, &mut enc).await,
        NFSPROC3_READLINK => handle_readlink(state, &mut dec, &mut enc).await,
        NFSPROC3_READ => handle_read(state, &mut dec, &mut enc).await,
        NFSPROC3_WRITE => handle_write(state, &mut dec, &mut enc).await,
        NFSPROC3_CREATE => handle_create(state, &mut dec, &mut enc).await,
        NFSPROC3_MKDIR => handle_mkdir(state, &mut dec, &mut enc).await,
        NFSPROC3_SYMLINK => handle_symlink(state, &mut dec, &mut enc).await,
        NFSPROC3_REMOVE => handle_remove(state, &mut dec, &mut enc).await,
        NFSPROC3_RMDIR => handle_rmdir(state, &mut dec, &mut enc).await,
        NFSPROC3_RENAME => handle_rename(state, &mut dec, &mut enc).await,
        NFSPROC3_READDIR => handle_readdir(state, &mut dec, &mut enc, false).await,
        NFSPROC3_READDIRPLUS => handle_readdir(state, &mut dec, &mut enc, true).await,
        NFSPROC3_FSSTAT => handle_fsstat(state, &mut dec, &mut enc).await,
        NFSPROC3_FSINFO => handle_fsinfo(state, &mut dec, &mut enc).await,
        NFSPROC3_PATHCONF => handle_pathconf(state, &mut dec, &mut enc).await,
        NFSPROC3_COMMIT => handle_commit(state, &mut dec, &mut enc).await,
        _ => {
            return encode_reply_accepted(
                call.xid,
                &OpaqueAuth::none(),
                ACCEPT_PROC_UNAVAIL,
                &[],
            );
        }
    };

    match result {
        Ok(()) => encode_reply_accepted(
            call.xid,
            &OpaqueAuth::none(),
            ACCEPT_SUCCESS,
            enc.as_slice(),
        ),
        Err(_) => encode_reply_accepted(call.xid, &OpaqueAuth::none(), ACCEPT_GARBAGE_ARGS, &[]),
    }
}

fn verify_fh(state: &NfsServerState, raw: &[u8]) -> Result<FileHandlePayload, u32> {
    state
        .fh_key
        .decode_and_verify(raw)
        .map_err(|_| NFS3ERR_BADHANDLE)
}

fn map_vfs_err(err: &VfsError) -> u32 {
    match err {
        VfsError::NotFound(_) => NFS3ERR_NOENT,
        VfsError::AlreadyExists(_) => NFS3ERR_EXIST,
        VfsError::IsDirectory(_) => NFS3ERR_ISDIR,
        VfsError::NotDirectory(_) => NFS3ERR_NOTDIR,
        VfsError::NotEmpty(_) => NFS3ERR_NOTEMPTY,
        VfsError::PermissionDenied(_) => NFS3ERR_ACCES,
        VfsError::ReadOnly => NFS3ERR_ROFS,
        VfsError::InvalidArgument(_) => NFS3ERR_INVAL,
        VfsError::InvalidHandle => NFS3ERR_BADHANDLE,
        VfsError::StaleHandle => NFS3ERR_STALE,
        VfsError::RateLimited { .. } => NFS3ERR_JUKEBOX,
        VfsError::NoSpace(_) => NFS3ERR_NOSPC,
        VfsError::Cancelled | VfsError::Io(_) | VfsError::Backend(_) => NFS3ERR_IO,
    }
}

fn encode_fattr3(enc: &mut XdrEncoder, attr: &InodeAttr) {
    let ftype: u32 = match attr.kind {
        EntryKind::RegularFile => 1,
        EntryKind::Directory => 2,
        EntryKind::Symlink => 5,
    };
    enc.write_u32(ftype);
    enc.write_u32(attr.mode & 0o7777);
    enc.write_u32(attr.nlink);
    enc.write_u32(attr.uid);
    enc.write_u32(attr.gid);
    enc.write_u64(attr.size);
    // used (rounded to 4 KiB blocks)
    let used = attr.size.div_ceil(4096).saturating_mul(4096);
    enc.write_u64(used);
    // rdev (specdata3: major, minor)
    enc.write_u32(0);
    enc.write_u32(0);
    // fsid
    enc.write_u64(1);
    // fileid
    enc.write_u64(attr.ino);
    // atime, mtime, ctime
    enc.write_u32(attr.atime.secs as u32);
    enc.write_u32(attr.atime.nsecs);
    enc.write_u32(attr.mtime.secs as u32);
    enc.write_u32(attr.mtime.nsecs);
    enc.write_u32(attr.ctime.secs as u32);
    enc.write_u32(attr.ctime.nsecs);
}

fn encode_post_op_attr(enc: &mut XdrEncoder, attr: Option<&InodeAttr>) {
    match attr {
        Some(a) => {
            enc.write_bool(true);
            encode_fattr3(enc, a);
        }
        None => enc.write_bool(false),
    }
}

fn encode_wcc_data(enc: &mut XdrEncoder, before: Option<&InodeAttr>, after: Option<&InodeAttr>) {
    match before {
        Some(b) => {
            enc.write_bool(true);
            enc.write_u64(b.size);
            enc.write_u32(b.mtime.secs as u32);
            enc.write_u32(b.mtime.nsecs);
            enc.write_u32(b.ctime.secs as u32);
            enc.write_u32(b.ctime.nsecs);
        }
        None => enc.write_bool(false),
    }
    encode_post_op_attr(enc, after);
}

fn encode_post_op_fh3(enc: &mut XdrEncoder, state: &NfsServerState, attr: Option<&InodeAttr>) {
    match attr {
        Some(a) => {
            let fh = state.fh_key.encode(a.kind, a.ino, a.generation);
            enc.write_bool(true);
            enc.write_opaque(&fh);
        }
        None => enc.write_bool(false),
    }
}

fn decode_sattr3(dec: &mut XdrDecoder<'_>) -> XdrResult<SetAttrReq> {
    let mut req = SetAttrReq::default();
    if dec.read_bool()? {
        req.mode = Some(dec.read_u32()?);
    }
    if dec.read_bool()? {
        req.uid = Some(dec.read_u32()?);
    }
    if dec.read_bool()? {
        req.gid = Some(dec.read_u32()?);
    }
    if dec.read_bool()? {
        req.size = Some(dec.read_u64()?);
    }
    match dec.read_u32()? {
        0 => {}
        1 => req.atime = Some(Timestamp::now()),
        2 => {
            let secs = dec.read_u32()? as u64;
            let nsecs = dec.read_u32()?;
            req.atime = Some(Timestamp { secs, nsecs });
        }
        _ => {}
    }
    match dec.read_u32()? {
        0 => {}
        1 => req.mtime = Some(Timestamp::now()),
        2 => {
            let secs = dec.read_u32()? as u64;
            let nsecs = dec.read_u32()?;
            req.mtime = Some(Timestamp { secs, nsecs });
        }
        _ => {}
    }
    Ok(req)
}

async fn handle_getattr(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            return Ok(());
        }
    };
    match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(attr) => {
            enc.write_u32(NFS3_OK);
            encode_fattr3(enc, &attr);
        }
        Err(e) => enc.write_u32(map_vfs_err(&e)),
    }
    Ok(())
}

async fn handle_setattr(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let sattr = decode_sattr3(dec)?;
    let check_guard = dec.read_bool()?;
    let _guard_ctime = if check_guard {
        Some((dec.read_u32()?, dec.read_u32()?))
    } else {
        None
    };

    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let before = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    match state.vfs.setattr(fh.inode_id, sattr).await {
        Ok(after) => {
            enc.write_u32(NFS3_OK);
            encode_wcc_data(enc, Some(&before), Some(&after));
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&before), Some(&before));
        }
    }
    Ok(())
}

async fn handle_lookup(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let dir_fh_raw = dec.read_opaque()?;
    let name = dec.read_string()?;
    let dir_fh = match verify_fh(state, dir_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let dir_attr = match state
        .vfs
        .verify_handle(dir_fh.inode_id, dir_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };

    match state.vfs.lookup(dir_fh.inode_id, &name).await {
        Ok(child_attr) => {
            let child_fh =
                state
                    .fh_key
                    .encode(child_attr.kind, child_attr.ino, child_attr.generation);
            enc.write_u32(NFS3_OK);
            enc.write_opaque(&child_fh);
            encode_post_op_attr(enc, Some(&child_attr));
            encode_post_op_attr(enc, Some(&dir_attr));
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, Some(&dir_attr));
        }
    }
    Ok(())
}

async fn handle_access(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let requested = dec.read_u32()?;
    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(attr) => {
            let mut allowed = ACCESS3_READ | ACCESS3_LOOKUP | ACCESS3_EXECUTE;
            if !state.read_only && !state.vfs.config().read_only {
                allowed |= ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE;
            }
            enc.write_u32(NFS3_OK);
            encode_post_op_attr(enc, Some(&attr));
            enc.write_u32(requested & allowed);
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
        }
    }
    Ok(())
}

async fn handle_readlink(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let attr = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    match state.vfs.readlink(fh.inode_id).await {
        Ok(target) => {
            enc.write_u32(NFS3_OK);
            encode_post_op_attr(enc, Some(&attr));
            enc.write_string(&target);
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, Some(&attr));
        }
    }
    Ok(())
}

async fn handle_read(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let offset = dec.read_u64()?;
    let count = dec.read_u32()?.min(NFS3_MAX_IO_BYTES);
    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let attr = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };

    match state.vfs.read(fh.inode_id, offset, count).await {
        Ok((data, eof)) => {
            let after = state.vfs.getattr(fh.inode_id).await.ok().unwrap_or(attr);
            enc.write_u32(NFS3_OK);
            encode_post_op_attr(enc, Some(&after));
            enc.write_u32(data.len() as u32);
            enc.write_bool(eof);
            enc.write_opaque(&data);
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, Some(&attr));
        }
    }
    Ok(())
}

async fn handle_write(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let offset = dec.read_u64()?;
    let count = dec.read_u32()? as usize;
    let stable = dec.read_u32()?;
    let data = dec.read_opaque()?;
    let slice = &data[..count.min(data.len())];

    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let before = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };

    let (sync_mode, committed_how) = match stable {
        0 => (SyncMode::Unstable, 0u32), // UNSTABLE
        1 => (SyncMode::DataSync, 1u32), // DATA_SYNC
        _ => (SyncMode::FileSync, 2u32), // FILE_SYNC
    };

    match state.vfs.write(fh.inode_id, offset, slice, sync_mode).await {
        Ok((written, after)) => {
            enc.write_u32(NFS3_OK);
            encode_wcc_data(enc, Some(&before), Some(&after));
            enc.write_u32(written as u32);
            enc.write_u32(committed_how);
            enc.write_fixed_opaque(&state.write_verifier);
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&before), Some(&before));
        }
    }
    Ok(())
}

async fn handle_create(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let dir_fh_raw = dec.read_opaque()?;
    let name = dec.read_string()?;
    let mode_enum = dec.read_u32()?; // 0=UNCHECKED, 1=GUARDED, 2=EXCLUSIVE
    let sattr = match mode_enum {
        0 | 1 => decode_sattr3(dec)?,
        2 => {
            let _verf = dec.read_fixed_opaque(8)?;
            SetAttrReq::default()
        }
        _ => return Err(crate::nfs::xdr::XdrError::InvalidBool(mode_enum)),
    };

    let dir_fh = match verify_fh(state, dir_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let dir_before = match state
        .vfs
        .verify_handle(dir_fh.inode_id, dir_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };

    let exclusive = mode_enum == 1 || mode_enum == 2;
    let file_mode = sattr.mode.unwrap_or(0o644);
    match state
        .vfs
        .create(dir_fh.inode_id, &name, file_mode, exclusive)
        .await
    {
        Ok(mut attr) => {
            if sattr.size.is_some() || sattr.uid.is_some() || sattr.gid.is_some() {
                if let Ok(updated) = state.vfs.setattr(attr.ino, sattr).await {
                    attr = updated;
                }
            }
            let dir_after = state.vfs.getattr(dir_fh.inode_id).await.ok();
            enc.write_u32(NFS3_OK);
            encode_post_op_fh3(enc, state, Some(&attr));
            encode_post_op_attr(enc, Some(&attr));
            encode_wcc_data(enc, Some(&dir_before), dir_after.as_ref());
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&dir_before), Some(&dir_before));
        }
    }
    Ok(())
}

async fn handle_mkdir(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let dir_fh_raw = dec.read_opaque()?;
    let name = dec.read_string()?;
    let sattr = decode_sattr3(dec)?;

    let dir_fh = match verify_fh(state, dir_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let dir_before = match state
        .vfs
        .verify_handle(dir_fh.inode_id, dir_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };

    match state
        .vfs
        .mkdir(dir_fh.inode_id, &name, sattr.mode.unwrap_or(0o755))
        .await
    {
        Ok(attr) => {
            let dir_after = state.vfs.getattr(dir_fh.inode_id).await.ok();
            enc.write_u32(NFS3_OK);
            encode_post_op_fh3(enc, state, Some(&attr));
            encode_post_op_attr(enc, Some(&attr));
            encode_wcc_data(enc, Some(&dir_before), dir_after.as_ref());
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&dir_before), Some(&dir_before));
        }
    }
    Ok(())
}

async fn handle_symlink(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let dir_fh_raw = dec.read_opaque()?;
    let name = dec.read_string()?;
    let _sattr = decode_sattr3(dec)?;
    let target = dec.read_string()?;

    let dir_fh = match verify_fh(state, dir_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let dir_before = match state
        .vfs
        .verify_handle(dir_fh.inode_id, dir_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };

    match state.vfs.symlink(dir_fh.inode_id, &name, &target).await {
        Ok(attr) => {
            let dir_after = state.vfs.getattr(dir_fh.inode_id).await.ok();
            enc.write_u32(NFS3_OK);
            encode_post_op_fh3(enc, state, Some(&attr));
            encode_post_op_attr(enc, Some(&attr));
            encode_wcc_data(enc, Some(&dir_before), dir_after.as_ref());
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&dir_before), Some(&dir_before));
        }
    }
    Ok(())
}

async fn handle_remove(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let dir_fh_raw = dec.read_opaque()?;
    let name = dec.read_string()?;
    let dir_fh = match verify_fh(state, dir_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let dir_before = match state
        .vfs
        .verify_handle(dir_fh.inode_id, dir_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    match state.vfs.remove(dir_fh.inode_id, &name).await {
        Ok(()) => {
            let dir_after = state.vfs.getattr(dir_fh.inode_id).await.ok();
            enc.write_u32(NFS3_OK);
            encode_wcc_data(enc, Some(&dir_before), dir_after.as_ref());
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&dir_before), Some(&dir_before));
        }
    }
    Ok(())
}

async fn handle_rmdir(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let dir_fh_raw = dec.read_opaque()?;
    let name = dec.read_string()?;
    let dir_fh = match verify_fh(state, dir_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let dir_before = match state
        .vfs
        .verify_handle(dir_fh.inode_id, dir_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    match state.vfs.rmdir(dir_fh.inode_id, &name).await {
        Ok(()) => {
            let dir_after = state.vfs.getattr(dir_fh.inode_id).await.ok();
            enc.write_u32(NFS3_OK);
            encode_wcc_data(enc, Some(&dir_before), dir_after.as_ref());
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&dir_before), Some(&dir_before));
        }
    }
    Ok(())
}

async fn handle_rename(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let from_fh_raw = dec.read_opaque()?;
    let from_name = dec.read_string()?;
    let to_fh_raw = dec.read_opaque()?;
    let to_name = dec.read_string()?;

    let from_fh = match verify_fh(state, from_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    let to_fh = match verify_fh(state, to_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let from_before = match state
        .vfs
        .verify_handle(from_fh.inode_id, from_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    let to_before = match state
        .vfs
        .verify_handle(to_fh.inode_id, to_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&from_before), Some(&from_before));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };

    match state
        .vfs
        .rename(from_fh.inode_id, &from_name, to_fh.inode_id, &to_name)
        .await
    {
        Ok(_moved) => {
            let from_after = state.vfs.getattr(from_fh.inode_id).await.ok();
            let to_after = state.vfs.getattr(to_fh.inode_id).await.ok();
            enc.write_u32(NFS3_OK);
            encode_wcc_data(enc, Some(&from_before), from_after.as_ref());
            encode_wcc_data(enc, Some(&to_before), to_after.as_ref());
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&from_before), Some(&from_before));
            encode_wcc_data(enc, Some(&to_before), Some(&to_before));
        }
    }
    Ok(())
}

async fn handle_readdir(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
    plus: bool,
) -> XdrResult<()> {
    let dir_fh_raw = dec.read_opaque()?;
    let cookie = dec.read_u64()?;
    let _cookieverf = dec.read_fixed_opaque(8)?;
    let _dircount = dec.read_u32()?;
    let maxcount = if plus {
        dec.read_u32()?
    } else {
        _dircount
    }
    .max(512);

    let dir_fh = match verify_fh(state, dir_fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let dir_attr = match state
        .vfs
        .verify_handle(dir_fh.inode_id, dir_fh.generation)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };

    let children = match state.vfs.readdir(dir_fh.inode_id).await {
        Ok(c) => c,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, Some(&dir_attr));
            return Ok(());
        }
    };

    let parent_attr = state
        .vfs
        .lookup(dir_fh.inode_id, "..")
        .await
        .unwrap_or_else(|_| dir_attr.clone());

    let mut all_entries: Vec<(u64, String, InodeAttr)> = Vec::with_capacity(children.len() + 2);
    all_entries.push((1, ".".to_string(), dir_attr.clone()));
    all_entries.push((2, "..".to_string(), parent_attr));
    for (idx, child) in children.into_iter().enumerate() {
        all_entries.push(((idx as u64) + 3, child.name, child.attr));
    }

    enc.write_u32(NFS3_OK);
    encode_post_op_attr(enc, Some(&dir_attr));
    enc.write_fixed_opaque(&state.write_verifier); // cookieverf3

    let mut eof = true;
    for (entry_cookie, name, attr) in all_entries {
        if entry_cookie <= cookie {
            continue;
        }
        // Respect maxcount roughly so large directories paginate cleanly
        if enc.len() + name.len() + 200 > maxcount as usize {
            eof = false;
            break;
        }
        enc.write_bool(true); // entry follows
        enc.write_u64(attr.ino);
        enc.write_string(&name);
        enc.write_u64(entry_cookie);
        if plus {
            encode_post_op_attr(enc, Some(&attr));
            encode_post_op_fh3(enc, state, Some(&attr));
        }
    }
    enc.write_bool(false); // end of entry list
    enc.write_bool(eof);
    Ok(())
}

async fn handle_fsstat(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let attr = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let stats = match state.vfs.statfs().await {
        Ok(s) => s,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, Some(&attr));
            return Ok(());
        }
    };

    enc.write_u32(NFS3_OK);
    encode_post_op_attr(enc, Some(&attr));
    enc.write_u64(stats.total_bytes);
    enc.write_u64(stats.free_bytes);
    enc.write_u64(stats.avail_bytes);
    enc.write_u64(stats.total_files);
    enc.write_u64(stats.free_files);
    enc.write_u64(stats.free_files);
    enc.write_u32(0); // invarsec
    Ok(())
}

async fn handle_fsinfo(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let attr = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };

    enc.write_u32(NFS3_OK);
    encode_post_op_attr(enc, Some(&attr));
    enc.write_u32(NFS3_MAX_IO_BYTES); // rtmax = 1 MiB
    enc.write_u32(NFS3_MAX_IO_BYTES); // rtpref = 1 MiB
    enc.write_u32(4096); // rtmult
    enc.write_u32(NFS3_MAX_IO_BYTES); // wtmax = 1 MiB
    enc.write_u32(NFS3_MAX_IO_BYTES); // wtpref = 1 MiB
    enc.write_u32(4096); // wtmult
    enc.write_u32(NFS3_DTPREF_BYTES); // dtpref = 64 KiB
    enc.write_u64(u64::MAX); // maxfilesize
    // time_delta (1 nanosecond)
    enc.write_u32(0);
    enc.write_u32(1);
    enc.write_u32(FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME);
    Ok(())
}

async fn handle_pathconf(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };
    let attr = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_post_op_attr(enc, None);
            return Ok(());
        }
    };

    enc.write_u32(NFS3_OK);
    encode_post_op_attr(enc, Some(&attr));
    enc.write_u32(1024); // linkmax
    enc.write_u32(255); // name_max
    enc.write_bool(true); // no_trunc
    enc.write_bool(false); // chown_restricted
    enc.write_bool(false); // case_insensitive
    enc.write_bool(true); // case_preserving
    Ok(())
}

async fn handle_commit(
    state: &NfsServerState,
    dec: &mut XdrDecoder<'_>,
    enc: &mut XdrEncoder,
) -> XdrResult<()> {
    let fh_raw = dec.read_opaque()?;
    let _offset = dec.read_u64()?;
    let _count = dec.read_u32()?;

    let fh = match verify_fh(state, fh_raw) {
        Ok(f) => f,
        Err(status) => {
            enc.write_u32(status);
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };
    if state.read_only {
        enc.write_u32(NFS3ERR_ROFS);
        encode_wcc_data(enc, None, None);
        return Ok(());
    }
    let before = match state.vfs.verify_handle(fh.inode_id, fh.generation).await {
        Ok(a) => a,
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, None, None);
            return Ok(());
        }
    };

    match state.vfs.commit_for_protocol(fh.inode_id).await {
        Ok(after) => {
            enc.write_u32(NFS3_OK);
            encode_wcc_data(enc, Some(&before), Some(&after));
            enc.write_fixed_opaque(&state.write_verifier);
        }
        Err(e) => {
            enc.write_u32(map_vfs_err(&e));
            encode_wcc_data(enc, Some(&before), Some(&before));
        }
    }
    Ok(())
}

/// Builds a `rustls::ServerConfig` (TLS 1.3 + optional mTLS client cert verifier) from PEM bytes.
pub fn build_nfs_tls_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    // Use `ring` provider so builds have zero cmake / aws-lc-sys C-toolchain dependencies.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> = pem::parse_many(cert_pem)
        .map_err(|e| format!("invalid certificate PEM: {e}"))?
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| rustls_pki_types::CertificateDer::from(p.into_contents()))
        .collect();
    if certs.is_empty() {
        return Err("no CERTIFICATE blocks found in PEM".to_string());
    }

    let key_pem_parsed = pem::parse(key_pem).map_err(|e| format!("invalid key PEM: {e}"))?;
    let key = match key_pem_parsed.tag() {
        "PRIVATE KEY" => rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(key_pem_parsed.into_contents()),
        ),
        "RSA PRIVATE KEY" => rustls_pki_types::PrivateKeyDer::Pkcs1(
            rustls_pki_types::PrivatePkcs1KeyDer::from(key_pem_parsed.into_contents()),
        ),
        "EC PRIVATE KEY" => rustls_pki_types::PrivateKeyDer::Sec1(
            rustls_pki_types::PrivateSec1KeyDer::from(key_pem_parsed.into_contents()),
        ),
        other => return Err(format!("unsupported private key PEM tag: {other}")),
    };

    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to set TLS 1.3 protocol version: {e}"))?;

    let config = if let Some(ca_bytes) = client_ca_pem {
        let mut roots = rustls::RootCertStore::empty();
        for p in pem::parse_many(ca_bytes).map_err(|e| format!("invalid CA PEM: {e}"))? {
            if p.tag() == "CERTIFICATE" {
                roots
                    .add(rustls_pki_types::CertificateDer::from(p.into_contents()))
                    .map_err(|e| format!("invalid CA cert: {e}"))?;
            }
        }
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| format!("failed to build mTLS verifier: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| format!("failed to configure mTLS server cert: {e}"))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("failed to configure TLS server cert: {e}"))?
    };

    Ok(Arc::new(config))
}
