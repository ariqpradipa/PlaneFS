use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use planefs_engine::nfs::portmap::{
    spawn_portmap_server, IPPROTO_TCP, PMAPPROC_DUMP, PMAPPROC_GETPORT, PORTMAP_VERS,
};
use planefs_engine::nfs::rpc::{
    read_rpc_record, write_rpc_record, OpaqueAuth, RpcCall, ACCEPT_SUCCESS, AUTH_NONE, AUTH_TLS,
    MSG_REPLY, PROG_MOUNT, PROG_NFS, PROG_PORTMAP, REPLY_ACCEPTED, RPC_VERSION_2,
    STARTTLS_VERIFIER,
};
use planefs_engine::nfs::server::{
    build_nfs_tls_server_config, NfsServer, NfsServerConfig, MOUNTPROC3_EXPORT, MOUNTPROC3_MNT,
    NFS3ERR_BADHANDLE, NFS3ERR_JUKEBOX, NFS3_DTPREF_BYTES, NFS3_MAX_IO_BYTES, NFS3_OK,
    NFSPROC3_COMMIT, NFSPROC3_CREATE, NFSPROC3_FSINFO, NFSPROC3_GETATTR, NFSPROC3_LOOKUP,
    NFSPROC3_MKDIR, NFSPROC3_NULL, NFSPROC3_READ, NFSPROC3_READDIRPLUS, NFSPROC3_REMOVE,
    NFSPROC3_RENAME, NFSPROC3_RMDIR, NFSPROC3_WRITE,
};
use planefs_engine::nfs::xdr::{XdrDecoder, XdrEncoder};
use planefs_engine::nfs::FH_SIZE;
use planefs_engine::vfs::backend::MemoryVfsBackend;
use planefs_engine::vfs::{PlaneFsVfs, VfsConfig};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

struct RpcClient<S> {
    stream: S,
    next_xid: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RpcClient<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            next_xid: 1,
        }
    }

    async fn call_with_cred(
        &mut self,
        prog: u32,
        vers: u32,
        proc: u32,
        cred: OpaqueAuth,
        payload: Vec<u8>,
    ) -> (OpaqueAuth, Vec<u8>) {
        let xid = self.next_xid;
        self.next_xid += 1;
        let req = RpcCall {
            xid,
            rpcvers: RPC_VERSION_2,
            prog,
            vers,
            proc,
            cred,
            verf: OpaqueAuth::none(),
            payload,
        };
        write_rpc_record(&mut self.stream, &req.encode())
            .await
            .expect("write RPC record");
        let raw = read_rpc_record(&mut self.stream)
            .await
            .expect("read RPC record")
            .expect("RPC reply");

        let mut dec = XdrDecoder::new(&raw);
        assert_eq!(dec.read_u32().unwrap(), xid);
        assert_eq!(dec.read_u32().unwrap(), MSG_REPLY);
        assert_eq!(dec.read_u32().unwrap(), REPLY_ACCEPTED);
        let verf = OpaqueAuth::decode(&mut dec).unwrap();
        assert_eq!(dec.read_u32().unwrap(), ACCEPT_SUCCESS);
        (verf, dec.rest().to_vec())
    }

    async fn call(&mut self, prog: u32, vers: u32, proc: u32, payload: Vec<u8>) -> Vec<u8> {
        self.call_with_cred(prog, vers, proc, OpaqueAuth::none(), payload)
            .await
            .1
    }

    fn into_inner(self) -> S {
        self.stream
    }
}

fn skip_fattr3(dec: &mut XdrDecoder<'_>) {
    // ftype(4), mode(4), nlink(4), uid(4), gid(4), size(8), used(8), rdev(8), fsid(8), fileid(8), atime(8), mtime(8), ctime(8) = 84 bytes
    let _ = dec.read_fixed_opaque(84).expect("fattr3");
}

fn skip_post_op_attr(dec: &mut XdrDecoder<'_>) -> bool {
    let present = dec.read_bool().unwrap();
    if present {
        skip_fattr3(dec);
    }
    present
}

fn skip_wcc_data(dec: &mut XdrDecoder<'_>) {
    if dec.read_bool().unwrap() {
        let _ = dec.read_fixed_opaque(24).unwrap(); // size(8) + mtime(8) + ctime(8)
    }
    skip_post_op_attr(dec);
}

#[tokio::test]
async fn nfs_v3_single_port_portmap_lifecycle_rename_no_estale_hmac_and_jukebox() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MemoryVfsBackend::new());
    let vfs = Arc::new(
        PlaneFsVfs::open(
            backend.clone(),
            VfsConfig::with_staging_dir("media", tmp.path().to_path_buf()),
        )
        .unwrap(),
    );

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let nfs_cfg = NfsServerConfig::new(bind, "/media", "tenant_a", "media");
    let nfs_handle = NfsServer::new(Arc::clone(&vfs), nfs_cfg)
        .spawn()
        .await
        .unwrap();
    let nfs_port = nfs_handle.local_addr.port();

    // 1. PORTMAP v2 TCP + UDP GETPORT & DUMP
    let pm_handle = spawn_portmap_server(bind, Some(bind), nfs_port)
        .await
        .unwrap();

    // TCP PORTMAP GETPORT for NFS v3 and MOUNT v3
    let mut pm_client = RpcClient::new(TcpStream::connect(pm_handle.tcp_addr).await.unwrap());
    for prog in [PROG_NFS, PROG_MOUNT] {
        let mut args = XdrEncoder::new();
        args.write_u32(prog);
        args.write_u32(3);
        args.write_u32(IPPROTO_TCP);
        args.write_u32(0);
        let res = pm_client
            .call(PROG_PORTMAP, PORTMAP_VERS, PMAPPROC_GETPORT, args.into_bytes())
            .await;
        let mut dec = XdrDecoder::new(&res);
        assert_eq!(dec.read_u32().unwrap(), nfs_port as u32);
    }
    // TCP PORTMAP DUMP
    let dump_res = pm_client
        .call(PROG_PORTMAP, PORTMAP_VERS, PMAPPROC_DUMP, Vec::new())
        .await;
    let mut dec = XdrDecoder::new(&dump_res);
    assert!(dec.read_bool().unwrap()); // at least 1 entry

    // UDP PORTMAP GETPORT
    let udp = UdpSocket::bind(bind).await.unwrap();
    let mut args = XdrEncoder::new();
    args.write_u32(PROG_NFS);
    args.write_u32(3);
    args.write_u32(IPPROTO_TCP);
    args.write_u32(0);
    let udp_call = RpcCall {
        xid: 99,
        rpcvers: RPC_VERSION_2,
        prog: PROG_PORTMAP,
        vers: PORTMAP_VERS,
        proc: PMAPPROC_GETPORT,
        cred: OpaqueAuth::none(),
        verf: OpaqueAuth::none(),
        payload: args.into_bytes(),
    };
    udp.send_to(&udp_call.encode(), pm_handle.udp_addr.unwrap())
        .await
        .unwrap();
    let mut udp_buf = [0u8; 512];
    let (n, _) = udp.recv_from(&mut udp_buf).await.unwrap();
    let mut udec = XdrDecoder::new(&udp_buf[..n]);
    assert_eq!(udec.read_u32().unwrap(), 99);
    assert_eq!(udec.read_u32().unwrap(), MSG_REPLY);
    assert_eq!(udec.read_u32().unwrap(), REPLY_ACCEPTED);
    let _ = OpaqueAuth::decode(&mut udec).unwrap();
    assert_eq!(udec.read_u32().unwrap(), ACCEPT_SUCCESS);
    assert_eq!(udec.read_u32().unwrap(), nfs_port as u32);

    // 2. Single-Port MOUNT v3 + NFS v3 TCP Client
    let mut client = RpcClient::new(TcpStream::connect(nfs_handle.local_addr).await.unwrap());

    // MOUNT EXPORT
    let exp_res = client
        .call(PROG_MOUNT, 3, MOUNTPROC3_EXPORT, Vec::new())
        .await;
    let mut dec = XdrDecoder::new(&exp_res);
    assert!(dec.read_bool().unwrap());
    assert_eq!(dec.read_string().unwrap(), "/media");

    // MOUNT MNT -> 46-byte HMAC-SHA256-128 root FH
    let mut mnt_args = XdrEncoder::new();
    mnt_args.write_string("/media");
    let mnt_res = client
        .call(PROG_MOUNT, 3, MOUNTPROC3_MNT, mnt_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&mnt_res);
    assert_eq!(dec.read_u32().unwrap(), 0); // MNT3_OK
    let root_fh = dec.read_opaque().unwrap().to_vec();
    assert_eq!(root_fh.len(), FH_SIZE);

    // 3. FSINFO -> verify 1 MiB rtmax/wtmax & 64 KiB dtpref
    let mut fsinfo_args = XdrEncoder::new();
    fsinfo_args.write_opaque(&root_fh);
    let fsinfo_res = client
        .call(PROG_NFS, 3, NFSPROC3_FSINFO, fsinfo_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&fsinfo_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(skip_post_op_attr(&mut dec));
    assert_eq!(dec.read_u32().unwrap(), NFS3_MAX_IO_BYTES); // rtmax
    assert_eq!(dec.read_u32().unwrap(), NFS3_MAX_IO_BYTES); // rtpref
    let _rtmult = dec.read_u32().unwrap();
    assert_eq!(dec.read_u32().unwrap(), NFS3_MAX_IO_BYTES); // wtmax
    assert_eq!(dec.read_u32().unwrap(), NFS3_MAX_IO_BYTES); // wtpref
    let _wtmult = dec.read_u32().unwrap();
    assert_eq!(dec.read_u32().unwrap(), NFS3_DTPREF_BYTES); // dtpref = 64 KiB

    // 4. CREATE file (GUARDED=1)
    let mut create_args = XdrEncoder::new();
    create_args.write_opaque(&root_fh);
    create_args.write_string("hello.txt");
    create_args.write_u32(1); // GUARDED
    // sattr3: mode=true(0o644), uid=false, gid=false, size=false, atime=0, mtime=0
    create_args.write_bool(true);
    create_args.write_u32(0o644);
    create_args.write_bool(false);
    create_args.write_bool(false);
    create_args.write_bool(false);
    create_args.write_u32(0);
    create_args.write_u32(0);
    let create_res = client
        .call(PROG_NFS, 3, NFSPROC3_CREATE, create_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&create_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(dec.read_bool().unwrap());
    let file_fh = dec.read_opaque().unwrap().to_vec();
    assert_eq!(file_fh.len(), FH_SIZE);

    // 5. WRITE (UNSTABLE=0) + COMMIT (verify boot-unique 8-byte writeverf3!)
    let payload = b"PlaneFS pure-Rust NFSv3 RFC 1813 verified payload!";
    let mut write_args = XdrEncoder::new();
    write_args.write_opaque(&file_fh);
    write_args.write_u64(0);
    write_args.write_u32(payload.len() as u32);
    write_args.write_u32(0); // UNSTABLE
    write_args.write_opaque(payload);
    let write_res = client
        .call(PROG_NFS, 3, NFSPROC3_WRITE, write_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&write_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    skip_wcc_data(&mut dec);
    assert_eq!(dec.read_u32().unwrap(), payload.len() as u32);
    assert_eq!(dec.read_u32().unwrap(), 0); // UNSTABLE
    let write_verf = dec.read_fixed_opaque(8).unwrap().to_vec();
    assert_eq!(write_verf.as_slice(), &nfs_handle.write_verifier);

    // COMMIT flushes to backend and returns identical boot-unique writeverf3
    let mut commit_args = XdrEncoder::new();
    commit_args.write_opaque(&file_fh);
    commit_args.write_u64(0);
    commit_args.write_u32(0);
    let commit_res = client
        .call(PROG_NFS, 3, NFSPROC3_COMMIT, commit_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&commit_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    skip_wcc_data(&mut dec);
    let commit_verf = dec.read_fixed_opaque(8).unwrap();
    assert_eq!(commit_verf, &nfs_handle.write_verifier);
    assert_eq!(backend.get_sync("hello.txt").unwrap().as_ref(), payload);

    // 6. READ verifies exact data
    let mut read_args = XdrEncoder::new();
    read_args.write_opaque(&file_fh);
    read_args.write_u64(0);
    read_args.write_u32(4096);
    let read_res = client
        .call(PROG_NFS, 3, NFSPROC3_READ, read_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&read_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(skip_post_op_attr(&mut dec));
    assert_eq!(dec.read_u32().unwrap(), payload.len() as u32);
    assert!(dec.read_bool().unwrap()); // eof
    assert_eq!(dec.read_opaque().unwrap(), payload);

    // 7. READDIRPLUS lists ., .., and hello.txt with 46-byte FHs
    let mut rdp_args = XdrEncoder::new();
    rdp_args.write_opaque(&root_fh);
    rdp_args.write_u64(0);
    rdp_args.write_fixed_opaque(&[0u8; 8]);
    rdp_args.write_u32(4096);
    rdp_args.write_u32(16384);
    let rdp_res = client
        .call(PROG_NFS, 3, NFSPROC3_READDIRPLUS, rdp_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&rdp_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(skip_post_op_attr(&mut dec));
    let _cookieverf = dec.read_fixed_opaque(8).unwrap();
    let mut names = Vec::new();
    while dec.read_bool().unwrap() {
        let _fileid = dec.read_u64().unwrap();
        let name = dec.read_string().unwrap();
        let _cookie = dec.read_u64().unwrap();
        assert!(skip_post_op_attr(&mut dec));
        assert!(dec.read_bool().unwrap());
        let entry_fh = dec.read_opaque().unwrap();
        assert_eq!(entry_fh.len(), FH_SIZE);
        names.push(name);
    }
    assert!(dec.read_bool().unwrap()); // eof
    assert!(names.contains(&"hello.txt".to_string()));

    // 8. MKDIR + RENAME into subdir -> original pre-rename `file_fh` STILL WORKS (ZERO ESTALE!)
    let mut mkdir_args = XdrEncoder::new();
    mkdir_args.write_opaque(&root_fh);
    mkdir_args.write_string("archive");
    mkdir_args.write_bool(false);
    mkdir_args.write_bool(false);
    mkdir_args.write_bool(false);
    mkdir_args.write_bool(false);
    mkdir_args.write_u32(0);
    mkdir_args.write_u32(0);
    let mkdir_res = client
        .call(PROG_NFS, 3, NFSPROC3_MKDIR, mkdir_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&mkdir_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(dec.read_bool().unwrap());
    let subdir_fh = dec.read_opaque().unwrap().to_vec();

    let mut ren_args = XdrEncoder::new();
    ren_args.write_opaque(&root_fh);
    ren_args.write_string("hello.txt");
    ren_args.write_opaque(&subdir_fh);
    ren_args.write_string("moved.txt");
    let ren_res = client
        .call(PROG_NFS, 3, NFSPROC3_RENAME, ren_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&ren_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);

    // Crucial zero-ESTALE assertion: GETATTR and READ using the ORIGINAL `file_fh`!
    let mut ga_args = XdrEncoder::new();
    ga_args.write_opaque(&file_fh);
    let ga_res = client
        .call(PROG_NFS, 3, NFSPROC3_GETATTR, ga_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&ga_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);

    let mut r_after_ren = XdrEncoder::new();
    r_after_ren.write_opaque(&file_fh);
    r_after_ren.write_u64(0);
    r_after_ren.write_u32(4096);
    let r_after_res = client
        .call(PROG_NFS, 3, NFSPROC3_READ, r_after_ren.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&r_after_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(skip_post_op_attr(&mut dec));
    let _cnt = dec.read_u32().unwrap();
    let _eof = dec.read_bool().unwrap();
    assert_eq!(dec.read_opaque().unwrap(), payload);

    // 9. Tampered-HMAC FH -> immediate NFS3ERR_BADHANDLE (10001)
    let mut forged_fh = file_fh.clone();
    forged_fh[20] ^= 0xFF;
    let mut bad_args = XdrEncoder::new();
    bad_args.write_opaque(&forged_fh);
    let bad_res = client
        .call(PROG_NFS, 3, NFSPROC3_GETATTR, bad_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&bad_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3ERR_BADHANDLE);

    // 10. Telegram FloodWait (VfsError::RateLimited) -> NFS3ERR_JUKEBOX (10008)
    backend.inject_rate_limit(1, 30);
    let mut lk_args = XdrEncoder::new();
    lk_args.write_opaque(&root_fh);
    lk_args.write_string("not-in-cache-object.bin");
    let lk_res = client
        .call(PROG_NFS, 3, NFSPROC3_LOOKUP, lk_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&lk_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3ERR_JUKEBOX);

    // 11. REMOVE + RMDIR cleanup
    let mut rm_args = XdrEncoder::new();
    rm_args.write_opaque(&subdir_fh);
    rm_args.write_string("moved.txt");
    let rm_res = client
        .call(PROG_NFS, 3, NFSPROC3_REMOVE, rm_args.into_bytes())
        .await;
    assert_eq!(XdrDecoder::new(&rm_res).read_u32().unwrap(), NFS3_OK);

    let mut rmdir_args = XdrEncoder::new();
    rmdir_args.write_opaque(&root_fh);
    rmdir_args.write_string("archive");
    let rmdir_res = client
        .call(PROG_NFS, 3, NFSPROC3_RMDIR, rmdir_args.into_bytes())
        .await;
    assert_eq!(XdrDecoder::new(&rmdir_res).read_u32().unwrap(), NFS3_OK);

    pm_handle.shutdown();
    nfs_handle.shutdown();
}

#[tokio::test]
async fn nfs_v3_rfc9289_auth_tls_starttls_tls13_upgrade() {
    // Generate ephemeral self-signed localhost TLS 1.3 cert via rcgen
    let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.signing_key.serialize_pem();
    let server_tls =
        build_nfs_tls_server_config(cert_pem.as_bytes(), key_pem.as_bytes(), None).unwrap();

    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MemoryVfsBackend::new());
    backend.put_sync("secret.txt", "encrypted over RFC 9289 TLS 1.3!");
    let vfs = Arc::new(
        PlaneFsVfs::open(
            backend,
            VfsConfig::with_staging_dir("vault", tmp.path().to_path_buf()),
        )
        .unwrap(),
    );

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut cfg = NfsServerConfig::new(bind, "/vault", "tenant_tls", "vault");
    cfg.tls_config = Some(server_tls);
    cfg.require_tls = true;
    let handle = NfsServer::new(vfs, cfg).spawn().await.unwrap();

    // 1. Connect plain TCP and send RFC 9289 NULL probe with cred flavor AUTH_TLS (7)
    let stream = TcpStream::connect(handle.local_addr).await.unwrap();
    let mut plain_client = RpcClient::new(stream);
    let (verf, body) = plain_client
        .call_with_cred(
            PROG_NFS,
            3,
            NFSPROC3_NULL,
            OpaqueAuth {
                flavor: AUTH_TLS,
                body: Vec::new(),
            },
            Vec::new(),
        )
        .await;
    assert!(body.is_empty());
    assert_eq!(verf.flavor, AUTH_NONE);
    assert_eq!(verf.body.as_slice(), STARTTLS_VERIFIER);

    // 2. Seamlessly upgrade the live TCP stream in-place to TLS 1.3!
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_key.cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_tls_cfg));
    let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls_stream = connector
        .connect(server_name, plain_client.into_inner())
        .await
        .expect("RFC 9289 TLS 1.3 upgrade succeeded");

    // 3. Execute MOUNT + LOOKUP + READ inside the encrypted TLS 1.3 tunnel!
    let mut tls_client = RpcClient::new(tls_stream);
    let mut mnt = XdrEncoder::new();
    mnt.write_string("/vault");
    let mnt_res = tls_client
        .call(PROG_MOUNT, 3, MOUNTPROC3_MNT, mnt.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&mnt_res);
    assert_eq!(dec.read_u32().unwrap(), 0);
    let root_fh = dec.read_opaque().unwrap().to_vec();

    let mut lk = XdrEncoder::new();
    lk.write_opaque(&root_fh);
    lk.write_string("secret.txt");
    let lk_res = tls_client
        .call(PROG_NFS, 3, NFSPROC3_LOOKUP, lk.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&lk_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    let file_fh = dec.read_opaque().unwrap().to_vec();

    let mut rd = XdrEncoder::new();
    rd.write_opaque(&file_fh);
    rd.write_u64(0);
    rd.write_u32(1024);
    let rd_res = tls_client
        .call(PROG_NFS, 3, NFSPROC3_READ, rd.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&rd_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(skip_post_op_attr(&mut dec));
    let _cnt = dec.read_u32().unwrap();
    let _eof = dec.read_bool().unwrap();
    assert_eq!(
        dec.read_opaque().unwrap(),
        b"encrypted over RFC 9289 TLS 1.3!"
    );

    handle.shutdown();
}

#[tokio::test]
async fn nfs_v3_async_writeback_commit_returns_immediately_and_drains_in_background() {
    use bytes::Bytes;
    use planefs_engine::vfs::backend::{ByteRangePatch, VfsBackend};
    use planefs_engine::vfs::{DirEntry, ObjectStat, VfsResult};
    use std::path::Path;
    use std::time::{Duration, Instant};

    struct SlowNfsBackend {
        inner: Arc<MemoryVfsBackend>,
        delay: Duration,
    }

    #[async_trait::async_trait]
    impl VfsBackend for SlowNfsBackend {
        async fn list_dir(&self, prefix: &str) -> VfsResult<Vec<DirEntry>> {
            self.inner.list_dir(prefix).await
        }
        async fn stat(&self, path: &str) -> VfsResult<ObjectStat> {
            self.inner.stat(path).await
        }
        async fn read_range(&self, path: &str, offset: u64, len: u64) -> VfsResult<Bytes> {
            self.inner.read_range(path, offset, len).await
        }
        async fn put_object(
            &self,
            path: &str,
            data: Bytes,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            tokio::time::sleep(self.delay).await;
            self.inner.put_object(path, data, content_type).await
        }
        async fn put_object_from_file(
            &self,
            path: &str,
            file_path: &Path,
            size: u64,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            tokio::time::sleep(self.delay).await;
            self.inner
                .put_object_from_file(path, file_path, size, content_type)
                .await
        }
        async fn patch_object(
            &self,
            path: &str,
            new_size: u64,
            patches: Vec<ByteRangePatch>,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            self.inner
                .patch_object(path, new_size, patches, content_type)
                .await
        }
        async fn delete_object(&self, path: &str) -> VfsResult<()> {
            self.inner.delete_object(path).await
        }
        async fn copy_object(&self, src_path: &str, dst_path: &str) -> VfsResult<ObjectStat> {
            self.inner.copy_object(src_path, dst_path).await
        }
        async fn rename_prefix(&self, old_prefix: &str, new_prefix: &str) -> VfsResult<u64> {
            self.inner.rename_prefix(old_prefix, new_prefix).await
        }
        async fn mkdir(&self, path: &str) -> VfsResult<ObjectStat> {
            self.inner.mkdir(path).await
        }
    }

    let tmp = TempDir::new().unwrap();
    let mem = Arc::new(MemoryVfsBackend::new());
    let slow = Arc::new(SlowNfsBackend {
        inner: Arc::clone(&mem),
        delay: Duration::from_millis(300),
    });
    let mut cfg = VfsConfig::with_staging_dir("media", tmp.path().to_path_buf());
    cfg.async_writeback = true;
    cfg.writeback_delay = Duration::from_millis(30);
    cfg.dir_mode = 0o777;
    cfg.file_mode = 0o666;
    cfg.force_mode_bits = true;
    let vfs = Arc::new(PlaneFsVfs::open(slow, cfg).unwrap());
    let worker = vfs.spawn_writeback_worker();

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let nfs_handle = NfsServer::new(
        Arc::clone(&vfs),
        NfsServerConfig::new(bind, "/media", "t1", "media"),
    )
    .spawn()
    .await
    .unwrap();

    let mut client = RpcClient::new(TcpStream::connect(nfs_handle.local_addr).await.unwrap());
    let mut mnt = XdrEncoder::new();
    mnt.write_string("/media");
    let mnt_res = client
        .call(PROG_MOUNT, 3, MOUNTPROC3_MNT, mnt.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&mnt_res);
    assert_eq!(dec.read_u32().unwrap(), 0);
    let root_fh = dec.read_opaque().unwrap().to_vec();

    // CREATE + WRITE + COMMIT3
    let mut create_args = XdrEncoder::new();
    create_args.write_opaque(&root_fh);
    create_args.write_string("async_movie.bin");
    create_args.write_u32(1);
    create_args.write_bool(false);
    create_args.write_bool(false);
    create_args.write_bool(false);
    create_args.write_bool(false);
    create_args.write_u32(0);
    create_args.write_u32(0);
    let create_res = client
        .call(PROG_NFS, 3, NFSPROC3_CREATE, create_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&create_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(dec.read_bool().unwrap());
    let file_fh = dec.read_opaque().unwrap().to_vec();

    let payload = b"non-blocking NFSv3 COMMIT3 async writeback payload!";
    let mut write_args = XdrEncoder::new();
    write_args.write_opaque(&file_fh);
    write_args.write_u64(0);
    write_args.write_u32(payload.len() as u32);
    write_args.write_u32(0); // UNSTABLE
    write_args.write_opaque(payload);
    let _ = client
        .call(PROG_NFS, 3, NFSPROC3_WRITE, write_args.into_bytes())
        .await;

    let t_commit = Instant::now();
    let mut commit_args = XdrEncoder::new();
    commit_args.write_opaque(&file_fh);
    commit_args.write_u64(0);
    commit_args.write_u32(0);
    let commit_res = client
        .call(PROG_NFS, 3, NFSPROC3_COMMIT, commit_args.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&commit_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    skip_wcc_data(&mut dec);
    assert_eq!(dec.read_fixed_opaque(8).unwrap(), &nfs_handle.write_verifier);
    assert!(
        t_commit.elapsed() < Duration::from_millis(120),
        "async NFS COMMIT3 must not block on 300 ms remote upload, took {:?}",
        t_commit.elapsed()
    );

    // Immediate NFS READ sees staged payload before remote upload even finishes!
    let mut rd = XdrEncoder::new();
    rd.write_opaque(&file_fh);
    rd.write_u64(0);
    rd.write_u32(4096);
    let rd_res = client
        .call(PROG_NFS, 3, NFSPROC3_READ, rd.into_bytes())
        .await;
    let mut dec = XdrDecoder::new(&rd_res);
    assert_eq!(dec.read_u32().unwrap(), NFS3_OK);
    assert!(skip_post_op_attr(&mut dec));
    let _cnt = dec.read_u32().unwrap();
    let _eof = dec.read_bool().unwrap();
    assert_eq!(dec.read_opaque().unwrap(), payload);

    // Background worker finishes draining to backend
    let deadline = Instant::now() + Duration::from_secs(3);
    while mem.get_sync("async_movie.bin").is_none() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(mem.get_sync("async_movie.bin").as_deref(), Some(payload.as_slice()));

    worker.abort();
    nfs_handle.shutdown();
}
