use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use planefs_engine::crypto::PFENC1_HEADER_MAGIC;
use planefs_engine::iscsi::chap::{
    compute_chap_response, decode_iscsi_hex, encode_iscsi_hex, ChapCredentials,
};
use planefs_engine::iscsi::pdu::{
    encode_kv_pairs, parse_kv_pairs, read_pdu, write_pdu, IscsiPdu, OP_LOGIN_REQ, OP_LOGIN_RESP,
    OP_LOGOUT_REQ, OP_LOGOUT_RESP, OP_NOP_IN, OP_NOP_OUT, OP_R2T, OP_SCSI_CMD, OP_SCSI_DATA_IN,
    OP_SCSI_DATA_OUT, OP_SCSI_RESP, OP_TEXT_REQ, OP_TEXT_RESP,
};
use planefs_engine::iscsi::scsi::SCSI_STATUS_GOOD;
use planefs_engine::iscsi::{
    BlockStoreConfig, BlockStoreError, CowPfencBlockStore, IscsiTargetConfig, IscsiTargetServer,
    MemorySlabBackend, TargetLunConfig, LOGIN_AUTH_FAILED, LOGIN_SESSION_CONFLICT, LOGIN_SUCCESS,
    VIRTUAL_BLOCK_SIZE,
};
use tempfile::TempDir;
use tokio::net::TcpStream;

struct TestInitiator {
    stream: TcpStream,
    cmd_sn: u32,
    itt: u32,
    isid: [u8; 6],
    header_digest: bool,
    data_digest: bool,
}

impl TestInitiator {
    async fn connect(addr: SocketAddr, isid_seed: u8) -> Self {
        let stream = TcpStream::connect(addr).await.unwrap();
        Self {
            stream,
            cmd_sn: 1,
            itt: 1,
            isid: [0x00, 0x02, 0x3D, 0x00, 0x00, isid_seed],
            header_digest: false,
            data_digest: false,
        }
    }

    fn next_itt(&mut self) -> u32 {
        let v = self.itt;
        self.itt += 1;
        v
    }

    fn next_cmd_sn(&mut self) -> u32 {
        let v = self.cmd_sn;
        self.cmd_sn += 1;
        v
    }

    async fn login_step(
        &mut self,
        csg: u8,
        nsg: u8,
        transit: bool,
        pairs: Vec<(String, String)>,
    ) -> (u16, u8, Vec<(String, String)>) {
        let mut pdu = IscsiPdu::new(OP_LOGIN_REQ | 0x40);
        let mut flags = (csg << 2) | (nsg & 0x03);
        if transit {
            flags |= 0x80;
        }
        pdu.set_flags(flags);
        pdu.bhs[8..14].copy_from_slice(&self.isid);
        pdu.set_itt(self.next_itt());
        pdu.set_u32(24, self.cmd_sn);
        pdu.data = encode_kv_pairs(&pairs);
        write_pdu(&mut self.stream, &pdu, false, false)
            .await
            .unwrap();
        let resp = read_pdu(&mut self.stream, false, false)
            .await
            .unwrap()
            .expect("login response");
        assert_eq!(resp.opcode(), OP_LOGIN_RESP);
        let status = u16::from_be_bytes([resp.bhs[36], resp.bhs[37]]);
        (status, resp.flags(), parse_kv_pairs(&resp.data))
    }

    async fn login_mutual_chap(
        &mut self,
        initiator_iqn: &str,
        target_iqn: &str,
        creds: &ChapCredentials,
        use_crc32c: bool,
    ) -> u16 {
        let chap_user = creds.initiator_username.as_str();
        let chap_secret = creds.initiator_secret.as_str();
        let expected_mutual_user = creds.mutual_username.as_deref().unwrap_or("");
        let expected_mutual_secret = creds.mutual_secret.as_deref().unwrap_or("");
        // Step 1: Offer AuthMethod=CHAP
        let (st, _, _) = self
            .login_step(
                0,
                0,
                false,
                vec![
                    ("InitiatorName".into(), initiator_iqn.into()),
                    ("TargetName".into(), target_iqn.into()),
                    ("SessionType".into(), "Normal".into()),
                    ("AuthMethod".into(), "CHAP".into()),
                ],
            )
            .await;
        if st != LOGIN_SUCCESS {
            return st;
        }

        // Step 2: Send CHAP_A=5 -> receive target's CHAP_I & CHAP_C
        let (st, _, kv) = self
            .login_step(0, 0, false, vec![("CHAP_A".into(), "5".into())])
            .await;
        if st != LOGIN_SUCCESS {
            return st;
        }
        let t_id: u8 = kv
            .iter()
            .find(|(k, _)| k == "CHAP_I")
            .unwrap()
            .1
            .parse()
            .unwrap();
        let t_chal = decode_iscsi_hex(&kv.iter().find(|(k, _)| k == "CHAP_C").unwrap().1).unwrap();
        let init_resp = compute_chap_response(t_id, chap_secret, &t_chal);

        // Step 3: Send initiator CHAP_N/CHAP_R + Mutual challenge CHAP_I/CHAP_C
        let mutual_id: u8 = 77;
        let mutual_chal = [0x5Cu8; 16];
        let (st, _, kv2) = self
            .login_step(
                0,
                1,
                true,
                vec![
                    ("CHAP_N".into(), chap_user.into()),
                    ("CHAP_R".into(), encode_iscsi_hex(&init_resp)),
                    ("CHAP_I".into(), mutual_id.to_string()),
                    ("CHAP_C".into(), encode_iscsi_hex(&mutual_chal)),
                ],
            )
            .await;
        if st != LOGIN_SUCCESS {
            return st;
        }

        // Verify target's Mutual CHAP proof!
        let m_user = &kv2.iter().find(|(k, _)| k == "CHAP_N").unwrap().1;
        let m_resp =
            decode_iscsi_hex(&kv2.iter().find(|(k, _)| k == "CHAP_R").unwrap().1).unwrap();
        assert_eq!(m_user, expected_mutual_user);
        assert_eq!(
            m_resp.as_slice(),
            compute_chap_response(mutual_id, expected_mutual_secret, &mutual_chal).as_slice()
        );

        // Step 4: Operational negotiation -> Full Feature Phase (CSG=1, NSG=3, T=1)
        let digest = if use_crc32c { "CRC32C" } else { "None" };
        let (st, _, op_kv) = self
            .login_step(
                1,
                3,
                true,
                vec![
                    ("HeaderDigest".into(), digest.into()),
                    ("DataDigest".into(), digest.into()),
                    ("ImmediateData".into(), "Yes".into()),
                    ("InitialR2T".into(), "No".into()),
                    ("MaxRecvDataSegmentLength".into(), "262144".into()),
                ],
            )
            .await;
        if st == LOGIN_SUCCESS {
            self.header_digest = op_kv
                .iter()
                .any(|(k, v)| k == "HeaderDigest" && v == "CRC32C");
            self.data_digest = op_kv
                .iter()
                .any(|(k, v)| k == "DataDigest" && v == "CRC32C");
        }
        st
    }

    async fn scsi_read_cmd(&mut self, cdb: [u8; 16], expected_len: usize) -> (u8, Vec<u8>) {
        let itt = self.next_itt();
        let mut pdu = IscsiPdu::new(OP_SCSI_CMD);
        pdu.set_flags(0x80 | 0x40 | 0x01); // F=1, R=1, Simple attr
        pdu.set_itt(itt);
        pdu.set_u32(20, expected_len as u32);
        pdu.set_u32(24, self.next_cmd_sn());
        pdu.bhs[32..48].copy_from_slice(&cdb);
        write_pdu(&mut self.stream, &pdu, self.header_digest, self.data_digest)
            .await
            .unwrap();

        let mut data = Vec::new();
        loop {
            let resp = read_pdu(&mut self.stream, self.header_digest, self.data_digest)
                .await
                .unwrap()
                .expect("SCSI response");
            match resp.opcode() {
                OP_SCSI_DATA_IN => {
                    data.extend_from_slice(&resp.data);
                    if (resp.flags() & 0x01) != 0 {
                        return (resp.bhs[3], data);
                    }
                }
                OP_SCSI_RESP => {
                    return (resp.bhs[3], data);
                }
                other => panic!("unexpected opcode 0x{other:02x}"),
            }
        }
    }

    async fn scsi_write_cmd(
        &mut self,
        cdb: [u8; 16],
        payload: &[u8],
        send_immediate: usize,
    ) -> u8 {
        let itt = self.next_itt();
        let imm_len = send_immediate.min(payload.len());
        let mut pdu = IscsiPdu::new(OP_SCSI_CMD);
        pdu.set_flags(0x80 | 0x20 | 0x01); // F=1, W=1, Simple attr
        pdu.set_itt(itt);
        pdu.set_u32(20, payload.len() as u32);
        pdu.set_u32(24, self.next_cmd_sn());
        pdu.bhs[32..48].copy_from_slice(&cdb);
        pdu.data = payload[..imm_len].to_vec();
        write_pdu(&mut self.stream, &pdu, self.header_digest, self.data_digest)
            .await
            .unwrap();

        loop {
            let resp = read_pdu(&mut self.stream, self.header_digest, self.data_digest)
                .await
                .unwrap()
                .expect("SCSI write response or R2T");
            match resp.opcode() {
                OP_R2T => {
                    let ttt = resp.get_u32(20);
                    let offset = resp.get_u32(40) as usize;
                    let desired = resp.get_u32(44) as usize;
                    let mut dout = IscsiPdu::new(OP_SCSI_DATA_OUT);
                    dout.set_flags(0x80); // F=1
                    dout.set_itt(itt);
                    dout.set_u32(20, ttt);
                    dout.set_u32(36, 0); // DataSN
                    dout.set_u32(40, offset as u32);
                    dout.data = payload[offset..offset + desired].to_vec();
                    write_pdu(&mut self.stream, &dout, self.header_digest, self.data_digest)
                        .await
                        .unwrap();
                }
                OP_SCSI_RESP => return resp.bhs[3],
                other => panic!("unexpected opcode during write: 0x{other:02x}"),
            }
        }
    }

    async fn nop_ping(&mut self, payload: &[u8]) -> Vec<u8> {
        let itt = self.next_itt();
        let mut pdu = IscsiPdu::new(OP_NOP_OUT | 0x40);
        pdu.set_flags(0x80);
        pdu.set_itt(itt);
        pdu.set_u32(20, 0xFFFF_FFFF);
        pdu.set_u32(24, self.cmd_sn);
        pdu.data = payload.to_vec();
        write_pdu(&mut self.stream, &pdu, self.header_digest, self.data_digest)
            .await
            .unwrap();
        let resp = read_pdu(&mut self.stream, self.header_digest, self.data_digest)
            .await
            .unwrap()
            .expect("NOP-In");
        assert_eq!(resp.opcode(), OP_NOP_IN);
        assert_eq!(resp.itt(), itt);
        resp.data
    }

    async fn logout(&mut self) {
        let mut pdu = IscsiPdu::new(OP_LOGOUT_REQ | 0x40);
        pdu.set_flags(0x80); // Close session (reason=0)
        pdu.set_itt(self.next_itt());
        pdu.set_u32(24, self.cmd_sn);
        write_pdu(&mut self.stream, &pdu, self.header_digest, self.data_digest)
            .await
            .unwrap();
        let resp = read_pdu(&mut self.stream, self.header_digest, self.data_digest)
            .await
            .unwrap()
            .expect("Logout-Resp");
        assert_eq!(resp.opcode(), OP_LOGOUT_RESP);
    }
}

#[tokio::test]
async fn mandatory_wal_enforced_for_read_write_lun() {
    let backend = Arc::new(MemorySlabBackend::new());
    let cfg = BlockStoreConfig::new("lun_no_wal", 4 * 1024 * 1024, None, [0x11u8; 32]);
    let res = CowPfencBlockStore::open(cfg, backend.clone());
    assert!(matches!(res, Err(BlockStoreError::WalRequiredForReadWrite)));

    // Read-only LUN may omit WAL cleanly
    let mut ro_cfg = BlockStoreConfig::new("lun_ro", 4 * 1024 * 1024, None, [0x11u8; 32]);
    ro_cfg.read_only = true;
    assert!(CowPfencBlockStore::open(ro_cfg, backend).is_ok());
}

#[tokio::test]
async fn iscsi_target_discovery_mutual_chap_exclusive_lock_scsi_slabs_crash_and_cow_snapshots() {
    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("lun0.wal");
    let slab_backend = Arc::new(MemorySlabBackend::new());
    let dek = [0x7Au8; 32];

    let store = Arc::new(
        CowPfencBlockStore::open(
            BlockStoreConfig::new("lun0", 8 * 1024 * 1024, Some(wal_path.clone()), dek),
            slab_backend.clone(),
        )
        .unwrap(),
    );

    let target_iqn = "iqn.2026-01.io.planefs:lun0".to_string();
    let chap = ChapCredentials {
        initiator_username: "initiator_admin".into(),
        initiator_secret: "init_secret_987654".into(),
        mutual_username: Some("target_planefs".into()),
        mutual_secret: Some("target_secret_123456".into()),
    };

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let handle = IscsiTargetServer::new(IscsiTargetConfig {
        bind_addr: bind,
        advertise_addr: None,
        targets: vec![TargetLunConfig {
            target_iqn: target_iqn.clone(),
            store: Arc::clone(&store),
            chap: Some(chap.clone()),
            allowed_initiators: Vec::new(),
            allowed_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
        }],
    })
    .spawn()
    .await
    .unwrap();

    // 1. SendTargets=All Discovery Session
    {
        let mut disc = TestInitiator::connect(handle.local_addr, 1).await;
        let (st, _, _) = disc
            .login_step(
                0,
                3,
                true,
                vec![
                    ("InitiatorName".into(), "iqn.2026-01.test:disc".into()),
                    ("SessionType".into(), "Discovery".into()),
                    ("AuthMethod".into(), "None".into()),
                ],
            )
            .await;
        assert_eq!(st, LOGIN_SUCCESS);

        let mut text = IscsiPdu::new(OP_TEXT_REQ);
        text.set_flags(0x80);
        text.set_itt(disc.next_itt());
        text.set_u32(20, 0xFFFF_FFFF);
        text.set_u32(24, disc.next_cmd_sn());
        text.data = encode_kv_pairs(&[("SendTargets".into(), "All".into())]);
        write_pdu(&mut disc.stream, &text, false, false).await.unwrap();
        let resp = read_pdu(&mut disc.stream, false, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.opcode(), OP_TEXT_RESP);
        let pairs = parse_kv_pairs(&resp.data);
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "TargetName" && v == &target_iqn));
        assert!(pairs.iter().any(|(k, _)| k == "TargetAddress"));
        disc.logout().await;
    }

    // 2. Wrong Mutual CHAP secret -> rejected with LOGIN_AUTH_FAILED (0x0201)
    {
        let mut bad = TestInitiator::connect(handle.local_addr, 2).await;
        let mut bad_creds = chap.clone();
        bad_creds.initiator_secret = "WRONG_SECRET".into();
        let st = bad
            .login_mutual_chap("iqn.2026-01.test:host1", &target_iqn, &bad_creds, false)
            .await;
        assert_eq!(st, LOGIN_AUTH_FAILED);
    }

    // 3. Valid Mutual CHAP + HeaderDigest/DataDigest CRC32C!
    let mut init1 = TestInitiator::connect(handle.local_addr, 3).await;
    let st = init1
        .login_mutual_chap("iqn.2026-01.test:host1", &target_iqn, &chap, true)
        .await;
    assert_eq!(st, LOGIN_SUCCESS);
    assert!(init1.header_digest);
    assert!(init1.data_digest);

    // 4. Exclusive Single-Writer Session Lock: concurrent 2nd RW initiator gets 0x0207!
    {
        let mut init2 = TestInitiator::connect(handle.local_addr, 4).await;
        let st2 = init2
            .login_mutual_chap("iqn.2026-01.test:host2", &target_iqn, &chap, false)
            .await;
        assert_eq!(st2, LOGIN_SESSION_CONFLICT);
    }

    // 5. Non-blocking NOP-Out / NOP-In heartbeat
    let pong = init1.nop_ping(b"planefs-heartbeat-42").await;
    assert_eq!(pong, b"planefs-heartbeat-42");

    // 6. INQUIRY VPD 0x83 (NAA-6), 0xB0 (64 KiB granularity = 128 sectors), 0xB2 (LBPU=1, LBPWS=1)
    let mut cdb_vpd83 = [0u8; 16];
    cdb_vpd83[0] = 0x12;
    cdb_vpd83[1] = 0x01; // EVPD=1
    cdb_vpd83[2] = 0x83;
    cdb_vpd83[4] = 255;
    let (s, vpd83) = init1.scsi_read_cmd(cdb_vpd83, 255).await;
    assert_eq!(s, SCSI_STATUS_GOOD);
    assert_eq!(vpd83[1], 0x83);
    assert_eq!(vpd83[5], 0x03); // NAA descriptor

    let mut cdb_vpdb0 = [0u8; 16];
    cdb_vpdb0[0] = 0x12;
    cdb_vpdb0[1] = 0x01;
    cdb_vpdb0[2] = 0xB0;
    cdb_vpdb0[4] = 64;
    let (s, vpdb0) = init1.scsi_read_cmd(cdb_vpdb0, 64).await;
    assert_eq!(s, SCSI_STATUS_GOOD);
    let opt_gran = u16::from_be_bytes([vpdb0[6], vpdb0[7]]);
    let unmap_gran = u32::from_be_bytes([vpdb0[28], vpdb0[29], vpdb0[30], vpdb0[31]]);
    assert_eq!(opt_gran, 128); // 64 KiB / 512 B
    assert_eq!(unmap_gran, 128);

    let mut cdb_vpdb2 = [0u8; 16];
    cdb_vpdb2[0] = 0x12;
    cdb_vpdb2[1] = 0x01;
    cdb_vpdb2[2] = 0xB2;
    cdb_vpdb2[4] = 8;
    let (s, vpdb2) = init1.scsi_read_cmd(cdb_vpdb2, 8).await;
    assert_eq!(s, SCSI_STATUS_GOOD);
    assert_ne!(vpdb2[5] & 0x80, 0); // LBPU=1
    assert_ne!(vpdb2[5] & 0x40, 0); // LBPWS=1
    assert_ne!(vpdb2[5] & 0x04, 0); // LBPRZ=1

    // 7. READ CAPACITY (16) -> verify 8 MiB capacity, LBPME=1, LBPRZ=1
    let mut cdb_rc16 = [0u8; 16];
    cdb_rc16[0] = 0x9E;
    cdb_rc16[1] = 0x10;
    cdb_rc16[13] = 32;
    let (s, rc16) = init1.scsi_read_cmd(cdb_rc16, 32).await;
    assert_eq!(s, SCSI_STATUS_GOOD);
    let last_lba = u64::from_be_bytes(rc16[0..8].try_into().unwrap());
    let blk_len = u32::from_be_bytes(rc16[8..12].try_into().unwrap());
    assert_eq!(last_lba + 1, (8 * 1024 * 1024) / 512);
    assert_eq!(blk_len, 512);
    assert_eq!(rc16[14] & 0xC0, 0xC0); // LBPME=1, LBPRZ=1

    // 8. WRITE (16) spanning 2 x 64 KiB blocks (256 sectors = 128 KiB) using R2T + Data-Out!
    let write_len = 2 * VIRTUAL_BLOCK_SIZE; // 128 KiB
    let write_sectors: u32 = (write_len / 512) as u32;
    let pattern: Vec<u8> = (0..write_len).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    let mut cdb_w16 = [0u8; 16];
    cdb_w16[0] = 0x8A; // WRITE (16)
    cdb_w16[1] = 0x08; // FUA=1
    cdb_w16[2..10].copy_from_slice(&0u64.to_be_bytes());
    cdb_w16[10..14].copy_from_slice(&write_sectors.to_be_bytes());
    // Send only 4 KiB as ImmediateData so target exercises full R2T -> SCSI Data-Out path!
    let w_status = init1.scsi_write_cmd(cdb_w16, &pattern, 4096).await;
    assert_eq!(w_status, SCSI_STATUS_GOOD);

    // SYNCHRONIZE CACHE (16) -> fdatasync WAL
    let mut cdb_sync = [0u8; 16];
    cdb_sync[0] = 0x91;
    let (s, _) = init1.scsi_read_cmd(cdb_sync, 0).await;
    assert_eq!(s, SCSI_STATUS_GOOD);

    // READ (16) -> exact byte-for-byte verification
    let mut cdb_r16 = [0u8; 16];
    cdb_r16[0] = 0x88; // READ (16)
    cdb_r16[2..10].copy_from_slice(&0u64.to_be_bytes());
    cdb_r16[10..14].copy_from_slice(&write_sectors.to_be_bytes());
    let (s, read_back) = init1.scsi_read_cmd(cdb_r16, write_len).await;
    assert_eq!(s, SCSI_STATUS_GOOD);
    assert_eq!(read_back, pattern);

    // 9. O(1) CoW Snapshot BEFORE UNMAP & overwrite!
    let snap_gen = store.create_snapshot("pre-unmap").await.unwrap();
    assert!(snap_gen >= 2);

    // 10. UNMAP (0x42) block 1 (LBA 128..256) -> verifies zero-block reclamation!
    let mut unmap_param = vec![0u8; 24];
    unmap_param[0..2].copy_from_slice(&22u16.to_be_bytes());
    unmap_param[2..4].copy_from_slice(&16u16.to_be_bytes());
    unmap_param[8..16].copy_from_slice(&128u64.to_be_bytes()); // LBA 128 (second 64 KiB block)
    unmap_param[16..20].copy_from_slice(&128u32.to_be_bytes()); // 128 sectors
    let mut cdb_unmap = [0u8; 16];
    cdb_unmap[0] = 0x42;
    cdb_unmap[7..9].copy_from_slice(&24u16.to_be_bytes());
    assert_eq!(
        init1.scsi_write_cmd(cdb_unmap, &unmap_param, 24).await,
        SCSI_STATUS_GOOD
    );

    // Read back block 1 -> all zeros!
    let mut cdb_r_blk1 = [0u8; 16];
    cdb_r_blk1[0] = 0x88;
    cdb_r_blk1[2..10].copy_from_slice(&128u64.to_be_bytes());
    cdb_r_blk1[10..14].copy_from_slice(&128u32.to_be_bytes());
    let (s, blk1_after_unmap) = init1.scsi_read_cmd(cdb_r_blk1, VIRTUAL_BLOCK_SIZE).await;
    assert_eq!(s, SCSI_STATUS_GOOD);
    assert!(blk1_after_unmap.iter().all(|&b| b == 0));

    // CoW Snapshot Isolation: snapshot STILL returns original pre-unmap bytes for block 1!
    let snap_blk1 = store
        .read_snapshot_sectors("pre-unmap", 128, 128)
        .await
        .unwrap();
    assert_eq!(snap_blk1.as_slice(), &pattern[VIRTUAL_BLOCK_SIZE..]);

    // 11. Flush to PFENC1 slabs (RPO=0) and verify ciphertext magic `PFE1` in SlabBackend!
    let slabs_written = store.flush_and_quiesce().await.unwrap();
    assert_eq!(slabs_written, 1);
    let keys = slab_backend.slab_keys();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].starts_with("luns/lun0/slabs/"));
    let raw_slab = slab_backend.get_raw_sync(&keys[0]).unwrap();
    assert_eq!(&raw_slab[0..4], &PFENC1_HEADER_MAGIC);

    // Read block 0 again now that it's served from PFENC1 slab via partial-frame decryption!
    let mut cdb_r_blk0 = [0u8; 16];
    cdb_r_blk0[0] = 0x88;
    cdb_r_blk0[2..10].copy_from_slice(&0u64.to_be_bytes());
    cdb_r_blk0[10..14].copy_from_slice(&128u32.to_be_bytes());
    let (s, blk0_from_slab) = init1.scsi_read_cmd(cdb_r_blk0, VIRTUAL_BLOCK_SIZE).await;
    assert_eq!(s, SCSI_STATUS_GOOD);
    assert_eq!(blk0_from_slab.as_slice(), &pattern[..VIRTUAL_BLOCK_SIZE]);

    // 12. Write new dirty block 2 to WAL (NOT flushed to slab), logout, then simulate crash!
    let blk2_data = vec![0xE7u8; VIRTUAL_BLOCK_SIZE];
    let mut cdb_w_blk2 = [0u8; 16];
    cdb_w_blk2[0] = 0x8A;
    cdb_w_blk2[1] = 0x08; // FUA -> fdatasync WAL!
    cdb_w_blk2[2..10].copy_from_slice(&256u64.to_be_bytes()); // LBA 256 (block 2)
    cdb_w_blk2[10..14].copy_from_slice(&128u32.to_be_bytes());
    assert_eq!(
        init1
            .scsi_write_cmd(cdb_w_blk2, &blk2_data, VIRTUAL_BLOCK_SIZE)
            .await,
        SCSI_STATUS_GOOD
    );

    // Logout releases exclusive RW lock so another initiator can connect cleanly
    init1.logout().await;
    // Give server a brief moment to clean up connection & release drop guard
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    {
        let mut init3 = TestInitiator::connect(handle.local_addr, 5).await;
        let st3 = init3
            .login_mutual_chap("iqn.2026-01.test:host3", &target_iqn, &chap, false)
            .await;
        assert_eq!(st3, LOGIN_SUCCESS);
        init3.logout().await;
    }

    handle.shutdown();
    drop(store);

    // 13. Simulate power-loss torn WAL tail & reopen CowPfencBlockStore!
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0x99, 0x00, 0x00, 0x00, 0xBA, 0xAD, 0xF0, 0x0D, 0x01, 0x02])
            .unwrap();
        f.sync_data().unwrap();
    }

    let reopened = CowPfencBlockStore::open(
        BlockStoreConfig::new("lun0", 8 * 1024 * 1024, Some(wal_path), dek),
        slab_backend.clone(),
    )
    .unwrap();
    let tele = reopened.telemetry().await;
    assert!(tele.replayed_wal_records >= 1);
    assert_eq!(tele.dirty_bytes, VIRTUAL_BLOCK_SIZE as u64);

    // Block 0 (from PFENC1 slab), Block 1 (unmapped -> zeros), Block 2 (recovered from WAL!)
    assert_eq!(
        reopened.read_sectors(0, 128).await.unwrap().as_slice(),
        &pattern[..VIRTUAL_BLOCK_SIZE]
    );
    assert!(reopened
        .read_sectors(128, 128)
        .await
        .unwrap()
        .iter()
        .all(|&b| b == 0));
    assert_eq!(
        reopened.read_sectors(256, 128).await.unwrap(),
        blk2_data
    );
    // Snapshot ALSO persisted across crash reopen!
    assert_eq!(
        reopened
            .read_snapshot_sectors("pre-unmap", 128, 128)
            .await
            .unwrap()
            .as_slice(),
        &pattern[VIRTUAL_BLOCK_SIZE..]
    );

    // 14. Slab compaction: write 4 blocks, flush to slab, unmap 3 of them (25% live), compact!
    for blk in 10u64..14 {
        let data = vec![(blk as u8) ^ 0x33; VIRTUAL_BLOCK_SIZE];
        reopened.write_sectors(blk * 128, &data, false).await.unwrap();
    }
    reopened.flush_and_quiesce().await.unwrap();
    let slabs_before = slab_backend.slab_count();
    assert!(slabs_before >= 2);
    // Unmap 3 of the 4 newly written blocks (leaving 1/4 = 25% live < 50% threshold)
    reopened.unmap_blocks(11 * 128, 3 * 128).await.unwrap();
    let compact_stats = reopened.compact_slabs(0.5).await.unwrap();
    assert!(compact_stats.slabs_reclaimed >= 1);
    assert!(compact_stats.live_blocks_migrated >= 1);
    // Verify surviving block 10 still reads back identically after compaction!
    let surviving = reopened.read_sectors(10 * 128, 128).await.unwrap();
    assert!(surviving.iter().all(|&b| b == (10u8 ^ 0x33)));
}

#[tokio::test]
async fn iscsi_4kn_logical_block_size_4096_reports_exact_capacity_and_round_trips_io() {
    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("lun4k.wal");
    let dek = [0x5Au8; 32];
    let slab_backend = Arc::new(MemorySlabBackend::new());
    let size_bytes: u64 = 64 * 1024 * 1024; // 64 MiB

    let mut cfg = BlockStoreConfig::new("lun4k", size_bytes, Some(wal_path), dek);
    cfg.sector_size = 4096;
    let store = Arc::new(CowPfencBlockStore::open(cfg, slab_backend.clone()).unwrap());
    assert_eq!(store.sector_size(), 4096);
    assert_eq!(store.total_sectors(), size_bytes / 4096);

    let target_iqn = "iqn.2026-01.io.planefs:lun4k".to_string();
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let handle = IscsiTargetServer::new(IscsiTargetConfig {
        bind_addr: bind,
        advertise_addr: None,
        targets: vec![TargetLunConfig {
            target_iqn: target_iqn.clone(),
            store: Arc::clone(&store),
            chap: None,
            allowed_initiators: Vec::new(),
            allowed_cidrs: Vec::new(),
        }],
    })
    .spawn()
    .await
    .unwrap();

    let mut client = TestInitiator::connect(handle.local_addr, 0x4B).await;
    let (st, _, _) = client
        .login_step(
            0,
            1,
            true,
            vec![
                ("InitiatorName".into(), "iqn.2026-01.test:4kn".into()),
                ("TargetName".into(), target_iqn.clone()),
                ("SessionType".into(), "Normal".into()),
                ("AuthMethod".into(), "None".into()),
            ],
        )
        .await;
    assert_eq!(st, LOGIN_SUCCESS);
    let (st, _, _) = client
        .login_step(
            1,
            3,
            true,
            vec![
                ("HeaderDigest".into(), "None".into()),
                ("DataDigest".into(), "None".into()),
                ("ImmediateData".into(), "Yes".into()),
                ("InitialR2T".into(), "No".into()),
                ("MaxRecvDataSegmentLength".into(), "262144".into()),
            ],
        )
        .await;
    assert_eq!(st, LOGIN_SUCCESS);

    // 1. READ CAPACITY (10): last_lba = 16383, logical block size = 4096
    let mut rc10 = [0u8; 16];
    rc10[0] = 0x25;
    let (status, cap10) = client.scsi_read_cmd(rc10, 8).await;
    assert_eq!(status, SCSI_STATUS_GOOD);
    assert_eq!(
        u32::from_be_bytes([cap10[0], cap10[1], cap10[2], cap10[3]]),
        (size_bytes / 4096 - 1) as u32
    );
    assert_eq!(
        u32::from_be_bytes([cap10[4], cap10[5], cap10[6], cap10[7]]),
        4096
    );

    // 2. READ CAPACITY (16): last_lba = 16383, logical = 4096, phys exponent = 0 (native 4Kn!)
    let mut rc16 = [0u8; 16];
    rc16[0] = 0x9E;
    rc16[1] = 0x10;
    rc16[10..14].copy_from_slice(&32u32.to_be_bytes());
    let (status, cap16) = client.scsi_read_cmd(rc16, 32).await;
    assert_eq!(status, SCSI_STATUS_GOOD);
    assert_eq!(
        u64::from_be_bytes(cap16[0..8].try_into().unwrap()),
        size_bytes / 4096 - 1
    );
    assert_eq!(
        u32::from_be_bytes([cap16[8], cap16[9], cap16[10], cap16[11]]),
        4096
    );
    assert_eq!(cap16[13], 0); // 2^0 * 4096 = 4096 physical block size!
    assert_eq!(cap16[14] & 0xC0, 0xC0); // LBPME=1, LBPRZ=1

    // 3. WRITE(10) + READ(10) 2x 4096-byte sectors (8 KiB) at LBA 17 (crosses inside block 1)
    let payload: Vec<u8> = (0..8192).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
    let mut wr10 = [0u8; 16];
    wr10[0] = 0x2A;
    wr10[2..6].copy_from_slice(&17u32.to_be_bytes());
    wr10[7..9].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(client.scsi_write_cmd(wr10, &payload, 8192).await, SCSI_STATUS_GOOD);

    let mut rd10 = [0u8; 16];
    rd10[0] = 0x28;
    rd10[2..6].copy_from_slice(&17u32.to_be_bytes());
    rd10[7..9].copy_from_slice(&2u16.to_be_bytes());
    let (rd_st, rd_data) = client.scsi_read_cmd(rd10, 8192).await;
    assert_eq!(rd_st, SCSI_STATUS_GOOD);
    assert_eq!(rd_data, payload);

    client.logout().await;
    handle.shutdown();
}

#[tokio::test]
async fn iscsi_streaming_wal_replay_handles_oversized_tail_and_background_flush_if_needed() {
    use std::fs::OpenOptions;
    use std::io::Write;

    let tmp = TempDir::new().unwrap();
    let wal_path = tmp.path().join("stream_lun.wal");
    let backend = Arc::new(MemorySlabBackend::new());
    let dek = [0x44u8; 32];

    let store = CowPfencBlockStore::open(
        BlockStoreConfig::new("stream_lun", 8 * 1024 * 1024, Some(wal_path.clone()), dek),
        backend.clone(),
    )
    .unwrap();

    // Write 4 x 64 KiB blocks (256 KiB dirty)
    let data = vec![0x9Au8; 4 * VIRTUAL_BLOCK_SIZE];
    store.write_sectors(0, &data, true).await.unwrap();

    // Below threshold (1 MiB) -> flush_if_needed is a fast no-op
    assert_eq!(store.flush_if_needed(1024 * 1024, 0.9).await.unwrap(), 0);
    assert_eq!(backend.slab_count(), 0);

    // Simulate crash with a corrupt 2 GiB record length appended to the WAL tail
    drop(store);
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        let bogus_len: u32 = 0x7FFF_FFFF;
        f.write_all(&bogus_len.to_le_bytes()).unwrap();
        f.write_all(&0xBAD0_C0DEu32.to_le_bytes()).unwrap();
        f.sync_data().unwrap();
    }

    // Reopen via streaming BufReader: zero OOM, truncates corrupt tail, recovers all 4 blocks!
    let recovered = CowPfencBlockStore::open(
        BlockStoreConfig::new("stream_lun", 8 * 1024 * 1024, Some(wal_path.clone()), dek),
        backend.clone(),
    )
    .unwrap();
    assert_eq!(recovered.telemetry().await.replayed_wal_records, 4);
    assert_eq!(
        recovered
            .read_sectors(0, (data.len() / 512) as u64)
            .await
            .unwrap(),
        data
    );

    // Above threshold (128 KiB) -> flush_if_needed flushes slab & compacts WAL back to 8 bytes!
    assert_eq!(recovered.flush_if_needed(128 * 1024, 0.9).await.unwrap(), 1);
    assert_eq!(backend.slab_count(), 1);
    assert_eq!(recovered.telemetry().await.dirty_bytes, 0);
    assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 8);
}
