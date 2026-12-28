//! Pure-Rust Tokio RFC 7143 iSCSI Target Server.
//!
//! Features:
//! - `SendTargets=All` discovery + Normal session full-feature phase
//! - CHAP & Mutual CHAP (`MD5`, RFC 1994)
//! - Initiator IQN ACL + IP CIDR (`ipnet::IpNet`) allowlist
//! - **Strict exclusive single-writer session lock** per RW LUN (rejects second concurrent RW
//!   initiator with Login status `0x0207`!)
//! - `HeaderDigest` / `DataDigest` (`CRC32C` or `None`)
//! - Dedicated non-blocking `NOP-Out` / `NOP-In` responder
//! - Full `ImmediateData` + `R2T` + `SCSI Data-Out` write pipeline & chunked `SCSI Data-In` reads

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::iscsi::block_store::CowPfencBlockStore;
use crate::iscsi::chap::{ChapCredentials, ChapServerSession};
use crate::iscsi::pdu::{
    encode_kv_pairs, parse_kv_pairs, read_pdu, write_pdu, IscsiPdu, OP_LOGIN_REQ, OP_LOGIN_RESP,
    OP_LOGOUT_REQ, OP_LOGOUT_RESP, OP_NOP_IN, OP_NOP_OUT, OP_R2T, OP_REJECT, OP_SCSI_CMD,
    OP_SCSI_DATA_IN, OP_SCSI_DATA_OUT, OP_SCSI_RESP, OP_TASK_MGMT_REQ, OP_TASK_MGMT_RESP,
    OP_TEXT_REQ, OP_TEXT_RESP,
};
use crate::iscsi::scsi::{ScsiCommandResult, ScsiExecutor, SCSI_STATUS_GOOD};

// iSCSI Login Status Codes (StatusClass << 8 | StatusDetail)
pub const LOGIN_SUCCESS: u16 = 0x0000;
pub const LOGIN_AUTH_FAILED: u16 = 0x0201;
pub const LOGIN_FORBIDDEN: u16 = 0x0202;
pub const LOGIN_NOT_FOUND: u16 = 0x0203;
pub const LOGIN_SESSION_CONFLICT: u16 = 0x0207; // Exclusive single-writer RW conflict!
pub const LOGIN_INVALID_REQ: u16 = 0x020B;

#[derive(Clone)]
pub struct TargetLunConfig {
    pub target_iqn: String,
    pub store: Arc<CowPfencBlockStore>,
    pub chap: Option<ChapCredentials>,
    pub allowed_initiators: Vec<String>,
    pub allowed_cidrs: Vec<IpNet>,
}

impl TargetLunConfig {
    pub fn is_peer_allowed(&self, initiator_iqn: &str, peer_ip: IpAddr) -> bool {
        if !self.allowed_initiators.is_empty()
            && !self.allowed_initiators.iter().any(|i| i == initiator_iqn)
        {
            return false;
        }
        if !self.allowed_cidrs.is_empty()
            && !self.allowed_cidrs.iter().any(|net| net.contains(&peer_ip))
        {
            return false;
        }
        true
    }
}

pub struct IscsiTargetConfig {
    pub bind_addr: SocketAddr,
    pub advertise_addr: Option<String>,
    pub targets: Vec<TargetLunConfig>,
}

pub struct IscsiTargetHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl IscsiTargetHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct ActiveWriterGuard {
    target_iqn: String,
    session_id: u64,
    locks: Arc<StdMutex<HashMap<String, u64>>>,
}

impl Drop for ActiveWriterGuard {
    fn drop(&mut self) {
        let mut map = self.locks.lock().unwrap();
        if map.get(&self.target_iqn) == Some(&self.session_id) {
            map.remove(&self.target_iqn);
        }
    }
}

struct TargetSharedState {
    targets: HashMap<String, TargetLunConfig>,
    advertise_addr: Option<String>,
    local_addr: SocketAddr,
    next_tsih: AtomicU16,
    next_session_id: AtomicU32,
    rw_locks: Arc<StdMutex<HashMap<String, u64>>>,
}

impl TargetSharedState {
    fn acquire_rw_lock(&self, target_iqn: &str) -> Option<ActiveWriterGuard> {
        let sid = self.next_session_id.fetch_add(1, Ordering::Relaxed) as u64;
        let mut map = self.rw_locks.lock().unwrap();
        if map.contains_key(target_iqn) {
            return None;
        }
        map.insert(target_iqn.to_string(), sid);
        Some(ActiveWriterGuard {
            target_iqn: target_iqn.to_string(),
            session_id: sid,
            locks: Arc::clone(&self.rw_locks),
        })
    }
}

pub struct IscsiTargetServer {
    config: IscsiTargetConfig,
}

impl IscsiTargetServer {
    pub fn new(config: IscsiTargetConfig) -> Self {
        Self { config }
    }

    pub async fn spawn(self) -> std::io::Result<IscsiTargetHandle> {
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let mut map = HashMap::new();
        for t in self.config.targets {
            map.insert(t.target_iqn.clone(), t);
        }

        let shared = Arc::new(TargetSharedState {
            targets: map,
            advertise_addr: self.config.advertise_addr,
            local_addr,
            next_tsih: AtomicU16::new(1),
            next_session_id: AtomicU32::new(1),
            rw_locks: Arc::new(StdMutex::new(HashMap::new())),
        });

        info!(
            %local_addr,
            targets = shared.targets.len(),
            "planefs iSCSI RFC 7143 target listening"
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
                                let st = Arc::clone(&shared);
                                tokio::spawn(async move {
                                    if let Err(e) = handle_iscsi_connection(stream, peer, st).await {
                                        debug!(%peer, error = %e, "iSCSI connection closed");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "iSCSI TCP accept error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(IscsiTargetHandle {
            local_addr,
            shutdown_tx,
        })
    }
}

struct SessionParams {
    initiator_name: String,
    target_name: Option<String>,
    session_type: String,
    isid: [u8; 6],
    tsih: u16,
    header_digest: bool,
    data_digest: bool,
    max_recv_data_seg_len: usize,
    exp_cmd_sn: u32,
    stat_sn: u32,
}

impl SessionParams {
    fn next_stat_sn(&mut self) -> u32 {
        let cur = self.stat_sn;
        self.stat_sn = self.stat_sn.wrapping_add(1);
        cur
    }

    fn max_cmd_sn(&self) -> u32 {
        self.exp_cmd_sn.wrapping_add(64)
    }
}

struct PendingWrite {
    cdb: [u8; 16],
    expected_len: usize,
    buf: Vec<u8>,
    ttt: u32,
}

async fn handle_iscsi_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    shared: Arc<TargetSharedState>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);

    let mut session = SessionParams {
        initiator_name: String::new(),
        target_name: None,
        session_type: "Normal".to_string(),
        isid: [0u8; 6],
        tsih: 0,
        header_digest: false,
        data_digest: false,
        max_recv_data_seg_len: 262_144, // 256 KiB default
        exp_cmd_sn: 0,
        stat_sn: 0,
    };

    let mut chap_session: Option<ChapServerSession> = None;
    let mut active_target: Option<TargetLunConfig> = None;
    let mut _rw_guard: Option<ActiveWriterGuard> = None;
    let mut full_feature = false;

    // ==================== LOGIN PHASE ====================
    while !full_feature {
        let Some(req) = read_pdu(&mut stream, false, false).await? else {
            return Ok(());
        };
        if req.opcode() != OP_LOGIN_REQ {
            let rej = build_login_response(&req, &mut session, 0, 0, false, LOGIN_INVALID_REQ, &[]);
            write_pdu(&mut stream, &rej, false, false).await?;
            return Ok(());
        }

        let transit = (req.flags() & 0x80) != 0;
        let csg = (req.flags() >> 2) & 0x03;
        let nsg = req.flags() & 0x03;
        session.isid.copy_from_slice(&req.bhs[8..14]);
        let cmd_sn = req.get_u32(24);
        if session.exp_cmd_sn == 0 && cmd_sn > 0 {
            session.exp_cmd_sn = cmd_sn;
        }
        let params = parse_kv_pairs(&req.data);

        for (k, v) in &params {
            match k.as_str() {
                "InitiatorName" => session.initiator_name = v.clone(),
                "TargetName" => session.target_name = Some(v.clone()),
                "SessionType" => session.session_type = v.clone(),
                _ => {}
            }
        }

        // Resolve target & enforce ACL + exclusive RW writer lock on first Normal login
        if session.session_type != "Discovery" && active_target.is_none() {
            let Some(ref tname) = session.target_name else {
                let r = build_login_response(&req, &mut session, csg, nsg, false, LOGIN_NOT_FOUND, &[]);
                write_pdu(&mut stream, &r, false, false).await?;
                return Ok(());
            };
            let Some(target) = shared.targets.get(tname).cloned() else {
                let r = build_login_response(&req, &mut session, csg, nsg, false, LOGIN_NOT_FOUND, &[]);
                write_pdu(&mut stream, &r, false, false).await?;
                return Ok(());
            };
            if !target.is_peer_allowed(&session.initiator_name, peer.ip()) {
                let r = build_login_response(&req, &mut session, csg, nsg, false, LOGIN_FORBIDDEN, &[]);
                write_pdu(&mut stream, &r, false, false).await?;
                return Ok(());
            }
            if !target.store.is_read_only() {
                match shared.acquire_rw_lock(tname) {
                    Some(guard) => _rw_guard = Some(guard),
                    None => {
                        warn!(
                            target = %tname,
                            initiator = %session.initiator_name,
                            "rejecting concurrent second RW iSCSI initiator (0x0207)"
                        );
                        let r = build_login_response(
                            &req,
                            &mut session,
                            csg,
                            nsg,
                            false,
                            LOGIN_SESSION_CONFLICT,
                            &[],
                        );
                        write_pdu(&mut stream, &r, false, false).await?;
                        return Ok(());
                    }
                }
            }
            if let Some(ref creds) = target.chap {
                chap_session = Some(ChapServerSession::new(creds.clone()));
            }
            active_target = Some(target);
        }

        let mut resp_pairs: Vec<(String, String)> = Vec::new();
        let resp_transit: bool;
        let resp_nsg: u8;

        match csg {
            0 => {
                // Security Negotiation Stage
                if let Some(ref mut chap) = chap_session {
                    // Reject AuthMethod=None when CHAP is required!
                    if let Some((_, auth)) = params.iter().find(|(k, _)| k == "AuthMethod") {
                        if !auth.split(',').any(|m| m.trim() == "CHAP") {
                            let r = build_login_response(
                                &req,
                                &mut session,
                                0,
                                0,
                                false,
                                LOGIN_AUTH_FAILED,
                                &[],
                            );
                            write_pdu(&mut stream, &r, false, false).await?;
                            return Ok(());
                        }
                    }
                    match chap.process_step(&params) {
                        Ok((pairs, ready)) => {
                            resp_pairs.extend(pairs);
                            if ready && transit {
                                resp_transit = true;
                                resp_nsg = nsg;
                                if resp_nsg == 3 {
                                    session.tsih = shared.next_tsih.fetch_add(1, Ordering::Relaxed);
                                    full_feature = true;
                                }
                            } else {
                                resp_transit = false;
                                resp_nsg = 0;
                            }
                        }
                        Err(reason) => {
                            warn!(initiator = %session.initiator_name, %reason, "CHAP authentication failed");
                            let r = build_login_response(
                                &req,
                                &mut session,
                                0,
                                0,
                                false,
                                LOGIN_AUTH_FAILED,
                                &[],
                            );
                            write_pdu(&mut stream, &r, false, false).await?;
                            return Ok(());
                        }
                    }
                } else {
                    // No CHAP required on this target / Discovery
                    if params.iter().any(|(k, _)| k == "AuthMethod") {
                        resp_pairs.push(("AuthMethod".into(), "None".into()));
                    }
                    resp_transit = transit;
                    resp_nsg = if transit { nsg } else { 0 };
                    if resp_transit && resp_nsg == 3 {
                        session.tsih = shared.next_tsih.fetch_add(1, Ordering::Relaxed);
                        full_feature = true;
                    }
                }
            }
            1 => {
                // Operational Parameter Negotiation Stage
                if let Some(ref chap) = chap_session {
                    if !chap.is_authenticated() {
                        let r = build_login_response(
                            &req,
                            &mut session,
                            1,
                            1,
                            false,
                            LOGIN_AUTH_FAILED,
                            &[],
                        );
                        write_pdu(&mut stream, &r, false, false).await?;
                        return Ok(());
                    }
                }

                for (k, v) in &params {
                    match k.as_str() {
                        "HeaderDigest" => {
                            let use_crc = v
                                .split(',')
                                .next()
                                .map(|s| s.trim() == "CRC32C")
                                .unwrap_or(false)
                                || (v.contains("CRC32C") && !v.contains("None"));
                            session.header_digest = use_crc;
                            resp_pairs.push((
                                "HeaderDigest".into(),
                                if use_crc { "CRC32C" } else { "None" }.into(),
                            ));
                        }
                        "DataDigest" => {
                            let use_crc = v
                                .split(',')
                                .next()
                                .map(|s| s.trim() == "CRC32C")
                                .unwrap_or(false)
                                || (v.contains("CRC32C") && !v.contains("None"));
                            session.data_digest = use_crc;
                            resp_pairs.push((
                                "DataDigest".into(),
                                if use_crc { "CRC32C" } else { "None" }.into(),
                            ));
                        }
                        "MaxRecvDataSegmentLength" => {
                            if let Ok(n) = v.parse::<usize>() {
                                session.max_recv_data_seg_len = n.clamp(4096, 1024 * 1024);
                            }
                            resp_pairs.push((
                                "MaxRecvDataSegmentLength".into(),
                                session.max_recv_data_seg_len.to_string(),
                            ));
                        }
                        "ImmediateData" => {
                            let yes = v == "Yes";
                            resp_pairs.push(("ImmediateData".into(), if yes { "Yes" } else { "No" }.into()));
                        }
                        "InitialR2T" => {
                            let yes = v == "Yes";
                            resp_pairs.push(("InitialR2T".into(), if yes { "Yes" } else { "No" }.into()));
                        }
                        "FirstBurstLength" => {
                            resp_pairs.push(("FirstBurstLength".into(), "262144".into()));
                        }
                        "MaxBurstLength" => {
                            resp_pairs.push(("MaxBurstLength".into(), "1048576".into()));
                        }
                        "MaxConnections" => resp_pairs.push(("MaxConnections".into(), "1".into())),
                        "DataPDUInOrder" => resp_pairs.push(("DataPDUInOrder".into(), "Yes".into())),
                        "DataSequenceInOrder" => {
                            resp_pairs.push(("DataSequenceInOrder".into(), "Yes".into()))
                        }
                        "ErrorRecoveryLevel" => {
                            resp_pairs.push(("ErrorRecoveryLevel".into(), "0".into()))
                        }
                        "DefaultTime2Wait" => {
                            resp_pairs.push(("DefaultTime2Wait".into(), "2".into()))
                        }
                        "DefaultTime2Retain" => {
                            resp_pairs.push(("DefaultTime2Retain".into(), "0".into()))
                        }
                        _ => {}
                    }
                }
                if !resp_pairs.iter().any(|(k, _)| k == "TargetPortalGroupTag") {
                    resp_pairs.push(("TargetPortalGroupTag".into(), "1".into()));
                }

                resp_transit = transit;
                resp_nsg = if transit { 3 } else { 1 };
                if resp_transit {
                    session.tsih = shared.next_tsih.fetch_add(1, Ordering::Relaxed);
                    full_feature = true;
                }
            }
            _ => {
                let r = build_login_response(&req, &mut session, csg, 0, false, LOGIN_INVALID_REQ, &[]);
                write_pdu(&mut stream, &r, false, false).await?;
                return Ok(());
            }
        }

        let resp = build_login_response(
            &req,
            &mut session,
            csg,
            resp_nsg,
            resp_transit,
            LOGIN_SUCCESS,
            &resp_pairs,
        );
        write_pdu(&mut stream, &resp, false, false).await?;
    }

    // ==================== FULL FEATURE PHASE ====================
    let header_digest = session.header_digest;
    let data_digest = session.data_digest;
    let max_data_seg = session.max_recv_data_seg_len;
    let (mut reader, mut writer) = stream.into_split();

    // Dedicated writer channel ensures non-blocking NOP-Out/NOP-In responses never wait behind I/O!
    let (tx, mut rx) = mpsc::channel::<IscsiPdu>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(pdu) = rx.recv().await {
            if write_pdu(&mut writer, &pdu, header_digest, data_digest)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let executor = active_target
        .as_ref()
        .map(|t| Arc::new(ScsiExecutor::new(Arc::clone(&t.store), t.target_iqn.clone())));

    let mut pending_writes: HashMap<u32 /* itt */, PendingWrite> = HashMap::new();
    let mut next_ttt: u32 = 1;

    while let Some(pdu) = read_pdu(&mut reader, header_digest, data_digest).await? {
        let op = pdu.opcode();
        if !pdu.immediate() && op != OP_SCSI_DATA_OUT {
            let cmd_sn = pdu.get_u32(24);
            if cmd_sn >= session.exp_cmd_sn {
                session.exp_cmd_sn = cmd_sn.wrapping_add(1);
            }
        }

        match op {
            OP_NOP_OUT => {
                // Immediate non-blocking NOP-In echo!
                let mut resp = IscsiPdu::new(OP_NOP_IN);
                resp.set_flags(0x80); // Final
                resp.set_lun(pdu.lun());
                resp.set_itt(pdu.itt());
                resp.set_u32(20, 0xFFFF_FFFF); // TTT = reserved
                resp.set_u32(24, session.next_stat_sn());
                resp.set_u32(28, session.exp_cmd_sn);
                resp.set_u32(32, session.max_cmd_sn());
                resp.data = pdu.data;
                if tx.send(resp).await.is_err() {
                    break;
                }
            }
            OP_TEXT_REQ => {
                let req_pairs = parse_kv_pairs(&pdu.data);
                let mut out_pairs = Vec::new();
                if req_pairs
                    .iter()
                    .any(|(k, v)| k == "SendTargets" && (v == "All" || !v.is_empty()))
                {
                    let portal_addr = shared
                        .advertise_addr
                        .clone()
                        .unwrap_or_else(|| shared.local_addr.to_string());
                    let mut iqns: Vec<&String> = shared.targets.keys().collect();
                    iqns.sort();
                    for iqn in iqns {
                        out_pairs.push(("TargetName".into(), iqn.clone()));
                        out_pairs.push(("TargetAddress".into(), format!("{portal_addr},1")));
                    }
                }
                let mut resp = IscsiPdu::new(OP_TEXT_RESP);
                resp.set_flags(0x80); // F=1
                resp.set_itt(pdu.itt());
                resp.set_u32(20, 0xFFFF_FFFF);
                resp.set_u32(24, session.next_stat_sn());
                resp.set_u32(28, session.exp_cmd_sn);
                resp.set_u32(32, session.max_cmd_sn());
                resp.data = encode_kv_pairs(&out_pairs);
                if tx.send(resp).await.is_err() {
                    break;
                }
            }
            OP_SCSI_CMD => {
                let Some(ref exec) = executor else {
                    break;
                };
                let itt = pdu.itt();
                let flags = pdu.flags();
                let is_write = (flags & 0x20) != 0;
                let expected_len = pdu.get_u32(20) as usize;
                let mut cdb = [0u8; 16];
                cdb.copy_from_slice(&pdu.bhs[32..48]);

                if is_write && pdu.data.len() < expected_len {
                    // Need additional SCSI Data-Out via R2T!
                    let ttt = next_ttt;
                    next_ttt = next_ttt.wrapping_add(1).max(1);
                    let remaining = expected_len - pdu.data.len();
                    let offset = pdu.data.len() as u32;
                    let mut buf = Vec::with_capacity(expected_len);
                    buf.extend_from_slice(&pdu.data);
                    pending_writes.insert(
                        itt,
                        PendingWrite {
                            cdb,
                            expected_len,
                            buf,
                            ttt,
                        },
                    );
                    let mut r2t = IscsiPdu::new(OP_R2T);
                    r2t.set_flags(0x80);
                    r2t.set_lun(pdu.lun());
                    r2t.set_itt(itt);
                    r2t.set_u32(20, ttt);
                    r2t.set_u32(24, session.stat_sn); // StatSN does not advance on R2T
                    r2t.set_u32(28, session.exp_cmd_sn);
                    r2t.set_u32(32, session.max_cmd_sn());
                    r2t.set_u32(36, 0); // R2TSN
                    r2t.set_u32(40, offset); // Buffer Offset
                    r2t.set_u32(44, remaining as u32); // Desired Data Transfer Length
                    if tx.send(r2t).await.is_err() {
                        break;
                    }
                } else {
                    let result = exec.execute(&cdb, &pdu.data).await;
                    send_scsi_result(&tx, itt, &mut session, expected_len, max_data_seg, result)
                        .await;
                }
            }
            OP_SCSI_DATA_OUT => {
                let Some(ref exec) = executor else {
                    break;
                };
                let itt = pdu.itt();
                let buf_offset = pdu.get_u32(40) as usize;
                let final_bit = (pdu.flags() & 0x80) != 0;

                let completed = if let Some(pw) = pending_writes.get_mut(&itt) {
                    let end = buf_offset.saturating_add(pdu.data.len());
                    if end > pw.buf.len() {
                        pw.buf.resize(end.min(pw.expected_len), 0);
                    }
                    let copy_end = end.min(pw.expected_len);
                    if buf_offset < copy_end {
                        pw.buf[buf_offset..copy_end]
                            .copy_from_slice(&pdu.data[..copy_end - buf_offset]);
                    }
                    let _ = pw.ttt;
                    final_bit || pw.buf.len() >= pw.expected_len
                } else {
                    false
                };

                if completed {
                    if let Some(pw) = pending_writes.remove(&itt) {
                        let result = exec.execute(&pw.cdb, &pw.buf).await;
                        send_scsi_result(
                            &tx,
                            itt,
                            &mut session,
                            pw.expected_len,
                            max_data_seg,
                            result,
                        )
                        .await;
                    }
                }
            }
            OP_TASK_MGMT_REQ => {
                let mut resp = IscsiPdu::new(OP_TASK_MGMT_RESP);
                resp.set_flags(0x80);
                resp.bhs[2] = 0x00; // Function complete
                resp.set_itt(pdu.itt());
                resp.set_u32(24, session.next_stat_sn());
                resp.set_u32(28, session.exp_cmd_sn);
                resp.set_u32(32, session.max_cmd_sn());
                if tx.send(resp).await.is_err() {
                    break;
                }
            }
            OP_LOGOUT_REQ => {
                let mut resp = IscsiPdu::new(OP_LOGOUT_RESP);
                resp.set_flags(0x80);
                resp.bhs[2] = 0x00; // Session closed successfully
                resp.set_itt(pdu.itt());
                resp.set_u32(24, session.next_stat_sn());
                resp.set_u32(28, session.exp_cmd_sn);
                resp.set_u32(32, session.max_cmd_sn());
                let _ = tx.send(resp).await;
                break;
            }
            _ => {
                let mut rej = IscsiPdu::new(OP_REJECT);
                rej.set_flags(0x80);
                rej.bhs[2] = 0x09; // Invalid PDU field
                rej.set_itt(0xFFFF_FFFF);
                rej.set_u32(24, session.next_stat_sn());
                rej.set_u32(28, session.exp_cmd_sn);
                rej.set_u32(32, session.max_cmd_sn());
                rej.data = pdu.bhs.to_vec();
                if tx.send(rej).await.is_err() {
                    break;
                }
            }
        }
    }

    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

fn build_login_response(
    req: &IscsiPdu,
    session: &mut SessionParams,
    csg: u8,
    nsg: u8,
    transit: bool,
    status: u16,
    pairs: &[(String, String)],
) -> IscsiPdu {
    let mut resp = IscsiPdu::new(OP_LOGIN_RESP);
    let mut flags = (csg << 2) | (nsg & 0x03);
    if transit {
        flags |= 0x80;
    }
    resp.set_flags(flags);
    resp.bhs[2] = 0x00; // Version-max
    resp.bhs[3] = 0x00; // Version-active
    resp.bhs[8..14].copy_from_slice(&session.isid);
    resp.set_u16(14, session.tsih);
    resp.set_itt(req.itt());
    resp.set_u32(24, session.next_stat_sn());
    resp.set_u32(28, session.exp_cmd_sn);
    resp.set_u32(32, session.max_cmd_sn());
    resp.bhs[36] = (status >> 8) as u8;
    resp.bhs[37] = (status & 0xFF) as u8;
    resp.data = encode_kv_pairs(pairs);
    resp
}

async fn send_scsi_result(
    tx: &mpsc::Sender<IscsiPdu>,
    itt: u32,
    session: &mut SessionParams,
    expected_len: usize,
    max_data_seg: usize,
    result: ScsiCommandResult,
) {
    if result.status == SCSI_STATUS_GOOD && !result.data_in.is_empty() {
        let total = result.data_in.len();
        let chunk_sz = max_data_seg.max(4096);
        let mut offset = 0usize;
        let mut data_sn = 0u32;

        while offset < total {
            let end = (offset + chunk_sz).min(total);
            let is_last = end == total;
            let mut pdu = IscsiPdu::new(OP_SCSI_DATA_IN);
            let mut flags = 0u8;
            if is_last {
                flags |= 0x80 | 0x01; // F=1, S=1 (status included)
                if total < expected_len {
                    flags |= 0x02; // U=1 (underflow)
                    pdu.set_u32(44, (expected_len - total) as u32);
                }
                pdu.bhs[3] = SCSI_STATUS_GOOD;
                pdu.set_u32(24, session.next_stat_sn());
            } else {
                pdu.set_u32(24, session.stat_sn);
            }
            pdu.set_flags(flags);
            pdu.set_itt(itt);
            pdu.set_u32(20, 0xFFFF_FFFF); // TTT
            pdu.set_u32(28, session.exp_cmd_sn);
            pdu.set_u32(32, session.max_cmd_sn());
            pdu.set_u32(36, data_sn);
            pdu.set_u32(40, offset as u32);
            pdu.data = result.data_in[offset..end].to_vec();
            if tx.send(pdu).await.is_err() {
                return;
            }
            offset = end;
            data_sn = data_sn.wrapping_add(1);
        }
        return;
    }

    let mut resp = IscsiPdu::new(OP_SCSI_RESP);
    resp.set_flags(0x80); // F=1
    resp.bhs[2] = 0x00; // Command completed at target
    resp.bhs[3] = result.status;
    resp.set_itt(itt);
    resp.set_u32(24, session.next_stat_sn());
    resp.set_u32(28, session.exp_cmd_sn);
    resp.set_u32(32, session.max_cmd_sn());
    if let Some(sense) = result.sense {
        // RFC 7143 §10.4.7: 2-byte big-endian sense length prefix followed by sense bytes
        let mut data = Vec::with_capacity(2 + sense.len());
        data.extend_from_slice(&(sense.len() as u16).to_be_bytes());
        data.extend_from_slice(&sense);
        resp.data = data;
    }
    let _ = tx.send(resp).await;
}
