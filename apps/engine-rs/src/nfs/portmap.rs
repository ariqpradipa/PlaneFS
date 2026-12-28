//! Optional RFC 1833 `PORTMAP v2` (`PROG = 100000`, `VERS = 2`) TCP & UDP responder.
//!
//! Answers `PMAPPROC_GETPORT (3)` with the configured NFS/MOUNT port (default `2049`) so
//! Windows Client for NFS and VMware ESXi NFSv3 work out of the box when enabled.

use std::net::SocketAddr;

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::nfs::rpc::{
    encode_reply_accepted, encode_reply_prog_mismatch, read_rpc_record, write_rpc_record,
    OpaqueAuth, RpcCall, ACCEPT_PROC_UNAVAIL, ACCEPT_PROG_UNAVAIL, ACCEPT_SUCCESS, PROG_MOUNT,
    PROG_NFS, PROG_PORTMAP,
};
use crate::nfs::xdr::{XdrDecoder, XdrEncoder};

pub const PORTMAP_VERS: u32 = 2;
pub const PMAPPROC_NULL: u32 = 0;
pub const PMAPPROC_GETPORT: u32 = 3;
pub const PMAPPROC_DUMP: u32 = 4;

pub const IPPROTO_TCP: u32 = 6;
pub const IPPROTO_UDP: u32 = 17;

pub fn handle_portmap_rpc(raw: &[u8], nfs_port: u16) -> Option<Vec<u8>> {
    let call = RpcCall::decode(raw).ok()?;
    if call.prog != PROG_PORTMAP {
        return Some(encode_reply_accepted(
            call.xid,
            &OpaqueAuth::none(),
            ACCEPT_PROG_UNAVAIL,
            &[],
        ));
    }
    if call.vers != PORTMAP_VERS {
        return Some(encode_reply_prog_mismatch(
            call.xid,
            PORTMAP_VERS,
            PORTMAP_VERS,
        ));
    }

    match call.proc {
        PMAPPROC_NULL => Some(encode_reply_accepted(
            call.xid,
            &OpaqueAuth::none(),
            ACCEPT_SUCCESS,
            &[],
        )),
        PMAPPROC_GETPORT => {
            let mut dec = XdrDecoder::new(&call.payload);
            let prog = dec.read_u32().unwrap_or(0);
            let vers = dec.read_u32().unwrap_or(0);
            let prot = dec.read_u32().unwrap_or(0);
            let _port = dec.read_u32().unwrap_or(0);

            let resolved_port: u32 = match (prog, vers, prot) {
                (PROG_NFS, 3, IPPROTO_TCP)
                | (PROG_MOUNT, 3, IPPROTO_TCP)
                | (PROG_NFS, 3, 0)
                | (PROG_MOUNT, 3, 0) => nfs_port as u32,
                (PROG_PORTMAP, 2, _) => 111,
                _ => 0,
            };

            let mut enc = XdrEncoder::with_capacity(4);
            enc.write_u32(resolved_port);
            Some(encode_reply_accepted(
                call.xid,
                &OpaqueAuth::none(),
                ACCEPT_SUCCESS,
                enc.as_slice(),
            ))
        }
        PMAPPROC_DUMP => {
            let mut enc = XdrEncoder::with_capacity(64);
            for (prog, vers) in [(PROG_NFS, 3u32), (PROG_MOUNT, 3u32)] {
                enc.write_bool(true); // value follows
                enc.write_u32(prog);
                enc.write_u32(vers);
                enc.write_u32(IPPROTO_TCP);
                enc.write_u32(nfs_port as u32);
            }
            enc.write_bool(false); // end of list
            Some(encode_reply_accepted(
                call.xid,
                &OpaqueAuth::none(),
                ACCEPT_SUCCESS,
                enc.as_slice(),
            ))
        }
        _ => Some(encode_reply_accepted(
            call.xid,
            &OpaqueAuth::none(),
            ACCEPT_PROC_UNAVAIL,
            &[],
        )),
    }
}

pub struct PortmapHandle {
    pub tcp_addr: SocketAddr,
    pub udp_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
}

impl PortmapHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Spawns a PORTMAP v2 TCP (and optional UDP) responder answering GETPORT for NFSv3 & MOUNTv3.
pub async fn spawn_portmap_server(
    tcp_bind: SocketAddr,
    udp_bind: Option<SocketAddr>,
    nfs_port: u16,
) -> std::io::Result<PortmapHandle> {
    let tcp_listener = TcpListener::bind(tcp_bind).await?;
    let tcp_addr = tcp_listener.local_addr()?;

    let udp_socket = match udp_bind {
        Some(addr) => Some(UdpSocket::bind(addr).await?),
        None => None,
    };
    let udp_addr = udp_socket.as_ref().and_then(|s| s.local_addr().ok());

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // TCP task
    let mut tcp_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tcp_rx.changed() => {
                    if *tcp_rx.borrow() {
                        break;
                    }
                }
                accept_res = tcp_listener.accept() => {
                    match accept_res {
                        Ok((mut stream, peer)) => {
                            debug!(%peer, "portmap TCP connection");
                            tokio::spawn(async move {
                                while let Ok(Some(req)) = read_rpc_record(&mut stream).await {
                                    if let Some(reply) = handle_portmap_rpc(&req, nfs_port) {
                                        if write_rpc_record(&mut stream, &reply).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "portmap TCP accept error");
                            break;
                        }
                    }
                }
            }
        }
    });

    // Optional UDP task
    if let Some(sock) = udp_socket {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv_res = sock.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((n, peer)) => {
                                if let Some(reply) = handle_portmap_rpc(&buf[..n], nfs_port) {
                                    let _ = sock.send_to(&reply, peer).await;
                                }
                            }
                            Err(e) => {
                                warn!(error = %e, "portmap UDP recv error");
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    Ok(PortmapHandle {
        tcp_addr,
        udp_addr,
        shutdown_tx,
    })
}
