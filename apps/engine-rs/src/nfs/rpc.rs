//! RFC 5531 ONC-RPC v2 framing (TCP Record Marking) + RFC 9289 RPC-with-TLS constants.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::nfs::xdr::{XdrDecoder, XdrEncoder, XdrError};

pub const RPC_VERSION_2: u32 = 2;

pub const MSG_CALL: u32 = 0;
pub const MSG_REPLY: u32 = 1;

pub const REPLY_ACCEPTED: u32 = 0;
pub const REPLY_DENIED: u32 = 1;

pub const ACCEPT_SUCCESS: u32 = 0;
pub const ACCEPT_PROG_UNAVAIL: u32 = 1;
pub const ACCEPT_PROG_MISMATCH: u32 = 2;
pub const ACCEPT_PROC_UNAVAIL: u32 = 3;
pub const ACCEPT_GARBAGE_ARGS: u32 = 4;
pub const ACCEPT_SYSTEM_ERR: u32 = 5;

pub const REJECT_RPC_MISMATCH: u32 = 0;
pub const REJECT_AUTH_ERROR: u32 = 1;

pub const AUTH_BADCRED: u32 = 1;
pub const AUTH_TOOWEAK: u32 = 5;

// ONC-RPC Auth Flavors
pub const AUTH_NONE: u32 = 0;
pub const AUTH_SYS: u32 = 1;
pub const AUTH_TLS: u32 = 7; // RFC 9289 RPC-with-TLS

pub const STARTTLS_VERIFIER: &[u8; 8] = b"STARTTLS";

// Program Numbers
pub const PROG_PORTMAP: u32 = 100_000;
pub const PROG_NFS: u32 = 100_003;
pub const PROG_MOUNT: u32 = 100_005;

pub const MAX_RPC_RECORD_BYTES: usize = 16 * 1024 * 1024;
const LAST_FRAG_BIT: u32 = 0x8000_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueAuth {
    pub flavor: u32,
    pub body: Vec<u8>,
}

impl OpaqueAuth {
    pub fn none() -> Self {
        Self {
            flavor: AUTH_NONE,
            body: Vec::new(),
        }
    }

    pub fn starttls() -> Self {
        Self {
            flavor: AUTH_NONE,
            body: STARTTLS_VERIFIER.to_vec(),
        }
    }

    pub fn encode(&self, enc: &mut XdrEncoder) {
        enc.write_u32(self.flavor);
        enc.write_opaque(&self.body);
    }

    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, XdrError> {
        let flavor = dec.read_u32()?;
        let body = dec.read_opaque()?.to_vec();
        Ok(Self { flavor, body })
    }
}

#[derive(Debug, Clone)]
pub struct RpcCall {
    pub xid: u32,
    pub rpcvers: u32,
    pub prog: u32,
    pub vers: u32,
    pub proc: u32,
    pub cred: OpaqueAuth,
    pub verf: OpaqueAuth,
    pub payload: Vec<u8>,
}

impl RpcCall {
    pub fn decode(raw: &[u8]) -> Result<Self, XdrError> {
        let mut dec = XdrDecoder::new(raw);
        let xid = dec.read_u32()?;
        let mtype = dec.read_u32()?;
        if mtype != MSG_CALL {
            return Err(XdrError::InvalidBool(mtype));
        }
        let rpcvers = dec.read_u32()?;
        let prog = dec.read_u32()?;
        let vers = dec.read_u32()?;
        let proc = dec.read_u32()?;
        let cred = OpaqueAuth::decode(&mut dec)?;
        let verf = OpaqueAuth::decode(&mut dec)?;
        let payload = dec.rest().to_vec();
        Ok(Self {
            xid,
            rpcvers,
            prog,
            vers,
            proc,
            cred,
            verf,
            payload,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut enc = XdrEncoder::with_capacity(64 + self.payload.len());
        enc.write_u32(self.xid);
        enc.write_u32(MSG_CALL);
        enc.write_u32(self.rpcvers);
        enc.write_u32(self.prog);
        enc.write_u32(self.vers);
        enc.write_u32(self.proc);
        self.cred.encode(&mut enc);
        self.verf.encode(&mut enc);
        enc.write_raw(&self.payload);
        enc.into_bytes()
    }
}

pub fn encode_reply_accepted(xid: u32, verf: &OpaqueAuth, accept_stat: u32, body: &[u8]) -> Vec<u8> {
    let mut enc = XdrEncoder::with_capacity(32 + body.len());
    enc.write_u32(xid);
    enc.write_u32(MSG_REPLY);
    enc.write_u32(REPLY_ACCEPTED);
    verf.encode(&mut enc);
    enc.write_u32(accept_stat);
    enc.write_raw(body);
    enc.into_bytes()
}

pub fn encode_reply_prog_mismatch(xid: u32, low: u32, high: u32) -> Vec<u8> {
    let mut body = XdrEncoder::with_capacity(8);
    body.write_u32(low);
    body.write_u32(high);
    encode_reply_accepted(xid, &OpaqueAuth::none(), ACCEPT_PROG_MISMATCH, body.as_slice())
}

pub fn encode_reply_auth_denied(xid: u32, auth_stat: u32) -> Vec<u8> {
    let mut enc = XdrEncoder::with_capacity(20);
    enc.write_u32(xid);
    enc.write_u32(MSG_REPLY);
    enc.write_u32(REPLY_DENIED);
    enc.write_u32(REJECT_AUTH_ERROR);
    enc.write_u32(auth_stat);
    enc.into_bytes()
}

/// Reads a single RFC 5531 TCP Record-Marked RPC message (reassembling multi-fragment records).
/// Returns `Ok(None)` on clean EOF.
pub async fn read_rpc_record<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut message = Vec::new();
    let mut first = true;
    loop {
        let mut hdr = [0u8; 4];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && first => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        first = false;
        let word = u32::from_be_bytes(hdr);
        let is_last = (word & LAST_FRAG_BIT) != 0;
        let frag_len = (word & !LAST_FRAG_BIT) as usize;
        if message.len().saturating_add(frag_len) > MAX_RPC_RECORD_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "RPC record exceeds max allowed size",
            ));
        }
        let start = message.len();
        message.resize(start + frag_len, 0);
        if frag_len > 0 {
            reader.read_exact(&mut message[start..]).await?;
        }
        if is_last {
            return Ok(Some(message));
        }
    }
}

/// Writes an RFC 5531 TCP Record-Marked RPC message and flushes the stream.
pub async fn write_rpc_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> std::io::Result<()> {
    let hdr = LAST_FRAG_BIT | ((payload.len() as u32) & !LAST_FRAG_BIT);
    writer.write_all(&hdr.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}
