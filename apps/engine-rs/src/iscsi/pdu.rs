//! RFC 7143 iSCSI PDU (48-byte BHS + Data Segment + optional CRC32C HeaderDigest/DataDigest).

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const BHS_SIZE: usize = 48;
pub const MAX_PDU_DATA_BYTES: usize = 16 * 1024 * 1024;

// Initiator -> Target Opcodes (lower 6 bits of BHS[0])
pub const OP_NOP_OUT: u8 = 0x00;
pub const OP_SCSI_CMD: u8 = 0x01;
pub const OP_TASK_MGMT_REQ: u8 = 0x02;
pub const OP_LOGIN_REQ: u8 = 0x03;
pub const OP_TEXT_REQ: u8 = 0x04;
pub const OP_SCSI_DATA_OUT: u8 = 0x05;
pub const OP_LOGOUT_REQ: u8 = 0x06;
pub const OP_SNACK_REQ: u8 = 0x10;

// Target -> Initiator Opcodes
pub const OP_NOP_IN: u8 = 0x20;
pub const OP_SCSI_RESP: u8 = 0x21;
pub const OP_TASK_MGMT_RESP: u8 = 0x22;
pub const OP_LOGIN_RESP: u8 = 0x23;
pub const OP_TEXT_RESP: u8 = 0x24;
pub const OP_SCSI_DATA_IN: u8 = 0x25;
pub const OP_LOGOUT_RESP: u8 = 0x26;
pub const OP_R2T: u8 = 0x31;
pub const OP_REJECT: u8 = 0x3F;

#[derive(Debug, Clone)]
pub struct IscsiPdu {
    pub bhs: [u8; BHS_SIZE],
    pub ahs: Vec<u8>,
    pub data: Vec<u8>,
}

impl IscsiPdu {
    pub fn new(opcode: u8) -> Self {
        let mut bhs = [0u8; BHS_SIZE];
        bhs[0] = opcode;
        Self {
            bhs,
            ahs: Vec::new(),
            data: Vec::new(),
        }
    }

    pub fn opcode(&self) -> u8 {
        self.bhs[0] & 0x3F
    }

    pub fn immediate(&self) -> bool {
        (self.bhs[0] & 0x40) != 0
    }

    pub fn flags(&self) -> u8 {
        self.bhs[1]
    }

    pub fn set_flags(&mut self, flags: u8) {
        self.bhs[1] = flags;
    }

    pub fn data_segment_len(&self) -> usize {
        ((self.bhs[5] as usize) << 16)
            | ((self.bhs[6] as usize) << 8)
            | (self.bhs[7] as usize)
    }

    pub fn set_data_segment_len(&mut self, len: usize) {
        self.bhs[5] = ((len >> 16) & 0xFF) as u8;
        self.bhs[6] = ((len >> 8) & 0xFF) as u8;
        self.bhs[7] = (len & 0xFF) as u8;
    }

    pub fn lun(&self) -> u64 {
        u64::from_be_bytes(self.bhs[8..16].try_into().unwrap())
    }

    pub fn set_lun(&mut self, lun: u64) {
        self.bhs[8..16].copy_from_slice(&lun.to_be_bytes());
    }

    pub fn itt(&self) -> u32 {
        u32::from_be_bytes(self.bhs[16..20].try_into().unwrap())
    }

    pub fn set_itt(&mut self, itt: u32) {
        self.bhs[16..20].copy_from_slice(&itt.to_be_bytes());
    }

    pub fn get_u32(&self, offset: usize) -> u32 {
        u32::from_be_bytes(self.bhs[offset..offset + 4].try_into().unwrap())
    }

    pub fn set_u32(&mut self, offset: usize, val: u32) {
        self.bhs[offset..offset + 4].copy_from_slice(&val.to_be_bytes());
    }

    pub fn get_u16(&self, offset: usize) -> u16 {
        u16::from_be_bytes([self.bhs[offset], self.bhs[offset + 1]])
    }

    pub fn set_u16(&mut self, offset: usize, val: u16) {
        self.bhs[offset..offset + 2].copy_from_slice(&val.to_be_bytes());
    }
}

pub fn padded_len(len: usize) -> usize {
    (len + 3) & !3
}

/// Reads a single RFC 7143 PDU from an async stream, validating optional CRC32C digests.
/// Returns `Ok(None)` on clean EOF.
pub async fn read_pdu<R: AsyncRead + Unpin>(
    reader: &mut R,
    header_digest: bool,
    data_digest: bool,
) -> std::io::Result<Option<IscsiPdu>> {
    let mut bhs = [0u8; BHS_SIZE];
    match reader.read_exact(&mut bhs).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let total_ahs_len = (bhs[4] as usize) * 4;
    let data_len = ((bhs[5] as usize) << 16) | ((bhs[6] as usize) << 8) | (bhs[7] as usize);
    if data_len > MAX_PDU_DATA_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("iSCSI PDU data length {data_len} exceeds limit"),
        ));
    }

    let mut ahs = vec![0u8; total_ahs_len];
    if total_ahs_len > 0 {
        reader.read_exact(&mut ahs).await?;
    }

    if header_digest {
        let mut digest_bytes = [0u8; 4];
        reader.read_exact(&mut digest_bytes).await?;
        let wire_crc = u32::from_le_bytes(digest_bytes);
        let mut calc = crc32c::crc32c(&bhs);
        if !ahs.is_empty() {
            calc = crc32c::crc32c_append(calc, &ahs);
        }
        if calc != wire_crc {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "iSCSI HeaderDigest CRC32C mismatch",
            ));
        }
    }

    let pad_total = padded_len(data_len);
    let mut padded = vec![0u8; pad_total];
    if pad_total > 0 {
        reader.read_exact(&mut padded).await?;
        if data_digest {
            let mut digest_bytes = [0u8; 4];
            reader.read_exact(&mut digest_bytes).await?;
            let wire_crc = u32::from_le_bytes(digest_bytes);
            let calc = crc32c::crc32c(&padded);
            if calc != wire_crc {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "iSCSI DataDigest CRC32C mismatch",
                ));
            }
        }
    }
    padded.truncate(data_len);

    Ok(Some(IscsiPdu {
        bhs,
        ahs,
        data: padded,
    }))
}

/// Writes an RFC 7143 PDU to an async stream with 4-byte padding and optional CRC32C digests.
pub async fn write_pdu<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pdu: &IscsiPdu,
    header_digest: bool,
    data_digest: bool,
) -> std::io::Result<()> {
    let mut bhs = pdu.bhs;
    bhs[4] = (pdu.ahs.len() / 4) as u8;
    let len = pdu.data.len();
    bhs[5] = ((len >> 16) & 0xFF) as u8;
    bhs[6] = ((len >> 8) & 0xFF) as u8;
    bhs[7] = (len & 0xFF) as u8;

    writer.write_all(&bhs).await?;
    if !pdu.ahs.is_empty() {
        writer.write_all(&pdu.ahs).await?;
    }
    if header_digest {
        let mut calc = crc32c::crc32c(&bhs);
        if !pdu.ahs.is_empty() {
            calc = crc32c::crc32c_append(calc, &pdu.ahs);
        }
        writer.write_all(&calc.to_le_bytes()).await?;
    }

    if !pdu.data.is_empty() {
        let pad_bytes = padded_len(len) - len;
        let zeros = [0u8; 4];
        writer.write_all(&pdu.data).await?;
        if pad_bytes > 0 {
            writer.write_all(&zeros[..pad_bytes]).await?;
        }
        if data_digest {
            let mut calc = crc32c::crc32c(&pdu.data);
            if pad_bytes > 0 {
                calc = crc32c::crc32c_append(calc, &zeros[..pad_bytes]);
            }
            writer.write_all(&calc.to_le_bytes()).await?;
        }
    }
    writer.flush().await
}

/// Parses NUL-terminated `Key=Value` text parameters per RFC 7143 §5.1.
pub fn parse_kv_pairs(data: &[u8]) -> Vec<(String, String)> {
    data.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|entry| {
            let s = std::str::from_utf8(entry).ok()?;
            let (k, v) = s.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

pub fn encode_kv_pairs(pairs: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in pairs {
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out
}
