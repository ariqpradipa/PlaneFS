//! SPC-5 / SBC-4 SCSI Command Descriptor Block (CDB) engine backed by `CowPfencBlockStore`.
//!
//! Supported commands:
//! - `TEST UNIT READY (0x00)`, `REQUEST SENSE (0x03)`, `REPORT LUNS (0xA0)`
//! - `INQUIRY (0x12)`: Standard + VPD `0x00`, `0x80` (Serial), `0x83` (NAA Device ID),
//!   `0xB0` (Block Limits: `64 KiB` optimal transfer & UNMAP granularity),
//!   `0xB2` (Logical Block Provisioning: `LBPU=1`, `LBPWS=1`, `LBPRZ=1`)
//! - `READ CAPACITY (10/16) (0x25/0x9E)` (`LBPME=1`, `LBPRZ=1`)
//! - `MODE SENSE (6/10) (0x1A/0x5A)` (Caching Page `0x08` with `WCE=1`)
//! - `READ (6/10/16)`, `WRITE (6/10/16)` (with `FUA`), `VERIFY (10/16)`,
//!   `SYNCHRONIZE CACHE (10/16)`, `UNMAP (0x42)`, `WRITE SAME (10/16)` (with `UNMAP` bit),
//!   `START STOP UNIT (0x1B)`

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::iscsi::block_store::{BlockStoreError, CowPfencBlockStore, VIRTUAL_BLOCK_SIZE};

// SCSI Status Codes
pub const SCSI_STATUS_GOOD: u8 = 0x00;
pub const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;

// Sense Keys
pub const SENSE_NO_SENSE: u8 = 0x00;
pub const SENSE_MEDIUM_ERROR: u8 = 0x03;
pub const SENSE_ILLEGAL_REQUEST: u8 = 0x05;
pub const SENSE_DATA_PROTECT: u8 = 0x07;

// Additional Sense Codes (ASC / ASCQ)
pub const ASC_INVALID_COMMAND_OP: (u8, u8) = (0x20, 0x00);
pub const ASC_LBA_OUT_OF_RANGE: (u8, u8) = (0x21, 0x00);
pub const ASC_INVALID_FIELD_IN_CDB: (u8, u8) = (0x24, 0x00);
pub const ASC_WRITE_PROTECTED: (u8, u8) = (0x27, 0x00);
pub const ASC_MISCOMPARE: (u8, u8) = (0x1D, 0x00);

#[derive(Debug, Clone)]
pub struct ScsiCommandResult {
    pub status: u8,
    pub data_in: Vec<u8>,
    pub sense: Option<Vec<u8>>,
}

impl ScsiCommandResult {
    pub fn good(data_in: Vec<u8>) -> Self {
        Self {
            status: SCSI_STATUS_GOOD,
            data_in,
            sense: None,
        }
    }

    pub fn check_condition(sense_key: u8, asc_ascq: (u8, u8)) -> Self {
        Self {
            status: SCSI_STATUS_CHECK_CONDITION,
            data_in: Vec::new(),
            sense: Some(build_fixed_sense(sense_key, asc_ascq.0, asc_ascq.1)),
        }
    }
}

pub fn build_fixed_sense(sense_key: u8, asc: u8, ascq: u8) -> Vec<u8> {
    let mut s = vec![0u8; 18];
    s[0] = 0x70; // Current errors, fixed format
    s[2] = sense_key & 0x0F;
    s[7] = 10; // Additional sense length (18 - 8)
    s[12] = asc;
    s[13] = ascq;
    s
}

pub struct ScsiExecutor {
    store: Arc<CowPfencBlockStore>,
    target_iqn: String,
}

impl ScsiExecutor {
    pub fn new(store: Arc<CowPfencBlockStore>, target_iqn: String) -> Self {
        Self { store, target_iqn }
    }

    pub async fn execute(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.is_empty() {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_COMMAND_OP,
            );
        }
        let op = cdb[0];
        match op {
            0x00 => ScsiCommandResult::good(Vec::new()), // TEST UNIT READY
            0x03 => {
                // REQUEST SENSE
                let alloc = cdb.get(4).copied().unwrap_or(18) as usize;
                let mut sense = build_fixed_sense(SENSE_NO_SENSE, 0, 0);
                sense.truncate(alloc);
                ScsiCommandResult::good(sense)
            }
            0xA0 => self.handle_report_luns(cdb),
            0x12 => self.handle_inquiry(cdb),
            0x25 => self.handle_read_capacity_10(),
            0x9E => self.handle_service_action_in_16(cdb),
            0x1A => self.handle_mode_sense_6(cdb),
            0x5A => self.handle_mode_sense_10(cdb),
            0x08 => self.handle_read_6(cdb).await,
            0x28 => self.handle_read_10(cdb).await,
            0x88 => self.handle_read_16(cdb).await,
            0x0A => self.handle_write_6(cdb, data_out).await,
            0x2A => self.handle_write_10(cdb, data_out).await,
            0x8A => self.handle_write_16(cdb, data_out).await,
            0x2F => self.handle_verify_10(cdb, data_out).await,
            0x8F => self.handle_verify_16(cdb, data_out).await,
            0x35 | 0x91 => self.handle_sync_cache().await,
            0x42 => self.handle_unmap(data_out).await,
            0x41 => self.handle_write_same_10(cdb, data_out).await,
            0x93 => self.handle_write_same_16(cdb, data_out).await,
            0x1B => self.handle_start_stop_unit(cdb).await,
            _ => ScsiCommandResult::check_condition(SENSE_ILLEGAL_REQUEST, ASC_INVALID_COMMAND_OP),
        }
    }

    fn handle_report_luns(&self, cdb: &[u8]) -> ScsiCommandResult {
        let alloc = if cdb.len() >= 10 {
            u32::from_be_bytes([cdb[6], cdb[7], cdb[8], cdb[9]]) as usize
        } else {
            16
        };
        let mut resp = vec![0u8; 16];
        // LUN list length = 8 bytes (1 LUN: LUN 0)
        resp[0..4].copy_from_slice(&8u32.to_be_bytes());
        // Bytes 8..16 = LUN 0 (all zeros)
        resp.truncate(alloc.max(16).min(resp.len()));
        ScsiCommandResult::good(resp)
    }

    fn handle_inquiry(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 6 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let evpd = (cdb[1] & 0x01) != 0;
        let page_code = cdb[2];
        let alloc_len = u16::from_be_bytes([cdb[3], cdb[4]]) as usize;

        let mut payload = if !evpd {
            if page_code != 0 {
                return ScsiCommandResult::check_condition(
                    SENSE_ILLEGAL_REQUEST,
                    ASC_INVALID_FIELD_IN_CDB,
                );
            }
            self.build_standard_inquiry()
        } else {
            match page_code {
                0x00 => self.build_vpd_supported_pages(),
                0x80 => self.build_vpd_unit_serial(),
                0x83 => self.build_vpd_device_id(),
                0xB0 => self.build_vpd_block_limits(),
                0xB2 => self.build_vpd_lbp(),
                _ => {
                    return ScsiCommandResult::check_condition(
                        SENSE_ILLEGAL_REQUEST,
                        ASC_INVALID_FIELD_IN_CDB,
                    );
                }
            }
        };

        if alloc_len < payload.len() {
            payload.truncate(alloc_len);
        }
        ScsiCommandResult::good(payload)
    }

    fn build_standard_inquiry(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 96];
        buf[0] = 0x00; // Direct-access block device (SBC-4)
        buf[2] = 0x06; // SPC-5
        buf[3] = 0x02; // Response data format = 2 (HiSup/NORMACA=0)
        buf[4] = (buf.len() - 5) as u8;
        buf[5] = 0x00;
        buf[6] = 0x00;
        buf[7] = 0x02; // CmdQue = 1
        buf[8..16].copy_from_slice(b"PlaneFS ");
        buf[16..32].copy_from_slice(b"CoW-PFENC1 Block");
        buf[32..36].copy_from_slice(b"0001");
        buf
    }

    fn build_vpd_supported_pages(&self) -> Vec<u8> {
        let pages = [0x00u8, 0x80, 0x83, 0xB0, 0xB2];
        let mut out = Vec::with_capacity(4 + pages.len());
        out.push(0x00); // peripheral device type
        out.push(0x00); // page code 0x00
        out.extend_from_slice(&(pages.len() as u16).to_be_bytes());
        out.extend_from_slice(&pages);
        out
    }

    fn build_vpd_unit_serial(&self) -> Vec<u8> {
        let serial = format!("PFS-{}", self.store.lun_id());
        let serial_bytes = serial.as_bytes();
        let mut out = Vec::with_capacity(4 + serial_bytes.len());
        out.push(0x00);
        out.push(0x80);
        out.extend_from_slice(&(serial_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(serial_bytes);
        out
    }

    fn build_vpd_device_id(&self) -> Vec<u8> {
        // Descriptor 1: NAA-6 (IEEE Registered Extended, 16 bytes, binary, LUN association)
        let hash = Sha256::digest(format!("planefs-naa6:{}", self.store.lun_id()).as_bytes());
        let mut naa = [0u8; 16];
        naa.copy_from_slice(&hash[..16]);
        naa[0] = (0x06 << 4) | (naa[0] & 0x0F); // NAA = 6h

        // NAA descriptor: binary (0x01), LUN association + NAA type (0x03), reserved (0), len (16)
        let mut descs = vec![0x01, 0x03, 0x00, 16];
        descs.extend_from_slice(&naa);

        // Descriptor 2: T10 Vendor ID based
        let t10_id = format!("PlaneFS {}", self.store.lun_id());
        let t10_bytes = t10_id.as_bytes();
        descs.push(0x02); // ASCII
        descs.push(0x01); // T10 vendor ID based
        descs.push(0x00);
        descs.push(t10_bytes.len() as u8);
        descs.extend_from_slice(t10_bytes);

        // Descriptor 3: SCSI Name String (Target IQN, association = target device 0x20)
        let mut name_bytes = self.target_iqn.as_bytes().to_vec();
        name_bytes.push(0);
        while !name_bytes.len().is_multiple_of(4) {
            name_bytes.push(0);
        }
        descs.push(0x03); // UTF-8
        descs.push(0x28); // association = target device (2<<4), type = SCSI name string (8)
        descs.push(0x00);
        descs.push(name_bytes.len() as u8);
        descs.extend_from_slice(&name_bytes);

        let mut out = Vec::with_capacity(4 + descs.len());
        out.push(0x00);
        out.push(0x83);
        out.extend_from_slice(&(descs.len() as u16).to_be_bytes());
        out.extend_from_slice(&descs);
        out
    }

    fn build_vpd_block_limits(&self) -> Vec<u8> {
        let sector = self.store.sector_size();
        let blocks_per_64k = (VIRTUAL_BLOCK_SIZE as u32) / sector; // 128 for 512B sectors
        let opt_transfer = (1024 * 1024u32) / sector; // 1 MiB
        let max_transfer = (4 * 1024 * 1024u32) / sector; // 4 MiB

        let mut out = vec![0u8; 64];
        out[0] = 0x00;
        out[1] = 0xB0;
        out[2..4].copy_from_slice(&60u16.to_be_bytes()); // page length = 60 bytes
        out[4] = 0x01; // WSNZ = 1
        out[5] = 0x01; // max compare and write length
        out[6..8].copy_from_slice(&(blocks_per_64k as u16).to_be_bytes()); // optimal transfer len granularity (64 KiB!)
        out[8..12].copy_from_slice(&max_transfer.to_be_bytes()); // max transfer length
        out[12..16].copy_from_slice(&opt_transfer.to_be_bytes()); // optimal transfer length
        out[16..20].copy_from_slice(&max_transfer.to_be_bytes()); // max prefetch length
        out[20..24].copy_from_slice(&(65_536u32).to_be_bytes()); // max UNMAP LBA count
        out[24..28].copy_from_slice(&(256u32).to_be_bytes()); // max UNMAP block descriptor count
        out[28..32].copy_from_slice(&blocks_per_64k.to_be_bytes()); // optimal UNMAP granularity (64 KiB!)
        out[36..44].copy_from_slice(&(65_536u64).to_be_bytes()); // max WRITE SAME length
        out
    }

    fn build_vpd_lbp(&self) -> Vec<u8> {
        let mut out = vec![0u8; 8];
        out[0] = 0x00;
        out[1] = 0xB2; // Logical Block Provisioning VPD
        out[2..4].copy_from_slice(&4u16.to_be_bytes());
        out[4] = 0x00; // threshold exponent
        // Byte 5: LBPU=1 (bit 7), LBPWS=1 (bit 6), LBPWS10=1 (bit 5), LBPRZ=1 (bit 2)
        out[5] = 0b1110_0100;
        // Byte 6: Provisioning Type = 0x02 (Thin provisioned)
        out[6] = 0x02;
        out[7] = 0x00;
        out
    }

    fn handle_read_capacity_10(&self) -> ScsiCommandResult {
        let last_lba = self.store.total_sectors().saturating_sub(1);
        let clamped_lba = last_lba.min(u32::MAX as u64) as u32;
        let mut resp = vec![0u8; 8];
        resp[0..4].copy_from_slice(&clamped_lba.to_be_bytes());
        resp[4..8].copy_from_slice(&self.store.sector_size().to_be_bytes());
        ScsiCommandResult::good(resp)
    }

    fn handle_service_action_in_16(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 14 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let service_action = cdb[1] & 0x1F;
        if service_action != 0x10 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let alloc_len = u32::from_be_bytes([cdb[10], cdb[11], cdb[12], cdb[13]]) as usize;
        let last_lba = self.store.total_sectors().saturating_sub(1);
        let sector_size = self.store.sector_size();
        let mut resp = vec![0u8; 32];
        resp[0..8].copy_from_slice(&last_lba.to_be_bytes());
        resp[8..12].copy_from_slice(&sector_size.to_be_bytes());
        // Byte 13 low nibble: LOGICAL BLOCKS PER PHYSICAL BLOCK EXPONENT (2^exp logical blocks per physical block).
        // Expose 4 KiB physical alignment for 512e (exp=3) and native 4Kn (exp=0) for 4096-byte sectors.
        resp[13] = if sector_size < 4096 {
            (4096u32 / sector_size).trailing_zeros() as u8
        } else {
            0
        };
        // Byte 14: LBPME=1 (bit 7), LBPRZ=1 (bit 6)
        resp[14] = 0xC0;
        if alloc_len < resp.len() {
            resp.truncate(alloc_len);
        }
        ScsiCommandResult::good(resp)
    }

    fn build_mode_pages(&self, page_code: u8) -> Option<Vec<u8>> {
        let mut pages = Vec::new();
        // Caching Mode Page (0x08) with WCE=1 (Write-back cache enabled, backed by mandatory NVMe WAL)
        if page_code == 0x08 || page_code == 0x3F {
            let mut p = vec![0u8; 20];
            p[0] = 0x08; // page code 0x08
            p[1] = 18; // page length
            p[2] = 0x04; // WCE=1 (bit 2), RCD=0
            pages.extend_from_slice(&p);
        }
        // Control Mode Page (0x0A)
        if page_code == 0x0A || page_code == 0x3F {
            let mut p = vec![0u8; 12];
            p[0] = 0x0A;
            p[1] = 10;
            pages.extend_from_slice(&p);
        }
        if pages.is_empty() && page_code != 0x3F {
            return None;
        }
        Some(pages)
    }

    fn handle_mode_sense_6(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 6 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let page_code = cdb[2] & 0x3F;
        let alloc_len = cdb[4] as usize;
        let Some(pages) = self.build_mode_pages(page_code) else {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        };
        let wp_bit = if self.store.is_read_only() { 0x80 } else { 0x00 };
        let mut resp = Vec::with_capacity(4 + pages.len());
        resp.push((3 + pages.len()) as u8); // mode data length
        resp.push(0x00); // medium type
        resp.push(wp_bit | 0x10); // WP + DPOFUA=1
        resp.push(0x00); // block descriptor length
        resp.extend_from_slice(&pages);
        if alloc_len < resp.len() {
            resp.truncate(alloc_len);
        }
        ScsiCommandResult::good(resp)
    }

    fn handle_mode_sense_10(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 10 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let page_code = cdb[2] & 0x3F;
        let alloc_len = u16::from_be_bytes([cdb[7], cdb[8]]) as usize;
        let Some(pages) = self.build_mode_pages(page_code) else {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        };
        let wp_bit = if self.store.is_read_only() { 0x80 } else { 0x00 };
        let mode_len = (6 + pages.len()) as u16;
        let mut resp = Vec::with_capacity(8 + pages.len());
        resp.extend_from_slice(&mode_len.to_be_bytes());
        resp.push(0x00); // medium type
        resp.push(wp_bit | 0x10); // WP + DPOFUA=1
        resp.extend_from_slice(&[0, 0, 0, 0]);
        resp.extend_from_slice(&pages);
        if alloc_len < resp.len() {
            resp.truncate(alloc_len);
        }
        ScsiCommandResult::good(resp)
    }

    fn map_store_err(&self, err: BlockStoreError) -> ScsiCommandResult {
        match err {
            BlockStoreError::ReadOnly => {
                ScsiCommandResult::check_condition(SENSE_DATA_PROTECT, ASC_WRITE_PROTECTED)
            }
            BlockStoreError::OutOfBounds { .. } => {
                ScsiCommandResult::check_condition(SENSE_ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)
            }
            _ => ScsiCommandResult::check_condition(SENSE_MEDIUM_ERROR, (0x11, 0x00)),
        }
    }

    async fn handle_read_6(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 6 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let lba = (((cdb[1] & 0x1F) as u64) << 16) | ((cdb[2] as u64) << 8) | (cdb[3] as u64);
        let count = if cdb[4] == 0 { 256u64 } else { cdb[4] as u64 };
        match self.store.read_sectors(lba, count).await {
            Ok(data) => ScsiCommandResult::good(data),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_read_10(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 10 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
        let count = u16::from_be_bytes([cdb[7], cdb[8]]) as u64;
        match self.store.read_sectors(lba, count).await {
            Ok(data) => ScsiCommandResult::good(data),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_read_16(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 16 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap());
        let count = u32::from_be_bytes(cdb[10..14].try_into().unwrap()) as u64;
        match self.store.read_sectors(lba, count).await {
            Ok(data) => ScsiCommandResult::good(data),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_write_6(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 6 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let lba = (((cdb[1] & 0x1F) as u64) << 16) | ((cdb[2] as u64) << 8) | (cdb[3] as u64);
        let count = if cdb[4] == 0 { 256u64 } else { cdb[4] as u64 };
        let expected_len = (count as usize) * (self.store.sector_size() as usize);
        if data_out.len() < expected_len {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        match self
            .store
            .write_sectors(lba, &data_out[..expected_len], false)
            .await
        {
            Ok(()) => ScsiCommandResult::good(Vec::new()),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_write_10(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 10 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let fua = (cdb[1] & 0x08) != 0;
        let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
        let count = u16::from_be_bytes([cdb[7], cdb[8]]) as u64;
        let expected_len = (count as usize) * (self.store.sector_size() as usize);
        if data_out.len() < expected_len {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        match self
            .store
            .write_sectors(lba, &data_out[..expected_len], fua)
            .await
        {
            Ok(()) => ScsiCommandResult::good(Vec::new()),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_write_16(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 16 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let fua = (cdb[1] & 0x08) != 0;
        let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap());
        let count = u32::from_be_bytes(cdb[10..14].try_into().unwrap()) as u64;
        let expected_len = (count as usize) * (self.store.sector_size() as usize);
        if data_out.len() < expected_len {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        match self
            .store
            .write_sectors(lba, &data_out[..expected_len], fua)
            .await
        {
            Ok(()) => ScsiCommandResult::good(Vec::new()),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_verify_10(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 10 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let bytchk = (cdb[1] >> 1) & 0x03;
        let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
        let count = u16::from_be_bytes([cdb[7], cdb[8]]) as u64;
        self.run_verify(lba, count, bytchk, data_out).await
    }

    async fn handle_verify_16(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 16 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let bytchk = (cdb[1] >> 1) & 0x03;
        let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap());
        let count = u32::from_be_bytes(cdb[10..14].try_into().unwrap()) as u64;
        self.run_verify(lba, count, bytchk, data_out).await
    }

    async fn run_verify(
        &self,
        lba: u64,
        count: u64,
        bytchk: u8,
        data_out: &[u8],
    ) -> ScsiCommandResult {
        match self.store.read_sectors(lba, count).await {
            Ok(stored) => {
                if bytchk == 1 && stored.as_slice() != data_out {
                    return ScsiCommandResult::check_condition(0x0E, ASC_MISCOMPARE);
                }
                ScsiCommandResult::good(Vec::new())
            }
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_sync_cache(&self) -> ScsiCommandResult {
        match self.store.sync_cache().await {
            Ok(()) => ScsiCommandResult::good(Vec::new()),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_unmap(&self, data_out: &[u8]) -> ScsiCommandResult {
        if data_out.len() < 8 {
            return ScsiCommandResult::good(Vec::new());
        }
        let desc_data_len = u16::from_be_bytes([data_out[2], data_out[3]]) as usize;
        let avail = (data_out.len() - 8).min(desc_data_len);
        let mut pos = 8;
        while pos + 16 <= 8 + avail {
            let lba = u64::from_be_bytes(data_out[pos..pos + 8].try_into().unwrap());
            let count = u32::from_be_bytes(data_out[pos + 8..pos + 12].try_into().unwrap()) as u64;
            if let Err(e) = self.store.unmap_blocks(lba, count).await {
                return self.map_store_err(e);
            }
            pos += 16;
        }
        ScsiCommandResult::good(Vec::new())
    }

    async fn handle_write_same_10(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 10 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let unmap = (cdb[1] & 0x08) != 0;
        let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
        let count = u16::from_be_bytes([cdb[7], cdb[8]]) as u64;
        self.run_write_same(lba, count, unmap, data_out).await
    }

    async fn handle_write_same_16(&self, cdb: &[u8], data_out: &[u8]) -> ScsiCommandResult {
        if cdb.len() < 16 {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let unmap = (cdb[1] & 0x08) != 0;
        let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap());
        let count = u32::from_be_bytes(cdb[10..14].try_into().unwrap()) as u64;
        self.run_write_same(lba, count, unmap, data_out).await
    }

    async fn run_write_same(
        &self,
        lba: u64,
        count: u64,
        unmap: bool,
        data_out: &[u8],
    ) -> ScsiCommandResult {
        let actual_count = if count == 0 {
            self.store.total_sectors().saturating_sub(lba)
        } else {
            count
        };
        if unmap {
            return match self.store.unmap_blocks(lba, actual_count).await {
                Ok(()) => ScsiCommandResult::good(Vec::new()),
                Err(e) => self.map_store_err(e),
            };
        }
        let sector = self.store.sector_size() as usize;
        if data_out.len() < sector {
            return ScsiCommandResult::check_condition(
                SENSE_ILLEGAL_REQUEST,
                ASC_INVALID_FIELD_IN_CDB,
            );
        }
        let pattern = &data_out[..sector];
        if pattern.iter().all(|&b| b == 0) {
            return match self.store.unmap_blocks(lba, actual_count).await {
                Ok(()) => ScsiCommandResult::good(Vec::new()),
                Err(e) => self.map_store_err(e),
            };
        }
        let mut buf = Vec::with_capacity((actual_count as usize) * sector);
        for _ in 0..actual_count {
            buf.extend_from_slice(pattern);
        }
        match self.store.write_sectors(lba, &buf, false).await {
            Ok(()) => ScsiCommandResult::good(Vec::new()),
            Err(e) => self.map_store_err(e),
        }
    }

    async fn handle_start_stop_unit(&self, cdb: &[u8]) -> ScsiCommandResult {
        if cdb.len() >= 5 && (cdb[4] & 0x01) == 0 {
            let _ = self.store.sync_cache().await;
        }
        ScsiCommandResult::good(Vec::new())
    }
}
