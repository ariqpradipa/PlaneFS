//! 46-Byte HMAC-SHA256-128 Authenticated Stateless NFSv3 Filehandle.
//!
//! Layout (exact 46 bytes, well within RFC 1813 `FHSIZE3 = 64`):
//! `[version(1) | kind(1) | tenant_hash(8) | bucket_id(8) | inode_id(8) | gen(4) | hmac_sha256_128(16)]`
//!
//! Verified in constant time on every incoming NFSv3 RPC; tampered/forged handles are
//! immediately rejected with `NFS3ERR_BADHANDLE (10001)`.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::vfs::EntryKind;

type HmacSha256 = Hmac<Sha256>;

pub const FH_VERSION: u8 = 1;
pub const FH_BODY_SIZE: usize = 30;
pub const FH_MAC_SIZE: usize = 16;
pub const FH_SIZE: usize = FH_BODY_SIZE + FH_MAC_SIZE; // 46 bytes

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FileHandleError {
    #[error("invalid filehandle length: expected {FH_SIZE}, got {0}")]
    InvalidLength(usize),
    #[error("unsupported filehandle version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid entry kind byte: {0}")]
    InvalidKind(u8),
    #[error("HMAC-SHA256-128 authentication failed (forged or tampered filehandle)")]
    InvalidSignature,
    #[error("filehandle tenant or bucket mismatch")]
    ScopeMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHandlePayload {
    pub version: u8,
    pub kind: EntryKind,
    pub tenant_hash: u64,
    pub bucket_id: u64,
    pub inode_id: u64,
    pub generation: u32,
}

#[derive(Clone)]
pub struct FileHandleKey {
    secret: [u8; 32],
    tenant_hash: u64,
    bucket_id: u64,
}

impl FileHandleKey {
    pub fn new(secret: [u8; 32], tenant_id: &str, bucket_name: &str) -> Self {
        Self {
            secret,
            tenant_hash: hash_id_u64(tenant_id),
            bucket_id: hash_id_u64(bucket_name),
        }
    }

    pub fn encode(&self, kind: EntryKind, inode_id: u64, generation: u32) -> [u8; FH_SIZE] {
        let mut out = [0u8; FH_SIZE];
        out[0] = FH_VERSION;
        out[1] = match kind {
            EntryKind::RegularFile => 1,
            EntryKind::Directory => 2,
            EntryKind::Symlink => 3,
        };
        out[2..10].copy_from_slice(&self.tenant_hash.to_be_bytes());
        out[10..18].copy_from_slice(&self.bucket_id.to_be_bytes());
        out[18..26].copy_from_slice(&inode_id.to_be_bytes());
        out[26..30].copy_from_slice(&generation.to_be_bytes());

        let tag = self.compute_mac(&out[..FH_BODY_SIZE]);
        out[FH_BODY_SIZE..].copy_from_slice(&tag);
        out
    }

    pub fn decode_and_verify(&self, raw: &[u8]) -> Result<FileHandlePayload, FileHandleError> {
        if raw.len() != FH_SIZE {
            return Err(FileHandleError::InvalidLength(raw.len()));
        }
        let expected_tag = self.compute_mac(&raw[..FH_BODY_SIZE]);
        let provided_tag = &raw[FH_BODY_SIZE..];
        if !bool::from(expected_tag.ct_eq(provided_tag)) {
            return Err(FileHandleError::InvalidSignature);
        }

        let version = raw[0];
        if version != FH_VERSION {
            return Err(FileHandleError::UnsupportedVersion(version));
        }
        let kind = match raw[1] {
            1 => EntryKind::RegularFile,
            2 => EntryKind::Directory,
            3 => EntryKind::Symlink,
            other => return Err(FileHandleError::InvalidKind(other)),
        };
        let tenant_hash = u64::from_be_bytes(raw[2..10].try_into().unwrap());
        let bucket_id = u64::from_be_bytes(raw[10..18].try_into().unwrap());
        if tenant_hash != self.tenant_hash || bucket_id != self.bucket_id {
            return Err(FileHandleError::ScopeMismatch);
        }
        let inode_id = u64::from_be_bytes(raw[18..26].try_into().unwrap());
        let generation = u32::from_be_bytes(raw[26..30].try_into().unwrap());

        Ok(FileHandlePayload {
            version,
            kind,
            tenant_hash,
            bucket_id,
            inode_id,
            generation,
        })
    }

    fn compute_mac(&self, body: &[u8]) -> [u8; FH_MAC_SIZE] {
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("HMAC key length valid");
        mac.update(body);
        let full = mac.finalize().into_bytes();
        let mut truncated = [0u8; FH_MAC_SIZE];
        truncated.copy_from_slice(&full[..FH_MAC_SIZE]);
        truncated
    }
}

pub fn hash_id_u64(s: &str) -> u64 {
    let digest = Sha256::digest(s.as_bytes());
    u64::from_be_bytes(digest[..8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_46_bytes_and_rejects_any_bit_flip() {
        let key = FileHandleKey::new([0x5Au8; 32], "tenant_1", "media-bucket");
        let fh = key.encode(EntryKind::RegularFile, 42, 7);
        assert_eq!(fh.len(), 46);

        let decoded = key.decode_and_verify(&fh).unwrap();
        assert_eq!(decoded.inode_id, 42);
        assert_eq!(decoded.generation, 7);
        assert_eq!(decoded.kind, EntryKind::RegularFile);

        // Flip every byte one by one and confirm constant-time rejection
        for idx in 0..FH_SIZE {
            let mut tampered = fh;
            tampered[idx] ^= 0x01;
            assert_eq!(
                key.decode_and_verify(&tampered),
                Err(FileHandleError::InvalidSignature)
            );
        }

        // Wrong secret also fails
        let wrong_key = FileHandleKey::new([0x99u8; 32], "tenant_1", "media-bucket");
        assert_eq!(
            wrong_key.decode_and_verify(&fh),
            Err(FileHandleError::InvalidSignature)
        );
    }
}
