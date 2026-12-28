//! PFENC1: 3-Tier Seekable AEAD Streaming Envelope Encryption
//! Byte-for-byte compatible with `@planefs/core` (`packages/core/src/crypto/pfenc.ts`).
//!
//! Format:
//! - 32-byte header: `[magic("PFE1", 4) | version(1) | flags(1) | frameSize(u32 BE, 4) | reserved(6) | noncePrefix(12) | reserved2(4)]`
//! - Repeated frames of up to `frameSize` (default 65,536 B) plaintext + 16-byte AES-256-GCM tag.
//! - Frame nonce: `noncePrefix` with bytes `[4..8]` XORed with `chunk_index` (BE u32) and `[8..12]` XORed with `frame_index` (BE u32).
//! - Frame AAD: `"PFENC1|{tenant_id}|{bucket_id}|{object_id}|{chunk_index}|{frame_index}|{is_final ? 1 : 0}"`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fmt;

pub const PFENC1_FRAME_SIZE: usize = 65_536;
pub const PFENC1_GCM_TAG_BYTES: usize = 16;
pub const PFENC1_CIPHER_FRAME_SIZE: usize = PFENC1_FRAME_SIZE + PFENC1_GCM_TAG_BYTES;
pub const PFENC1_HEADER_MAGIC: [u8; 4] = *b"PFE1";
pub const PFENC1_HEADER_SIZE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfencContext {
    pub tenant_id: String,
    pub bucket_id: String,
    pub object_id: String,
    pub chunk_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedChunk {
    pub ciphertext: Vec<u8>,
    pub stored_size: usize,
    pub plaintext_size: usize,
    pub frame_size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherRangePlan {
    pub cipher_start: usize,
    pub cipher_end: usize,
    pub first_frame_idx: usize,
    pub last_frame_idx: usize,
    pub frame_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidFrameSize,
    CiphertextTooShort,
    InvalidMagic,
    UnsupportedVersion(u8),
    CorruptedLength,
    EncryptionFailed,
    DecryptionFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrameSize => write!(f, "PFENC1 frame size must be greater than zero"),
            Self::CiphertextTooShort => write!(f, "PFENC1 ciphertext shorter than 32-byte header"),
            Self::InvalidMagic => write!(f, "Invalid PFENC1 header magic"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported PFENC1 version: {v}"),
            Self::CorruptedLength => write!(f, "Corrupted PFENC1 ciphertext length"),
            Self::EncryptionFailed => write!(f, "AES-256-GCM encryption failed"),
            Self::DecryptionFailed => write!(f, "AES-256-GCM authentication or decryption failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Matches TypeScript `normalizeMasterKey`: 64 hex chars decoded raw, otherwise SHA-256 of prefixed secret.
pub fn normalize_master_key(secret: &str) -> [u8; 32] {
    let trimmed = secret.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(decoded) = hex::decode(trimmed) {
            if decoded.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return key;
            }
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(format!("planefs-master-kek-v1:{trimmed}").as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

pub fn build_frame_nonce(nonce_prefix: &[u8; 12], chunk_index: u32, frame_index: u32) -> [u8; 12] {
    let mut nonce = *nonce_prefix;
    let lo = u32::from_be_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]) ^ chunk_index;
    let hi = u32::from_be_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]) ^ frame_index;
    nonce[4..8].copy_from_slice(&lo.to_be_bytes());
    nonce[8..12].copy_from_slice(&hi.to_be_bytes());
    nonce
}

pub fn build_frame_aad(ctx: &PfencContext, frame_index: u32, is_final: bool) -> Vec<u8> {
    format!(
        "PFENC1|{}|{}|{}|{}|{}|{}",
        ctx.tenant_id,
        ctx.bucket_id,
        ctx.object_id,
        ctx.chunk_index,
        frame_index,
        if is_final { 1 } else { 0 }
    )
    .into_bytes()
}

pub fn encrypt_chunk_pfenc1(
    dek: &[u8; 32],
    plaintext: &[u8],
    ctx: &PfencContext,
    frame_size: usize,
) -> Result<EncryptedChunk, CryptoError> {
    let mut nonce_prefix = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_prefix);
    encrypt_chunk_pfenc1_with_nonce_prefix(dek, plaintext, ctx, frame_size, nonce_prefix)
}

pub fn encrypt_chunk_pfenc1_with_nonce_prefix(
    dek: &[u8; 32],
    plaintext: &[u8],
    ctx: &PfencContext,
    frame_size: usize,
    nonce_prefix: [u8; 12],
) -> Result<EncryptedChunk, CryptoError> {
    if frame_size == 0 || frame_size > u32::MAX as usize {
        return Err(CryptoError::InvalidFrameSize);
    }

    let frame_count = if plaintext.is_empty() {
        1
    } else {
        plaintext.len().div_ceil(frame_size)
    };

    let total_out_size =
        PFENC1_HEADER_SIZE + plaintext.len() + frame_count * PFENC1_GCM_TAG_BYTES;
    let mut out = vec![0u8; total_out_size];

    // Write 32-byte PFENC1 header
    out[0..4].copy_from_slice(&PFENC1_HEADER_MAGIC);
    out[4] = 1; // version 1
    out[5] = 0; // flags (0 = AES-256-GCM)
    out[6..10].copy_from_slice(&(frame_size as u32).to_be_bytes());
    out[16..28].copy_from_slice(&nonce_prefix);

    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| CryptoError::EncryptionFailed)?;
    let mut out_offset = PFENC1_HEADER_SIZE;

    for frame_idx in 0..frame_count {
        let start = frame_idx * frame_size;
        let end = (start + frame_size).min(plaintext.len());
        let slice = &plaintext[start..end];
        let is_final = frame_idx == frame_count - 1;

        let nonce_bytes = build_frame_nonce(&nonce_prefix, ctx.chunk_index, frame_idx as u32);
        let aad = build_frame_aad(ctx, frame_idx as u32, is_final);
        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: slice,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        out[out_offset..out_offset + encrypted.len()].copy_from_slice(&encrypted);
        out_offset += encrypted.len();
    }

    Ok(EncryptedChunk {
        stored_size: out.len(),
        plaintext_size: plaintext.len(),
        frame_size,
        ciphertext: out,
    })
}

pub fn plan_pfenc1_cipher_range(
    plaintext_start: usize,
    plaintext_end_inclusive: usize,
    plaintext_total_size: usize,
    frame_size: usize,
) -> CipherRangePlan {
    let total_frames = if plaintext_total_size == 0 {
        1
    } else {
        plaintext_total_size.div_ceil(frame_size)
    };
    let first_frame_idx = plaintext_start / frame_size;
    let last_frame_idx = (plaintext_end_inclusive / frame_size).min(total_frames - 1);
    let cipher_frame_size = frame_size + PFENC1_GCM_TAG_BYTES;
    let cipher_start = PFENC1_HEADER_SIZE + first_frame_idx * cipher_frame_size;
    let last_frame_plain_bytes = if last_frame_idx == total_frames - 1 {
        plaintext_total_size.saturating_sub(last_frame_idx * frame_size)
    } else {
        frame_size
    };
    let cipher_end = PFENC1_HEADER_SIZE
        + last_frame_idx * cipher_frame_size
        + last_frame_plain_bytes
        + PFENC1_GCM_TAG_BYTES
        - 1;

    CipherRangePlan {
        cipher_start,
        cipher_end,
        first_frame_idx,
        last_frame_idx,
        frame_size,
    }
}

pub fn decrypt_chunk_range_pfenc1(
    dek: &[u8; 32],
    full_ciphertext: &[u8],
    ctx: &PfencContext,
    range_start: usize,
    range_end_inclusive: Option<usize>,
) -> Result<Vec<u8>, CryptoError> {
    if full_ciphertext.len() < PFENC1_HEADER_SIZE {
        return Err(CryptoError::CiphertextTooShort);
    }
    if full_ciphertext[0..4] != PFENC1_HEADER_MAGIC {
        return Err(CryptoError::InvalidMagic);
    }
    let version = full_ciphertext[4];
    if version != 1 {
        return Err(CryptoError::UnsupportedVersion(version));
    }

    let frame_size = u32::from_be_bytes([
        full_ciphertext[6],
        full_ciphertext[7],
        full_ciphertext[8],
        full_ciphertext[9],
    ]) as usize;
    if frame_size == 0 {
        return Err(CryptoError::InvalidFrameSize);
    }

    let mut nonce_prefix = [0u8; 12];
    nonce_prefix.copy_from_slice(&full_ciphertext[16..28]);

    let cipher_frame_size = frame_size
        .checked_add(PFENC1_GCM_TAG_BYTES)
        .ok_or(CryptoError::CorruptedLength)?;
    let body_len = full_ciphertext.len() - PFENC1_HEADER_SIZE;
    if body_len < PFENC1_GCM_TAG_BYTES {
        return Err(CryptoError::CorruptedLength);
    }

    let total_frames = body_len.div_ceil(cipher_frame_size).max(1);
    let total_tag_bytes = total_frames
        .checked_mul(PFENC1_GCM_TAG_BYTES)
        .ok_or(CryptoError::CorruptedLength)?;
    let total_plaintext_size = body_len
        .checked_sub(total_tag_bytes)
        .ok_or(CryptoError::CorruptedLength)?;

    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| CryptoError::DecryptionFailed)?;

    if total_plaintext_size == 0 {
        // Still verify the GCM tag on the single empty frame to detect tampering.
        let nonce_bytes = build_frame_nonce(&nonce_prefix, ctx.chunk_index, 0);
        let aad = build_frame_aad(ctx, 0, true);
        let _ = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &full_ciphertext[PFENC1_HEADER_SIZE..],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        return Ok(Vec::new());
    }

    let start = range_start;
    let end = range_end_inclusive
        .unwrap_or(total_plaintext_size - 1)
        .min(total_plaintext_size - 1);
    if start > end {
        return Ok(Vec::new());
    }

    let first_frame_idx = start / frame_size;
    let last_frame_idx = end / frame_size;
    let mut out = Vec::with_capacity(end - start + 1);

    for frame_idx in first_frame_idx..=last_frame_idx {
        let c_start = PFENC1_HEADER_SIZE + frame_idx * cipher_frame_size;
        let is_final = frame_idx == total_frames - 1;
        let c_end = if is_final {
            full_ciphertext.len()
        } else {
            c_start + cipher_frame_size
        };
        if c_start >= c_end || c_end > full_ciphertext.len() {
            return Err(CryptoError::CorruptedLength);
        }

        let frame_cipher = &full_ciphertext[c_start..c_end];
        let nonce_bytes = build_frame_nonce(&nonce_prefix, ctx.chunk_index, frame_idx as u32);
        let aad = build_frame_aad(ctx, frame_idx as u32, is_final);

        let plain_frame = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: frame_cipher,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let frame_plain_start = frame_idx * frame_size;
        let slice_from = start.saturating_sub(frame_plain_start);
        let slice_to = (end - frame_plain_start + 1).min(plain_frame.len());
        out.extend_from_slice(&plain_frame[slice_from..slice_to]);
    }

    Ok(out)
}

/// Partial-frame PFENC1 seek decryption: decrypts ONLY the exact ciphertext frames returned by
/// `plan_pfenc1_cipher_range` alongside the 32-byte header without downloading the full chunk.
pub fn decrypt_pfenc1_partial_frames(
    dek: &[u8; 32],
    header32: &[u8],
    partial_cipher_frames: &[u8],
    plaintext_total_size: usize,
    ctx: &PfencContext,
    range_start: usize,
    range_end_inclusive: usize,
) -> Result<Vec<u8>, CryptoError> {
    if header32.len() < PFENC1_HEADER_SIZE {
        return Err(CryptoError::CiphertextTooShort);
    }
    if header32[0..4] != PFENC1_HEADER_MAGIC {
        return Err(CryptoError::InvalidMagic);
    }
    let version = header32[4];
    if version != 1 {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    let frame_size = u32::from_be_bytes([header32[6], header32[7], header32[8], header32[9]]) as usize;
    if frame_size == 0 {
        return Err(CryptoError::InvalidFrameSize);
    }
    let mut nonce_prefix = [0u8; 12];
    nonce_prefix.copy_from_slice(&header32[16..28]);

    if plaintext_total_size == 0 {
        return Ok(Vec::new());
    }
    let start = range_start;
    let end = range_end_inclusive.min(plaintext_total_size - 1);
    if start > end {
        return Ok(Vec::new());
    }

    let plan = plan_pfenc1_cipher_range(start, end, plaintext_total_size, frame_size);
    let total_frames = plaintext_total_size.div_ceil(frame_size).max(1);
    let cipher_frame_size = frame_size
        .checked_add(PFENC1_GCM_TAG_BYTES)
        .ok_or(CryptoError::CorruptedLength)?;
    let expected_len = plan.cipher_end - plan.cipher_start + 1;
    if partial_cipher_frames.len() < expected_len {
        return Err(CryptoError::CorruptedLength);
    }

    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| CryptoError::DecryptionFailed)?;
    let mut out = Vec::with_capacity(end - start + 1);

    for frame_idx in plan.first_frame_idx..=plan.last_frame_idx {
        let local_start = (frame_idx - plan.first_frame_idx) * cipher_frame_size;
        let is_final = frame_idx == total_frames - 1;
        let local_end = if is_final {
            expected_len
        } else {
            local_start + cipher_frame_size
        };
        if local_start >= local_end || local_end > partial_cipher_frames.len() {
            return Err(CryptoError::CorruptedLength);
        }

        let frame_cipher = &partial_cipher_frames[local_start..local_end];
        let nonce_bytes = build_frame_nonce(&nonce_prefix, ctx.chunk_index, frame_idx as u32);
        let aad = build_frame_aad(ctx, frame_idx as u32, is_final);

        let plain_frame = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: frame_cipher,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let frame_plain_start = frame_idx * frame_size;
        let slice_from = start.saturating_sub(frame_plain_start);
        let slice_to = (end - frame_plain_start + 1).min(plain_frame.len());
        out.extend_from_slice(&plain_frame[slice_from..slice_to]);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> PfencContext {
        PfencContext {
            tenant_id: "org_acme".to_string(),
            bucket_id: "bkt_media".to_string(),
            object_id: "obj_video_01".to_string(),
            chunk_index: 3,
        }
    }

    #[test]
    fn round_trip_empty_and_small_payloads() {
        let dek = [0x42u8; 32];
        let ctx = sample_ctx();

        // Empty payload
        let enc_empty = encrypt_chunk_pfenc1(&dek, b"", &ctx, PFENC1_FRAME_SIZE).unwrap();
        assert_eq!(enc_empty.stored_size, PFENC1_HEADER_SIZE + PFENC1_GCM_TAG_BYTES);
        let dec_empty = decrypt_chunk_range_pfenc1(&dek, &enc_empty.ciphertext, &ctx, 0, None).unwrap();
        assert!(dec_empty.is_empty());

        // Small payload
        let msg = b"PlaneFS seekable AES-256-GCM frame encryption!";
        let enc = encrypt_chunk_pfenc1(&dek, msg, &ctx, PFENC1_FRAME_SIZE).unwrap();
        assert_eq!(&enc.ciphertext[0..4], b"PFE1");
        let dec = decrypt_chunk_range_pfenc1(&dek, &enc.ciphertext, &ctx, 0, None).unwrap();
        assert_eq!(dec, msg);
    }

    #[test]
    fn partial_frame_seek_decrypt_matches_full_without_downloading_entire_chunk() {
        let dek = [0x99u8; 32];
        let ctx = sample_ctx();
        // 300 KiB (~5 frames of 64 KiB)
        let plain: Vec<u8> = (0..300_000usize).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        let enc = encrypt_chunk_pfenc1(&dek, &plain, &ctx, PFENC1_FRAME_SIZE).unwrap();

        let range_start = 130_000;
        let range_end = 210_000;
        let plan = plan_pfenc1_cipher_range(range_start, range_end, plain.len(), PFENC1_FRAME_SIZE);
        let header32 = &enc.ciphertext[0..PFENC1_HEADER_SIZE];
        let partial_frames = &enc.ciphertext[plan.cipher_start..=plan.cipher_end];

        let seeked = decrypt_pfenc1_partial_frames(
            &dek,
            header32,
            partial_frames,
            plain.len(),
            &ctx,
            range_start,
            range_end,
        )
        .unwrap();
        assert_eq!(seeked.as_slice(), &plain[range_start..=range_end]);
    }

    #[test]
    fn multi_frame_round_trip_and_arbitrary_byte_ranges() {
        let dek = [0xABu8; 32];
        let ctx = sample_ctx();

        // 200 KiB payload (> 3 frames of 64 KiB each)
        let plaintext: Vec<u8> = (0..204_831usize).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
        let enc = encrypt_chunk_pfenc1(&dek, &plaintext, &ctx, PFENC1_FRAME_SIZE).unwrap();

        // Full decrypt
        let full = decrypt_chunk_range_pfenc1(&dek, &enc.ciphertext, &ctx, 0, None).unwrap();
        assert_eq!(full, plaintext);

        // Single byte at start
        let b0 = decrypt_chunk_range_pfenc1(&dek, &enc.ciphertext, &ctx, 0, Some(0)).unwrap();
        assert_eq!(b0, &plaintext[0..=0]);

        // Cross frame 0 -> frame 1 boundary (65,536)
        let cross1 =
            decrypt_chunk_range_pfenc1(&dek, &enc.ciphertext, &ctx, 65_500, Some(65_600)).unwrap();
        assert_eq!(cross1, &plaintext[65_500..=65_600]);

        // Cross 3 frames (frame 0 -> frame 2)
        let cross3 =
            decrypt_chunk_range_pfenc1(&dek, &enc.ciphertext, &ctx, 50_000, Some(150_000)).unwrap();
        assert_eq!(cross3, &plaintext[50_000..=150_000]);

        // Tail bytes at end of final partial frame
        let tail = decrypt_chunk_range_pfenc1(
            &dek,
            &enc.ciphertext,
            &ctx,
            plaintext.len() - 128,
            Some(plaintext.len() - 1),
        )
        .unwrap();
        assert_eq!(tail, &plaintext[plaintext.len() - 128..]);

        // Plan range matches expected cipher bounds
        let plan = plan_pfenc1_cipher_range(65_500, 65_600, plaintext.len(), PFENC1_FRAME_SIZE);
        assert_eq!(plan.first_frame_idx, 0);
        assert_eq!(plan.last_frame_idx, 1);
        assert_eq!(plan.cipher_start, PFENC1_HEADER_SIZE);
        assert_eq!(
            plan.cipher_end,
            PFENC1_HEADER_SIZE + 2 * PFENC1_CIPHER_FRAME_SIZE - 1
        );
    }

    #[test]
    fn rejects_tampering_and_wrong_aad_context() {
        let dek = [0x11u8; 32];
        let ctx = sample_ctx();
        let plaintext = vec![0x77u8; 70_000];
        let mut enc = encrypt_chunk_pfenc1(&dek, &plaintext, &ctx, PFENC1_FRAME_SIZE).unwrap();

        // Wrong context must fail GCM tag verification
        let mut wrong_ctx = ctx.clone();
        wrong_ctx.chunk_index = 4;
        assert_eq!(
            decrypt_chunk_range_pfenc1(&dek, &enc.ciphertext, &wrong_ctx, 0, None),
            Err(CryptoError::DecryptionFailed)
        );

        // Flip a ciphertext byte inside frame 1
        enc.ciphertext[PFENC1_HEADER_SIZE + PFENC1_CIPHER_FRAME_SIZE + 10] ^= 0x01;
        assert_eq!(
            decrypt_chunk_range_pfenc1(&dek, &enc.ciphertext, &ctx, 65_536, Some(65_600)),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn deterministic_nonce_and_aad_match_spec() {
        let prefix = [1, 2, 3, 4, 0, 0, 0, 1, 0, 0, 0, 2];
        let nonce = build_frame_nonce(&prefix, 3, 5);
        assert_eq!(&nonce[0..4], &[1, 2, 3, 4]);
        assert_eq!(&nonce[4..8], &(1u32 ^ 3u32).to_be_bytes());
        assert_eq!(&nonce[8..12], &(2u32 ^ 5u32).to_be_bytes());

        let aad = build_frame_aad(&sample_ctx(), 2, true);
        assert_eq!(aad, b"PFENC1|org_acme|bkt_media|obj_video_01|3|2|1");
    }

    #[test]
    fn decrypts_ciphertext_encrypted_by_typescript_pfenc1() {
        // Generated directly by packages/core/src/crypto/pfenc.ts encryptChunkPfenc1()
        let ts_ciphertext = hex::decode(
            "504645310101000100000000000000008d9f456089b457b50758ff9000000000\
             b33eb5cd79755928ed51ac60902ddef635715fa53612fac6822a0405ec7bb748\
             be0492e3be9e136085e5995ddc2c4cbe048c02fa2c925c2e57faed94fd66cb0d\
             007a7872da6c5097",
        )
        .unwrap();
        let dek = [0x42u8; 32];
        let ctx = sample_ctx();

        let full = decrypt_chunk_range_pfenc1(&dek, &ts_ciphertext, &ctx, 0, None).unwrap();
        assert_eq!(
            full,
            b"PlaneFS cross-language PFENC1 Rust <-> TypeScript check!"
        );

        let range = decrypt_chunk_range_pfenc1(&dek, &ts_ciphertext, &ctx, 8, Some(21)).unwrap();
        assert_eq!(range, b"cross-language");
    }
}
