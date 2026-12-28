//! Reed-Solomon `RS(k, m)` cross-channel stripe encoding & shard reconstruction.

use reed_solomon_erasure::galois_8::ReedSolomon;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedStripe {
    pub data_shards: usize,
    pub parity_shards: usize,
    pub original_size: usize,
    pub shard_size: usize,
    pub shards: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErasureError {
    InvalidShardCounts(String),
    InsufficientShards { present: usize, required: usize },
    MismatchedShardLength,
    InvalidOriginalSize,
    CodecError(String),
}

impl fmt::Display for ErasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidShardCounts(msg) => write!(f, "invalid RS shard counts: {msg}"),
            Self::InsufficientShards { present, required } => {
                write!(
                    f,
                    "insufficient shards for reconstruction: have {present}, need at least {required}"
                )
            }
            Self::MismatchedShardLength => write!(f, "all present shards must have identical non-zero length"),
            Self::InvalidOriginalSize => write!(f, "original_size exceeds data capacity of stripe"),
            Self::CodecError(msg) => write!(f, "reed-solomon error: {msg}"),
        }
    }
}

impl std::error::Error for ErasureError {}

fn validate_counts(data_shards: usize, parity_shards: usize) -> Result<(), ErasureError> {
    if data_shards == 0 || parity_shards == 0 {
        return Err(ErasureError::InvalidShardCounts(
            "data_shards and parity_shards must both be >= 1".to_string(),
        ));
    }
    if data_shards.saturating_add(parity_shards) > 255 {
        return Err(ErasureError::InvalidShardCounts(
            "data_shards + parity_shards must be <= 255 for GF(2^8)".to_string(),
        ));
    }
    Ok(())
}

/// Encodes `data` into `k` data shards and `m` parity shards using Reed-Solomon over GF(2^8).
pub fn encode_stripe(
    data: &[u8],
    data_shards: usize,
    parity_shards: usize,
) -> Result<EncodedStripe, ErasureError> {
    validate_counts(data_shards, parity_shards)?;

    let rs = ReedSolomon::new(data_shards, parity_shards)
        .map_err(|e| ErasureError::CodecError(e.to_string()))?;

    let shard_size = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(data_shards)
    };

    let total_shards = data_shards + parity_shards;
    let mut shards = vec![vec![0u8; shard_size]; total_shards];

    for (i, chunk) in data.chunks(shard_size).enumerate() {
        shards[i][..chunk.len()].copy_from_slice(chunk);
    }

    rs.encode(&mut shards)
        .map_err(|e| ErasureError::CodecError(e.to_string()))?;

    Ok(EncodedStripe {
        data_shards,
        parity_shards,
        original_size: data.len(),
        shard_size,
        shards,
    })
}

/// Reconstructs the original payload from a partial set of shards (at most `m` missing).
pub fn reconstruct_stripe(
    mut shards: Vec<Option<Vec<u8>>>,
    data_shards: usize,
    parity_shards: usize,
    original_size: usize,
) -> Result<Vec<u8>, ErasureError> {
    validate_counts(data_shards, parity_shards)?;

    let total_shards = data_shards + parity_shards;
    if shards.len() != total_shards {
        return Err(ErasureError::InvalidShardCounts(format!(
            "expected {} total shard slots, got {}",
            total_shards,
            shards.len()
        )));
    }

    let mut present = 0usize;
    let mut expected_len: Option<usize> = None;
    for shard in shards.iter().flatten() {
        if shard.is_empty() {
            return Err(ErasureError::MismatchedShardLength);
        }
        match expected_len {
            None => expected_len = Some(shard.len()),
            Some(len) if len != shard.len() => return Err(ErasureError::MismatchedShardLength),
            Some(_) => {}
        }
        present += 1;
    }

    if present < data_shards {
        return Err(ErasureError::InsufficientShards {
            present,
            required: data_shards,
        });
    }

    let shard_size = expected_len.ok_or(ErasureError::MismatchedShardLength)?;
    if original_size > data_shards.saturating_mul(shard_size) {
        return Err(ErasureError::InvalidOriginalSize);
    }

    let rs = ReedSolomon::new(data_shards, parity_shards)
        .map_err(|e| ErasureError::CodecError(e.to_string()))?;
    rs.reconstruct(&mut shards)
        .map_err(|e| ErasureError::CodecError(e.to_string()))?;

    let mut out = Vec::with_capacity(original_size);
    for shard in shards.into_iter().take(data_shards) {
        let bytes = shard.ok_or_else(|| {
            ErasureError::CodecError("missing data shard after reconstruction".to_string())
        })?;
        out.extend_from_slice(&bytes);
    }
    out.truncate(original_size);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rs_4_2_recovers_after_losing_up_to_two_shards() {
        let payload: Vec<u8> = (0..131_077usize)
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();

        let stripe = encode_stripe(&payload, 4, 2).unwrap();
        assert_eq!(stripe.shards.len(), 6);
        assert_eq!(stripe.original_size, payload.len());

        // Lose 2 data shards (indices 0 and 2)
        let mut damaged: Vec<Option<Vec<u8>>> = stripe.shards.iter().cloned().map(Some).collect();
        damaged[0] = None;
        damaged[2] = None;

        let recovered = reconstruct_stripe(damaged, 4, 2, stripe.original_size).unwrap();
        assert_eq!(recovered, payload);

        // Lose 1 data shard + 1 parity shard (indices 3 and 4)
        let mut damaged2: Vec<Option<Vec<u8>>> = stripe.shards.iter().cloned().map(Some).collect();
        damaged2[3] = None;
        damaged2[4] = None;

        let recovered2 = reconstruct_stripe(damaged2, 4, 2, stripe.original_size).unwrap();
        assert_eq!(recovered2, payload);

        // Lose 3 shards (> m = 2) must fail
        let mut damaged3: Vec<Option<Vec<u8>>> = stripe.shards.iter().cloned().map(Some).collect();
        damaged3[0] = None;
        damaged3[1] = None;
        damaged3[5] = None;

        assert!(matches!(
            reconstruct_stripe(damaged3, 4, 2, stripe.original_size),
            Err(ErasureError::InsufficientShards {
                present: 3,
                required: 4
            })
        ));
    }

    #[test]
    fn rs_handles_empty_and_single_byte_payloads() {
        let empty_stripe = encode_stripe(b"", 2, 1).unwrap();
        let mut damaged: Vec<Option<Vec<u8>>> =
            empty_stripe.shards.iter().cloned().map(Some).collect();
        damaged[0] = None;
        assert_eq!(reconstruct_stripe(damaged, 2, 1, 0).unwrap(), b"");

        let one_stripe = encode_stripe(b"Z", 3, 2).unwrap();
        let mut damaged_one: Vec<Option<Vec<u8>>> =
            one_stripe.shards.iter().cloned().map(Some).collect();
        damaged_one[0] = None;
        damaged_one[1] = None;
        assert_eq!(reconstruct_stripe(damaged_one, 3, 2, 1).unwrap(), b"Z");
    }
}
