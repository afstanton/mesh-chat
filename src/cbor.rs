//! Deterministic CBOR encoding and bounded canonical decoding.

use crate::limits::MAX_CBOR_DEPTH;
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

/// Errors returned during deterministic CBOR encoding or decoding.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CborError {
    /// Serializing a value to CBOR failed.
    #[error("cbor encode failed: {0}")]
    Encode(String),
    /// Deserializing a value from CBOR failed.
    #[error("cbor decode failed: {0}")]
    Decode(String),
    /// Input bytes exceeded the caller-supplied maximum length.
    #[error("cbor input too large: {actual} bytes > max {max}")]
    TooLarge {
        /// Actual input byte count.
        actual: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Input bytes did not match canonical deterministic CBOR re-encoding.
    #[error("non-canonical cbor encoding or trailing bytes")]
    NonCanonical,
}

/// Encode `value` into deterministic CBOR bytes.
pub fn to_det_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, CborError> {
    cbor2::to_vec(value).map_err(|err| CborError::Encode(err.to_string()))
}

/// Decode `bytes` with [`MAX_CBOR_DEPTH`] recursion limit and verify canonical encoding.
pub fn from_det_slice<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, CborError> {
    if bytes.len() > max_bytes {
        return Err(CborError::TooLarge {
            actual: bytes.len(),
            max: max_bytes,
        });
    }
    let mut de = cbor2::de::Deserializer::from_slice_with_recursion_limit(bytes, MAX_CBOR_DEPTH);
    let value = T::deserialize(&mut de).map_err(|err| CborError::Decode(err.to_string()))?;
    let canonical = to_det_vec(&value)?;
    if canonical != bytes {
        return Err(CborError::NonCanonical);
    }
    Ok(value)
}
