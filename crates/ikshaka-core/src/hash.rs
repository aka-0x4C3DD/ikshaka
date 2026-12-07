use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Computes lowercase hex SHA-256 digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Computes lowercase hex SHA-256 digest of canonical JSON-serialized data.
pub fn canonical_json_sha256<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let encoded = serde_json::to_vec(value)?;
    Ok(sha256_hex(&encoded))
}

/// Normalizes negative zero and rejects NaN/Inf or out-of-range unit scores.
pub fn validate_unit_score(field: &str, value: f64) -> Result<f64, CoreError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(CoreError::Validation {
            field: field.to_owned(),
            reason: format!("expected finite float in 0.0..=1.0, got {value}"),
        });
    }
    Ok(if value == 0.0 { 0.0 } else { value })
}

/// Rejects blank or whitespace-only required string fields.
pub fn require_non_empty(field: &str, value: &str) -> Result<(), CoreError> {
    if value.trim().is_empty() {
        return Err(CoreError::Validation {
            field: field.to_owned(),
            reason: "must not be empty".to_owned(),
        });
    }
    Ok(())
}
