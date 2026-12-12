//! Small shared helpers: constant-time comparison, hashing, strict decoding.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::{Error, Result};

/// 128 hex zeros: the `prev` pointer of every genesis entry.
pub const ZERO_SHA512_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// Constant-time equality over byte slices of public length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn sha384_hex(data: &[u8]) -> String {
    hex::encode(Sha384::digest(data))
}

pub fn sha512_hex(data: &[u8]) -> String {
    hex::encode(Sha512::digest(data))
}

/// True when `s` is exactly `len` lowercase hexadecimal characters.
pub fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decodes hex (either case, surrounding whitespace ignored) to exactly `len` bytes.
pub fn decode_hex_exact(s: &str, len: usize, what: &str) -> Result<Vec<u8>> {
    let raw = hex::decode(s.trim()).map_err(|_| Error::input(format!("{what}: invalid hex")))?;
    if raw.len() != len {
        return Err(Error::input(format!(
            "{what}: expected {len} bytes, got {}",
            raw.len()
        )));
    }
    Ok(raw)
}

/// Decodes standard padded base64 only.
pub fn b64_standard(s: &str, what: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s.trim())
        .map_err(|_| Error::input(format!("{what}: invalid standard base64")))
}

/// Decodes base64 in any of the four common alphabets and paddings.
pub fn b64_any(s: &str, what: &str) -> Result<Vec<u8>> {
    let t = s.trim();
    URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| STANDARD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .map_err(|_| Error::input(format!("{what}: invalid base64")))
}

/// Shortens a long hex string for display.
pub fn short_hex(s: &str) -> String {
    if s.len() <= 24 {
        s.to_string()
    } else {
        format!("{}..{}", &s[..16], &s[s.len() - 8..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_and_hex_rules() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(is_lower_hex("00ff", 4));
        assert!(!is_lower_hex("00FF", 4));
        assert!(!is_lower_hex("00f", 4));
        assert_eq!(ZERO_SHA512_HEX.len(), 128);
        assert!(decode_hex_exact("zz", 1, "x").is_err());
        assert!(decode_hex_exact("00", 2, "x").is_err());
    }
}
