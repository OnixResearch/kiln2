//! Constant-time HMAC-SHA256 verification for GitHub `X-Hub-Signature-256` webhooks.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::GithubForgeError;

/// Exact required prefix for GitHub SHA-256 webhook signatures.
pub const SIGNATURE_PREFIX: &str = "sha256=";

/// Exact length of a 32-byte SHA-256 digest encoded in lowercase hexadecimal.
pub const SHA256_HEX_LEN: usize = 64;

type HmacSha256 = Hmac<Sha256>;

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != SHA256_HEX_LEN {
        return None;
    }
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = decode_lower_hex_nibble(*pair.first()?)?;
        let lo = decode_lower_hex_nibble(*pair.get(1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn nibble_to_lower_hex_char(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'a' + (nibble - 10)),
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(nibble_to_lower_hex_char(byte >> 4));
        out.push(nibble_to_lower_hex_char(byte & 0x0f));
    }
    out
}

/// Compute the canonical `sha256=<64-lowercase-hex>` HMAC-SHA256 signature for `payload`.
pub fn compute_webhook_signature(
    secret: &[u8],
    payload: &[u8],
) -> Result<String, GithubForgeError> {
    if secret.is_empty() {
        return Err(GithubForgeError::EmptyWebhookSecret);
    }
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| GithubForgeError::EmptyWebhookSecret)?;
    mac.update(payload);
    let digest = mac.finalize().into_bytes();
    Ok(format!("{SIGNATURE_PREFIX}{}", encode_lower_hex(&digest)))
}

/// Verify a GitHub `X-Hub-Signature-256` header (`sha256=<64-lowercase-hex>`) in constant time.
pub fn verify_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> Result<(), GithubForgeError> {
    if secret.is_empty() {
        return Err(GithubForgeError::EmptyWebhookSecret);
    }
    let hex_part = signature_header
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or(GithubForgeError::MalformedSignature)?;
    let expected = decode_lower_hex_32(hex_part).ok_or(GithubForgeError::MalformedSignature)?;

    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| GithubForgeError::EmptyWebhookSecret)?;
    mac.update(payload);
    let computed = mac.finalize().into_bytes();

    if bool::from(computed.as_slice().ct_eq(expected.as_slice())) {
        Ok(())
    } else {
        Err(GithubForgeError::InvalidSignature)
    }
}
