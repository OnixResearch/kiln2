//! Constant-time HMAC-SHA256 verification for GitHub `X-Hub-Signature-256` webhooks.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::GithubForgeError;

pub const SIGNATURE_PREFIX: &str = "sha256=";
pub const SHA256_HEX_LEN: usize = 64;

type HmacSha256 = Hmac<Sha256>;

fn decode_lower_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != SHA256_HEX_LEN {
        return None;
    }
    let nib = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        *slot = (nib(*pair.first()?)? << 4) | nib(*pair.get(1)?)?;
    }
    Some(out)
}

fn compute_hmac_bytes(secret: &[u8], payload: &[u8]) -> Result<[u8; 32], GithubForgeError> {
    if secret.is_empty() {
        return Err(GithubForgeError::EmptyWebhookSecret);
    }
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| GithubForgeError::EmptyWebhookSecret)?;
    mac.update(payload);
    let mut out = [0_u8; 32];
    out.copy_from_slice(mac.finalize().into_bytes().as_slice());
    Ok(out)
}

pub fn compute_webhook_signature(
    secret: &[u8],
    payload: &[u8],
) -> Result<String, GithubForgeError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = compute_hmac_bytes(secret, payload)?;
    let mut out = String::with_capacity(SIGNATURE_PREFIX.len() + SHA256_HEX_LEN);
    out.push_str(SIGNATURE_PREFIX);
    for b in digest {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0xf)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    Ok(out)
}

pub fn verify_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> Result<(), GithubForgeError> {
    let computed = compute_hmac_bytes(secret, payload)?;
    let hex_part = signature_header
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or(GithubForgeError::MalformedSignature)?;
    let expected = decode_lower_hex_32(hex_part).ok_or(GithubForgeError::MalformedSignature)?;
    if bool::from(computed.as_slice().ct_eq(expected.as_slice())) {
        Ok(())
    } else {
        Err(GithubForgeError::InvalidSignature)
    }
}
