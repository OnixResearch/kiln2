//! `#![no_std]` parse-don't-validate capability newtypes and canonical store-path waist.

use alloc::format;
use alloc::string::{String, ToString};
use core::fmt;
use core::net::Ipv4Addr;
use core::str::FromStr;

pub use molten_vault_core::{
    MANTLE_STORE_PREFIX, NIX_STORE_PREFIX, SecretId, SecretPlaintext, SecretScope,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{err_enum, mk, plain_struct};

pub const MAX_SAFE_ABS_PATH_BYTES: usize = 512;
pub const MAX_DIRECT_LAN_IROH_URI_BYTES: usize = 256;
pub const DEFAULT_DIRECT_LAN_IROH_PORT: u16 = 7781;
pub const MAX_ARGV_SAFE_BYTES: usize = 1024;
pub const B3_WIRE_PREFIX: &str = "b3:";
pub const STORE_HASH_LEN: usize = 32;

err_enum! {
    pub enum CapabilityError {
        #[error("value must not be empty")] Empty,
        #[error("value length {len} exceeds maximum {max} bytes")] TooLong { len: usize, max: usize },
        #[error("value contains NUL or control characters")] ControlOrNul,
        #[error("value contains forbidden whitespace or invisible format characters")] WhitespaceOrFormat,
        #[error("path contains disallowed backslash")] Backslash,
        #[error("path must start with '/' and must not be root '/'")] InvalidAbsolutePath,
        #[error("path contains empty segment '//' or traversal segment '.' / '..'")] PathTraversal,
        #[error("digest must be 64 lowercase hex characters (optionally single-prefixed 'b3:')")] InvalidBlake3Hex,
        #[error("direct-LAN Iroh URI must be iroh://<64-hex>@<rfc1918-ipv4>[:port] with non-weak key")] InvalidDirectLanIrohUri,
        #[error("argv token must not start with '-'")] LeadingDash,
        #[error("store path must match /(mantle|nix)/store/<32-nixbase32>-<name>")] InvalidStorePath,
        #[error("pinned trust root key must not be weak (all-zero or all-0xff)")] WeakTrustRoot,
        #[error("synthetic repeated-byte placeholder digest is forbidden")] PlaceholderDigestForbidden,
    }
}
pub const fn is_control_or_nul(ch: char) -> bool {
    matches!(ch as u32, 0x00..=0x1F | 0x7F..=0x9F)
}
pub fn has_forbidden_control_byte(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
}
pub fn is_lowercase_git_oid(raw: &str) -> bool {
    matches!(raw.len(), 40 | 64) && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
pub fn check_text_no_control(value: &str) -> Result<(), &'static str> {
    if value.chars().any(is_control_or_nul) {
        return Err("contains forbidden control or NUL characters");
    }
    Ok(())
}
pub fn check_non_empty_text(value: &str) -> Result<(), &'static str> {
    if value.trim().is_empty() {
        return Err("must not be empty");
    }
    check_text_no_control(value)
}
const SECRET_TOKEN_DELIMS: &[char] = &[
    '=', ':', ',', ';', '"', '\'', '(', ')', '[', ']', '{', '}', '<', '>',
];
pub fn contains_secret_token(value: &str) -> bool {
    secret_screen_core::is_secret_value(value)
        || value
            .split(|ch: char| ch.is_whitespace() || SECRET_TOKEN_DELIMS.contains(&ch))
            .filter(|t| !t.is_empty())
            .any(|t| {
                let trim = t.trim_end_matches(['.', '!', '?']);
                secret_screen_core::is_secret_value(t)
                    || (!trim.is_empty() && secret_screen_core::is_secret_value(trim))
            })
}
pub const fn is_forbidden_whitespace_or_format(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch as u32,
            0x00AD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180E | 0x200B..=0x200F
                | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFEFF | 0xFFA0 | 0xFFF9..=0xFFFB
        )
}
pub(crate) fn domain_hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}
pub(crate) fn update_nul_parts(h: &mut blake3::Hasher, parts: &[&[u8]]) {
    for p in parts {
        h.update(p);
        h.update(b"\0");
    }
}
pub(crate) fn update_nul_strs<'a>(
    h: &mut blake3::Hasher,
    items: impl IntoIterator<Item = &'a str>,
) {
    for s in items {
        h.update(b"\0");
        h.update(s.as_bytes());
    }
}
fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    content_identity_core::is_blake3_hex(raw)
        .then(|| content_identity_core::Digest::from_hex(raw).ok())
        .flatten()
        .map(|d| *d.as_bytes())
}
fn encode_hex_32(bytes: &[u8; 32]) -> String {
    content_identity_core::Digest::from_bytes(*bytes).to_hex()
}
pub(crate) fn is_weak_key_bytes(bytes: &[u8]) -> bool {
    bytes.is_empty() || bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xff)
}
fn is_weak_key_32(bytes: &[u8; 32]) -> bool {
    is_weak_key_bytes(bytes)
}
fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}
fn check_bounded_token(raw: &str, max: usize) -> Result<(), CapabilityError> {
    use CapabilityError as E;
    if raw.is_empty() {
        Err(E::Empty)
    } else if raw.len() > max {
        Err(E::TooLong {
            len: raw.len(),
            max,
        })
    } else if raw.chars().any(is_control_or_nul) {
        Err(E::ControlOrNul)
    } else if raw.chars().any(is_forbidden_whitespace_or_format) {
        Err(E::WhitespaceOrFormat)
    } else {
        Ok(())
    }
}
macro_rules! impl_string_deserialize {
    ($($ty:ty => |$s:ident| $expr:expr),+ $(,)?) => {
        $(
            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    let $s = self; f.write_str($expr)
                }
            }
            impl Serialize for $ty {
                fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
                    let $s = self; ser.serialize_str($expr)
                }
            }
            impl<'de> Deserialize<'de> for $ty {
                fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                    Self::parse(&String::deserialize(de)?).map_err(serde::de::Error::custom)
                }
            }
        )+
    };
}
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SafeAbsPath(String);
impl SafeAbsPath {
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        use CapabilityError as E;
        check_bounded_token(raw, MAX_SAFE_ABS_PATH_BYTES)?;
        if raw.contains('\\') {
            return Err(E::Backslash);
        }
        if !raw.starts_with('/') {
            return Err(E::InvalidAbsolutePath);
        }
        let norm = raw.strip_suffix('/').unwrap_or(raw);
        if norm.is_empty() || norm == "/" {
            return Err(E::InvalidAbsolutePath);
        }
        if raw.contains("//")
            || norm
                .split('/')
                .skip(1)
                .any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(E::PathTraversal);
        }
        Ok(Self(norm.to_string()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3Hex64([u8; 32]);
impl Blake3Hex64 {
    pub fn hash_bytes(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }
    pub fn hash_slices(parts: &[&[u8]]) -> Self {
        Self(domain_hash_parts(parts))
    }
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        let hex = raw.strip_prefix(B3_WIRE_PREFIX).unwrap_or(raw);
        if hex.starts_with(B3_WIRE_PREFIX) {
            return Err(CapabilityError::InvalidBlake3Hex);
        }
        decode_hex_32(hex)
            .map(Self)
            .ok_or(CapabilityError::InvalidBlake3Hex)
    }
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }
    pub fn to_wire(&self) -> String {
        format!("{B3_WIRE_PREFIX}{}", self.to_hex())
    }
    pub const fn is_repeated_byte_placeholder(&self) -> bool {
        let [first, ref rest @ ..] = self.0;
        let mut slice: &[u8] = rest;
        while let Some((&byte, tail)) = slice.split_first() {
            if byte != first {
                return false;
            }
            slice = tail;
        }
        true
    }
    pub fn parse_non_placeholder_wire(raw: &str) -> Result<Self, CapabilityError> {
        let d = Self::parse(raw)?;
        (!d.is_repeated_byte_placeholder())
            .then_some(d)
            .ok_or(CapabilityError::PlaceholderDigestForbidden)
    }
}
plain_struct! {
    #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
    pub struct DirectLanIrohUri { node_id: [u8; 32], addr: Ipv4Addr, port: u16 }
}
impl DirectLanIrohUri {
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        let err = CapabilityError::InvalidDirectLanIrohUri;
        check_bounded_token(raw, MAX_DIRECT_LAN_IROH_URI_BYTES).map_err(|_| err.clone())?;
        let (node_hex, hp) = raw
            .strip_prefix("iroh://")
            .and_then(|r| r.split_once('@'))
            .filter(|(_, hp)| !hp.contains(['@', '/', '?']))
            .ok_or(err.clone())?;
        let node_id = decode_hex_32(node_hex)
            .filter(|id| !is_weak_key_32(id))
            .ok_or(err.clone())?;
        let (ip_str, port) = match hp.split_once(':') {
            Some((h, p)) => (
                h,
                u16::from_str(p)
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or(err.clone())?,
            ),
            None => (hp, DEFAULT_DIRECT_LAN_IROH_PORT),
        };
        let addr = Ipv4Addr::from_str(ip_str)
            .ok()
            .filter(|&ip| is_rfc1918_ipv4(ip))
            .ok_or(err)?;
        Ok(mk! { Self { node_id, addr, port } })
    }
    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }
    pub const fn port(&self) -> u16 {
        self.port
    }
    pub fn to_canonical_uri(&self) -> String {
        let hex = encode_hex_32(&self.node_id);
        format!("iroh://{hex}@{}:{}", self.addr, self.port)
    }
}
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ArgvSafe(String);
impl ArgvSafe {
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        check_bounded_token(raw, MAX_ARGV_SAFE_BYTES)?;
        if raw.starts_with('-') {
            return Err(CapabilityError::LeadingDash);
        }
        Ok(Self(raw.to_string()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinnedTrustRoot([u8; 32]);
impl PinnedTrustRoot {
    pub fn from_pinned_bytes(bytes: [u8; 32]) -> Result<Self, CapabilityError> {
        (!is_weak_key_32(&bytes))
            .then_some(Self(bytes))
            .ok_or(CapabilityError::WeakTrustRoot)
    }
    pub fn from_pinned_hex(hex: &str) -> Result<Self, CapabilityError> {
        Self::from_pinned_bytes(decode_hex_32(hex).ok_or(CapabilityError::InvalidBlake3Hex)?)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }
}
fn is_nix_base32_char(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'd' | b'f'..=b'n' | b'p'..=b's' | b'v'..=b'z')
}
/// Canonical store path backed by `molten-vault-core::strip_canonical_store_prefix`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StorePath(String);
impl StorePath {
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        let safe = SafeAbsPath::parse(raw)?;
        let rest = molten_vault_core::strip_canonical_store_prefix(safe.as_str())
            .filter(|t| !t.contains('/') && !t.contains(".."))
            .ok_or(CapabilityError::InvalidStorePath)?;
        let (hash, name) = rest
            .split_once('-')
            .ok_or(CapabilityError::InvalidStorePath)?;
        let ok_ch = |b: u8| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b'_' | b'?' | b'=')
        };
        let ok = hash.len() == STORE_HASH_LEN
            && hash.bytes().all(is_nix_base32_char)
            && !name.is_empty()
            && !name.starts_with('.')
            && name.bytes().all(ok_ch);
        ok.then_some(Self(safe.0))
            .ok_or(CapabilityError::InvalidStorePath)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn is_mantle_store(&self) -> bool {
        self.0.starts_with(MANTLE_STORE_PREFIX)
    }
}
impl_string_deserialize!(
    SafeAbsPath => |s| &s.0,
    Blake3Hex64 => |s| &s.to_wire(),
    DirectLanIrohUri => |s| &s.to_canonical_uri(),
    ArgvSafe => |s| &s.0,
    StorePath => |s| &s.0,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_byte_placeholder_digests_are_rejected_and_real_hashes_pass() {
        for hex_char in ['0', '1', '2', '3', '4', 'a', 'f'] {
            let repeated = core::iter::repeat_n(hex_char, 64).collect::<String>();
            let wire = format!("b3:{repeated}");
            let parsed = Blake3Hex64::parse(&wire);
            assert!(parsed.is_ok());
            assert!(parsed.is_ok_and(|d| d.is_repeated_byte_placeholder()));
            assert_eq!(
                Blake3Hex64::parse_non_placeholder_wire(&wire),
                Err(CapabilityError::PlaceholderDigestForbidden)
            );
            assert_eq!(
                Blake3Hex64::parse_non_placeholder_wire(&repeated),
                Err(CapabilityError::PlaceholderDigestForbidden)
            );
        }

        let genuine = Blake3Hex64::hash_bytes(b"kiln2-real-artifact-digest");
        assert!(!genuine.is_repeated_byte_placeholder());
        assert_eq!(
            Blake3Hex64::parse_non_placeholder_wire(&genuine.to_wire()),
            Ok(genuine)
        );
        assert_eq!(
            Blake3Hex64::parse_non_placeholder_wire("not-a-digest"),
            Err(CapabilityError::InvalidBlake3Hex)
        );
    }

    #[test]
    fn negative_deny_vault_secret_plaintext_never_echoes_in_debug_and_store_paths_fail_closed() {
        let secret = SecretPlaintext::new(b"super-secret-plaintext-token-9999".to_vec());
        let debug_rendered = format!("{secret:?}");
        assert_eq!(debug_rendered, "SecretPlaintext([REDACTED])");
        assert!(!debug_rendered.contains("super-secret-plaintext-token-9999"));

        assert_eq!(
            StorePath::parse("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-pkg/nested"),
            Err(CapabilityError::InvalidStorePath)
        );
        assert_eq!(
            StorePath::parse("/var/lib/0123456789abcdfghijklmnpqrsvwxyz-pkg"),
            Err(CapabilityError::InvalidStorePath)
        );
        assert!(
            StorePath::parse("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2")
                .is_ok_and(|p| p.is_mantle_store())
        );
    }
}
