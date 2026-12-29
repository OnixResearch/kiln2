//! `#![no_std]` parse-don't-validate capability newtypes and canonical store-path waist.

use alloc::format;
use alloc::string::{String, ToString};
use core::fmt;
use core::net::Ipv4Addr;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Maximum UTF-8 byte length admitted for [`SafeAbsPath`].
pub const MAX_SAFE_ABS_PATH_BYTES: usize = 512;
/// Maximum UTF-8 byte length admitted for [`DirectLanIrohUri`].
pub const MAX_DIRECT_LAN_IROH_URI_BYTES: usize = 256;
/// Default UDP port for direct-LAN Iroh QUIC endpoints.
pub const DEFAULT_DIRECT_LAN_IROH_PORT: u16 = 7781;
/// Maximum UTF-8 byte length admitted for [`ArgvSafe`].
pub const MAX_ARGV_SAFE_BYTES: usize = 1024;
/// Exact single prefix for wire-formatted BLAKE3 digests (`b3:<64-lowercase-hex>`).
pub const B3_WIRE_PREFIX: &str = "b3:";
/// Canonical Mantle store root prefix.
pub const MANTLE_STORE_PREFIX: &str = "/mantle/store/";
/// Canonical Nix store root prefix.
pub const NIX_STORE_PREFIX: &str = "/nix/store/";
/// Exact character length of a Nix/Mantle base32 store hash prefix.
pub const STORE_HASH_LEN: usize = 32;

/// Typed fail-closed error for capability newtypes and canonical store paths.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum CapabilityError {
    #[error("value must not be empty")]
    Empty,
    #[error("value length {len} exceeds maximum {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("value contains NUL or control characters")]
    ControlOrNul,
    #[error("value contains forbidden whitespace or invisible format characters")]
    WhitespaceOrFormat,
    #[error("path contains disallowed backslash")]
    Backslash,
    #[error("path must start with '/' and must not be root '/'")]
    InvalidAbsolutePath,
    #[error("path contains empty segment '//' or traversal segment '.' / '..'")]
    PathTraversal,
    #[error("digest must be 64 lowercase hex characters (optionally single-prefixed 'b3:')")]
    InvalidBlake3Hex,
    #[error("direct-LAN Iroh URI must be iroh://<64-hex>@<rfc1918-ipv4>[:port] with non-weak key")]
    InvalidDirectLanIrohUri,
    #[error("argv token must not start with '-'")]
    LeadingDash,
    #[error("store path must match /(mantle|nix)/store/<32-nixbase32>-<name>")]
    InvalidStorePath,
    #[error("pinned trust root key must not be weak (all-zero or all-0xff)")]
    WeakTrustRoot,
    #[error("synthetic repeated-byte placeholder digest is forbidden")]
    PlaceholderDigestForbidden,
}

/// Returns `true` if `ch` is NUL or an ASCII/Unicode control character.
pub const fn is_control_or_nul(ch: char) -> bool {
    matches!(ch as u32, 0x00..=0x1F | 0x7F..=0x9F)
}

/// Returns `true` if `bytes` contains any ASCII control byte other than `\t`, `\n`, or `\r`.
pub fn has_forbidden_control_byte(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
}

/// Returns `true` if `raw` is a 40- or 64-character lowercase hexadecimal Git/COB object ID.
pub fn is_lowercase_git_oid(raw: &str) -> bool {
    matches!(raw.len(), 40 | 64) && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate that `value` contains no control or NUL characters.
pub fn check_text_no_control(value: &str) -> Result<(), &'static str> {
    if value.chars().any(is_control_or_nul) {
        return Err("contains forbidden control or NUL characters");
    }
    Ok(())
}

/// Validate that `value` is non-blank and contains no control or NUL characters.
pub fn check_non_empty_text(value: &str) -> Result<(), &'static str> {
    if value.trim().is_empty() {
        return Err("must not be empty");
    }
    check_text_no_control(value)
}

const SECRET_TOKEN_DELIMS: &[char] = &[
    '=', ':', ',', ';', '"', '\'', '(', ')', '[', ']', '{', '}', '<', '>',
];

/// Returns `true` if `value` or any delimited token inside it trips `secret-screen-core`.
pub fn contains_secret_token(value: &str) -> bool {
    if secret_screen_core::is_secret_value(value) {
        return true;
    }
    value
        .split(|ch: char| ch.is_whitespace() || SECRET_TOKEN_DELIMS.contains(&ch))
        .filter(|token| !token.is_empty())
        .any(|token| {
            let trimmed = token.trim_end_matches(['.', '!', '?']);
            secret_screen_core::is_secret_value(token)
                || (!trimmed.is_empty() && secret_screen_core::is_secret_value(trimmed))
        })
}

/// Returns `true` if `ch` is ASCII/Unicode whitespace or an invisible format/bidi character.
pub const fn is_forbidden_whitespace_or_format(ch: char) -> bool {
    if ch.is_whitespace() {
        return true;
    }
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    content_identity_core::is_blake3_hex(raw)
        .then(|| {
            content_identity_core::Digest::from_hex(raw)
                .ok()
                .map(|d| *d.as_bytes())
        })
        .flatten()
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    content_identity_core::Digest::from_bytes(*bytes).to_hex()
}

fn is_weak_key_32(bytes: &[u8; 32]) -> bool {
    bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xff)
}

fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn check_bounded_token(raw: &str, max: usize) -> Result<(), CapabilityError> {
    if raw.is_empty() {
        return Err(CapabilityError::Empty);
    }
    if raw.len() > max {
        return Err(CapabilityError::TooLong {
            len: raw.len(),
            max,
        });
    }
    if raw.chars().any(is_control_or_nul) {
        return Err(CapabilityError::ControlOrNul);
    }
    if raw.chars().any(is_forbidden_whitespace_or_format) {
        return Err(CapabilityError::WhitespaceOrFormat);
    }
    Ok(())
}

macro_rules! impl_string_deserialize {
    ($($ty:ty => |$s:ident| $expr:expr),+ $(,)?) => {
        $(
            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    let $s = self;
                    f.write_str($expr)
                }
            }
            impl Serialize for $ty {
                fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                    let $s = self;
                    serializer.serialize_str($expr)
                }
            }
            impl<'de> Deserialize<'de> for $ty {
                fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                    Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
                }
            }
        )+
    };
}

/// Canonical absolute POSIX path validated at construction and deserialization.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SafeAbsPath(String);

impl SafeAbsPath {
    /// Parse and validate a canonical absolute path.
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        check_bounded_token(raw, MAX_SAFE_ABS_PATH_BYTES)?;
        if raw.contains('\\') {
            return Err(CapabilityError::Backslash);
        }
        if !raw.starts_with('/') {
            return Err(CapabilityError::InvalidAbsolutePath);
        }
        if raw.contains("//") {
            return Err(CapabilityError::PathTraversal);
        }
        let normalized = raw.strip_suffix('/').unwrap_or(raw);
        if normalized.is_empty() || normalized == "/" {
            return Err(CapabilityError::InvalidAbsolutePath);
        }
        for seg in normalized.split('/').skip(1) {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(CapabilityError::PathTraversal);
            }
        }
        Ok(Self(normalized.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Canonical 32-byte lowercase BLAKE3-256 digest rejecting uppercase hex and double `b3:b3:`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3Hex64([u8; 32]);

impl Blake3Hex64 {
    /// Hash arbitrary bytes into a canonical [`Blake3Hex64`].
    pub fn hash_bytes(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    /// Parse raw 64-lowercase-hex or single-prefixed `b3:<64-lowercase-hex>`.
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        let hex = raw.strip_prefix(B3_WIRE_PREFIX).unwrap_or(raw);
        if hex.starts_with(B3_WIRE_PREFIX) {
            return Err(CapabilityError::InvalidBlake3Hex);
        }
        let bytes = decode_hex_32(hex).ok_or(CapabilityError::InvalidBlake3Hex)?;
        Ok(Self(bytes))
    }

    /// Return raw 32-byte digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return lowercase 64-hex string without `b3:` prefix.
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }

    /// Return canonical `b3:<64-lowercase-hex>` wire form.
    pub fn to_wire(&self) -> String {
        format!("{B3_WIRE_PREFIX}{}", self.to_hex())
    }

    /// Returns `true` iff all 32 bytes are identical (e.g. `00..00`, `11..11`, `ff..ff`).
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

    /// Parse a canonical BLAKE3 digest and reject synthetic repeated-byte placeholders.
    pub fn parse_non_placeholder_wire(raw: &str) -> Result<Self, CapabilityError> {
        let d = Self::parse(raw)?;
        (!d.is_repeated_byte_placeholder())
            .then_some(d)
            .ok_or(CapabilityError::PlaceholderDigestForbidden)
    }
}

/// Direct-LAN-only RFC1918 IPv4 Iroh QUIC endpoint (`iroh://<64-hex>@<rfc1918-ipv4>[:port]`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DirectLanIrohUri {
    node_id: [u8; 32],
    addr: Ipv4Addr,
    port: u16,
}

impl DirectLanIrohUri {
    /// Parse a direct-LAN Iroh URI fail-closed.
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        let err = CapabilityError::InvalidDirectLanIrohUri;
        if raw.is_empty()
            || raw.len() > MAX_DIRECT_LAN_IROH_URI_BYTES
            || raw.chars().any(is_control_or_nul)
            || raw.chars().any(is_forbidden_whitespace_or_format)
        {
            return Err(err);
        }
        let rest = raw.strip_prefix("iroh://").ok_or(err.clone())?;
        let (node_hex, host_port) = rest.split_once('@').ok_or(err.clone())?;
        if host_port.contains(['@', '/', '?']) {
            return Err(err);
        }
        let node_id = decode_hex_32(node_hex).ok_or(err.clone())?;
        if is_weak_key_32(&node_id) {
            return Err(err);
        }
        let (ip_str, port) = if let Some((h, p)) = host_port.split_once(':') {
            let parsed_port = u16::from_str(p).map_err(|_| err.clone())?;
            if parsed_port == 0 {
                return Err(err);
            }
            (h, parsed_port)
        } else {
            (host_port, DEFAULT_DIRECT_LAN_IROH_PORT)
        };
        let addr = Ipv4Addr::from_str(ip_str).map_err(|_| err.clone())?;
        if !is_rfc1918_ipv4(addr) {
            return Err(err);
        }
        Ok(Self {
            node_id,
            addr,
            port,
        })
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

/// Flag-injection-safe positional/value argv token rejecting leading `-`, NUL, controls, and whitespace.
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

/// Intentionally non-deserializable Ed25519 trust root preventing self-referential verification
/// against untrusted public keys embedded inside incoming payloads (Anti-Theater Ban 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinnedTrustRoot([u8; 32]);

impl PinnedTrustRoot {
    /// Construct from explicit operator-configured Ed25519 verifying-key bytes.
    pub fn from_pinned_bytes(bytes: [u8; 32]) -> Result<Self, CapabilityError> {
        if is_weak_key_32(&bytes) {
            return Err(CapabilityError::WeakTrustRoot);
        }
        Ok(Self(bytes))
    }

    /// Construct from explicit operator-configured 64-lowercase-hex Ed25519 public key.
    pub fn from_pinned_hex(hex: &str) -> Result<Self, CapabilityError> {
        let bytes = decode_hex_32(hex).ok_or(CapabilityError::InvalidBlake3Hex)?;
        Self::from_pinned_bytes(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        Blake3Hex64(self.0).to_hex()
    }
}

fn is_nix_base32_char(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'a'..=b'd'
            | b'f'..=b'n'
            | b'p'..=b's'
            | b'v'..=b'z'
    )
}

/// Canonical `/mantle/store/<32-nixbase32>-<name>` or `/nix/store/<32-nixbase32>-<name>` path.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StorePath(String);

impl StorePath {
    pub fn parse(raw: &str) -> Result<Self, CapabilityError> {
        let safe = SafeAbsPath::parse(raw)?;
        let rest = safe
            .as_str()
            .strip_prefix(MANTLE_STORE_PREFIX)
            .or_else(|| safe.as_str().strip_prefix(NIX_STORE_PREFIX))
            .ok_or(CapabilityError::InvalidStorePath)?;
        if rest.contains('/') || rest.contains("..") {
            return Err(CapabilityError::InvalidStorePath);
        }
        let (hash, name) = rest
            .split_once('-')
            .ok_or(CapabilityError::InvalidStorePath)?;
        if hash.len() != STORE_HASH_LEN || !hash.bytes().all(is_nix_base32_char) {
            return Err(CapabilityError::InvalidStorePath);
        }
        if name.is_empty()
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'+' | b'-' | b'.' | b'_' | b'?' | b'='))
        {
            return Err(CapabilityError::InvalidStorePath);
        }
        Ok(Self(safe.0))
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
}
