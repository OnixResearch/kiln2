//! Pure single-writer Radicle patch and COB ingress translator with deterministic BLAKE3 receipts.

use kiln_domain::{Blake3Hex64, MergeTrainEntry};
use serde::{Deserialize, Serialize};

use crate::error::RadicleForgeError;

/// Maximum admitted raw Radicle event JSON payload size (1 MiB).
pub const MAX_RADICLE_PAYLOAD_BYTES: usize = 1_048_576;

const DEFAULT_PATCH_PRIORITY: u8 = 100;
const DEFAULT_COB_PRIORITY: u8 = 50;
const MAX_RID_BYTES: usize = 128;
const MAX_DID_BYTES: usize = 256;
const MAX_COB_TYPE_BYTES: usize = 128;

/// Supported Radicle ingress event kinds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadicleEventKind {
    /// Radicle patch lifecycle or revision event.
    Patch,
    /// Radicle Collaborative Object (COB) event.
    Cob,
}

impl RadicleEventKind {
    /// Canonical wire label for deterministic hashing.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Cob => "cob",
        }
    }
}

/// Untrusted inbound Radicle patch event payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadiclePatchEvent {
    /// Canonical Radicle repository identifier (`rad:z...`).
    pub rid: String,
    /// Patch object identifier (40 or 64 lowercase hex).
    pub patch_id: String,
    /// Patch revision identifier (40 or 64 lowercase hex).
    pub revision_id: String,
    /// Head Git commit OID of the revision (40 or 64 lowercase hex).
    pub head_oid: String,
    /// Patch action (e.g., `opened`, `updated`, `revision`, `review`).
    pub action: String,
    /// Human patch title (screened via `secret-screen-core`).
    pub title: String,
    /// Optional human patch description (screened via `secret-screen-core`).
    #[serde(default)]
    pub description: Option<String>,
    /// Author decentralized identifier (`did:key:z...`).
    pub author_did: String,
    /// Optional patch labels (screened via `secret-screen-core`).
    #[serde(default)]
    pub labels: Vec<String>,
}

/// Untrusted inbound Radicle Collaborative Object (COB) event payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadicleCobEvent {
    /// Canonical Radicle repository identifier (`rad:z...`).
    pub rid: String,
    /// Reverse-DNS COB type name (e.g., `xyz.radicle.patch`, `xyz.radicle.review`).
    pub cob_type: String,
    /// COB object identifier (40 or 64 lowercase hex).
    pub object_id: String,
    /// Head commit or COB entry OID (40 or 64 lowercase hex).
    pub head_oid: String,
    /// COB mutation action name.
    pub action: String,
    /// Human summary (screened via `secret-screen-core`).
    pub summary: String,
    /// Optional body text (screened via `secret-screen-core`).
    #[serde(default)]
    pub body: Option<String>,
    /// Author decentralized identifier (`did:key:z...`).
    pub author_did: String,
}

/// Tagged Radicle ingress payload envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RadicleEventPayload {
    /// Patch event payload.
    Patch(RadiclePatchEvent),
    /// Generic COB event payload.
    Cob(RadicleCobEvent),
}

/// Normalized, secret-screened Radicle ingress event with deterministic BLAKE3 receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadicleIngressEvent {
    /// Event kind (`patch` or `cob`).
    pub kind: RadicleEventKind,
    /// Validated Radicle repository identifier (`rad:z...`).
    pub rid: String,
    /// Patch or COB object identifier.
    pub object_id: String,
    /// Patch revision identifier when `kind == RadicleEventKind::Patch`.
    pub revision_id: Option<String>,
    /// COB type name when `kind == RadicleEventKind::Cob`.
    pub cob_type: Option<String>,
    /// Validated head OID.
    pub head_oid: String,
    /// Validated action label.
    pub action: String,
    /// Validated author DID.
    pub author_did: String,
    /// Projected domain merge-train candidate.
    pub merge_train_entry: MergeTrainEntry,
    /// Deterministic BLAKE3-256 event receipt over all normalized fields.
    pub event_receipt: Blake3Hex64,
}

/// Screen an untrusted text value against `secret-screen-core` without echoing the secret.
pub fn screen_untrusted_text(field: &'static str, value: &str) -> Result<(), RadicleForgeError> {
    if secret_screen_core::is_secret_value(value) {
        return Err(RadicleForgeError::SecretScreenViolation { field });
    }
    for token in value.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '=' | ':' | ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
            )
    }) {
        if token.is_empty() {
            continue;
        }
        let trimmed = token.trim_end_matches(['.', '!', '?']);
        if secret_screen_core::is_secret_value(token)
            || (!trimmed.is_empty() && secret_screen_core::is_secret_value(trimmed))
        {
            return Err(RadicleForgeError::SecretScreenViolation { field });
        }
    }
    Ok(())
}

pub(crate) fn validate_rid(field: &'static str, rid: &str) -> Result<(), RadicleForgeError> {
    if rid.len() > MAX_RID_BYTES {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "Radicle repository ID exceeds maximum length",
        });
    }
    let Some(encoded) = rid.strip_prefix("rad:z") else {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "Radicle repository ID must start with 'rad:z'",
        });
    };
    if encoded.len() < 8
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
    {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "Radicle repository ID must carry valid base58btc payload after 'rad:z'",
        });
    }
    Ok(())
}

pub(crate) fn validate_hex_oid(field: &'static str, oid: &str) -> Result<(), RadicleForgeError> {
    let valid_len = oid.len() == 40 || oid.len() == 64;
    if !valid_len || !oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "OID must be 40 or 64 lowercase hexadecimal characters",
        });
    }
    Ok(())
}

fn validate_author_did(field: &'static str, did: &str) -> Result<(), RadicleForgeError> {
    if did.len() > MAX_DID_BYTES {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "author DID exceeds maximum length",
        });
    }
    let Some(suffix) = did.strip_prefix("did:key:z") else {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "author DID must start with 'did:key:z'",
        });
    };
    if suffix.len() < 8 || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "author DID must carry alphanumeric multibase key bytes",
        });
    }
    Ok(())
}

pub(crate) fn validate_cob_type(
    field: &'static str,
    cob_type: &str,
) -> Result<(), RadicleForgeError> {
    if cob_type.is_empty()
        || cob_type.len() > MAX_COB_TYPE_BYTES
        || !cob_type.contains('.')
        || cob_type.starts_with('.')
        || cob_type.ends_with('.')
        || cob_type.contains("..")
        || !cob_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "COB type must be a dotted reverse-DNS identifier",
        });
    }
    screen_untrusted_text(field, cob_type)
}

pub(crate) fn validate_clean_text(
    field: &'static str,
    value: &str,
    allow_empty: bool,
) -> Result<(), RadicleForgeError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "must not be empty",
        });
    }
    if value
        .chars()
        .any(kiln_domain::capabilities::is_control_or_nul)
    {
        return Err(RadicleForgeError::InvalidField {
            field,
            reason: "contains forbidden control or NUL characters",
        });
    }
    screen_untrusted_text(field, value)
}

fn has_forbidden_control_byte(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&byte| matches!(byte, 0x00..=0x08 | 0x0B..=0x0C | 0x0E..=0x1F | 0x7F))
}

pub(crate) fn hash_to_blake3_hex64(
    hasher: &blake3::Hasher,
) -> Result<Blake3Hex64, RadicleForgeError> {
    let hex = hasher.finalize().to_hex();
    Blake3Hex64::parse(hex.as_str()).map_err(|_| RadicleForgeError::DigestEncoding)
}

fn feed_field(hasher: &mut blake3::Hasher, tag: &[u8], value: &[u8]) {
    let tag_len = u64::try_from(tag.len()).unwrap_or(u64::MAX);
    let val_len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&tag_len.to_le_bytes());
    hasher.update(tag);
    hasher.update(&val_len.to_le_bytes());
    hasher.update(value);
}

fn derive_head_digest(rid: &str, head_oid: &str) -> Result<Blake3Hex64, RadicleForgeError> {
    let mut hasher = blake3::Hasher::new();
    feed_field(&mut hasher, b"domain", b"kiln2.forge.radicle.head.v1");
    feed_field(&mut hasher, b"rid", rid.as_bytes());
    feed_field(&mut hasher, b"head_oid", head_oid.as_bytes());
    hash_to_blake3_hex64(&hasher)
}

fn translate_patch(patch: &RadiclePatchEvent) -> Result<RadicleIngressEvent, RadicleForgeError> {
    validate_rid("rid", &patch.rid)?;
    validate_hex_oid("patch_id", &patch.patch_id)?;
    validate_hex_oid("revision_id", &patch.revision_id)?;
    validate_hex_oid("head_oid", &patch.head_oid)?;
    validate_clean_text("action", &patch.action, false)?;
    validate_clean_text("title", &patch.title, false)?;
    if let Some(description) = patch.description.as_deref() {
        validate_clean_text("description", description, true)?;
    }
    validate_author_did("author_did", &patch.author_did)?;
    for label in &patch.labels {
        validate_clean_text("labels", label, false)?;
    }

    let head_digest = derive_head_digest(&patch.rid, &patch.head_oid)?;
    let merge_train_entry = MergeTrainEntry {
        change_id: format!("{}#patch-{}", patch.rid, patch.patch_id),
        repo: patch.rid.clone(),
        head_digest,
        priority: DEFAULT_PATCH_PRIORITY,
    };

    let mut hasher = blake3::Hasher::new();
    feed_field(&mut hasher, b"domain", b"kiln2.forge.radicle.ingress.v1");
    feed_field(
        &mut hasher,
        b"kind",
        RadicleEventKind::Patch.as_str().as_bytes(),
    );
    feed_field(&mut hasher, b"rid", patch.rid.as_bytes());
    feed_field(&mut hasher, b"patch_id", patch.patch_id.as_bytes());
    feed_field(&mut hasher, b"revision_id", patch.revision_id.as_bytes());
    feed_field(&mut hasher, b"head_oid", patch.head_oid.as_bytes());
    feed_field(&mut hasher, b"action", patch.action.as_bytes());
    feed_field(&mut hasher, b"title", patch.title.as_bytes());
    if let Some(description) = patch.description.as_deref() {
        feed_field(&mut hasher, b"description", description.as_bytes());
    }
    feed_field(&mut hasher, b"author_did", patch.author_did.as_bytes());
    for label in &patch.labels {
        feed_field(&mut hasher, b"label", label.as_bytes());
    }
    feed_field(&mut hasher, b"head_digest", head_digest.as_bytes());
    let event_receipt = hash_to_blake3_hex64(&hasher)?;

    Ok(RadicleIngressEvent {
        kind: RadicleEventKind::Patch,
        rid: patch.rid.clone(),
        object_id: patch.patch_id.clone(),
        revision_id: Some(patch.revision_id.clone()),
        cob_type: None,
        head_oid: patch.head_oid.clone(),
        action: patch.action.clone(),
        author_did: patch.author_did.clone(),
        merge_train_entry,
        event_receipt,
    })
}

fn translate_cob(cob: &RadicleCobEvent) -> Result<RadicleIngressEvent, RadicleForgeError> {
    validate_rid("rid", &cob.rid)?;
    validate_cob_type("cob_type", &cob.cob_type)?;
    validate_hex_oid("object_id", &cob.object_id)?;
    validate_hex_oid("head_oid", &cob.head_oid)?;
    validate_clean_text("action", &cob.action, false)?;
    validate_clean_text("summary", &cob.summary, false)?;
    if let Some(body) = cob.body.as_deref() {
        validate_clean_text("body", body, true)?;
    }
    validate_author_did("author_did", &cob.author_did)?;

    let head_digest = derive_head_digest(&cob.rid, &cob.head_oid)?;
    let merge_train_entry = MergeTrainEntry {
        change_id: format!("{}#cob-{}", cob.rid, cob.object_id),
        repo: cob.rid.clone(),
        head_digest,
        priority: DEFAULT_COB_PRIORITY,
    };

    let mut hasher = blake3::Hasher::new();
    feed_field(&mut hasher, b"domain", b"kiln2.forge.radicle.ingress.v1");
    feed_field(
        &mut hasher,
        b"kind",
        RadicleEventKind::Cob.as_str().as_bytes(),
    );
    feed_field(&mut hasher, b"rid", cob.rid.as_bytes());
    feed_field(&mut hasher, b"cob_type", cob.cob_type.as_bytes());
    feed_field(&mut hasher, b"object_id", cob.object_id.as_bytes());
    feed_field(&mut hasher, b"head_oid", cob.head_oid.as_bytes());
    feed_field(&mut hasher, b"action", cob.action.as_bytes());
    feed_field(&mut hasher, b"summary", cob.summary.as_bytes());
    if let Some(body) = cob.body.as_deref() {
        feed_field(&mut hasher, b"body", body.as_bytes());
    }
    feed_field(&mut hasher, b"author_did", cob.author_did.as_bytes());
    feed_field(&mut hasher, b"head_digest", head_digest.as_bytes());
    let event_receipt = hash_to_blake3_hex64(&hasher)?;

    Ok(RadicleIngressEvent {
        kind: RadicleEventKind::Cob,
        rid: cob.rid.clone(),
        object_id: cob.object_id.clone(),
        revision_id: None,
        cob_type: Some(cob.cob_type.clone()),
        head_oid: cob.head_oid.clone(),
        action: cob.action.clone(),
        author_did: cob.author_did.clone(),
        merge_train_entry,
        event_receipt,
    })
}

/// Purely translate a structured Radicle patch or COB event into a [`RadicleIngressEvent`].
pub fn translate_radicle_event(
    payload: &RadicleEventPayload,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    match payload {
        RadicleEventPayload::Patch(patch) => translate_patch(patch),
        RadicleEventPayload::Cob(cob) => translate_cob(cob),
    }
}

/// Purely parse, bound-check, secret-screen, and translate raw Radicle event JSON bytes into a
/// [`RadicleIngressEvent`] with deterministic BLAKE3 receipt.
pub fn translate_radicle_json(payload: &[u8]) -> Result<RadicleIngressEvent, RadicleForgeError> {
    if payload.len() > MAX_RADICLE_PAYLOAD_BYTES {
        return Err(RadicleForgeError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_RADICLE_PAYLOAD_BYTES,
        });
    }
    if has_forbidden_control_byte(payload) {
        return Err(RadicleForgeError::ControlCharactersInPayload);
    }
    let parsed: RadicleEventPayload =
        serde_json::from_slice(payload).map_err(|err| RadicleForgeError::InvalidJsonPayload {
            message: err.to_string(),
        })?;
    translate_radicle_event(&parsed)
}
