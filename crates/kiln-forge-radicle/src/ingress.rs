//! Pure single-writer Radicle patch and COB ingress translator with deterministic BLAKE3 receipts.

use kiln_domain::{Blake3Hex64, MergeTrainEntry};
use serde::{Deserialize, Serialize};

use crate::error::RadicleForgeError;

pub const MAX_RADICLE_PAYLOAD_BYTES: usize = 1_048_576;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadicleEventKind {
    Patch,
    Cob,
}
impl RadicleEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Cob => "cob",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadiclePatchEvent {
    pub rid: String,
    pub patch_id: String,
    pub revision_id: String,
    pub head_oid: String,
    pub action: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    pub author_did: String,
    #[serde(default)]
    pub labels: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadicleCobEvent {
    pub rid: String,
    pub cob_type: String,
    pub object_id: String,
    pub head_oid: String,
    pub action: String,
    pub summary: String,
    #[serde(default)]
    pub body: Option<String>,
    pub author_did: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RadicleEventPayload {
    Patch(RadiclePatchEvent),
    Cob(RadicleCobEvent),
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadicleIngressEvent {
    pub kind: RadicleEventKind,
    pub rid: String,
    pub object_id: String,
    pub revision_id: Option<String>,
    pub cob_type: Option<String>,
    pub head_oid: String,
    pub action: String,
    pub author_did: String,
    pub merge_train_entry: MergeTrainEntry,
    pub event_receipt: Blake3Hex64,
}
pub(crate) fn invalid_field<T>(
    field: &'static str,
    reason: &'static str,
) -> Result<T, RadicleForgeError> {
    Err(RadicleForgeError::InvalidField { field, reason })
}
pub fn screen_untrusted_text(field: &'static str, value: &str) -> Result<(), RadicleForgeError> {
    if kiln_domain::contains_secret_token(value) {
        return Err(RadicleForgeError::SecretScreenViolation { field });
    }
    Ok(())
}
fn validate_prefixed_id(
    field: &'static str,
    raw: &str,
    prefix: &str,
    max_len: usize,
    valid_byte: fn(u8) -> bool,
    reason: &'static str,
) -> Result<(), RadicleForgeError> {
    match raw.strip_prefix(prefix) {
        Some(s) if raw.len() <= max_len && s.len() >= 8 && s.bytes().all(valid_byte) => Ok(()),
        _ => invalid_field(field, reason),
    }
}
pub(crate) fn validate_rid(field: &'static str, rid: &str) -> Result<(), RadicleForgeError> {
    validate_prefixed_id(
        field,
        rid,
        "rad:z",
        128,
        |b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'),
        "Radicle repository ID must be bounded 'rad:z' base58btc",
    )
}
pub(crate) fn validate_hex_oid(field: &'static str, oid: &str) -> Result<(), RadicleForgeError> {
    if !kiln_domain::is_lowercase_git_oid(oid) {
        return invalid_field(
            field,
            "OID must be 40 or 64 lowercase hexadecimal characters",
        );
    }
    Ok(())
}
pub(crate) fn validate_cob_type(
    field: &'static str,
    cob_type: &str,
) -> Result<(), RadicleForgeError> {
    let ok = !cob_type.is_empty()
        && cob_type.len() <= 128
        && cob_type.contains('.')
        && !cob_type.starts_with('.')
        && !cob_type.ends_with('.')
        && !cob_type.contains("..")
        && cob_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !ok {
        return invalid_field(field, "COB type must be a dotted reverse-DNS identifier");
    }
    screen_untrusted_text(field, cob_type)
}
pub(crate) fn validate_clean_text(
    field: &'static str,
    value: &str,
    allow_empty: bool,
) -> Result<(), RadicleForgeError> {
    let chk = if allow_empty {
        kiln_domain::check_text_no_control(value)
    } else {
        kiln_domain::check_non_empty_text(value)
    };
    chk.map_err(|reason| RadicleForgeError::InvalidField { field, reason })?;
    screen_untrusted_text(field, value)
}
pub(crate) fn hash_to_blake3_hex64(
    hasher: &blake3::Hasher,
) -> Result<Blake3Hex64, RadicleForgeError> {
    Blake3Hex64::parse(hasher.finalize().to_hex().as_str())
        .map_err(|_| RadicleForgeError::DigestEncoding)
}
pub(crate) fn feed_field(hasher: &mut blake3::Hasher, tag: &[u8], value: &[u8]) {
    hasher.update(&u64::try_from(tag.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(tag);
    hasher.update(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(value);
}
pub(crate) fn feed_fields(hasher: &mut blake3::Hasher, pairs: &[(&[u8], &[u8])]) {
    for &(tag, val) in pairs {
        feed_field(hasher, tag, val);
    }
}
#[derive(Clone, Copy)]
enum KindDetail<'a> {
    Patch(&'a str),
    Cob(&'a str),
}
type TextFields<'a> = (
    (&'static str, &'a str),
    (&'static str, Option<&'a str>),
    &'a [String],
);
fn validate_event_fields(
    rid: &str,
    head_oid: &str,
    action: &str,
    author_did: &str,
    text: TextFields<'_>,
) -> Result<(), RadicleForgeError> {
    validate_rid("rid", rid)?;
    validate_hex_oid("head_oid", head_oid)?;
    validate_clean_text("action", action, false)?;
    validate_clean_text(text.0.0, text.0.1, false)?;
    if let Some(opt) = text.1.1 {
        validate_clean_text(text.1.0, opt, true)?;
    }
    validate_prefixed_id(
        "author_did",
        author_did,
        "did:key:z",
        256,
        |b| b.is_ascii_alphanumeric(),
        "author DID must be bounded 'did:key:z' multibase",
    )?;
    for l in text.2 {
        validate_clean_text("labels", l, false)?;
    }
    Ok(())
}
fn build_normalized(
    detail: KindDetail<'_>,
    common: (&str, &str, &str, &str, &str),
    id_pairs: [(&[u8], &str); 2],
    text: TextFields<'_>,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    let (rid, object_id, head_oid, action, author_did) = common;
    let [id0, id1] = id_pairs;
    validate_event_fields(rid, head_oid, action, author_did, text)?;
    let (kind, revision_id, cob_type, priority) = match detail {
        KindDetail::Patch(rev) => (RadicleEventKind::Patch, Some(rev.to_string()), None, 100),
        KindDetail::Cob(ct) => (RadicleEventKind::Cob, None, Some(ct.to_string()), 50),
    };
    let mut hh = blake3::Hasher::new();
    feed_fields(
        &mut hh,
        &[
            (b"domain", b"kiln2.forge.radicle.head.v1"),
            (b"rid", rid.as_bytes()),
            (b"head_oid", head_oid.as_bytes()),
        ],
    );
    let head_digest = hash_to_blake3_hex64(&hh)?;
    let mut h = blake3::Hasher::new();
    feed_fields(
        &mut h,
        &[
            (b"domain", b"kiln2.forge.radicle.ingress.v1"),
            (b"kind", kind.as_str().as_bytes()),
            (b"rid", rid.as_bytes()),
            (id0.0, id0.1.as_bytes()),
            (id1.0, id1.1.as_bytes()),
            (b"head_oid", head_oid.as_bytes()),
            (b"action", action.as_bytes()),
            (text.0.0.as_bytes(), text.0.1.as_bytes()),
        ],
    );
    if let Some(opt) = text.1.1 {
        feed_field(&mut h, text.1.0.as_bytes(), opt.as_bytes());
    }
    feed_field(&mut h, b"author_did", author_did.as_bytes());
    for l in text.2 {
        feed_field(&mut h, b"label", l.as_bytes());
    }
    feed_field(&mut h, b"head_digest", head_digest.as_bytes());
    let event_receipt = hash_to_blake3_hex64(&h)?;
    Ok(RadicleIngressEvent {
        kind,
        rid: rid.to_string(),
        object_id: object_id.to_string(),
        revision_id,
        cob_type,
        head_oid: head_oid.to_string(),
        action: action.to_string(),
        author_did: author_did.to_string(),
        merge_train_entry: MergeTrainEntry {
            change_id: format!("{rid}#{}-{object_id}", kind.as_str()),
            repo: rid.to_string(),
            head_digest,
            priority,
        },
        event_receipt,
    })
}
pub fn translate_radicle_event(
    payload: &RadicleEventPayload,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    match payload {
        RadicleEventPayload::Patch(p) => {
            validate_hex_oid("patch_id", &p.patch_id)?;
            validate_hex_oid("revision_id", &p.revision_id)?;
            build_normalized(
                KindDetail::Patch(&p.revision_id),
                (&p.rid, &p.patch_id, &p.head_oid, &p.action, &p.author_did),
                [(b"patch_id", &p.patch_id), (b"revision_id", &p.revision_id)],
                (
                    ("title", &p.title),
                    ("description", p.description.as_deref()),
                    &p.labels,
                ),
            )
        }
        RadicleEventPayload::Cob(c) => {
            validate_cob_type("cob_type", &c.cob_type)?;
            validate_hex_oid("object_id", &c.object_id)?;
            build_normalized(
                KindDetail::Cob(&c.cob_type),
                (&c.rid, &c.object_id, &c.head_oid, &c.action, &c.author_did),
                [(b"cob_type", &c.cob_type), (b"object_id", &c.object_id)],
                (("summary", &c.summary), ("body", c.body.as_deref()), &[]),
            )
        }
    }
}
pub(crate) fn check_raw_payload(payload: &[u8]) -> Result<(), RadicleForgeError> {
    if payload.len() > MAX_RADICLE_PAYLOAD_BYTES {
        return Err(RadicleForgeError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_RADICLE_PAYLOAD_BYTES,
        });
    }
    if kiln_domain::has_forbidden_control_byte(payload) {
        return Err(RadicleForgeError::ControlCharactersInPayload);
    }
    Ok(())
}
pub fn translate_radicle_json(payload: &[u8]) -> Result<RadicleIngressEvent, RadicleForgeError> {
    check_raw_payload(payload)?;
    let parsed: RadicleEventPayload =
        serde_json::from_slice(payload).map_err(|e| RadicleForgeError::InvalidJsonPayload {
            message: e.to_string(),
        })?;
    translate_radicle_event(&parsed)
}
