//! Pure single-writer Radicle patch and COB ingress translator backed by `molten_vcs_core`.

use kiln_domain::{Blake3Hex64, MergeTrainEntry};
pub use molten_vcs_core::{
    CobRecord, MAX_COB_PAYLOAD_BYTES, VcsCommand, VcsCommit, VcsDigest, VcsModelError,
    VcsStateError, VcsStateMachine, VcsTree, VirtualWorkspaceLease, validate_git_oid,
    validate_identifier, validate_ref_name, validate_repo_name,
};
use serde::{Deserialize, Serialize};

use crate::error::RadicleForgeError;

pub const MAX_RADICLE_PAYLOAD_BYTES: usize = 1_048_576;

macro_rules! rad_dto {
    ($($(#[$sm:meta])* $vis:vis struct $n:ident { $($(#[$m:meta])* $fv:vis $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        $(#[$sm])* #[serde(deny_unknown_fields)]
        $vis struct $n { $($(#[$m])* $fv $f: $t,)* }
    )*};
}
macro_rules! mk {
    ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } };
}
pub(crate) use {mk, rad_dto};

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
rad_dto! {
    pub struct RadiclePatchEvent {
        pub rid: String, pub patch_id: String, pub revision_id: String, pub head_oid: String,
        pub action: String, pub title: String, #[serde(default)] pub description: Option<String>,
        pub author_did: String, #[serde(default)] pub labels: Vec<String>,
    }
    pub struct RadicleCobEvent {
        pub rid: String, pub cob_type: String, pub object_id: String, pub head_oid: String,
        pub action: String, pub summary: String, #[serde(default)] pub body: Option<String>,
        pub author_did: String,
    }
    pub struct RadicleIngressEvent {
        pub kind: RadicleEventKind, pub rid: String, pub object_id: String,
        pub revision_id: Option<String>, pub cob_type: Option<String>, pub head_oid: String,
        pub action: String, pub author_did: String, pub merge_train_entry: MergeTrainEntry,
        pub event_receipt: Blake3Hex64,
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RadicleEventPayload {
    Patch(RadiclePatchEvent),
    Cob(RadicleCobEvent),
}

pub fn screen_untrusted_text(field: &'static str, value: &str) -> Result<(), RadicleForgeError> {
    if kiln_domain::contains_secret_token(value) {
        Err(RadicleForgeError::SecretScreenViolation { field })
    } else {
        Ok(())
    }
}
fn check_prefixed_id(
    field: &'static str,
    raw: &str,
    prefix: &str,
    max_len: usize,
    valid_byte: fn(u8) -> bool,
    reason: &'static str,
) -> Result<(), RadicleForgeError> {
    match raw.strip_prefix(prefix) {
        Some(s) if raw.len() <= max_len && s.len() >= 8 && s.bytes().all(valid_byte) => Ok(()),
        _ => Err(RadicleForgeError::InvalidField { field, reason }),
    }
}
pub(crate) fn validate_rid(field: &'static str, rid: &str) -> Result<(), RadicleForgeError> {
    check_prefixed_id(
        field,
        rid,
        "rad:z",
        128,
        |b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'),
        "Radicle repository ID must be bounded 'rad:z' base58btc",
    )
}
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub(crate) fn require_radicle_oid(field: &'static str, oid: &str) -> Result<(), RadicleForgeError> {
    match validate_git_oid(oid) {
        Ok(()) => Ok(()),
        Err(_) => Err(
            mk! { RadicleForgeError::InvalidField { field, reason: "OID must be 40 or 64 lowercase hexadecimal characters" } },
        ),
    }
}
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub(crate) fn validate_cob_type(
    field: &'static str,
    cob_type: &str,
) -> Result<(), RadicleForgeError> {
    let valid = validate_identifier("cob_type", cob_type).is_ok()
        && cob_type.len() <= 128
        && cob_type.contains('.')
        && !cob_type.starts_with('.')
        && !cob_type.ends_with('.')
        && !cob_type.contains('/')
        && !cob_type.contains(':');
    if !valid {
        return Err(
            mk! { RadicleForgeError::InvalidField { field, reason: "COB type must be a dotted reverse-DNS identifier" } },
        );
    }
    screen_untrusted_text(field, cob_type)
}
pub(crate) fn check_radicle_text(
    field: &'static str,
    value: &str,
    allow_empty: bool,
) -> Result<(), RadicleForgeError> {
    screen_untrusted_text(field, value)?;
    let res = if allow_empty {
        kiln_domain::check_text_no_control(value)
    } else {
        kiln_domain::check_non_empty_text(value)
    };
    res.map_err(|reason| RadicleForgeError::InvalidField { field, reason })
}
pub(crate) fn vcs_digest_to_blake3(
    domain: &[u8],
    parts: &[&[u8]],
) -> Result<Blake3Hex64, RadicleForgeError> {
    Blake3Hex64::parse(VcsDigest::of_domain_parts(domain, parts).as_str())
        .map_err(|_| RadicleForgeError::DigestEncoding)
}
/// Validate a Radicle [`CobRecord`] through `molten_vcs_core::VcsStateMachine` (`UpsertCob`).
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub fn validate_radicle_cob_record(
    rid: &str,
    cob: &CobRecord,
) -> Result<VcsDigest, RadicleForgeError> {
    validate_rid("rid", rid)?;
    validate_cob_type("cob_type", &cob.cob_type)?;
    screen_untrusted_text("cob.payload_json", &cob.payload_json)?;
    let cmd = mk! { VcsCommand::UpsertCob { repo: cob.repo.clone(), cob_type: cob.cob_type.clone(), object_id: cob.object_id.clone(), actor_id: cob.actor_id.clone(), expected_epoch: 0, payload_digest: cob.payload_digest.clone(), payload_json: cob.payload_json.clone(), } };
    VcsStateMachine::default().apply_committed(1, 1, cmd)?;
    Ok(cob.payload_digest.clone())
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
    common: (&str, &str, &str, &str, &str),
    text: TextFields<'_>,
) -> Result<(), RadicleForgeError> {
    let (rid, _, head_oid, action, author_did) = common;
    validate_rid("rid", rid)?;
    require_radicle_oid("head_oid", head_oid)?;
    check_radicle_text("action", action, false)?;
    check_radicle_text(text.0.0, text.0.1, false)?;
    if let Some(opt) = text.1.1 {
        check_radicle_text(text.1.0, opt, true)?;
    }
    check_prefixed_id(
        "author_did",
        author_did,
        "did:key:z",
        256,
        |b| b.is_ascii_alphanumeric(),
        "author DID must be bounded 'did:key:z' multibase",
    )?;
    for l in text.2 {
        check_radicle_text("labels", l, false)?;
    }
    Ok(())
}
fn build_normalized(
    detail: KindDetail<'_>,
    common: (&str, &str, &str, &str, &str),
    id_pairs: [(&[u8], &str); 2],
    text: TextFields<'_>,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    validate_event_fields(common, text)?;
    let (rid, object_id, head_oid, action, author_did) = common;
    let (kind, revision_id, cob_type, priority) = match detail {
        KindDetail::Patch(rev) => (RadicleEventKind::Patch, Some(rev.to_string()), None, 100),
        KindDetail::Cob(ct) => (RadicleEventKind::Cob, None, Some(ct.to_string()), 50),
    };
    let head_digest = vcs_digest_to_blake3(
        b"kiln2.forge.radicle.head.v1\0",
        &[rid.as_bytes(), head_oid.as_bytes()],
    )?;
    let [id0, id1] = id_pairs;
    let mut parts: Vec<&[u8]> = vec![
        kind.as_str().as_bytes(),
        rid.as_bytes(),
        id0.0,
        id0.1.as_bytes(),
        id1.0,
        id1.1.as_bytes(),
        head_oid.as_bytes(),
        action.as_bytes(),
        text.0.0.as_bytes(),
        text.0.1.as_bytes(),
    ];
    if let Some(opt) = text.1.1 {
        parts.extend_from_slice(&[text.1.0.as_bytes(), opt.as_bytes()]);
    }
    parts.push(author_did.as_bytes());
    parts.extend(text.2.iter().map(String::as_bytes));
    parts.push(head_digest.as_bytes());
    let event_receipt = vcs_digest_to_blake3(b"kiln2.forge.radicle.ingress.v1\0", &parts)?;
    let merge_train_entry = mk! { MergeTrainEntry { change_id: format!("{rid}#{}-{object_id}", kind.as_str()), repo: rid.to_string(), head_digest, priority, } };
    Ok(
        mk! { RadicleIngressEvent { kind, rid: rid.to_string(), object_id: object_id.to_string(), revision_id, cob_type, head_oid: head_oid.to_string(), action: action.to_string(), author_did: author_did.to_string(), merge_train_entry, event_receipt, } },
    )
}
pub fn translate_radicle_event(
    payload: &RadicleEventPayload,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    match payload {
        RadicleEventPayload::Patch(p) => {
            require_radicle_oid("patch_id", &p.patch_id)?;
            require_radicle_oid("revision_id", &p.revision_id)?;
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
            require_radicle_oid("object_id", &c.object_id)?;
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
        return Err(
            mk! { RadicleForgeError::PayloadTooLarge { len: payload.len(), max: MAX_RADICLE_PAYLOAD_BYTES } },
        );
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
