//! Fail-closed operator publication guard refusing Radicle mutations without explicit authority.

use kiln_domain::{Blake3Hex64, MergeGateVerdict};
use serde::{Deserialize, Serialize};

use crate::error::RadicleForgeError;
use crate::ingress::{
    hash_to_blake3_hex64, validate_clean_text, validate_cob_type, validate_hex_oid, validate_rid,
};

/// Explicit operator authorization required for any Radicle mutation or publication command.
///
/// Defaults strictly fail-closed (`explicit_operator_authority == false`, empty attestation).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationAuthorization {
    /// Must be explicitly `true` to authorize a Radicle mutation or publication command.
    pub explicit_operator_authority: bool,
    /// Non-empty, secret-screened operator attestation explaining the explicit approval.
    pub operator_attestation: String,
    /// Optional operator identity handle for audit receipts.
    #[serde(default)]
    pub operator_id: Option<String>,
}

/// Radicle mutation or network publication command gated by [`OperatorPublicationGuard`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum RadicleMutationCommand {
    /// Publish a patch revision to Radicle peers.
    PublishPatch {
        rid: String,
        patch_id: String,
        revision_id: String,
    },
    /// Publish a merge-gate verdict review onto a Radicle patch.
    PostPatchVerdict {
        rid: String,
        patch_id: String,
        verdict: MergeGateVerdict,
    },
    /// Merge an admitted Radicle patch.
    MergePatch {
        rid: String,
        patch_id: String,
        head_oid: String,
    },
    /// Synchronize a Radicle repository with seed nodes.
    SyncSeedNode { rid: String },
    /// Mutate a Radicle Collaborative Object (COB).
    UpdateCob {
        rid: String,
        cob_type: String,
        object_id: String,
    },
}

impl RadicleMutationCommand {
    /// Returns the canonical command label.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::PublishPatch { .. } => "publish_patch",
            Self::PostPatchVerdict { .. } => "post_patch_verdict",
            Self::MergePatch { .. } => "merge_patch",
            Self::SyncSeedNode { .. } => "sync_seed_node",
            Self::UpdateCob { .. } => "update_cob",
        }
    }

    /// Returns the target Radicle repository identifier.
    pub fn rid(&self) -> &str {
        match self {
            Self::PublishPatch { rid, .. }
            | Self::PostPatchVerdict { rid, .. }
            | Self::MergePatch { rid, .. }
            | Self::SyncSeedNode { rid }
            | Self::UpdateCob { rid, .. } => rid.as_str(),
        }
    }
}

/// Non-deserializable proof receipt minted strictly by [`OperatorPublicationGuard::authorize`].
///
/// Downstream executors require this capability token before running any Radicle mutation or
/// publication command, preventing untrusted payloads from forging publication authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthorizedPublicationReceipt {
    command_kind: &'static str,
    rid: String,
    operator_attestation: String,
    operator_id: Option<String>,
    authorization_digest: Blake3Hex64,
}

impl AuthorizedPublicationReceipt {
    /// Returns the authorized command kind.
    pub const fn command_kind(&self) -> &'static str {
        self.command_kind
    }

    /// Returns the target Radicle repository identifier.
    pub fn rid(&self) -> &str {
        self.rid.as_str()
    }

    /// Returns the validated operator attestation.
    pub fn operator_attestation(&self) -> &str {
        self.operator_attestation.as_str()
    }

    /// Returns the optional validated operator identifier.
    pub fn operator_id(&self) -> Option<&str> {
        self.operator_id.as_deref()
    }

    /// Returns the deterministic BLAKE3 digest binding command and operator attestation.
    pub const fn authorization_digest(&self) -> Blake3Hex64 {
        self.authorization_digest
    }
}

fn feed_field(hasher: &mut blake3::Hasher, tag: &[u8], value: &[u8]) {
    let tag_len = u64::try_from(tag.len()).unwrap_or(u64::MAX);
    let val_len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&tag_len.to_le_bytes());
    hasher.update(tag);
    hasher.update(&val_len.to_le_bytes());
    hasher.update(value);
}

fn validate_command(command: &RadicleMutationCommand) -> Result<(), RadicleForgeError> {
    match command {
        RadicleMutationCommand::PublishPatch {
            rid,
            patch_id,
            revision_id,
        } => {
            validate_rid("command.rid", rid)?;
            validate_hex_oid("command.patch_id", patch_id)?;
            validate_hex_oid("command.revision_id", revision_id)?;
        }
        RadicleMutationCommand::PostPatchVerdict {
            rid,
            patch_id,
            verdict,
        } => {
            validate_rid("command.rid", rid)?;
            validate_hex_oid("command.patch_id", patch_id)?;
            validate_clean_text("command.verdict.change_id", &verdict.change_id, false)?;
            for reason in &verdict.reasons {
                validate_clean_text("command.verdict.reasons", reason, true)?;
            }
        }
        RadicleMutationCommand::MergePatch {
            rid,
            patch_id,
            head_oid,
        } => {
            validate_rid("command.rid", rid)?;
            validate_hex_oid("command.patch_id", patch_id)?;
            validate_hex_oid("command.head_oid", head_oid)?;
        }
        RadicleMutationCommand::SyncSeedNode { rid } => {
            validate_rid("command.rid", rid)?;
        }
        RadicleMutationCommand::UpdateCob {
            rid,
            cob_type,
            object_id,
        } => {
            validate_rid("command.rid", rid)?;
            validate_cob_type("command.cob_type", cob_type)?;
            validate_hex_oid("command.object_id", object_id)?;
        }
    }
    Ok(())
}

fn hash_command(hasher: &mut blake3::Hasher, command: &RadicleMutationCommand) {
    feed_field(hasher, b"command_kind", command.kind_str().as_bytes());
    match command {
        RadicleMutationCommand::PublishPatch {
            rid,
            patch_id,
            revision_id,
        } => {
            feed_field(hasher, b"rid", rid.as_bytes());
            feed_field(hasher, b"patch_id", patch_id.as_bytes());
            feed_field(hasher, b"revision_id", revision_id.as_bytes());
        }
        RadicleMutationCommand::PostPatchVerdict {
            rid,
            patch_id,
            verdict,
        } => {
            feed_field(hasher, b"rid", rid.as_bytes());
            feed_field(hasher, b"patch_id", patch_id.as_bytes());
            feed_field(hasher, b"change_id", verdict.change_id.as_bytes());
            feed_field(hasher, b"admitted", &[u8::from(verdict.admitted)]);
            feed_field(hasher, b"gate_digest", verdict.gate_digest.as_bytes());
            for reason in &verdict.reasons {
                feed_field(hasher, b"reason", reason.as_bytes());
            }
        }
        RadicleMutationCommand::MergePatch {
            rid,
            patch_id,
            head_oid,
        } => {
            feed_field(hasher, b"rid", rid.as_bytes());
            feed_field(hasher, b"patch_id", patch_id.as_bytes());
            feed_field(hasher, b"head_oid", head_oid.as_bytes());
        }
        RadicleMutationCommand::SyncSeedNode { rid } => {
            feed_field(hasher, b"rid", rid.as_bytes());
        }
        RadicleMutationCommand::UpdateCob {
            rid,
            cob_type,
            object_id,
        } => {
            feed_field(hasher, b"rid", rid.as_bytes());
            feed_field(hasher, b"cob_type", cob_type.as_bytes());
            feed_field(hasher, b"object_id", object_id.as_bytes());
        }
    }
}

/// Fail-closed gate refusing all Radicle mutation and publication commands unless explicit
/// operator authority and a non-empty, secret-screened operator attestation are supplied.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperatorPublicationGuard;

impl OperatorPublicationGuard {
    /// Construct a fail-closed [`OperatorPublicationGuard`].
    pub const fn new() -> Self {
        Self
    }

    /// Authorize a Radicle mutation or publication command fail-closed.
    ///
    /// Refuses unless:
    /// - `auth.explicit_operator_authority == true`,
    /// - `auth.operator_attestation` is non-empty (trimmed), control-free, and secret-screened,
    /// - optional `auth.operator_id` is non-empty (trimmed), control-free, and secret-screened,
    /// - and all `command` identifiers and payload fields are valid and secret-screened.
    pub fn authorize(
        &self,
        auth: &PublicationAuthorization,
        command: &RadicleMutationCommand,
    ) -> Result<AuthorizedPublicationReceipt, RadicleForgeError> {
        if !auth.explicit_operator_authority {
            return Err(RadicleForgeError::OperatorAuthorityRequired);
        }
        let attestation = auth.operator_attestation.trim();
        if attestation.is_empty() {
            return Err(RadicleForgeError::EmptyOperatorAttestation);
        }
        validate_clean_text("operator_attestation", attestation, false)?;

        let operator_id = match auth.operator_id.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                validate_clean_text("operator_id", trimmed, false)?;
                Some(trimmed.to_string())
            }
            None => None,
        };

        validate_command(command)?;

        let mut hasher = blake3::Hasher::new();
        feed_field(
            &mut hasher,
            b"domain",
            b"kiln2.forge.radicle.publication-auth.v1",
        );
        hash_command(&mut hasher, command);
        feed_field(&mut hasher, b"operator_attestation", attestation.as_bytes());
        if let Some(op_id) = operator_id.as_deref() {
            feed_field(&mut hasher, b"operator_id", op_id.as_bytes());
        }
        let authorization_digest = hash_to_blake3_hex64(&hasher)?;

        Ok(AuthorizedPublicationReceipt {
            command_kind: command.kind_str(),
            rid: command.rid().to_string(),
            operator_attestation: attestation.to_string(),
            operator_id,
            authorization_digest,
        })
    }
}

/// Convenience helper delegating to [`OperatorPublicationGuard::new`] and [`OperatorPublicationGuard::authorize`].
pub fn authorize_publication(
    auth: &PublicationAuthorization,
    command: &RadicleMutationCommand,
) -> Result<AuthorizedPublicationReceipt, RadicleForgeError> {
    OperatorPublicationGuard::new().authorize(auth, command)
}
