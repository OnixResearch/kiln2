//! Fail-closed operator publication guard and receipt-gated non-shell `rad` egress plans.

use kiln_domain::{ArgvSafe, Blake3Hex64, MergeGateVerdict};
use serde::{Deserialize, Serialize};

use crate::error::RadicleForgeError;
use crate::ingress::{
    feed_field, feed_fields, hash_to_blake3_hex64, invalid_field, validate_clean_text,
    validate_cob_type, validate_hex_oid, validate_rid,
};

pub const RADICLE_CLI_BINARY: &str = "rad";
const SHELL_METACHARS: &[char] = &[';', '|', '&', '$', '`', '<', '>', '\n', '\r', '\0'];

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationAuthorization {
    pub explicit_operator_authority: bool,
    pub operator_attestation: String,
    #[serde(default)]
    pub operator_id: Option<String>,
}
pub type OperatorAuthorityAttestation = PublicationAuthorization;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum RadicleMutationCommand {
    PublishPatch {
        rid: String,
        patch_id: String,
        revision_id: String,
    },
    PostPatchVerdict {
        rid: String,
        patch_id: String,
        verdict: MergeGateVerdict,
    },
    MergePatch {
        rid: String,
        patch_id: String,
        head_oid: String,
    },
    SyncSeedNode {
        rid: String,
    },
    UpdateCob {
        rid: String,
        cob_type: String,
        object_id: String,
    },
}
impl RadicleMutationCommand {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::PublishPatch { .. } => "publish_patch",
            Self::PostPatchVerdict { .. } => "post_patch_verdict",
            Self::MergePatch { .. } => "merge_patch",
            Self::SyncSeedNode { .. } => "sync_seed_node",
            Self::UpdateCob { .. } => "update_cob",
        }
    }
    pub fn rid(&self) -> &str {
        match self {
            Self::PublishPatch { rid, .. }
            | Self::PostPatchVerdict { rid, .. }
            | Self::MergePatch { rid, .. }
            | Self::SyncSeedNode { rid }
            | Self::UpdateCob { rid, .. } => rid,
        }
    }
    fn spec(&self) -> CmdSpec<'_> {
        match self {
            Self::PublishPatch {
                patch_id,
                revision_id,
                ..
            } => CmdSpec::Pair(
                ["patch", "publish"],
                ("command.patch_id", "--patch", b"patch_id", patch_id, false),
                (
                    "command.revision_id",
                    "--revision",
                    b"revision_id",
                    revision_id,
                ),
            ),
            Self::MergePatch {
                patch_id, head_oid, ..
            } => CmdSpec::Pair(
                ["patch", "merge"],
                ("command.patch_id", "--patch", b"patch_id", patch_id, false),
                ("command.head_oid", "--head", b"head_oid", head_oid),
            ),
            Self::UpdateCob {
                cob_type,
                object_id,
                ..
            } => CmdSpec::Pair(
                ["cob", "update"],
                ("command.cob_type", "--type", b"cob_type", cob_type, true),
                ("command.object_id", "--object", b"object_id", object_id),
            ),
            Self::PostPatchVerdict {
                patch_id, verdict, ..
            } => CmdSpec::Verdict(patch_id, verdict),
            Self::SyncSeedNode { .. } => CmdSpec::Sync,
        }
    }
}
enum CmdSpec<'a> {
    Pair(
        [&'static str; 2],
        (&'static str, &'static str, &'static [u8], &'a str, bool),
        (&'static str, &'static str, &'static [u8], &'a str),
    ),
    Verdict(&'a str, &'a MergeGateVerdict),
    Sync,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthorizedPublicationReceipt {
    command_kind: &'static str,
    rid: String,
    operator_attestation: String,
    operator_id: Option<String>,
    authorization_digest: Blake3Hex64,
}
impl AuthorizedPublicationReceipt {
    pub const fn command_kind(&self) -> &'static str {
        self.command_kind
    }
    pub fn rid(&self) -> &str {
        &self.rid
    }
    pub fn operator_attestation(&self) -> &str {
        &self.operator_attestation
    }
    pub fn operator_id(&self) -> Option<&str> {
        self.operator_id.as_deref()
    }
    pub const fn authorization_digest(&self) -> Blake3Hex64 {
        self.authorization_digest
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RadicleEgressCommandPlan {
    binary: &'static str,
    argv: Vec<String>,
    rid: String,
    command_kind: &'static str,
    authorization_digest: Blake3Hex64,
}
impl RadicleEgressCommandPlan {
    pub const fn binary(&self) -> &'static str {
        self.binary
    }
    pub fn argv(&self) -> &[String] {
        &self.argv
    }
    pub fn rid(&self) -> &str {
        &self.rid
    }
    pub const fn command_kind(&self) -> &'static str {
        self.command_kind
    }
    pub const fn authorization_digest(&self) -> Blake3Hex64 {
        self.authorization_digest
    }
}
fn validate_command(cmd: &RadicleMutationCommand) -> Result<(), RadicleForgeError> {
    validate_rid("command.rid", cmd.rid())?;
    match cmd.spec() {
        CmdSpec::Pair(_, a, b) => {
            if a.4 {
                validate_cob_type(a.0, a.3)?;
            } else {
                validate_hex_oid(a.0, a.3)?;
            }
            validate_hex_oid(b.0, b.3)
        }
        CmdSpec::Verdict(patch_id, v) => {
            validate_hex_oid("command.patch_id", patch_id)?;
            validate_clean_text("command.verdict.change_id", &v.change_id, false)?;
            for r in &v.reasons {
                validate_clean_text("command.verdict.reasons", r, true)?;
            }
            Ok(())
        }
        CmdSpec::Sync => Ok(()),
    }
}
fn compute_authorization_digest(
    cmd: &RadicleMutationCommand,
    attestation: &str,
    operator_id: Option<&str>,
) -> Result<Blake3Hex64, RadicleForgeError> {
    let mut h = blake3::Hasher::new();
    feed_fields(
        &mut h,
        &[
            (b"domain", b"kiln2.forge.radicle.publication-auth.v1"),
            (b"command_kind", cmd.kind_str().as_bytes()),
            (b"rid", cmd.rid().as_bytes()),
        ],
    );
    match cmd.spec() {
        CmdSpec::Pair(_, a, b) => {
            feed_fields(&mut h, &[(a.2, a.3.as_bytes()), (b.2, b.3.as_bytes())]);
        }
        CmdSpec::Verdict(p, v) => {
            feed_fields(
                &mut h,
                &[
                    (b"patch_id", p.as_bytes()),
                    (b"change_id", v.change_id.as_bytes()),
                    (b"admitted", &[u8::from(v.admitted)]),
                    (b"gate_digest", v.gate_digest.as_bytes()),
                ],
            );
            for r in &v.reasons {
                feed_field(&mut h, b"reason", r.as_bytes());
            }
        }
        CmdSpec::Sync => {}
    }
    feed_field(&mut h, b"operator_attestation", attestation.as_bytes());
    if let Some(op_id) = operator_id {
        feed_field(&mut h, b"operator_id", op_id.as_bytes());
    }
    hash_to_blake3_hex64(&h)
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperatorPublicationGuard;
impl OperatorPublicationGuard {
    pub const fn new() -> Self {
        Self
    }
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
                let t = raw.trim();
                validate_clean_text("operator_id", t, false)?;
                Some(t.to_string())
            }
            None => None,
        };
        validate_command(command)?;
        let digest = compute_authorization_digest(command, attestation, operator_id.as_deref())?;
        Ok(AuthorizedPublicationReceipt {
            command_kind: command.kind_str(),
            rid: command.rid().to_string(),
            operator_attestation: attestation.to_string(),
            operator_id,
            authorization_digest: digest,
        })
    }
}
pub fn authorize_publication(
    auth: &PublicationAuthorization,
    command: &RadicleMutationCommand,
) -> Result<AuthorizedPublicationReceipt, RadicleForgeError> {
    OperatorPublicationGuard::new().authorize(auth, command)
}
fn check_no_shell_metachars(field: &'static str, value: &str) -> Result<(), RadicleForgeError> {
    if value.chars().any(|ch| SHELL_METACHARS.contains(&ch)) {
        return invalid_field(field, "contains forbidden shell metacharacters");
    }
    Ok(())
}
fn safe_argv_token(field: &'static str, value: &str) -> Result<String, RadicleForgeError> {
    check_no_shell_metachars(field, value)?;
    ArgvSafe::parse(value)
        .map(|t| t.as_str().to_string())
        .map_err(|_| RadicleForgeError::InvalidField {
            field,
            reason: "failed ArgvSafe token validation",
        })
}
fn rad_argv(sub: [&str; 2], rid: &str, f1: (&str, &str), f2: (&str, &str)) -> Vec<String> {
    let [s0, s1] = sub;
    [s0, s1, "--repo", rid, f1.0, f1.1, f2.0, f2.1]
        .into_iter()
        .map(str::to_string)
        .collect()
}
pub fn build_authorized_radicle_egress_plan(
    receipt: &AuthorizedPublicationReceipt,
    command: &RadicleMutationCommand,
) -> Result<RadicleEgressCommandPlan, RadicleForgeError> {
    validate_command(command)?;
    let expected = compute_authorization_digest(
        command,
        receipt.operator_attestation(),
        receipt.operator_id(),
    )?;
    if receipt.command_kind() != command.kind_str()
        || receipt.rid() != command.rid()
        || receipt.authorization_digest() != expected
    {
        return invalid_field(
            "receipt.authorization_digest",
            "receipt does not match authorized Radicle mutation command",
        );
    }
    let rid = safe_argv_token("command.rid", command.rid())?;
    let argv = match command.spec() {
        CmdSpec::Pair(sub, a, b) => {
            let (v1, v2) = (safe_argv_token(a.0, a.3)?, safe_argv_token(b.0, b.3)?);
            rad_argv(sub, &rid, (a.1, &v1), (b.1, &v2))
        }
        CmdSpec::Verdict(patch_id, v) => {
            check_no_shell_metachars("command.verdict.change_id", &v.change_id)?;
            for r in &v.reasons {
                check_no_shell_metachars("command.verdict.reasons", r)?;
            }
            let p = safe_argv_token("command.patch_id", patch_id)?;
            let st = if v.admitted { "admitted" } else { "rejected" };
            let msg = format!(
                "kiln2 merge-gate {st}: {} ({})",
                v.change_id,
                v.gate_digest.to_wire()
            );
            rad_argv(
                ["patch", "comment"],
                &rid,
                ("--patch", &p),
                ("--message", &msg),
            )
        }
        CmdSpec::Sync => ["sync", "--announce", &rid]
            .into_iter()
            .map(str::to_string)
            .collect(),
    };
    Ok(RadicleEgressCommandPlan {
        binary: RADICLE_CLI_BINARY,
        argv,
        rid,
        command_kind: command.kind_str(),
        authorization_digest: receipt.authorization_digest(),
    })
}
pub trait RadiclePublicationTransport {
    fn dispatch_plan(
        &mut self,
        plan: &RadicleEgressCommandPlan,
    ) -> Result<Blake3Hex64, RadicleForgeError>;
}
#[derive(Clone, Debug, Default)]
pub struct BoundedLoopbackRadiclePublicationTransport {
    dispatched: Vec<RadicleEgressCommandPlan>,
}
impl BoundedLoopbackRadiclePublicationTransport {
    pub fn dispatched(&self) -> &[RadicleEgressCommandPlan] {
        &self.dispatched
    }
}
impl RadiclePublicationTransport for BoundedLoopbackRadiclePublicationTransport {
    fn dispatch_plan(
        &mut self,
        plan: &RadicleEgressCommandPlan,
    ) -> Result<Blake3Hex64, RadicleForgeError> {
        if plan.binary() != RADICLE_CLI_BINARY || plan.argv().is_empty() {
            return invalid_field(
                "plan.binary",
                "only direct non-empty 'rad' command plans are admitted",
            );
        }
        self.dispatched.push(plan.clone());
        Ok(plan.authorization_digest())
    }
}
pub fn dispatch_authorized_publication<T: RadiclePublicationTransport>(
    transport: &mut T,
    receipt: &AuthorizedPublicationReceipt,
    command: &RadicleMutationCommand,
) -> Result<RadicleEgressCommandPlan, RadicleForgeError> {
    let plan = build_authorized_radicle_egress_plan(receipt, command)?;
    transport.dispatch_plan(&plan)?;
    Ok(plan)
}
