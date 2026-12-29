//! Fail-closed operator publication guard, `molten_vcs_core` workspace/commit verification,
//! and receipt-gated non-shell `rad` egress plans.

use kiln_domain::{ArgvSafe, Blake3Hex64, MergeGateVerdict};
use molten_vcs_core::{
    VcsCommit, VcsDigest, VcsModelError, VcsStateError, VcsTree, VirtualWorkspaceLease,
    validate_identifier, validate_ref_name, validate_repo_name,
};
use serde::{Deserialize, Serialize};

use crate::error::RadicleForgeError;
use crate::ingress::{
    check_radicle_text, mk, rad_dto, require_radicle_oid, screen_untrusted_text, validate_cob_type,
    validate_rid, vcs_digest_to_blake3,
};

pub const RADICLE_CLI_BINARY: &str = "rad";
const SHELL_METACHARS: &[char] = &[';', '|', '&', '$', '`', '<', '>', '\n', '\r', '\0'];
const PUBLICATION_NON_CLAIM: &str =
    "local publication receipt does not claim remote Radicle seed gossip consensus";

rad_dto! {
    #[derive(Default)] pub struct PublicationAuthorization {
        pub explicit_operator_authority: bool, pub operator_attestation: String,
        #[serde(default)] pub operator_id: Option<String>,
    }
}
pub type OperatorAuthorityAttestation = PublicationAuthorization;

macro_rules! rad_cmd {
    ($($v:ident { $($f:ident : $t:ty),+ $(,)? }),+ $(,)?) => {
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(tag = "command", rename_all = "snake_case")]
        pub enum RadicleMutationCommand { $($v { $($f: $t,)+ },)+ }
    };
}
rad_cmd! {
    PublishPatch { rid: String, patch_id: String, revision_id: String },
    PostPatchVerdict { rid: String, patch_id: String, verdict: MergeGateVerdict },
    MergePatch { rid: String, patch_id: String, head_oid: String },
    SyncSeedNode { rid: String },
    UpdateCob { rid: String, cob_type: String, object_id: String },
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
macro_rules! rad_ro {
    ($($n:ident { $($f:ident : $t:ty => $g:ident -> $rt:ty : $s:ident => $body:expr),+ $(,)? })*) => {$(
        #[derive(Clone, Debug, Eq, PartialEq, Serialize)]
        pub struct $n { $($f: $t,)+ }
        impl $n { $(pub fn $g(&self) -> $rt { let $s = self; $body })+ }
    )*};
}
rad_ro! {
    AuthorizedPublicationReceipt {
        command_kind: &'static str => command_kind -> &'static str : s => s.command_kind,
        rid: String => rid -> &str : s => &s.rid,
        operator_attestation: String => operator_attestation -> &str : s => &s.operator_attestation,
        operator_id: Option<String> => operator_id -> Option<&str> : s => s.operator_id.as_deref(),
        non_claims: Vec<String> => non_claims -> &[String] : s => &s.non_claims,
        authorization_digest: Blake3Hex64 => authorization_digest -> Blake3Hex64 : s => s.authorization_digest,
    }
    RadicleEgressCommandPlan {
        binary: &'static str => binary -> &'static str : s => s.binary,
        argv: Vec<String> => argv -> &[String] : s => &s.argv,
        rid: String => rid -> &str : s => &s.rid,
        command_kind: &'static str => command_kind -> &'static str : s => s.command_kind,
        authorization_digest: Blake3Hex64 => authorization_digest -> Blake3Hex64 : s => s.authorization_digest,
    }
}
/// Validate a Radicle copy-on-write [`VirtualWorkspaceLease`] alongside its [`VcsCommit`] and
/// [`VcsTree`] through `molten_vcs_core`, returning the verified canonical commit [`VcsDigest`].
// r[impl kiln2.triad_native.aspen_vcs_core_forge_unification]
pub fn validate_radicle_workspace_publication(
    rid: &str,
    lease: &VirtualWorkspaceLease,
    commit: &VcsCommit,
    tree: &VcsTree,
) -> Result<VcsDigest, RadicleForgeError> {
    validate_rid("rid", rid)?;
    validate_identifier("workspace_id", &lease.workspace_id)?;
    validate_repo_name(&lease.repo)?;
    validate_ref_name(&lease.base_ref)?;
    validate_identifier("agent_id", &lease.agent_id)?;
    if !lease.active {
        return Err(VcsStateError::WorkspaceInactive {
            workspace_id: lease.workspace_id.clone(),
        }
        .into());
    }
    if lease.fence_token == 0 || lease.expires_at_tick <= lease.acquired_tick {
        return Err(VcsStateError::InvalidLeaseTtl {
            workspace_id: lease.workspace_id.clone(),
        }
        .into());
    }
    lease.accumulated_delta.validate()?;
    tree.verify()?;
    commit.verify()?;
    if commit.tree_digest != tree.digest {
        return Err(mk! { VcsModelError::TreeDigestMismatch { expected: commit.tree_digest.clone(), actual: tree.digest.clone() } }
        .into());
    }
    screen_untrusted_text("commit.author", &commit.author)?;
    screen_untrusted_text("commit.message", &commit.message)?;
    Ok(commit.commit_digest.clone())
}
fn validate_command(cmd: &RadicleMutationCommand) -> Result<(), RadicleForgeError> {
    validate_rid("command.rid", cmd.rid())?;
    match cmd.spec() {
        CmdSpec::Pair(_, a, b) => {
            if a.4 {
                validate_cob_type(a.0, a.3)?;
            } else {
                require_radicle_oid(a.0, a.3)?;
            }
            require_radicle_oid(b.0, b.3)
        }
        CmdSpec::Verdict(patch_id, v) => {
            require_radicle_oid("command.patch_id", patch_id)?;
            check_radicle_text("command.verdict.change_id", &v.change_id, false)?;
            for r in &v.reasons {
                check_radicle_text("command.verdict.reasons", r, true)?;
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
    non_claims: &[String],
) -> Result<Blake3Hex64, RadicleForgeError> {
    let mut parts: Vec<&[u8]> = vec![cmd.kind_str().as_bytes(), cmd.rid().as_bytes()];
    let admitted_byte: [u8; 1];
    match cmd.spec() {
        CmdSpec::Pair(_, a, b) => {
            parts.extend_from_slice(&[a.2, a.3.as_bytes(), b.2, b.3.as_bytes()]);
        }
        CmdSpec::Verdict(p, v) => {
            admitted_byte = [u8::from(v.admitted)];
            parts.extend_from_slice(&[
                p.as_bytes(),
                v.change_id.as_bytes(),
                &admitted_byte,
                v.gate_digest.as_bytes(),
            ]);
            parts.extend(v.reasons.iter().map(String::as_bytes));
        }
        CmdSpec::Sync => {}
    }
    parts.push(attestation.as_bytes());
    if let Some(op_id) = operator_id {
        parts.push(op_id.as_bytes());
    }
    parts.extend(non_claims.iter().map(String::as_bytes));
    vcs_digest_to_blake3(b"kiln2.forge.radicle.publication-auth.v1\0", &parts)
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
        check_radicle_text("operator_attestation", attestation, false)?;
        let operator_id = match auth.operator_id.as_deref() {
            Some(raw) => {
                let t = raw.trim();
                check_radicle_text("operator_id", t, false)?;
                Some(t.to_string())
            }
            None => None,
        };
        validate_command(command)?;
        let non_claims = vec![PUBLICATION_NON_CLAIM.to_string()];
        let authorization_digest = compute_authorization_digest(
            command,
            attestation,
            operator_id.as_deref(),
            &non_claims,
        )?;
        Ok(
            mk! { AuthorizedPublicationReceipt { command_kind: command.kind_str(), rid: command.rid().to_string(), operator_attestation: attestation.to_string(), operator_id, non_claims, authorization_digest, } },
        )
    }
}
pub fn authorize_publication(
    auth: &PublicationAuthorization,
    command: &RadicleMutationCommand,
) -> Result<AuthorizedPublicationReceipt, RadicleForgeError> {
    OperatorPublicationGuard::new().authorize(auth, command)
}
fn check_no_shell_metachars(field: &'static str, value: &str) -> Result<(), RadicleForgeError> {
    (!value.chars().any(|ch| SHELL_METACHARS.contains(&ch)))
        .then_some(())
        .ok_or(mk! { RadicleForgeError::InvalidField { field, reason: "contains forbidden shell metacharacters" } })
}
fn safe_argv_token(field: &'static str, value: &str) -> Result<String, RadicleForgeError> {
    check_no_shell_metachars(field, value)?;
    ArgvSafe::parse(value)
        .map(|t| t.as_str().to_string())
        .map_err(|_| {
            mk! { RadicleForgeError::InvalidField { field, reason: "failed ArgvSafe token validation" } }
        })
}
fn rad_argv(sub: [&str; 2], rid: &str, f1: (&str, &str), f2: (&str, &str)) -> Vec<String> {
    [sub[0], sub[1], "--repo", rid, f1.0, f1.1, f2.0, f2.1]
        .into_iter()
        .map(str::to_string)
        .collect()
}
pub fn build_authorized_radicle_egress_plan(
    receipt: &AuthorizedPublicationReceipt,
    command: &RadicleMutationCommand,
) -> Result<RadicleEgressCommandPlan, RadicleForgeError> {
    validate_command(command)?;
    if receipt.non_claims().is_empty() || receipt.non_claims().iter().any(|c| c.trim().is_empty()) {
        return Err(
            mk! { RadicleForgeError::InvalidField { field: "receipt.non_claims", reason: "publication receipt requires non-empty non_claims" } },
        );
    }
    let expected = compute_authorization_digest(
        command,
        receipt.operator_attestation(),
        receipt.operator_id(),
        receipt.non_claims(),
    )?;
    if receipt.command_kind() != command.kind_str()
        || receipt.rid() != command.rid()
        || receipt.authorization_digest() != expected
    {
        return Err(
            mk! { RadicleForgeError::InvalidField { field: "receipt.authorization_digest", reason: "receipt does not match authorized Radicle mutation command" } },
        );
    }
    let rid = safe_argv_token("command.rid", command.rid())?;
    let argv = match command.spec() {
        CmdSpec::Pair(sub, a, b) => rad_argv(
            sub,
            &rid,
            (a.1, &safe_argv_token(a.0, a.3)?),
            (b.1, &safe_argv_token(b.0, b.3)?),
        ),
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
    Ok(
        mk! { RadicleEgressCommandPlan { binary: RADICLE_CLI_BINARY, argv, rid, command_kind: command.kind_str(), authorization_digest: receipt.authorization_digest(), } },
    )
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
            return Err(
                mk! { RadicleForgeError::InvalidField { field: "plan.binary", reason: "only direct non-empty 'rad' command plans are admitted" } },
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
