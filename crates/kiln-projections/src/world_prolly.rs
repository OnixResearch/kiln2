//! Pure-core Aspen World & Prolly Merkle-diffable state projections and wire ports.
use std::collections::{BTreeMap, BTreeSet};

use kiln_domain::Blake3Hex64;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hash_domain;
use crate::views::ProjectionError;

pub const WORLD_HEAD_CLAIM_SCHEMA: &str = "molten.world-head-claim.v1";
pub const WORLD_COMMIT_MERGE_SCHEMA: &str = "molten.world-commit-merge.v1";
pub const WORLD_PROMOTION_RECEIPT_SCHEMA: &str = "molten.world-promotion-receipt.v1";
pub const PROLLY_STATE_ROOT_SCHEMA: &str = "molten.prolly-map-state-root.v1";
pub const PROLLY_DIFF_PROOF_SCHEMA: &str = "molten.prolly-early-cutoff-receipt.v1";
pub const OUROBOROS_WORLD_CHANNEL_SCHEMA: &str = "kiln2.ouroboros-world-channel.v1";
pub const PROLLY_IDENTITY_SCHEME: &str = "kamacite-preserves-packed-canonical-v2";
pub const OUROBOROS_BRANCH_PREFIX: &str = "ouroboros/cairn-";
pub const MERGE_TRAIN_BRANCH_PREFIX: &str = "merge-train/";
type Res<T> = Result<T, WorldProllyProjectionError>;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorldBranchClass {
    OuroborosCairn,
    MergeTrainSpeculative,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessSignatureStatus {
    Verified,
    Unverified,
}
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum WorldProllyProjectionError {
    #[error("unisolated branch `{0}`")]
    UnisolatedBranch(String),
    #[error("empty identifier `{0}`")]
    EmptyIdentifier(&'static str),
    #[error("branch mismatch: {0} != {1}")]
    BranchMismatch(String, String),
    #[error("non-monotonic generation: {0} -> {1}")]
    NonMonotonicGeneration(u64, u64),
    #[error("parent commit mismatch: {0} != {1:?}")]
    ParentCommitMismatch(Blake3Hex64, Option<Blake3Hex64>),
    #[error("missing or unverified witness attestation")]
    MissingWitnessAttestation,
    #[error("self-witnessed promotion for `{0}`")]
    SelfWitnessedPromotion(String),
    #[error("witness root mismatch: {0} != {1}")]
    WitnessRootMismatch(Blake3Hex64, Blake3Hex64),
    #[error("broken Prolly Merkle proof: {0}")]
    BrokenProllyMerkleProof(&'static str),
    #[error("non_claims must be non-empty")]
    EmptyNonClaims,
    #[error("stream error: {0}")]
    Stream(#[from] ProjectionError),
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProllyChunkNode {
    pub start_key: String,
    pub end_key: String,
    pub entry_count: u32,
    pub node_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProllyStateRoot {
    pub map_id: String,
    pub entry_count: u64,
    pub tree_depth: u32,
    pub chunks: Vec<ProllyChunkNode>,
    pub root_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProllyMerkleDiffProof {
    pub map_id: String,
    pub prior_root: Blake3Hex64,
    pub next_root: Blake3Hex64,
    pub total_next_chunks: u32,
    pub reused_chunks: u32,
    pub changed_chunks: u32,
    pub reused_node_digests: Vec<Blake3Hex64>,
    pub delta_node_digests: Vec<Blake3Hex64>,
    pub changed_keys: Vec<String>,
    pub proof_digest: Blake3Hex64,
}
impl ProllyMerkleDiffProof {
    pub const fn achieved_early_cutoff(&self) -> bool {
        self.reused_chunks > 0
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldCommitMergeLink {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_commit_digest: Option<Blake3Hex64>,
    pub merge_parent_digests: Vec<Blake3Hex64>,
    pub state_root: Blake3Hex64,
    pub commit_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldBranchHeadProjection {
    pub branch_id: String,
    pub branch_class: WorldBranchClass,
    pub generation: u64,
    pub proposer_id: String,
    pub commit_link: WorldCommitMergeLink,
    pub prolly_root: ProllyStateRoot,
    pub head_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldWitnessPromotionReceipt {
    pub branch_id: String,
    pub generation: u64,
    pub proposer_id: String,
    pub witness_id: String,
    pub witnessed_state_root: Blake3Hex64,
    pub witnessed_commit_digest: Blake3Hex64,
    pub signature_status: WitnessSignatureStatus,
    pub witness_grants_authority: bool,
    pub non_claims: Vec<String>,
    pub receipt_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OuroborosWorldChannelView {
    pub schema: String,
    pub branch_head: WorldBranchHeadProjection,
    pub promotion_receipt: WorldWitnessPromotionReceipt,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_diff: Option<ProllyMerkleDiffProof>,
    pub non_claims: Vec<String>,
    pub view_digest: Blake3Hex64,
}
type Head = WorldBranchHeadProjection;
type Rcpt = WorldWitnessPromotionReceipt;
type Diff = ProllyMerkleDiffProof;
type Root = ProllyStateRoot;
type View = OuroborosWorldChannelView;
pub trait WorldProllyProjectionPort {
    fn project_prolly_root(&self, map: &str, kv: &BTreeMap<String, String>) -> Root;
    fn verify_diff(&self, a: &Root, b: &Root, p: &Diff) -> Res<()>;
    fn admit_promotion(&self, p: Option<&Head>, n: &Head, r: &Rcpt, d: Option<&Diff>) -> Res<View>;
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CanonicalWorldProllyPort;
impl WorldProllyProjectionPort for CanonicalWorldProllyPort {
    fn project_prolly_root(&self, m: &str, kv: &BTreeMap<String, String>) -> Root {
        build_prolly_state_root(m, kv)
    }
    fn verify_diff(&self, a: &Root, b: &Root, p: &Diff) -> Res<()> {
        verify_prolly_merkle_diff_proof(a, b, p)
    }
    fn admit_promotion(&self, p: Option<&Head>, n: &Head, r: &Rcpt, d: Option<&Diff>) -> Res<View> {
        admit_world_promotion_projection(p, n, r, d)
    }
}
pub fn default_world_prolly_non_claims() -> Vec<String> {
    vec![
        "witness-receipt-does-not-grant-branch-authority".to_owned(),
        "prolly-projection-does-not-prove-network-consensus-finality".to_owned(),
        "pure-core-projection-does-not-prove-live-host-execution".to_owned(),
    ]
}
pub fn parse_isolated_branch(branch_id: &str) -> Res<WorldBranchClass> {
    let t = branch_id.trim();
    let bad = || WorldProllyProjectionError::UnisolatedBranch(t.to_owned());
    let (cls, sfx) = t
        .strip_prefix(OUROBOROS_BRANCH_PREFIX)
        .map(|s| (WorldBranchClass::OuroborosCairn, s))
        .or_else(|| {
            t.strip_prefix(MERGE_TRAIN_BRANCH_PREFIX)
                .map(|s| (WorldBranchClass::MergeTrainSpeculative, s))
        })
        .ok_or_else(bad)?;
    if sfx.is_empty()
        || sfx.contains("..")
        || sfx.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(bad());
    }
    Ok(cls)
}
pub fn build_prolly_state_root(map_id: &str, kv: &BTreeMap<String, String>) -> Root {
    let (mut chunks, mut cur) = (Vec::new(), Vec::new());
    for (k, v) in kv {
        cur.push((k.as_str(), v.as_str()));
        let cut = cur.len() >= 2
            && digest(b"kiln2.prolly.cut.v1\0", &(k, v))
                .as_bytes()
                .first()
                .is_some_and(|b| (*b).trailing_zeros() >= 2);
        if cur.len() >= 16 || cut {
            flush_chunk(&mut chunks, &mut cur);
        }
    }
    flush_chunk(&mut chunks, &mut cur);
    let (root_digest, tree_depth) = merkle_root(map_id, &chunks);
    Root {
        map_id: map_id.to_owned(),
        entry_count: u64::try_from(kv.len()).unwrap_or(u64::MAX),
        tree_depth,
        chunks,
        root_digest,
    }
}
pub fn verify_prolly_state_root(r: &Root) -> Res<()> {
    let _ = req_id("map_id", &r.map_id)?;
    let n: u64 = r.chunks.iter().map(|c| u64::from(c.entry_count)).sum();
    let ok = r.chunks.iter().all(|c| c.start_key <= c.end_key)
        && r.chunks.windows(2).all(|w| {
            w.first()
                .zip(w.last())
                .is_some_and(|(a, b)| a.end_key < b.start_key)
        });
    let (exp_r, exp_d) = merkle_root(&r.map_id, &r.chunks);
    if !ok || n != r.entry_count || r.root_digest != exp_r || r.tree_depth != exp_d {
        return Err(WorldProllyProjectionError::BrokenProllyMerkleProof("root"));
    }
    Ok(())
}
pub fn diff_prolly_roots(prior: &Root, next: &Root, mut changed_keys: Vec<String>) -> Res<Diff> {
    verify_prolly_state_root(prior)?;
    verify_prolly_state_root(next)?;
    if prior.map_id != next.map_id {
        return Err(WorldProllyProjectionError::BrokenProllyMerkleProof(
            "map_id",
        ));
    }
    let pset: BTreeSet<_> = prior.chunks.iter().map(|c| c.node_digest).collect();
    let (reused, delta): (BTreeSet<_>, BTreeSet<_>) = next
        .chunks
        .iter()
        .map(|c| c.node_digest)
        .partition(|d| pset.contains(d));
    changed_keys.sort();
    changed_keys.dedup();
    let mut p = Diff {
        map_id: next.map_id.clone(),
        prior_root: prior.root_digest,
        next_root: next.root_digest,
        total_next_chunks: to_u32(next.chunks.len()),
        reused_chunks: to_u32(reused.len()),
        changed_chunks: to_u32(delta.len()),
        reused_node_digests: reused.into_iter().collect(),
        delta_node_digests: delta.into_iter().collect(),
        changed_keys,
        proof_digest: slot(),
    };
    p.proof_digest = digest(b"kiln2.prolly.diff.v1\0", &p);
    Ok(p)
}
pub fn verify_prolly_merkle_diff_proof(prior: &Root, next: &Root, p: &Diff) -> Res<()> {
    if p != &diff_prolly_roots(prior, next, p.changed_keys.clone())? {
        return Err(WorldProllyProjectionError::BrokenProllyMerkleProof("diff"));
    }
    Ok(())
}
pub fn project_world_branch_head(
    prior: Option<&Head>,
    branch_id: &str,
    generation: u64,
    proposer_id: &str,
    merge_parents: &[Blake3Hex64],
    prolly_root: Root,
) -> Res<Head> {
    use WorldProllyProjectionError as E;
    let (branch_class, branch, proposer) = (
        parse_isolated_branch(branch_id)?,
        branch_id.trim().to_owned(),
        req_id("proposer_id", proposer_id)?,
    );
    verify_prolly_state_root(&prolly_root)?;
    let parent_commit_digest = match prior {
        Some(p) if p.branch_id != branch => {
            return Err(E::BranchMismatch(p.branch_id.clone(), branch));
        }
        Some(p) if generation <= p.generation => {
            return Err(E::NonMonotonicGeneration(p.generation, generation));
        }
        Some(p) => Some(p.commit_link.commit_digest),
        None => None,
    };
    let mut parents = merge_parents.to_vec();
    parents.sort();
    parents.dedup();
    let mut link = WorldCommitMergeLink {
        parent_commit_digest,
        merge_parent_digests: parents,
        state_root: prolly_root.root_digest,
        commit_digest: slot(),
    };
    link.commit_digest = digest(b"kiln2.world-commit.v1\0", &(&branch, generation, &link));
    let mut head = Head {
        branch_id: branch,
        branch_class,
        generation,
        proposer_id: proposer,
        commit_link: link,
        prolly_root,
        head_digest: slot(),
    };
    head.head_digest = digest(b"kiln2.world-head.v1\0", &head);
    Ok(head)
}
pub fn build_witness_promotion_receipt(
    h: &Head,
    witness_id: &str,
    signature_status: WitnessSignatureStatus,
    non_claims: Vec<String>,
) -> Res<Rcpt> {
    let _ = parse_isolated_branch(&h.branch_id)?;
    let (proposer, witness) = (
        req_id("proposer_id", &h.proposer_id)?,
        req_id("witness_id", witness_id)?,
    );
    if witness == proposer {
        return Err(WorldProllyProjectionError::SelfWitnessedPromotion(proposer));
    }
    if non_claims.is_empty() || non_claims.iter().any(|c| c.trim().is_empty()) {
        return Err(WorldProllyProjectionError::EmptyNonClaims);
    }
    let mut r = Rcpt {
        branch_id: h.branch_id.trim().to_owned(),
        generation: h.generation,
        proposer_id: proposer,
        witness_id: witness,
        witnessed_state_root: h.prolly_root.root_digest,
        witnessed_commit_digest: h.commit_link.commit_digest,
        signature_status,
        witness_grants_authority: false,
        non_claims,
        receipt_digest: slot(),
    };
    r.receipt_digest = digest(b"kiln2.world-receipt.v1\0", &r);
    Ok(r)
}
pub fn admit_world_promotion_projection(
    prior: Option<&Head>,
    next: &Head,
    r: &Rcpt,
    diff: Option<&Diff>,
) -> Res<View> {
    use WorldProllyProjectionError as E;
    let exp = project_world_branch_head(
        prior,
        &next.branch_id,
        next.generation,
        &next.proposer_id,
        &next.commit_link.merge_parent_digests,
        next.prolly_root.clone(),
    )?;
    if let Some(p) = prior {
        if next.commit_link.parent_commit_digest != Some(p.commit_link.commit_digest) {
            return Err(E::ParentCommitMismatch(
                p.commit_link.commit_digest,
                next.commit_link.parent_commit_digest,
            ));
        }
        verify_prolly_merkle_diff_proof(
            &p.prolly_root,
            &next.prolly_root,
            diff.ok_or(E::BrokenProllyMerkleProof("missing diff"))?,
        )?;
    }
    if next != &exp {
        return Err(E::BrokenProllyMerkleProof("head"));
    }
    verify_witness(next, r)?;
    let mut v = View {
        schema: OUROBOROS_WORLD_CHANNEL_SCHEMA.to_owned(),
        branch_head: next.clone(),
        promotion_receipt: r.clone(),
        merkle_diff: diff.cloned(),
        non_claims: r.non_claims.clone(),
        view_digest: slot(),
    };
    v.view_digest = digest(b"kiln2.world-channel.v1\0", &v);
    Ok(v)
}
fn verify_witness(h: &Head, r: &Rcpt) -> Res<()> {
    use WorldProllyProjectionError as E;
    if r.branch_id != h.branch_id {
        return Err(E::BranchMismatch(h.branch_id.clone(), r.branch_id.clone()));
    }
    if r.signature_status != WitnessSignatureStatus::Verified || r.witness_grants_authority {
        return Err(E::MissingWitnessAttestation);
    }
    let exp = build_witness_promotion_receipt(
        h,
        &r.witness_id,
        WitnessSignatureStatus::Verified,
        r.non_claims.clone(),
    )?;
    if r.witnessed_state_root != exp.witnessed_state_root {
        return Err(E::WitnessRootMismatch(
            exp.witnessed_state_root,
            r.witnessed_state_root,
        ));
    }
    if r.witnessed_commit_digest != exp.witnessed_commit_digest {
        return Err(E::WitnessRootMismatch(
            exp.witnessed_commit_digest,
            r.witnessed_commit_digest,
        ));
    }
    if r != &exp {
        return Err(E::MissingWitnessAttestation);
    }
    Ok(())
}
fn slot() -> Blake3Hex64 {
    Blake3Hex64::hash_bytes(b"kiln2.world-prolly.slot.v1")
}
fn digest<T: Serialize>(dom: &[u8], v: &T) -> Blake3Hex64 {
    hash_domain(dom, |h| {
        h.update(&serde_json::to_vec(v).unwrap_or_default());
    })
}
fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}
fn req_id(field: &'static str, v: &str) -> Res<String> {
    let t = v.trim();
    if t.is_empty() || t.chars().any(char::is_control) {
        return Err(WorldProllyProjectionError::EmptyIdentifier(field));
    }
    Ok(t.to_owned())
}
fn flush_chunk(chunks: &mut Vec<ProllyChunkNode>, cur: &mut Vec<(&str, &str)>) {
    let (Some((s, _)), Some((e, _))) = (cur.first(), cur.last()) else {
        return;
    };
    chunks.push(ProllyChunkNode {
        start_key: (*s).to_owned(),
        end_key: (*e).to_owned(),
        entry_count: to_u32(cur.len()),
        node_digest: digest(b"kiln2.prolly.leaf.v1\0", cur),
    });
    cur.clear();
}
fn merkle_root(map_id: &str, chunks: &[ProllyChunkNode]) -> (Blake3Hex64, u32) {
    if chunks.is_empty() {
        return (digest(b"kiln2.prolly.empty.v1\0", &map_id), 0);
    }
    let (mut lvl, mut depth) = (
        chunks.iter().map(|c| c.node_digest).collect::<Vec<_>>(),
        1u32,
    );
    while lvl.len() > 1 {
        lvl = lvl
            .chunks(4)
            .map(|g| digest(b"kiln2.prolly.node.v1\0", &g))
            .collect();
        depth = depth.saturating_add(1);
    }
    let top = lvl.first().copied().unwrap_or_else(slot);
    (
        digest(
            b"kiln2.prolly.root.v1\0",
            &(PROLLY_STATE_ROOT_SCHEMA, map_id, depth, top),
        ),
        depth,
    )
}
