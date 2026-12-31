//! Official `aspen-sdk` (`aspen:fabric@1.0.0`) guest component and `molten-core::prolly_map`
//! canonical packed-Preserves state projection for `OnixResearch/kiln2`.
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::{format, vec::Vec};

use aspen_sdk::{
    ActorContext, ActorHandler, CodecError, ComponentDescriptor, ComponentKind, FabricInterface,
    PackedValue, PreservesCodec, ServiceHandler, WIT_PACKAGE, WIT_WORLD, build as pb,
    encode_canonical_bytes,
};
use kiln_domain as kd;
use molten_core::prolly_map::{SemanticEntry, build_map, standard_prolly_profile};

use crate::actor::{
    ActorError, SdlcCommand, SdlcDataspaceActor, SdlcDataspaceSnapshot, encode_claim_assertion,
    encode_drain_assertion, encode_merge_verdict_assertion,
};

pub const PROLLY_PRESERVES_ENCODING: &str = "preserves-packed-canonical-v1";
pub const KILN_FABRIC_COMPONENT_NAME: &str = "kiln2-sdlc-fabric";
pub const ASPEN_EVIDENCE_SCHEMA: &str = "molten.evidence.flight-recorder.v1";

plain_struct! {
    pub ProllyPreservesSnapshot { pub root_ref: String, pub top_node_ref: String, pub height: u16, pub entry_count: u32, pub blocks: Vec<(String, Vec<u8>)>, pub canonical_preserves: Vec<u8> }
    pub KilnFabricReply { pub kind: String, pub cluster: String, pub sequence: u64, pub current_fence: u64, pub active_claims: u64, pub state_digest: String, pub prolly_root: String, pub checkpoint_ref: String, pub blob_ref: String, pub logical_now_ms: u64 }
}

def_fns! {
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum KilnFabricRequest { Status, ProllySnapshot, AcquireClaim { session_id: String, host: String, target: String, unit: String, purpose: String, lease_ms: u64 }, ReleaseClaim { claim_id: String, fence: u64 } }
    fn str_f(fs: &[PackedValue], i: usize, l: &'static str) -> Result<String, CodecError> { match fs.get(i) { Some(PackedValue::String(s)) => Ok(s.clone()), _ => Err(CodecError::InvalidRecord { label: l }) } }
    fn u64_f(fs: &[PackedValue], i: usize, l: &'static str) -> Result<u64, CodecError> { fs.get(i).ok_or(CodecError::InvalidRecord { label: l }).and_then(u64::decode_preserves) }
    impl PreservesCodec for KilnFabricRequest {
        fn encode_preserves(&self) -> PackedValue {
            match self {
                Self::Status => rec!["kiln.fabric.status";], Self::ProllySnapshot => rec!["kiln.fabric.prolly-snapshot";],
                Self::AcquireClaim { session_id, host, target, unit, purpose, lease_ms } => rec!["kiln.fabric.acquire-claim"; pb::string(session_id), pb::string(host), pb::string(target), pb::string(unit), pb::string(purpose), pb::u64_value(*lease_ms)],
                Self::ReleaseClaim { claim_id, fence } => rec!["kiln.fabric.release-claim"; pb::string(claim_id), pb::u64_value(*fence)],
            }
        }
        fn decode_preserves(v: &PackedValue) -> Result<Self, CodecError> {
            let PackedValue::Record(r) = v else { return Err(CodecError::TypeMismatch { expected: "record" }); };
            let PackedValue::Symbol(lbl) = &*r.label else { return Err(CodecError::TypeMismatch { expected: "symbol" }); };
            match lbl.as_str() {
                "kiln.fabric.status" => Ok(Self::Status), "kiln.fabric.prolly-snapshot" => Ok(Self::ProllySnapshot),
                "kiln.fabric.acquire-claim" => Ok(Self::AcquireClaim { session_id: str_f(&r.fields, 0, "kiln.fabric.acquire-claim")?, host: str_f(&r.fields, 1, "kiln.fabric.acquire-claim")?, target: str_f(&r.fields, 2, "kiln.fabric.acquire-claim")?, unit: str_f(&r.fields, 3, "kiln.fabric.acquire-claim")?, purpose: str_f(&r.fields, 4, "kiln.fabric.acquire-claim")?, lease_ms: u64_f(&r.fields, 5, "kiln.fabric.acquire-claim")? }),
                "kiln.fabric.release-claim" => Ok(Self::ReleaseClaim { claim_id: str_f(&r.fields, 0, "kiln.fabric.release-claim")?, fence: u64_f(&r.fields, 1, "kiln.fabric.release-claim")? }),
                _ => Err(CodecError::InvalidRecord { label: "kiln.fabric.request" }),
            }
        }
    }
    impl PreservesCodec for KilnFabricReply {
        fn encode_preserves(&self) -> PackedValue { rec!["kiln.fabric.reply"; pb::string(&self.kind), pb::string(&self.cluster), pb::u64_value(self.sequence), pb::u64_value(self.current_fence), pb::u64_value(self.active_claims), pb::string(&self.state_digest), pb::string(&self.prolly_root), pb::string(&self.checkpoint_ref), pb::string(&self.blob_ref), pb::u64_value(self.logical_now_ms)] }
        fn decode_preserves(v: &PackedValue) -> Result<Self, CodecError> {
            let PackedValue::Record(r) = v else { return Err(CodecError::TypeMismatch { expected: "record" }); };
            let PackedValue::Symbol(lbl) = &*r.label else { return Err(CodecError::TypeMismatch { expected: "symbol" }); };
            if lbl != "kiln.fabric.reply" { return Err(CodecError::InvalidRecord { label: "kiln.fabric.reply" }); }
            Ok(mk! { Self { kind: str_f(&r.fields, 0, "kiln.fabric.reply")?, cluster: str_f(&r.fields, 1, "kiln.fabric.reply")?, sequence: u64_f(&r.fields, 2, "kiln.fabric.reply")?, current_fence: u64_f(&r.fields, 3, "kiln.fabric.reply")?, active_claims: u64_f(&r.fields, 4, "kiln.fabric.reply")?, state_digest: str_f(&r.fields, 5, "kiln.fabric.reply")?, prolly_root: str_f(&r.fields, 6, "kiln.fabric.reply")?, checkpoint_ref: str_f(&r.fields, 7, "kiln.fabric.reply")?, blob_ref: str_f(&r.fields, 8, "kiln.fabric.reply")?, logical_now_ms: u64_f(&r.fields, 9, "kiln.fabric.reply")? } })
        }
    }
    pub fn build_prolly_preserves_snapshot(snap: &SdlcDataspaceSnapshot, extra_kv: &[(&str, &[u8])]) -> Result<ProllyPreservesSnapshot, ActorError> {
        let profile = standard_prolly_profile().map_err(|_| ActorError::EmptyActorId)?;
        let mut kvs: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for (k, v) in [("meta/cluster", pb::string(&snap.cluster_id)), ("meta/sequence", pb::u64_value(snap.sequence)), ("meta/fence", pb::u64_value(snap.current_fence)), ("meta/digest", pb::string(snap.state_digest.to_wire()))] { kvs.insert(k.as_bytes().to_vec(), encode_canonical_bytes(&v)); }
        let mut claim_vals = Vec::with_capacity(snap.active_claims.len());
        for c in &snap.active_claims { let pv = encode_claim_assertion(c); kvs.insert(format!("claims/{}", c.id.0).into_bytes(), encode_canonical_bytes(&pv)); claim_vals.push(pv); }
        for (h, d) in &snap.host_drains { kvs.insert(format!("drains/{h}").into_bytes(), encode_canonical_bytes(&encode_drain_assertion(d))); }
        for (id, v) in &snap.merge_verdicts { kvs.insert(format!("verdicts/{id}").into_bytes(), encode_canonical_bytes(&encode_merge_verdict_assertion(v))); }
        for (k, v) in extra_kv { kvs.insert(k.as_bytes().to_vec(), (*v).to_vec()); }
        let entries: Vec<SemanticEntry> = kvs.into_iter().map(|(key, value)| mk! { SemanticEntry { key, value } }).collect();
        let root = build_map(&profile, &entries).map_err(|_| ActorError::EmptyActorId)?;
        let (r, blks) = (root.snapshot.root, root.snapshot.blocks.into_iter().map(|b| (b.node_ref.as_str().strip_prefix("blake3:").unwrap_or(b.node_ref.as_str()).to_string(), b.bytes)).collect());
        let doc = rec!["kiln2.aspen.state-snapshot.v1"; pb::string(PROLLY_PRESERVES_ENCODING), pb::string(&snap.cluster_id), pb::u64_value(snap.sequence), pb::u64_value(snap.current_fence), pb::string(snap.state_digest.to_wire()), pb::string(r.root_ref.as_str()), pb::sequence(claim_vals)];
        Ok(mk! { ProllyPreservesSnapshot { root_ref: r.root_ref.as_str().to_string(), top_node_ref: r.top_node_ref.as_str().to_string(), height: r.height, entry_count: r.entry_count, blocks: blks, canonical_preserves: encode_canonical_bytes(&doc) } })
    }
    pub fn encode_flight_recorder_preserves_evidence(cluster: &str, final_digest: &str, turn_count: u64, turn_hashes: &[&str]) -> (String, Vec<u8>) {
        let doc = rec![ASPEN_EVIDENCE_SCHEMA; pb::string(PROLLY_PRESERVES_ENCODING), pb::string(cluster), pb::u64_value(turn_count), pb::string(final_digest), pb::sequence(turn_hashes.iter().map(|h| pb::string(*h)).collect())];
        let bytes = encode_canonical_bytes(&doc); (kd::Blake3Hex64::hash_bytes(&bytes).to_wire(), bytes)
    }
    pub struct KilnFabricComponent { actor: SdlcDataspaceActor }
    impl KilnFabricComponent {
        pub const DESCRIPTOR: ComponentDescriptor = ComponentDescriptor { name: KILN_FABRIC_COMPONENT_NAME, kind: ComponentKind::Service, wit_package: WIT_PACKAGE, wit_world: WIT_WORLD, required_interfaces: &FabricInterface::ALL };
        pub const fn new(actor: SdlcDataspaceActor) -> Self { Self { actor } }
        pub const fn actor(&self) -> &SdlcDataspaceActor { &self.actor }
    }
    impl ActorHandler for KilnFabricComponent {
        type Input = KilnFabricRequest; type Output = KilnFabricReply; type Error = String;
        fn descriptor(&self) -> ComponentDescriptor { Self::DESCRIPTOR }
        fn handle(&mut self, ctx: &mut ActorContext<'_>, input: Self::Input) -> Result<Self::Output, Self::Error> {
            let now_ms = ctx.clock().logical_now().map_err(|e| e.to_string())?;
            let kind = match input {
                KilnFabricRequest::Status => "status", KilnFabricRequest::ProllySnapshot => "prolly_snapshot",
                KilnFabricRequest::AcquireClaim { session_id, host, target, unit, purpose, lease_ms } => { let mut scopes = BTreeSet::new(); scopes.insert(mk! { kd::ClaimScope { target, unit } }); let rcpt = self.actor.apply(SdlcCommand::AcquireClaim(mk! { kd::ClaimRequest { holder: mk! { kd::HolderId { session_id, host } }, scopes, purpose, lease_ms, now_ms, force_whole: false, whole_reason: None } })).map_err(|e| e.to_string())?; let _ = ctx.dataspace().assert_raw(&encode_canonical_bytes(&rcpt.emitted_assertion)).map_err(|e| e.to_string())?; "acquire_claim" }
                KilnFabricRequest::ReleaseClaim { claim_id, fence } => { let rcpt = self.actor.apply(SdlcCommand::ReleaseClaim { claim_id: kd::ClaimId(claim_id), expected_fence: fence }).map_err(|e| e.to_string())?; let _ = ctx.dataspace().assert_raw(&encode_canonical_bytes(&rcpt.emitted_assertion)).map_err(|e| e.to_string())?; "release_claim" }
            };
            let snap = self.actor.snapshot(); let prolly = build_prolly_preserves_snapshot(&snap, &[]).map_err(|e| e.to_string())?;
            let blob_ref = ctx.blob().put(&prolly.canonical_preserves).map_err(|e| e.to_string())?;
            let ckpt = ctx.state().put("kiln2.prolly.root", &prolly.root_ref).map_err(|e| e.to_string())?;
            ctx.telemetry().emit("kiln2.fabric.turn", &format!("{kind}:{}", snap.sequence)).map_err(|e| e.to_string())?;
            Ok(mk! { KilnFabricReply { kind: kind.to_string(), cluster: snap.cluster_id, sequence: snap.sequence, current_fence: snap.current_fence, active_claims: u64::try_from(snap.active_claims.len()).unwrap_or(u64::MAX), state_digest: snap.state_digest.to_wire(), prolly_root: prolly.root_ref, checkpoint_ref: ckpt.as_str().to_string(), blob_ref: blob_ref.as_str().to_string(), logical_now_ms: now_ms } })
        }
    }
    impl ServiceHandler for KilnFabricComponent { fn service_descriptor(&self) -> ComponentDescriptor { Self::DESCRIPTOR } }
}
