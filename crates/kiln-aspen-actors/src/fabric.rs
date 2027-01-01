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
    pub WasmFabricAudit { pub bytes_len: usize, pub import_count: u32, pub export_count: u32, pub wasi_imports: u32, pub blake3_hex: String }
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
    fn bounded_prolly_key(prefix: &str, raw: &str) -> Vec<u8> { if prefix.len().saturating_add(raw.len()) <= 64 { format!("{prefix}{raw}").into_bytes() } else { let h = kd::Blake3Hex64::hash_bytes(raw.as_bytes()).to_hex(); format!("{prefix}b3:{}", h.get(..32).unwrap_or(&h)).into_bytes() } }
    fn bounded_prolly_value(encoded: Vec<u8>) -> Vec<u8> { if encoded.len() <= 1_024 { encoded } else { encode_canonical_bytes(&rec!["kiln2.aspen.value-digest.v1"; pb::string(kd::Blake3Hex64::hash_bytes(&encoded).to_wire())]) } }
    pub fn build_prolly_preserves_snapshot(snap: &SdlcDataspaceSnapshot, extra_kv: &[(&str, &[u8])]) -> Result<ProllyPreservesSnapshot, ActorError> {
        let profile = standard_prolly_profile().map_err(|e| ActorError::ProllyBuild(format!("{e:?}")))?;
        let mut kvs: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for (k, v) in [("meta/cluster", pb::string(&snap.cluster_id)), ("meta/sequence", pb::u64_value(snap.sequence)), ("meta/fence", pb::u64_value(snap.current_fence)), ("meta/digest", pb::string(snap.state_digest.to_wire()))] { kvs.insert(k.as_bytes().to_vec(), bounded_prolly_value(encode_canonical_bytes(&v))); }
        let mut claim_vals = Vec::with_capacity(snap.active_claims.len());
        for c in &snap.active_claims { let pv = encode_claim_assertion(c); kvs.insert(bounded_prolly_key("claims/", &c.id.0), bounded_prolly_value(encode_canonical_bytes(&pv))); claim_vals.push(pv); }
        for (h, d) in &snap.host_drains { kvs.insert(bounded_prolly_key("drains/", h), bounded_prolly_value(encode_canonical_bytes(&encode_drain_assertion(d)))); }
        for (id, v) in &snap.merge_verdicts { kvs.insert(bounded_prolly_key("verdicts/", id), bounded_prolly_value(encode_canonical_bytes(&encode_merge_verdict_assertion(v)))); }
        for (k, v) in extra_kv { kvs.insert(bounded_prolly_key("", k), bounded_prolly_value((*v).to_vec())); }
        let entries: Vec<SemanticEntry> = kvs.into_iter().map(|(key, value)| mk! { SemanticEntry { key, value } }).collect();
        let root = build_map(&profile, &entries).map_err(|e| ActorError::ProllyBuild(format!("{e:?}")))?;
        let (r, blks) = (root.snapshot.root, root.snapshot.blocks.into_iter().map(|b| (b.node_ref.as_str().strip_prefix("blake3:").unwrap_or(b.node_ref.as_str()).to_string(), b.bytes)).collect());
        let doc = rec!["kiln2.aspen.state-snapshot.v1"; pb::string(PROLLY_PRESERVES_ENCODING), pb::string(&snap.cluster_id), pb::u64_value(snap.sequence), pb::u64_value(snap.current_fence), pb::string(snap.state_digest.to_wire()), pb::string(r.root_ref.as_str()), pb::sequence(claim_vals)];
        Ok(mk! { ProllyPreservesSnapshot { root_ref: r.root_ref.as_str().to_string(), top_node_ref: r.top_node_ref.as_str().to_string(), height: r.height, entry_count: r.entry_count, blocks: blks, canonical_preserves: encode_canonical_bytes(&doc) } })
    }
    pub fn encode_flight_recorder_preserves_evidence(cluster: &str, final_digest: &str, turn_count: u64, turn_hashes: &[&str]) -> (String, Vec<u8>) {
        let bytes = encode_canonical_bytes(&rec![ASPEN_EVIDENCE_SCHEMA; pb::string(PROLLY_PRESERVES_ENCODING), pb::string(cluster), pb::u64_value(turn_count), pb::string(final_digest), pb::sequence(turn_hashes.iter().map(|h| pb::string(*h)).collect())]);
        let dig = kd::Blake3Hex64::hash_bytes(&bytes); debug_assert!(molten_evidence_proof_core::refs::is_content_ref(&format!("blake3:{}", dig.to_hex()))); (dig.to_wire(), bytes)
    }
    pub fn build_dataspace_assertions_preserves(snap: &SdlcDataspaceSnapshot) -> Vec<u8> {
        let mut all: Vec<PackedValue> = snap.active_claims.iter().map(encode_claim_assertion).collect();
        all.extend(snap.host_drains.values().map(encode_drain_assertion)); all.extend(snap.merge_verdicts.values().map(encode_merge_verdict_assertion));
        encode_canonical_bytes(&rec!["kiln2.aspen.dataspace-assertions.v1"; pb::string(PROLLY_PRESERVES_ENCODING), pb::string(&snap.cluster_id), pb::u64_value(snap.sequence), pb::sequence(all)])
    }
    fn read_leb_u32(b: &[u8], i: &mut usize) -> Option<u32> { let (mut v, mut sh) = (0u32, 0u32); loop { let byte = *b.get(*i)?; *i = i.saturating_add(1); v |= u32::from(byte & 0x7f).checked_shl(sh)?; if byte & 0x80 == 0 { return Some(v); } sh = sh.saturating_add(7); if sh >= 35 { return None; } } }
    pub fn verify_wasm_zero_wasi(bytes: &[u8]) -> Result<WasmFabricAudit, &'static str> {
        if bytes.len() < 8 || bytes.get(..8) != Some(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]) { return Err("invalid wasm32 module header"); }
        let (mut i, mut imp_cnt, mut exp_cnt, mut wasi) = (8usize, 0u32, 0u32, 0u32);
        while i < bytes.len() {
            let sid = *bytes.get(i).ok_or("truncated wasm section id")?; i = i.saturating_add(1);
            let slen = usize::try_from(read_leb_u32(bytes, &mut i).ok_or("invalid wasm section len")?).map_err(|_| "wasm section len overflow")?;
            let (end, mut p) = (i.checked_add(slen).filter(|e| *e <= bytes.len()).ok_or("truncated wasm section")?, i);
            if sid == 2 {
                let n = read_leb_u32(bytes, &mut p).ok_or("invalid wasm import count")?; imp_cnt = n;
                for _ in 0..n {
                    let mlen = usize::try_from(read_leb_u32(bytes, &mut p).ok_or("wasm mod len")?).map_err(|_| "len")?;
                    if core::str::from_utf8(bytes.get(p..p.saturating_add(mlen)).ok_or("wasm mod")?).map_err(|_| "utf8")?.starts_with("wasi") { wasi = wasi.saturating_add(1); }
                    p = p.saturating_add(mlen); let nlen = usize::try_from(read_leb_u32(bytes, &mut p).ok_or("wasm name len")?).map_err(|_| "len")?; p = p.saturating_add(nlen);
                    let kind = *bytes.get(p).ok_or("wasm imp kind")?; p = p.saturating_add(1);
                    match kind { 0 => { let _ = read_leb_u32(bytes, &mut p).ok_or("wasm func idx")?; } 1 => { p = p.saturating_add(1); let f = *bytes.get(p).ok_or("tbl")?; p = p.saturating_add(1); let _ = read_leb_u32(bytes, &mut p); if f & 1 != 0 { let _ = read_leb_u32(bytes, &mut p); } } 2 => { let f = *bytes.get(p).ok_or("mem")?; p = p.saturating_add(1); let _ = read_leb_u32(bytes, &mut p); if f & 1 != 0 { let _ = read_leb_u32(bytes, &mut p); } } 3 => { p = p.saturating_add(2); } _ => return Err("unsupported wasm import kind") }
                }
            } else if sid == 7 { exp_cnt = read_leb_u32(bytes, &mut p).ok_or("invalid wasm export count")?; }
            i = end;
        }
        if wasi > 0 { return Err("WASI imports forbidden in aspen:fabric@1.0.0 wasm component"); }
        Ok(mk! { WasmFabricAudit { bytes_len: bytes.len(), import_count: imp_cnt, export_count: exp_cnt, wasi_imports: wasi, blake3_hex: kd::Blake3Hex64::hash_bytes(bytes).to_hex() } })
    }
    pub fn verify_wasm_actor_component(bytes: &[u8]) -> Result<WasmFabricAudit, &'static str> {
        let audit = verify_wasm_zero_wasi(bytes)?;
        if audit.bytes_len < 128 || audit.export_count < 2 { return Err("wasm32 actor artifact is an empty stub (<128 bytes or <2 exports)"); }
        Ok(audit)
    }
    pub fn admit_aspen_capability_claim(cluster: &str, holder: &str, scope: &str, expires_at_tick: u64, now_tick: u64) -> Result<String, &'static str> {
        use molten_capability_authority_core::credential::tokens::{CapabilityProofset, CapabilityRequest, CapabilityToken, admit_capability};
        let href = |s: &str| format!("blake3:{}", kd::Blake3Hex64::hash_bytes(s.as_bytes()).to_hex());
        let (ir, hr, sr, cr, rr) = (href(&format!("issuer:{cluster}")), href(&format!("holder:{holder}")), href(&format!("session:{cluster}:{holder}")), href(&format!("ctx:{cluster}")), href(&format!("res:{cluster}:{scope}")));
        let tok = mk! { CapabilityToken { token_kind: "ucan".into(), issuer_ref: ir, holder_ref: hr.clone(), session_ref: sr.clone(), context_ref: cr.clone(), resource_ref: rr.clone(), ability: "kiln2/write".into(), scope: scope.into(), attenuation: "strict".into(), caveats: Vec::new(), expires_at_tick, revoked_refs: Vec::new(), policy_refs: Vec::new(), resource_refs: Vec::new(), delegation_refs: Vec::new(), evidence_refs: Vec::new() } };
        let req = mk! { CapabilityRequest { holder_ref: hr.clone(), session_ref: sr.clone(), context_ref: cr.clone(), resource_ref: rr, ability: "kiln2/write".into(), scope: scope.into(), at_tick: now_tick, required_policy_refs: Vec::new(), required_resource_refs: Vec::new(), required_token_kind: None, caveat_context: Vec::new() } };
        let rcpt = admit_capability(&mk! { CapabilityProofset { holder_ref: hr, session_ref: sr, context_ref: cr, tokens: alloc::vec![tok], policy_refs: Vec::new(), resource_refs: Vec::new(), revocation_refs: Vec::new(), evidence_refs: Vec::new() } }, &req).map_err(|_| "aspen capability request malformed")?;
        if rcpt.decision == "pass" { Ok(rcpt.receipt_ref) } else { Err("aspen capability authority denied") }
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

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeSet, string::ToString, vec};

    use super::*;
    use crate::actor::SdlcTransitionOutcome;

    #[test]
    fn prolly_snapshot_bounds_oversized_keys_and_values_deterministically() -> Result<(), ActorError>
    {
        let mut actor = SdlcDataspaceActor::new("kiln-prod", "sdlc-actor", 99)?;

        // Claim whose canonical Preserves encoding exceeds 1,500 bytes.
        let mut scopes = BTreeSet::new();
        for idx in 0..24 {
            scopes.insert(kd::ClaimScope {
                target: "OnixResearch/kiln2".to_string(),
                unit: format!("crates/kiln-aspen-actors/src/unit_{idx:02}_subsystem"),
            });
        }
        let long_purpose = "oversized-claim-purpose-".repeat(40);
        let claim_rcpt = actor.apply(SdlcCommand::AcquireClaim(kd::ClaimRequest {
            holder: kd::HolderId {
                session_id: "sess-oversized".to_string(),
                host: "aspen1".to_string(),
            },
            scopes,
            purpose: long_purpose,
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        let SdlcTransitionOutcome::ClaimAcquired(lease) = claim_rcpt.outcome else {
            return Err(ActorError::ProllyBuild(
                "expected ClaimAcquired outcome".to_string(),
            ));
        };
        assert!(
            encode_canonical_bytes(&encode_claim_assertion(&lease)).len() > 1_500,
            "test claim encoding must exceed 1,500 bytes"
        );

        // 100-byte host drain ID (> 64 bytes with `drains/` prefix).
        let long_host = format!("host-{}", "a".repeat(95));
        assert_eq!(long_host.len(), 100);
        actor.apply(SdlcCommand::StartDrain(kd::HostDrainRequest {
            host: long_host,
            destination_host: "aspen2".to_string(),
            reason: "rolling maintenance".to_string(),
            budget: kd::FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-1".to_string()],
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms: 2_000,
        }))?;

        // Production 67-byte verdict key + 120-byte merge-verdict change_id.
        let prod_change_id =
            "hardened-wasmtime-runtime--add-named-component-byte-method".to_string();
        assert!("verdicts/".len() + prod_change_id.len() > 64);
        let long_change_id = format!("{prod_change_id}--{}", "x".repeat(60));
        assert_eq!(long_change_id.len(), 120);
        for cid in [prod_change_id, long_change_id] {
            actor.apply(SdlcCommand::RecordMergeVerdict(kd::MergeGateVerdict {
                change_id: cid,
                admitted: true,
                gate_digest: kd::Blake3Hex64::hash_bytes(b"gate-ok"),
                reasons: vec!["ok".to_string()],
            }))?;
        }

        let snap = actor.snapshot();
        let extra_key = format!("extra/{}", "k".repeat(80));
        let extra_val = vec![0x5au8; 2_048];
        let extra = [(extra_key.as_str(), extra_val.as_slice())];

        let prolly_a = build_prolly_preserves_snapshot(&snap, &extra)?;
        let prolly_b = build_prolly_preserves_snapshot(&snap, &extra)?;

        assert_eq!(prolly_a, prolly_b);
        assert_eq!(prolly_a.root_ref, prolly_b.root_ref);
        assert!(prolly_a.root_ref.starts_with("blake3:"));
        assert!(!prolly_a.blocks.is_empty());
        // 4 meta + 1 claim + 1 drain + 2 verdicts + 1 extra = 9 entries
        assert_eq!(prolly_a.entry_count, 9);

        // Direct helper invariants.
        assert_eq!(bounded_prolly_key("verdicts/", "short"), b"verdicts/short");
        let hashed_key = bounded_prolly_key("verdicts/", &"z".repeat(120));
        assert!(hashed_key.len() <= 64);
        assert!(hashed_key.starts_with(b"verdicts/b3:"));

        let small_val = b"small".to_vec();
        assert_eq!(bounded_prolly_value(small_val.clone()), small_val);
        let digest_val = bounded_prolly_value(vec![0xabu8; 1_500]);
        assert!(digest_val.len() < 128);

        let err = ActorError::ProllyBuild("KeyLimitExceeded".to_string());
        assert_eq!(
            err.to_string(),
            "prolly snapshot build failed: KeyLimitExceeded"
        );
        Ok(())
    }
}
