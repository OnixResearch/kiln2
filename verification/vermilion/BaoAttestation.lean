/-
  Vermilion Formal Specification & Machine-Checked Proofs (Lean 4)
  Model 3: 16 KiB Bao Chunk Geometry, Partial Byte-Range Containment,
           and Fail-Closed PinnedTrustRoot + Revocation Attestation Admission

  Rust correspondence anchors (`crates/kiln-domain/src/bao_cas.rs`):
    - `BAO_ATTESTATION_SCHEMA = "kiln2.bao-attestation.v1"`
    - `BAO_CHUNK_BYTES = 16384`
    - `MAX_BAO_ARTIFACT_BYTES = 4 * 1024 * 1024 * 1024`
    - `MAX_BAO_PLAN_CHUNKS = 65536`
    - `MAX_ASPEN_LEASE_TTL_SECS = 30 * 86400`
    - `BaoCasObjectSpec`, `BaoRangeRequest`, `BaoCasPlan`, `BaoAttestationEnvelope`
-/

namespace Kiln.Vermilion.BaoAttestation

/-- Rust correspondence constant: `kiln_domain::bao_cas::BAO_ATTESTATION_SCHEMA`. -/
def BAO_ATTESTATION_SCHEMA : String := "kiln2.bao-attestation.v1"

/-- Rust correspondence constant: `kiln_domain::bao_cas::BAO_CHUNK_BYTES`. -/
def BAO_CHUNK_BYTES : Nat := 16384

/-- Rust correspondence constant: `kiln_domain::bao_cas::MAX_BAO_ARTIFACT_BYTES`. -/
def MAX_BAO_ARTIFACT_BYTES : Nat := 4 * 1024 * 1024 * 1024

/-- Rust correspondence constant: `kiln_domain::bao_cas::MAX_BAO_PLAN_CHUNKS`. -/
def MAX_BAO_PLAN_CHUNKS : Nat := 65536

/-- Rust correspondence constant: `kiln_domain::bao_cas::MAX_ASPEN_LEASE_TTL_SECS`. -/
def MAX_ASPEN_LEASE_TTL_SECS : Nat := 30 * 86400

/-- Rust correspondence constant: `u64::MAX`. -/
def U64_MAX : Nat := 18446744073709551615

/-! ## Section 1: Exact-Parity Rust Domain Schemas -/

/-- Canonical 64-hex BLAKE3 digest alias mirroring `kiln_domain::capabilities::Blake3Hex64`. -/
abbrev Blake3Hex64 := String

/-- Canonical store path alias mirroring `kiln_domain::capabilities::StorePath`. -/
abbrev StorePath := String

/-- Mirror of `kiln_domain::bao_cas::BaoCasObjectSpec`. -/
structure BaoCasObjectSpec where
  bao_root : Blake3Hex64
  total_bytes : Nat
  mantle_store_path : Option StorePath
  aspen_lease_ttl_secs : Nat
  require_signed_pull : Bool
  deriving DecidableEq, Repr

/-- Mirror of `kiln_domain::bao_cas::BaoRangeRequest`. -/
structure BaoRangeRequest where
  offset_bytes : Nat
  length_bytes : Nat
  deriving DecidableEq, Repr

/-- Mirror of `kiln_domain::bao_cas::BaoCasPlan`. -/
structure BaoCasPlan where
  schema : String
  bao_root : Blake3Hex64
  chunk_bytes : Nat
  total_bytes : Nat
  chunk_count : Nat
  final_chunk_bytes : Nat
  mantle_store_path : Option StorePath
  aspen_lease_ttl_secs : Nat
  require_signed_pull : Bool
  lattice_cas_share_argv : List String
  lattice_cas_pull_argv : List String
  plan_digest : Blake3Hex64
  non_claims : List String
  deriving DecidableEq, Repr

/-- Mirror of `kiln_domain::bao_cas::BaoAttestationEnvelope` (Ban 2: no embedded public key). -/
structure BaoAttestationEnvelope where
  schema : String
  bao_root : Blake3Hex64
  chunk_bytes : Nat
  total_bytes : Nat
  plan_digest : Blake3Hex64
  mantle_store_path : StorePath
  aspen_lease_ttl_secs : Nat
  signer_key_id : String
  signature_hex : String
  non_claims : List String
  deriving DecidableEq, Repr

/-! ## Section 2: 16 KiB Bao Chunk Geometry Invariants -/

/-- Number of 16 KiB Bao chunks covering `totalBytes` bytes (`ceil(totalBytes / 16384)`). -/
def baoChunkCount (totalBytes : Nat) : Nat :=
  (totalBytes + BAO_CHUNK_BYTES - 1) / BAO_CHUNK_BYTES

/-- Final chunk byte length for a non-empty artifact under 16 KiB fixed chunking. -/
def baoFinalChunkBytes (totalBytes : Nat) : Nat :=
  if totalBytes % BAO_CHUNK_BYTES == 0 then
    BAO_CHUNK_BYTES
  else
    totalBytes % BAO_CHUNK_BYTES

/-- Admitted 16 KiB Bao chunk geometry predicate mirroring `build_fixed_chunk_lengths`. -/
def ValidBaoGeometry (totalBytes : Nat) : Prop :=
  0 < totalBytes ∧
  totalBytes ≤ MAX_BAO_ARTIFACT_BYTES ∧
  baoChunkCount totalBytes ≤ MAX_BAO_PLAN_CHUNKS

/-- Theorem 1a: Every admitted Bao object has at least 1 chunk and at most `MAX_BAO_PLAN_CHUNKS`. -/
theorem bao_chunk_count_bounds
    (totalBytes : Nat)
    (hGeom : ValidBaoGeometry totalBytes) :
    1 ≤ baoChunkCount totalBytes ∧ baoChunkCount totalBytes ≤ MAX_BAO_PLAN_CHUNKS := by
  rcases hGeom with ⟨hPos, _, hMax⟩
  refine ⟨?_, hMax⟩
  unfold baoChunkCount BAO_CHUNK_BYTES
  omega

/-- Theorem 1b: For every non-empty artifact, the final chunk size lies strictly in `1..=16384`. -/
theorem bao_final_chunk_bounds
    (totalBytes : Nat)
    (_hPos : 0 < totalBytes) :
    1 ≤ baoFinalChunkBytes totalBytes ∧ baoFinalChunkBytes totalBytes ≤ BAO_CHUNK_BYTES := by
  unfold baoFinalChunkBytes BAO_CHUNK_BYTES
  split
  · omega
  · rename_i hRem
    have hNe : totalBytes % 16384 ≠ 0 := by
      intro hEq
      exact hRem (by simp [hEq])
    have hLt : totalBytes % 16384 < 16384 := Nat.mod_lt totalBytes (by decide)
    omega

/-- Theorem 1c: Exact chunk-sum conservation: `(chunkCount - 1) * 16384 + finalChunkBytes = totalBytes`. -/
theorem bao_chunk_geometry_exact_sum
    (totalBytes : Nat)
    (hPos : 0 < totalBytes) :
    (baoChunkCount totalBytes - 1) * BAO_CHUNK_BYTES + baoFinalChunkBytes totalBytes = totalBytes := by
  unfold baoChunkCount baoFinalChunkBytes BAO_CHUNK_BYTES
  split
  · rename_i hZero
    have hMod : totalBytes % 16384 = 0 := by
      simpa using hZero
    omega
  · rename_i hNonZero
    have hMod : totalBytes % 16384 ≠ 0 := by
      intro hEq
      exact hNonZero (by simp [hEq])
    omega

/-- Theorem 1d: The `MAX_BAO_PLAN_CHUNKS` bound caps admitted artifacts at `65536 * 16384` bytes. -/
theorem bao_plan_chunks_caps_total_bytes
    (totalBytes : Nat)
    (hGeom : ValidBaoGeometry totalBytes) :
    totalBytes ≤ MAX_BAO_PLAN_CHUNKS * BAO_CHUNK_BYTES := by
  rcases hGeom with ⟨_, _, hMax⟩
  unfold baoChunkCount at hMax
  unfold MAX_BAO_PLAN_CHUNKS BAO_CHUNK_BYTES at hMax ⊢
  omega

/-! ## Section 3: Overflow-Safe Partial Byte-Range Chunk-Index Containment -/

/-- Pure model of `kiln_domain::bao_cas::validate_bao_range_pull`. -/
def validateBaoRangePull (totalBytes : Nat) (req : BaoRangeRequest) : Option (Nat × Nat) :=
  if req.length_bytes == 0 then
    none
  else if req.offset_bytes + req.length_bytes > U64_MAX then
    none
  else if req.offset_bytes + req.length_bytes > totalBytes then
    none
  else
    let startChunk := req.offset_bytes / BAO_CHUNK_BYTES
    let endChunk := (req.offset_bytes + req.length_bytes - 1) / BAO_CHUNK_BYTES
    some (startChunk, endChunk)

/-- Theorem 2a: Empty byte-range pulls (`length_bytes = 0`) fail closed. -/
theorem range_pull_empty_rejected
    (totalBytes : Nat) (req : BaoRangeRequest)
    (hEmpty : req.length_bytes = 0) :
    validateBaoRangePull totalBytes req = none := by
  unfold validateBaoRangePull
  simp [hEmpty]

/-- Theorem 2b: Overflowing byte-range pulls (`offset_bytes + length_bytes > u64::MAX`) fail closed. -/
theorem range_pull_overflow_rejected
    (totalBytes : Nat) (req : BaoRangeRequest)
    (hOverflow : req.offset_bytes + req.length_bytes > U64_MAX) :
    validateBaoRangePull totalBytes req = none := by
  unfold validateBaoRangePull
  by_cases hZero : req.length_bytes == 0
  · simp [hZero]
  · simp [hZero, hOverflow]

/-- Theorem 2c: Out-of-bounds byte-range pulls (`offset_bytes + length_bytes > totalBytes`) fail closed. -/
theorem range_pull_oob_rejected
    (totalBytes : Nat) (req : BaoRangeRequest)
    (hOob : req.offset_bytes + req.length_bytes > totalBytes) :
    validateBaoRangePull totalBytes req = none := by
  unfold validateBaoRangePull
  by_cases hZero : req.length_bytes == 0
  · simp [hZero]
  · by_cases hOv : req.offset_bytes + req.length_bytes > U64_MAX
    · simp [hZero, hOv]
    · simp [hZero, hOv, hOob]

/-- Theorem 2d: Every admitted partial byte-range pull yields ordered chunk indices strictly within
    `0 ..< baoChunkCount totalBytes` whose byte span completely covers `[offset_bytes, offset_bytes + length_bytes)`. -/
theorem range_pull_chunk_containment
    (totalBytes : Nat) (req : BaoRangeRequest) (startChunk endChunk : Nat)
    (hGeom : ValidBaoGeometry totalBytes)
    (hValid : validateBaoRangePull totalBytes req = some (startChunk, endChunk)) :
    startChunk ≤ endChunk ∧
    endChunk < baoChunkCount totalBytes ∧
    startChunk * BAO_CHUNK_BYTES ≤ req.offset_bytes ∧
    req.offset_bytes + req.length_bytes ≤ (endChunk + 1) * BAO_CHUNK_BYTES := by
  unfold validateBaoRangePull at hValid
  by_cases hZero : req.length_bytes == 0
  · simp [hZero] at hValid
  · by_cases hOv : req.offset_bytes + req.length_bytes > U64_MAX
    · simp [hZero, hOv] at hValid
    · by_cases hOob : req.offset_bytes + req.length_bytes > totalBytes
      · simp [hZero, hOv, hOob] at hValid
      · simp [hZero, hOv, hOob] at hValid
        rcases hValid with ⟨hStart, hEnd⟩
        have hLenPos : 0 < req.length_bytes := by
          have hNe : req.length_bytes ≠ 0 := by
            intro hEq
            exact hZero (by simp [hEq])
          omega
        have hEndLeTotal : req.offset_bytes + req.length_bytes ≤ totalBytes := by omega
        rcases hGeom with ⟨hTotalPos, _, _⟩
        rw [← hStart, ← hEnd]
        unfold baoChunkCount BAO_CHUNK_BYTES
        omega

/-! ## Section 4: Fail-Closed PinnedTrustRoot + Revocation-Currentness Attestation Admission -/

/-- Out-of-band, non-deserializable pinned Ed25519 trust root (Anti-Theater Ban 2). -/
structure PinnedTrustRootSpec where
  root_id : String
  non_weak : Bool
  deriving DecidableEq, Repr

/-- Pure model of a `revocation-view-core` snapshot evaluated by `RevocationPolicyGuard`. -/
structure RevocationSnapshotState where
  source_matches : Bool
  generation : Nat
  min_generation : Nat
  effective_from_secs : Nat
  expires_at_secs : Nat
  complete : Bool
  authenticated : Bool
  revoked_ids : List String
  deriving DecidableEq, Repr

/-- Revocation-currentness and signer-admission check mirroring `RevocationPolicyGuard::admit_credential_id`. -/
def revocationAdmits (snap : RevocationSnapshotState) (nowSecs : Nat) (signerKeyId : String) : Bool :=
  snap.source_matches &&
  decide (snap.generation ≥ snap.min_generation) &&
  decide (snap.effective_from_secs ≤ nowSecs) &&
  decide (nowSecs ≤ snap.expires_at_secs) &&
  snap.complete &&
  snap.authenticated &&
  !(snap.revoked_ids.contains signerKeyId)

/-- Canonical `/mantle/store/` prefix predicate mirroring `StorePath::is_mantle_store`. -/
def isMantleStorePath (path : String) : Bool :=
  path.startsWith "/mantle/store/"

/-- Envelope-to-plan binding predicate mirroring `validate_envelope_matches_plan`. -/
def envelopeMatchesPlan (plan : BaoCasPlan) (env : BaoAttestationEnvelope) : Bool :=
  env.schema == BAO_ATTESTATION_SCHEMA &&
  !env.non_claims.isEmpty &&
  env.non_claims.all (fun c => !c.isEmpty) &&
  !env.signer_key_id.isEmpty &&
  env.chunk_bytes == BAO_CHUNK_BYTES &&
  plan.chunk_bytes == BAO_CHUNK_BYTES &&
  env.bao_root == plan.bao_root &&
  env.total_bytes == plan.total_bytes &&
  decide (1 ≤ plan.total_bytes ∧ plan.total_bytes ≤ MAX_BAO_ARTIFACT_BYTES) &&
  env.plan_digest == plan.plan_digest &&
  plan.mantle_store_path == some env.mantle_store_path &&
  isMantleStorePath env.mantle_store_path &&
  env.aspen_lease_ttl_secs == plan.aspen_lease_ttl_secs &&
  decide (1 ≤ env.aspen_lease_ttl_secs ∧ env.aspen_lease_ttl_secs ≤ MAX_ASPEN_LEASE_TTL_SECS)

/-- Fail-closed Bao attestation admission mirroring `kiln_domain::bao_cas::verify_bao_attestation`. -/
def admitBaoAttestation
    (plan : BaoCasPlan)
    (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec)
    (snap : RevocationSnapshotState)
    (nowMs : Nat)
    (sigValidAgainstPinnedRoot : Bool) : Bool :=
  envelopeMatchesPlan plan env &&
  trustRoot.non_weak &&
  revocationAdmits snap (nowMs / 1000) env.signer_key_id &&
  sigValidAgainstPinnedRoot

/-- Theorem 3a: A weak pinned trust root is unconditionally rejected. -/
theorem attestation_rejects_weak_trust_root
    (plan : BaoCasPlan) (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec) (snap : RevocationSnapshotState)
    (nowMs : Nat) (sigValid : Bool)
    (hWeak : trustRoot.non_weak = false) :
    admitBaoAttestation plan env trustRoot snap nowMs sigValid = false := by
  unfold admitBaoAttestation
  simp [hWeak]

/-- Theorem 3b: An invalid or forged Ed25519 signature against the pinned trust root is rejected. -/
theorem attestation_rejects_invalid_signature
    (plan : BaoCasPlan) (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec) (snap : RevocationSnapshotState)
    (nowMs : Nat)
    (hBadSig : sigValid = false) :
    admitBaoAttestation plan env trustRoot snap nowMs sigValid = false := by
  unfold admitBaoAttestation
  simp [hBadSig]

/-- Theorem 3c: A revoked signer key ID is unconditionally rejected. -/
theorem attestation_rejects_revoked_signer
    (plan : BaoCasPlan) (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec) (snap : RevocationSnapshotState)
    (nowMs : Nat) (sigValid : Bool)
    (hRevoked : snap.revoked_ids.contains env.signer_key_id = true) :
    admitBaoAttestation plan env trustRoot snap nowMs sigValid = false := by
  unfold admitBaoAttestation revocationAdmits
  rw [hRevoked]
  simp

/-- Theorem 3d: Any non-current, wrong-source, stale-generation, partial, or unauthenticated
    revocation snapshot fails closed. -/
theorem attestation_rejects_non_current_revocation
    (plan : BaoCasPlan) (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec) (snap : RevocationSnapshotState)
    (nowMs : Nat) (sigValid : Bool)
    (hBadSnap :
      snap.source_matches = false ∨
      snap.generation < snap.min_generation ∨
      nowMs / 1000 < snap.effective_from_secs ∨
      nowMs / 1000 > snap.expires_at_secs ∨
      snap.complete = false ∨
      snap.authenticated = false) :
    admitBaoAttestation plan env trustRoot snap nowMs sigValid = false := by
  unfold admitBaoAttestation revocationAdmits
  rcases hBadSnap with hSrc | hGen | hEarly | hExp | hPart | hAuth
  · simp [hSrc]
  · have hDec : decide (snap.generation ≥ snap.min_generation) = false := by
      rw [decide_eq_false_iff_not]; omega
    simp [hDec]
  · have hDec : decide (snap.effective_from_secs ≤ nowMs / 1000) = false := by
      rw [decide_eq_false_iff_not]; omega
    simp [hDec]
  · have hDec : decide (nowMs / 1000 ≤ snap.expires_at_secs) = false := by
      rw [decide_eq_false_iff_not]; omega
    simp [hDec]
  · simp [hPart]
  · simp [hAuth]

/-- Theorem 3e: Envelopes with empty `non_claims` are unconditionally rejected. -/
theorem attestation_rejects_empty_non_claims
    (plan : BaoCasPlan) (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec) (snap : RevocationSnapshotState)
    (nowMs : Nat) (sigValid : Bool)
    (hEmpty : env.non_claims = []) :
    admitBaoAttestation plan env trustRoot snap nowMs sigValid = false := by
  unfold admitBaoAttestation envelopeMatchesPlan
  simp [hEmpty]

/-- Theorem 3f: Any tampered plan-binding field (schema, 16 KiB chunk size, `bao_root`,
    `total_bytes`, `plan_digest`, `mantle_store_path`, or `aspen_lease_ttl_secs`) fails closed. -/
theorem attestation_rejects_tampered_plan_binding
    (plan : BaoCasPlan) (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec) (snap : RevocationSnapshotState)
    (nowMs : Nat) (sigValid : Bool)
    (hTamper :
      env.schema ≠ BAO_ATTESTATION_SCHEMA ∨
      env.chunk_bytes ≠ BAO_CHUNK_BYTES ∨
      env.bao_root ≠ plan.bao_root ∨
      env.total_bytes ≠ plan.total_bytes ∨
      env.plan_digest ≠ plan.plan_digest ∨
      plan.mantle_store_path ≠ some env.mantle_store_path ∨
      env.aspen_lease_ttl_secs ≠ plan.aspen_lease_ttl_secs) :
    admitBaoAttestation plan env trustRoot snap nowMs sigValid = false := by
  unfold admitBaoAttestation envelopeMatchesPlan
  rcases hTamper with hSch | hCh | hRoot | hLen | hDig | hPath | hTtl
  · simp [beq_false_of_ne hSch]
  · simp [beq_false_of_ne hCh]
  · simp [beq_false_of_ne hRoot]
  · simp [beq_false_of_ne hLen]
  · simp [beq_false_of_ne hDig]
  · simp [beq_false_of_ne hPath]
  · simp [beq_false_of_ne hTtl]

/-- Theorem 3g (Admission Soundness): Whenever `admitBaoAttestation` returns `true`, all
    cryptographic, trust-root, revocation-currentness, `non_claims`, 16 KiB chunk-size, and
    plan-binding invariants hold simultaneously. -/
theorem attestation_admitted_soundness
    (plan : BaoCasPlan) (env : BaoAttestationEnvelope)
    (trustRoot : PinnedTrustRootSpec) (snap : RevocationSnapshotState)
    (nowMs : Nat) (sigValid : Bool)
    (hAdmit : admitBaoAttestation plan env trustRoot snap nowMs sigValid = true) :
    trustRoot.non_weak = true ∧
    sigValid = true ∧
    snap.source_matches = true ∧
    snap.generation ≥ snap.min_generation ∧
    snap.effective_from_secs ≤ nowMs / 1000 ∧
    nowMs / 1000 ≤ snap.expires_at_secs ∧
    snap.complete = true ∧
    snap.authenticated = true ∧
    snap.revoked_ids.contains env.signer_key_id = false ∧
    env.non_claims ≠ [] ∧
    env.schema = BAO_ATTESTATION_SCHEMA ∧
    env.chunk_bytes = BAO_CHUNK_BYTES ∧
    env.bao_root = plan.bao_root ∧
    env.total_bytes = plan.total_bytes ∧
    env.plan_digest = plan.plan_digest ∧
    plan.mantle_store_path = some env.mantle_store_path ∧
    env.aspen_lease_ttl_secs = plan.aspen_lease_ttl_secs := by
  unfold admitBaoAttestation envelopeMatchesPlan revocationAdmits at hAdmit
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, beq_iff_eq] at hAdmit
  rcases hAdmit with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hSch, hNonEmpty⟩, _⟩, _⟩, hChunk⟩, _⟩, hRoot⟩, hTot⟩, _⟩, hDig⟩, hPath⟩, _⟩, hTtl⟩, _⟩, hWeak⟩, ⟨⟨⟨⟨⟨⟨hSrc, hGen⟩, hEff⟩, hExp⟩, hComp⟩, hAuth⟩, hNotRev⟩⟩, hSig⟩
  have hClaimsNe : env.non_claims ≠ [] := by
    intro hNil
    simp [hNil] at hNonEmpty
  exact ⟨hWeak, hSig, hSrc, hGen, hEff, hExp, hComp, hAuth, hNotRev, hClaimsNe, hSch, hChunk, hRoot, hTot, hDig, hPath, hTtl⟩

end Kiln.Vermilion.BaoAttestation
