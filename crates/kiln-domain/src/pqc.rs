//! Pure `#![no_std]` CNSA 2.0 / USG Article 4687735 crypto-agility and PQ transport policy kernel.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

// pqc-interop-quarantine: RFC 7250 Iroh RPK Ed25519 and hybrid Ed25519+ML-DSA-87 transition verification
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use fips204::ml_dsa_87::{
    PK_LEN as FIPS204_ML_DSA_87_PK_LEN, PublicKey as MlDsa87PublicKey,
    SIG_LEN as FIPS204_ML_DSA_87_SIG_LEN,
};
use fips204::traits::{SerDes as Fips204SerDes, Verifier as Fips204Verifier};

use crate::capabilities::{
    Blake3Hex64, PinnedTrustRoot, check_non_empty_text, contains_secret_token, is_weak_key_bytes,
    update_nul_parts, update_nul_strs,
};
use crate::{dto, err_enum, mk, serde_enum};

pub const CRYPTO_AGILITY_POSTURE_SCHEMA: &str = "kiln2.crypto-agility-posture.v1";
pub const CRYPTO_AGILITY_VERDICT_SCHEMA: &str = "kiln2.crypto-agility-verdict.v1";
pub const PQC_SIGNATURE_RECEIPT_SCHEMA: &str = "kiln2.pqc-signature-receipt.v1";
pub const CNSA_2_0_POLICY_REF: &str = "CNSA-2.0/USG-Article-4687735";
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
pub const ED25519_SIGNATURE_BYTES: usize = 64;
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2_592;
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;
pub const SLH_DSA_SHAKE_256F_PUBLIC_KEY_BYTES: usize = 64;
pub const SLH_DSA_SHAKE_256F_SIGNATURE_BYTES: usize = 49_856;
pub const HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES: usize =
    ED25519_PUBLIC_KEY_BYTES + ML_DSA_87_PUBLIC_KEY_BYTES;
pub const HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES: usize =
    ED25519_SIGNATURE_BYTES + ML_DSA_87_SIGNATURE_BYTES;
const FIPS_204_EMPTY_CONTEXT: &[u8] = &[];
const _: () = assert!(ML_DSA_87_PUBLIC_KEY_BYTES == FIPS204_ML_DSA_87_PK_LEN);
const _: () = assert!(ML_DSA_87_SIGNATURE_BYTES == FIPS204_ML_DSA_87_SIG_LEN);

serde_enum! {
    #[derive(Ord, PartialOrd)] pub enum SignatureAlgorithm { Ed25519, MlDsa87, SlhDsaShake256f, HybridEd25519MlDsa87 }
    #[derive(Ord, PartialOrd)] pub enum TlsKexPolicy { ClassicalX25519Only, HybridX25519MlKem768Preferred, StrictHybridPqOnly, StrictCnsa20MlKem1024Only }
    #[derive(Ord, PartialOrd)] pub enum TlsKexGroup { X25519, Secp384r1, X25519MlKem768, MlKem768, MlKem1024 }
    #[derive(Ord, PartialOrd)] pub enum CryptoAgilityComplianceProfile { TransitionWithExplicitNonClaims, StrictPqTransportAndTransitionSign, StrictCnsa20Full }
    #[derive(Ord, PartialOrd)] pub enum CryptoAgilityViolation { SchemaMismatch, EmptyOrSecretNonClaims, MissingClassicalSignatureNonClaim, MissingClassicalTransportNonClaim, EmptyTlsProvider, RingProviderCannotOfferPqKex, TransportNotStrictPq, TransportNotCnsa20MlKem1024, SignatureNotCnsa20Approved }
}
err_enum! {
    pub enum PqcPolicyError {
        #[error("unknown signature algorithm identifier")] UnknownSignatureAlgorithm,
        #[error("unknown TLS KEX policy identifier")] UnknownTlsKexPolicy,
        #[error("public key length {actual} does not match expected {expected} for {algorithm}")] InvalidPublicKeyLength { algorithm: &'static str, expected: usize, actual: usize },
        #[error("signature length {actual} does not match expected {expected} for {algorithm}")] InvalidSignatureLength { algorithm: &'static str, expected: usize, actual: usize },
        #[error("malformed public key encoding for {algorithm}")] MalformedPublicKey { algorithm: &'static str },
        #[error("signature verification failed for {algorithm}")] SignatureVerificationFailed { algorithm: &'static str },
        #[error("negotiated TLS KEX group `{group}` rejected by policy `{policy}`")] RejectedTlsKexGroup { policy: &'static str, group: &'static str },
    }
}
dto! {
    pub struct SignatureAlgorithmMetadata { pub algorithm: SignatureAlgorithm, pub wire_id: String, pub nist_standard: String, pub public_key_bytes: usize, pub signature_bytes: usize, pub post_quantum: bool, pub cnsa_2_0_approved: bool, pub requires_classical_non_claim: bool }
    pub struct CryptoAgilityDescriptor { pub schema: String, pub signature_algorithm: SignatureAlgorithm, pub tls_kex_policy: TlsKexPolicy, pub tls_provider: String, pub non_claims: Vec<String> }
    pub struct CryptoAgilityVerdict { pub schema: String, pub profile: CryptoAgilityComplianceProfile, pub admitted: bool, pub quantum_resistant_transport: bool, pub quantum_resistant_signatures: bool, pub cnsa_2_0_policy_ref: String, pub violations: Vec<CryptoAgilityViolation>, pub non_claims: Vec<String>, pub verdict_digest: Blake3Hex64 }
    pub struct PqcSignatureReceipt { pub schema: String, pub algorithm: SignatureAlgorithm, pub key_identity: Blake3Hex64, pub message_digest: Blake3Hex64, pub receipt_digest: Blake3Hex64 }
}

struct SigSpec {
    wire: &'static str,
    std: &'static str,
    pk: usize,
    sig: usize,
    pq: bool,
    cnsa: bool,
}
struct KexSpec {
    name: &'static str,
    pq: bool,
    fallback: bool,
    cnsa: bool,
    groups: &'static [&'static str],
}

impl SignatureAlgorithm {
    const fn spec(self) -> SigSpec {
        match self {
            Self::Ed25519 => SigSpec {
                wire: "ed25519",
                std: "RFC 8032",
                pk: ED25519_PUBLIC_KEY_BYTES,
                sig: ED25519_SIGNATURE_BYTES,
                pq: false,
                cnsa: false,
            },
            Self::MlDsa87 => SigSpec {
                wire: "ml-dsa-87",
                std: "FIPS 204",
                pk: ML_DSA_87_PUBLIC_KEY_BYTES,
                sig: ML_DSA_87_SIGNATURE_BYTES,
                pq: true,
                cnsa: true,
            },
            Self::SlhDsaShake256f => SigSpec {
                wire: "slh-dsa-shake-256f",
                std: "FIPS 205",
                pk: SLH_DSA_SHAKE_256F_PUBLIC_KEY_BYTES,
                sig: SLH_DSA_SHAKE_256F_SIGNATURE_BYTES,
                pq: true,
                cnsa: false,
            },
            Self::HybridEd25519MlDsa87 => SigSpec {
                wire: "hybrid-ed25519-ml-dsa-87",
                std: "RFC 8032 + FIPS 204",
                pk: HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES,
                sig: HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES,
                pq: true,
                cnsa: true,
            },
        }
    }
    pub const fn wire_id(self) -> &'static str {
        self.spec().wire
    }
    pub const fn nist_standard(self) -> &'static str {
        self.spec().std
    }
    pub const fn public_key_bytes(self) -> usize {
        self.spec().pk
    }
    pub const fn signature_bytes(self) -> usize {
        self.spec().sig
    }
    pub const fn is_post_quantum(self) -> bool {
        self.spec().pq
    }
    pub const fn is_cnsa_2_0_approved(self) -> bool {
        self.spec().cnsa
    }
    pub const fn requires_classical_non_claim(self) -> bool {
        !self.spec().pq
    }
    pub fn parse_wire_id(raw: &str) -> Result<Self, PqcPolicyError> {
        match raw.trim() {
            "ed25519" => Ok(Self::Ed25519),
            "ml-dsa-87" | "ml_dsa_87" => Ok(Self::MlDsa87),
            "slh-dsa-shake-256f" | "slh_dsa_shake_256f" => Ok(Self::SlhDsaShake256f),
            "hybrid-ed25519-ml-dsa-87" | "hybrid_ed25519_ml_dsa_87" => {
                Ok(Self::HybridEd25519MlDsa87)
            }
            _ => Err(PqcPolicyError::UnknownSignatureAlgorithm),
        }
    }
    pub fn metadata(self) -> SignatureAlgorithmMetadata {
        let s = self.spec();
        mk! { SignatureAlgorithmMetadata { algorithm: self, wire_id: s.wire.to_string(), nist_standard: s.std.to_string(), public_key_bytes: s.pk, signature_bytes: s.sig, post_quantum: s.pq, cnsa_2_0_approved: s.cnsa, requires_classical_non_claim: !s.pq } }
    }
}

impl TlsKexPolicy {
    const fn spec(self) -> KexSpec {
        match self {
            Self::ClassicalX25519Only => KexSpec {
                name: "classical-x25519-only",
                pq: false,
                fallback: true,
                cnsa: false,
                groups: &["X25519"],
            },
            Self::HybridX25519MlKem768Preferred => KexSpec {
                name: "hybrid-x25519-mlkem768-preferred",
                pq: true,
                fallback: true,
                cnsa: false,
                groups: &["X25519MLKEM768", "MLKEM1024", "X25519"],
            },
            Self::StrictHybridPqOnly => KexSpec {
                name: "strict-pq-only",
                pq: true,
                fallback: false,
                cnsa: false,
                groups: &["X25519MLKEM768", "MLKEM1024"],
            },
            Self::StrictCnsa20MlKem1024Only => KexSpec {
                name: "strict-cnsa20-mlkem1024-only",
                pq: true,
                fallback: false,
                cnsa: true,
                groups: &["MLKEM1024"],
            },
        }
    }
    pub const fn as_str(self) -> &'static str {
        self.spec().name
    }
    pub const fn offers_post_quantum_kex(self) -> bool {
        self.spec().pq
    }
    pub const fn allows_classical_fallback(self) -> bool {
        self.spec().fallback
    }
    pub const fn is_strict_pq(self) -> bool {
        !self.spec().fallback
    }
    pub const fn is_cnsa_2_0_compliant(self) -> bool {
        self.spec().cnsa
    }
    pub const fn requires_classical_non_claim(self) -> bool {
        self.spec().fallback
    }
    pub const fn offered_named_groups(self) -> &'static [&'static str] {
        self.spec().groups
    }
    pub fn parse_str(raw: &str) -> Result<Self, PqcPolicyError> {
        match raw.trim() {
            "classical-x25519-only" | "classical_x25519_only" => Ok(Self::ClassicalX25519Only),
            "hybrid-x25519-mlkem768-preferred"
            | "hybrid_x25519_mlkem768_preferred"
            | "hybrid-pq-preferred" => Ok(Self::HybridX25519MlKem768Preferred),
            "strict-pq-only" | "strict_hybrid_pq_only" => Ok(Self::StrictHybridPqOnly),
            "strict-cnsa20-mlkem1024-only"
            | "strict_cnsa20_mlkem1024_only"
            | "cnsa20-mlkem1024-only" => Ok(Self::StrictCnsa20MlKem1024Only),
            _ => Err(PqcPolicyError::UnknownTlsKexPolicy),
        }
    }
}

impl TlsKexGroup {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519 => "X25519",
            Self::Secp384r1 => "secp384r1",
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
        }
    }
    pub const fn is_post_quantum(self) -> bool {
        match self {
            Self::X25519 | Self::Secp384r1 => false,
            Self::X25519MlKem768 | Self::MlKem768 | Self::MlKem1024 => true,
        }
    }
    pub const fn is_admitted_by(self, policy: TlsKexPolicy) -> bool {
        match policy {
            TlsKexPolicy::ClassicalX25519Only => matches!(self, Self::X25519),
            TlsKexPolicy::HybridX25519MlKem768Preferred => {
                matches!(self, Self::X25519MlKem768 | Self::MlKem1024 | Self::X25519)
            }
            TlsKexPolicy::StrictHybridPqOnly => {
                matches!(self, Self::X25519MlKem768 | Self::MlKem1024)
            }
            TlsKexPolicy::StrictCnsa20MlKem1024Only => matches!(self, Self::MlKem1024),
        }
    }
}

impl CryptoAgilityComplianceProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TransitionWithExplicitNonClaims => "transition_with_explicit_non_claims",
            Self::StrictPqTransportAndTransitionSign => "strict_pq_transport_and_transition_sign",
            Self::StrictCnsa20Full => "strict_cnsa20_full",
        }
    }
}

impl CryptoAgilityViolation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaMismatch => "schema_mismatch",
            Self::EmptyOrSecretNonClaims => "empty_or_secret_non_claims",
            Self::MissingClassicalSignatureNonClaim => "missing_classical_signature_non_claim",
            Self::MissingClassicalTransportNonClaim => "missing_classical_transport_non_claim",
            Self::EmptyTlsProvider => "empty_tls_provider",
            Self::RingProviderCannotOfferPqKex => "ring_provider_cannot_offer_pq_kex",
            Self::TransportNotStrictPq => "transport_not_strict_pq",
            Self::TransportNotCnsa20MlKem1024 => "transport_not_cnsa20_mlkem1024",
            Self::SignatureNotCnsa20Approved => "signature_not_cnsa20_approved",
        }
    }
}

pub fn validate_signature_algorithm_metadata(
    algorithm: SignatureAlgorithm,
    public_key_len: usize,
    signature_len: usize,
) -> Result<SignatureAlgorithmMetadata, PqcPolicyError> {
    let (expected_pk, expected_sig) = (algorithm.public_key_bytes(), algorithm.signature_bytes());
    if public_key_len != expected_pk {
        return Err(PqcPolicyError::InvalidPublicKeyLength {
            algorithm: algorithm.wire_id(),
            expected: expected_pk,
            actual: public_key_len,
        });
    }
    if signature_len != expected_sig {
        return Err(PqcPolicyError::InvalidSignatureLength {
            algorithm: algorithm.wire_id(),
            expected: expected_sig,
            actual: signature_len,
        });
    }
    Ok(algorithm.metadata())
}

pub fn verify_negotiated_kex_group(
    policy: TlsKexPolicy,
    group: TlsKexGroup,
) -> Result<(), PqcPolicyError> {
    if group.is_admitted_by(policy) {
        Ok(())
    } else {
        Err(PqcPolicyError::RejectedTlsKexGroup {
            policy: policy.as_str(),
            group: group.as_str(),
        })
    }
}

fn has_terms(entries: &[String], groups: &[&[&str]]) -> bool {
    entries.iter().any(|e| {
        let l = e.to_ascii_lowercase();
        groups.iter().all(|alts| alts.iter().any(|k| l.contains(k)))
    })
}

fn check_classical_non_claims(
    desc: &CryptoAgilityDescriptor,
    violations: &mut Vec<CryptoAgilityViolation>,
) {
    use CryptoAgilityViolation as Viol;
    let nc_ok = !desc.non_claims.is_empty()
        && desc
            .non_claims
            .iter()
            .all(|nc| check_non_empty_text(nc).is_ok() && !contains_secret_token(nc));
    if !nc_ok {
        violations.push(Viol::EmptyOrSecretNonClaims);
    }
    if desc.signature_algorithm.requires_classical_non_claim()
        && !has_terms(
            &desc.non_claims,
            &[
                &["ed25519", "classical"],
                &["sign", "auth", "attest"],
                &[
                    "not post-quantum",
                    "non-pq",
                    "not quantum",
                    "not cnsa 2.0",
                    "classical",
                ],
            ],
        )
    {
        violations.push(Viol::MissingClassicalSignatureNonClaim);
    }
    if desc.tls_kex_policy.requires_classical_non_claim()
        && !has_terms(
            &desc.non_claims,
            &[
                &["kex", "tls", "transport", "x25519"],
                &["fallback", "classical", "not post-quantum", "non-pq"],
            ],
        )
    {
        violations.push(Viol::MissingClassicalTransportNonClaim);
    }
}

fn collect_crypto_agility_violations(
    profile: CryptoAgilityComplianceProfile,
    desc: &CryptoAgilityDescriptor,
    provider: &str,
) -> Vec<CryptoAgilityViolation> {
    use CryptoAgilityComplianceProfile as Prof;
    use CryptoAgilityViolation as Viol;
    let mut violations = Vec::new();
    if desc.schema != CRYPTO_AGILITY_POSTURE_SCHEMA {
        violations.push(Viol::SchemaMismatch);
    }
    if check_non_empty_text(provider).is_err() || contains_secret_token(provider) {
        violations.push(Viol::EmptyTlsProvider);
    } else if provider.eq_ignore_ascii_case("ring") && desc.tls_kex_policy.offers_post_quantum_kex()
    {
        violations.push(Viol::RingProviderCannotOfferPqKex);
    }
    check_classical_non_claims(desc, &mut violations);
    match profile {
        Prof::TransitionWithExplicitNonClaims => {}
        Prof::StrictPqTransportAndTransitionSign => {
            if !desc.tls_kex_policy.is_strict_pq() {
                violations.push(Viol::TransportNotStrictPq);
            }
        }
        Prof::StrictCnsa20Full => {
            if !desc.tls_kex_policy.is_cnsa_2_0_compliant() {
                violations.push(Viol::TransportNotCnsa20MlKem1024);
            }
            if !desc.signature_algorithm.is_cnsa_2_0_approved() {
                violations.push(Viol::SignatureNotCnsa20Approved);
            }
        }
    }
    violations
}

fn hash_crypto_agility_verdict(
    profile: CryptoAgilityComplianceProfile,
    desc: &CryptoAgilityDescriptor,
    provider: &str,
    flags: [bool; 3],
    violations: &[CryptoAgilityViolation],
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    update_nul_parts(
        &mut hasher,
        &[
            b"kiln2.crypto-agility-verdict.v1",
            profile.as_str().as_bytes(),
            desc.signature_algorithm.wire_id().as_bytes(),
            desc.tls_kex_policy.as_str().as_bytes(),
            provider.as_bytes(),
        ],
    );
    hasher.update(flags.map(u8::from).as_slice());
    update_nul_strs(&mut hasher, violations.iter().map(|v| v.as_str()));
    update_nul_strs(&mut hasher, desc.non_claims.iter().map(String::as_str));
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

/// Compute the raw BLAKE3 key identity for an ML-DSA-87 (or hybrid) public key.
///
/// Bit-compatible with `artifact-auth-mldsa::public_key_identity` (raw BLAKE3 over raw PK bytes).
pub fn ml_dsa_87_key_identity(public_key: &[u8]) -> Blake3Hex64 {
    Blake3Hex64::hash_bytes(public_key)
}

fn build_pqc_signature_receipt(
    algorithm: SignatureAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> PqcSignatureReceipt {
    let key_identity = ml_dsa_87_key_identity(public_key);
    let message_digest = Blake3Hex64::hash_bytes(message);
    let mut hasher = blake3::Hasher::new();
    update_nul_parts(
        &mut hasher,
        &[
            PQC_SIGNATURE_RECEIPT_SCHEMA.as_bytes(),
            algorithm.wire_id().as_bytes(),
            key_identity.as_bytes(),
            message_digest.as_bytes(),
            signature,
        ],
    );
    let receipt_digest = Blake3Hex64::hash_bytes(hasher.finalize().as_bytes());
    mk! { PqcSignatureReceipt { schema: PQC_SIGNATURE_RECEIPT_SCHEMA.to_string(), algorithm, key_identity, message_digest, receipt_digest } }
}

/// Verify a FIPS 204 ML-DSA-87 signature with empty context `&[]` over `message`.
///
/// Wire-compatible with `artifact-auth-mldsa` (raw 2592-byte PK, raw 4627-byte signature,
/// empty FIPS 204 context, BLAKE3 key identity). Fails closed on any length, encoding, or
/// cryptographic verification error.
pub fn verify_ml_dsa_87(
    message: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<PqcSignatureReceipt, PqcPolicyError> {
    let alg = SignatureAlgorithm::MlDsa87;
    let pk_arr: [u8; ML_DSA_87_PUBLIC_KEY_BYTES] =
        public_key
            .try_into()
            .map_err(|_| PqcPolicyError::InvalidPublicKeyLength {
                algorithm: alg.wire_id(),
                expected: ML_DSA_87_PUBLIC_KEY_BYTES,
                actual: public_key.len(),
            })?;
    let sig_arr: &[u8; ML_DSA_87_SIGNATURE_BYTES] =
        signature
            .try_into()
            .map_err(|_| PqcPolicyError::InvalidSignatureLength {
                algorithm: alg.wire_id(),
                expected: ML_DSA_87_SIGNATURE_BYTES,
                actual: signature.len(),
            })?;
    if is_weak_key_bytes(&pk_arr) {
        return Err(PqcPolicyError::MalformedPublicKey {
            algorithm: alg.wire_id(),
        });
    }
    let verifying_key = MlDsa87PublicKey::try_from_bytes(pk_arr).map_err(|_| {
        PqcPolicyError::MalformedPublicKey {
            algorithm: alg.wire_id(),
        }
    })?;
    if !verifying_key.verify(message, sig_arr, FIPS_204_EMPTY_CONTEXT) {
        return Err(PqcPolicyError::SignatureVerificationFailed {
            algorithm: alg.wire_id(),
        });
    }
    Ok(build_pqc_signature_receipt(alg, &pk_arr, message, sig_arr))
}

pub fn verify_ed25519_strict(
    message: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), PqcPolicyError> {
    verify_ed25519_half(message, public_key, signature)
}

pub fn sign_ed25519_seed(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let sk = Ed25519SigningKey::from_bytes(seed);
    (sk.verifying_key().to_bytes(), sk.sign(message).to_bytes())
}

fn verify_ed25519_half(
    message: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), PqcPolicyError> {
    let ed_wire = SignatureAlgorithm::Ed25519.wire_id();
    let pk_arr: [u8; ED25519_PUBLIC_KEY_BYTES] =
        public_key
            .try_into()
            .map_err(|_| PqcPolicyError::InvalidPublicKeyLength {
                algorithm: ed_wire,
                expected: ED25519_PUBLIC_KEY_BYTES,
                actual: public_key.len(),
            })?;
    let sig_arr: [u8; ED25519_SIGNATURE_BYTES] =
        signature
            .try_into()
            .map_err(|_| PqcPolicyError::InvalidSignatureLength {
                algorithm: ed_wire,
                expected: ED25519_SIGNATURE_BYTES,
                actual: signature.len(),
            })?;
    let root = PinnedTrustRoot::from_pinned_bytes(pk_arr)
        .map_err(|_| PqcPolicyError::MalformedPublicKey { algorithm: ed_wire })?;
    let vk = Ed25519VerifyingKey::from_bytes(root.as_bytes())
        .map_err(|_| PqcPolicyError::MalformedPublicKey { algorithm: ed_wire })?;
    vk.verify_strict(message, &Ed25519Signature::from_bytes(&sig_arr))
        .map_err(|_| PqcPolicyError::SignatureVerificationFailed { algorithm: ed_wire })
}

/// Verify a hybrid Ed25519 + FIPS 204 ML-DSA-87 signature over `message`.
///
/// Expects concatenated raw public key bytes (`ed25519_pk[32] || ml_dsa_87_pk[2592]`) and
/// concatenated raw signature bytes (`ed25519_sig[64] || ml_dsa_87_sig[4627]`).
/// Fails closed if EITHER the classical Ed25519 half OR the post-quantum ML-DSA-87 half fails.
pub fn verify_hybrid_ed25519_ml_dsa_87(
    message: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<PqcSignatureReceipt, PqcPolicyError> {
    let alg = SignatureAlgorithm::HybridEd25519MlDsa87;
    if public_key.len() != HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES {
        return Err(PqcPolicyError::InvalidPublicKeyLength {
            algorithm: alg.wire_id(),
            expected: HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES,
            actual: public_key.len(),
        });
    }
    if signature.len() != HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES {
        return Err(PqcPolicyError::InvalidSignatureLength {
            algorithm: alg.wire_id(),
            expected: HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES,
            actual: signature.len(),
        });
    }
    let (Some(ed_pk), Some(mldsa_pk)) = (
        public_key.get(..ED25519_PUBLIC_KEY_BYTES),
        public_key.get(ED25519_PUBLIC_KEY_BYTES..),
    ) else {
        return Err(PqcPolicyError::InvalidPublicKeyLength {
            algorithm: alg.wire_id(),
            expected: HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES,
            actual: public_key.len(),
        });
    };
    let (Some(ed_sig), Some(mldsa_sig)) = (
        signature.get(..ED25519_SIGNATURE_BYTES),
        signature.get(ED25519_SIGNATURE_BYTES..),
    ) else {
        return Err(PqcPolicyError::InvalidSignatureLength {
            algorithm: alg.wire_id(),
            expected: HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES,
            actual: signature.len(),
        });
    };
    verify_ed25519_half(message, ed_pk, ed_sig)?;
    let _mldsa_receipt = verify_ml_dsa_87(message, mldsa_pk, mldsa_sig)?;
    Ok(build_pqc_signature_receipt(
        alg, public_key, message, signature,
    ))
}

/// Evaluate a CNSA 2.0 / USG Article 4687735 crypto-agility posture descriptor fail-closed.
pub fn evaluate_crypto_agility_policy(
    profile: CryptoAgilityComplianceProfile,
    desc: &CryptoAgilityDescriptor,
) -> CryptoAgilityVerdict {
    let provider = desc.tls_provider.trim();
    let violations = collect_crypto_agility_violations(profile, desc, provider);
    let admitted = violations.is_empty();
    let quantum_resistant_transport =
        desc.tls_kex_policy.is_strict_pq() && !provider.eq_ignore_ascii_case("ring");
    let quantum_resistant_signatures = desc.signature_algorithm.is_post_quantum();
    let verdict_digest = hash_crypto_agility_verdict(
        profile,
        desc,
        provider,
        [
            admitted,
            quantum_resistant_transport,
            quantum_resistant_signatures,
        ],
        &violations,
    );
    mk! { CryptoAgilityVerdict { schema: CRYPTO_AGILITY_VERDICT_SCHEMA.to_string(), profile, admitted, quantum_resistant_transport, quantum_resistant_signatures, cnsa_2_0_policy_ref: CNSA_2_0_POLICY_REF.to_string(), violations, non_claims: desc.non_claims.clone(), verdict_digest } }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn signature_algorithm_metadata_matches_rfc8032_fips204_and_fips205_bounds()
    -> Result<(), PqcPolicyError> {
        let cases = [
            (SignatureAlgorithm::Ed25519, 32, 64, false, false),
            (SignatureAlgorithm::MlDsa87, 2_592, 4_627, true, true),
            (SignatureAlgorithm::SlhDsaShake256f, 64, 49_856, true, false),
            (
                SignatureAlgorithm::HybridEd25519MlDsa87,
                2_624,
                4_691,
                true,
                true,
            ),
        ];
        for (alg, pk_len, sig_len, is_pq, is_cnsa) in cases {
            let meta = validate_signature_algorithm_metadata(alg, pk_len, sig_len)?;
            assert_eq!(meta.algorithm, alg);
            assert_eq!(meta.post_quantum, is_pq);
            assert_eq!(meta.cnsa_2_0_approved, is_cnsa);
            assert_eq!(SignatureAlgorithm::parse_wire_id(alg.wire_id())?, alg);
        }
        assert_eq!(
            validate_signature_algorithm_metadata(SignatureAlgorithm::MlDsa87, 32, 4_627),
            Err(PqcPolicyError::InvalidPublicKeyLength {
                algorithm: "ml-dsa-87",
                expected: 2_592,
                actual: 32,
            })
        );
        assert_eq!(
            validate_signature_algorithm_metadata(
                SignatureAlgorithm::HybridEd25519MlDsa87,
                2_624,
                64
            ),
            Err(PqcPolicyError::InvalidSignatureLength {
                algorithm: "hybrid-ed25519-ml-dsa-87",
                expected: 4_691,
                actual: 64,
            })
        );
        Ok(())
    }

    #[test]
    fn tls_kex_policy_admits_strict_pq_and_denies_classical_downgrades() {
        assert!(
            verify_negotiated_kex_group(
                TlsKexPolicy::StrictHybridPqOnly,
                TlsKexGroup::X25519MlKem768
            )
            .is_ok()
        );
        assert!(
            verify_negotiated_kex_group(TlsKexPolicy::StrictHybridPqOnly, TlsKexGroup::MlKem1024)
                .is_ok()
        );
        assert!(
            verify_negotiated_kex_group(TlsKexPolicy::StrictHybridPqOnly, TlsKexGroup::X25519)
                .is_err()
        );
        assert!(
            verify_negotiated_kex_group(
                TlsKexPolicy::StrictCnsa20MlKem1024Only,
                TlsKexGroup::MlKem1024
            )
            .is_ok()
        );
        assert!(
            verify_negotiated_kex_group(
                TlsKexPolicy::StrictCnsa20MlKem1024Only,
                TlsKexGroup::X25519MlKem768
            )
            .is_err()
        );
    }

    #[test]
    fn crypto_agility_policy_requires_explicit_non_claims_and_enforces_cnsa20_fail_closed() {
        let transition_ok = CryptoAgilityDescriptor {
            schema: CRYPTO_AGILITY_POSTURE_SCHEMA.to_string(),
            signature_algorithm: SignatureAlgorithm::Ed25519,
            tls_kex_policy: TlsKexPolicy::StrictHybridPqOnly,
            tls_provider: "aws-lc-rs".to_string(),
            non_claims: vec![
                "Ed25519 RPK/attestation signatures are classical and not post-quantum; CNSA 2.0 ML-DSA-87 signing migration is tracked separately"
                    .to_string(),
            ],
        };
        let v1 = evaluate_crypto_agility_policy(
            CryptoAgilityComplianceProfile::StrictPqTransportAndTransitionSign,
            &transition_ok,
        );
        assert!(v1.admitted, "unexpected violations: {:?}", v1.violations);
        assert!(v1.quantum_resistant_transport);
        assert!(!v1.quantum_resistant_signatures);

        let mut missing_sig_nc = transition_ok.clone();
        missing_sig_nc.non_claims = vec!["generic note without classical disclosure".to_string()];
        let v_missing_sig = evaluate_crypto_agility_policy(
            CryptoAgilityComplianceProfile::TransitionWithExplicitNonClaims,
            &missing_sig_nc,
        );
        assert!(!v_missing_sig.admitted);
        assert!(
            v_missing_sig
                .violations
                .contains(&CryptoAgilityViolation::MissingClassicalSignatureNonClaim)
        );

        let mut bad_ring = transition_ok.clone();
        bad_ring.tls_provider = "ring".to_string();
        let v_ring = evaluate_crypto_agility_policy(
            CryptoAgilityComplianceProfile::TransitionWithExplicitNonClaims,
            &bad_ring,
        );
        assert!(!v_ring.admitted);
        assert!(
            v_ring
                .violations
                .contains(&CryptoAgilityViolation::RingProviderCannotOfferPqKex)
        );

        let v_strict = evaluate_crypto_agility_policy(
            CryptoAgilityComplianceProfile::StrictCnsa20Full,
            &transition_ok,
        );
        assert!(!v_strict.admitted);
        assert!(
            v_strict
                .violations
                .contains(&CryptoAgilityViolation::TransportNotCnsa20MlKem1024)
        );
        assert!(
            v_strict
                .violations
                .contains(&CryptoAgilityViolation::SignatureNotCnsa20Approved)
        );

        let cnsa_full = CryptoAgilityDescriptor {
            schema: CRYPTO_AGILITY_POSTURE_SCHEMA.to_string(),
            signature_algorithm: SignatureAlgorithm::MlDsa87,
            tls_kex_policy: TlsKexPolicy::StrictCnsa20MlKem1024Only,
            tls_provider: "aws-lc-rs".to_string(),
            non_claims: vec![
                "domain crypto-agility posture check does not prove hardware HSM entropy health"
                    .to_string(),
            ],
        };
        let v_cnsa = evaluate_crypto_agility_policy(
            CryptoAgilityComplianceProfile::StrictCnsa20Full,
            &cnsa_full,
        );
        assert!(
            v_cnsa.admitted,
            "unexpected violations: {:?}",
            v_cnsa.violations
        );
        assert!(v_cnsa.quantum_resistant_transport);
        assert!(v_cnsa.quantum_resistant_signatures);
    }

    #[test]
    fn ml_dsa_87_real_verification_passes_and_rejects_tampering_fail_closed()
    -> Result<(), &'static str> {
        use fips204::ml_dsa_87::KG;
        use fips204::traits::{KeyGen, Signer as MlDsaSigner};

        let (primary_verifying, primary_signing) = KG::keygen_from_seed(&[7_u8; 32]);
        let (other_verifying, _other_signing) = KG::keygen_from_seed(&[9_u8; 32]);
        let primary_pk = primary_verifying.into_bytes();
        let other_pk = other_verifying.into_bytes();
        let message = b"kiln2.release-evidence.v1\0claim-000036\0wave24";
        let sig = primary_signing
            .try_sign_with_seed(&[0_u8; 32], message, FIPS_204_EMPTY_CONTEXT)
            .map_err(|_| "deterministic ML-DSA-87 sign failed")?;

        let receipt = verify_ml_dsa_87(message, &primary_pk, &sig)
            .map_err(|_| "valid ML-DSA-87 signature must verify")?;
        assert_eq!(receipt.schema, PQC_SIGNATURE_RECEIPT_SCHEMA);
        assert_eq!(receipt.algorithm, SignatureAlgorithm::MlDsa87);
        assert_eq!(receipt.key_identity, ml_dsa_87_key_identity(&primary_pk));
        assert_eq!(receipt.message_digest, Blake3Hex64::hash_bytes(message));

        // Tampered message fails closed.
        assert_eq!(
            verify_ml_dsa_87(b"kiln2.release-evidence.v1\0tampered", &primary_pk, &sig),
            Err(PqcPolicyError::SignatureVerificationFailed {
                algorithm: "ml-dsa-87"
            })
        );

        // Wrong public key fails closed.
        assert_eq!(
            verify_ml_dsa_87(message, &other_pk, &sig),
            Err(PqcPolicyError::SignatureVerificationFailed {
                algorithm: "ml-dsa-87"
            })
        );

        // Bit-flipped signature at start, middle, and end fails closed.
        for idx in [
            0_usize,
            ML_DSA_87_SIGNATURE_BYTES / 2,
            ML_DSA_87_SIGNATURE_BYTES - 1,
        ] {
            let mut tampered = sig;
            if let Some(byte) = tampered.get_mut(idx) {
                *byte ^= 0x01;
            }
            assert_eq!(
                verify_ml_dsa_87(message, &primary_pk, &tampered),
                Err(PqcPolicyError::SignatureVerificationFailed {
                    algorithm: "ml-dsa-87"
                })
            );
        }

        // Non-empty FIPS 204 context mismatch fails closed.
        let non_empty_ctx_sig = primary_signing
            .try_sign_with_seed(&[0_u8; 32], message, b"wrong-ctx")
            .map_err(|_| "non-empty context ML-DSA-87 sign failed")?;
        assert_eq!(
            verify_ml_dsa_87(message, &primary_pk, &non_empty_ctx_sig),
            Err(PqcPolicyError::SignatureVerificationFailed {
                algorithm: "ml-dsa-87"
            })
        );

        // Truncated/oversized keys and signatures fail closed.
        let truncated_pk = primary_pk
            .get(..ML_DSA_87_PUBLIC_KEY_BYTES - 1)
            .ok_or("truncate pk failed")?;
        let truncated_sig = sig
            .get(..ML_DSA_87_SIGNATURE_BYTES - 1)
            .ok_or("truncate sig failed")?;
        assert!(matches!(
            verify_ml_dsa_87(message, truncated_pk, &sig),
            Err(PqcPolicyError::InvalidPublicKeyLength { .. })
        ));
        assert!(matches!(
            verify_ml_dsa_87(message, &primary_pk, truncated_sig),
            Err(PqcPolicyError::InvalidSignatureLength { .. })
        ));
        assert_eq!(
            verify_ml_dsa_87(message, &[0_u8; ML_DSA_87_PUBLIC_KEY_BYTES], &sig),
            Err(PqcPolicyError::MalformedPublicKey {
                algorithm: "ml-dsa-87"
            })
        );
        Ok(())
    }

    #[test]
    fn hybrid_ed25519_ml_dsa_87_requires_both_halves_and_fails_closed_on_either_failure()
    -> Result<(), &'static str> {
        use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
        use fips204::ml_dsa_87::KG;
        use fips204::traits::{KeyGen, Signer as MlDsaSigner};

        let ed_signing = EdSigningKey::from_bytes(&[11_u8; 32]);
        let ed_verifying = ed_signing.verifying_key().to_bytes();
        let other_ed_signing = EdSigningKey::from_bytes(&[13_u8; 32]);
        let other_ed_verifying = other_ed_signing.verifying_key().to_bytes();

        let (mldsa_key, mldsa_secret) = KG::keygen_from_seed(&[17_u8; 32]);
        let (other_mldsa_key, _other_mldsa_secret) = KG::keygen_from_seed(&[19_u8; 32]);
        let mldsa_verifying = mldsa_key.into_bytes();
        let other_mldsa_verifying = other_mldsa_key.into_bytes();

        let message = b"kiln2.hybrid-attestation.v1\0ed25519+ml-dsa-87";
        let ed_sig = ed_signing.sign(message).to_bytes();
        let mldsa_sig = mldsa_secret
            .try_sign_with_seed(&[0_u8; 32], message, FIPS_204_EMPTY_CONTEXT)
            .map_err(|_| "deterministic ML-DSA-87 sign failed")?;

        let mut hybrid_pk = Vec::with_capacity(HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES);
        hybrid_pk.extend_from_slice(&ed_verifying);
        hybrid_pk.extend_from_slice(&mldsa_verifying);

        let mut hybrid_sig = Vec::with_capacity(HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES);
        hybrid_sig.extend_from_slice(&ed_sig);
        hybrid_sig.extend_from_slice(&mldsa_sig);

        let receipt = verify_hybrid_ed25519_ml_dsa_87(message, &hybrid_pk, &hybrid_sig)
            .map_err(|_| "valid hybrid signature must verify")?;
        assert_eq!(receipt.algorithm, SignatureAlgorithm::HybridEd25519MlDsa87);
        assert_eq!(receipt.key_identity, Blake3Hex64::hash_bytes(&hybrid_pk));

        // Tamper ONLY Ed25519 half of signature -> MUST fail closed.
        let mut bad_ed_sig = hybrid_sig.clone();
        if let Some(byte) = bad_ed_sig.get_mut(0) {
            *byte ^= 0x80;
        }
        assert_eq!(
            verify_hybrid_ed25519_ml_dsa_87(message, &hybrid_pk, &bad_ed_sig),
            Err(PqcPolicyError::SignatureVerificationFailed {
                algorithm: "ed25519"
            })
        );

        // Tamper ONLY ML-DSA-87 half of signature -> MUST fail closed.
        let mut bad_mldsa_sig = hybrid_sig.clone();
        if let Some(byte) = bad_mldsa_sig.get_mut(ED25519_SIGNATURE_BYTES + 17) {
            *byte ^= 0x80;
        }
        assert_eq!(
            verify_hybrid_ed25519_ml_dsa_87(message, &hybrid_pk, &bad_mldsa_sig),
            Err(PqcPolicyError::SignatureVerificationFailed {
                algorithm: "ml-dsa-87"
            })
        );

        // Swap ONLY Ed25519 public key half -> MUST fail closed.
        let mut wrong_ed_pk = Vec::with_capacity(HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES);
        wrong_ed_pk.extend_from_slice(&other_ed_verifying);
        wrong_ed_pk.extend_from_slice(&mldsa_verifying);
        assert_eq!(
            verify_hybrid_ed25519_ml_dsa_87(message, &wrong_ed_pk, &hybrid_sig),
            Err(PqcPolicyError::SignatureVerificationFailed {
                algorithm: "ed25519"
            })
        );

        // Swap ONLY ML-DSA-87 public key half -> MUST fail closed.
        let mut wrong_mldsa_pk = Vec::with_capacity(HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES);
        wrong_mldsa_pk.extend_from_slice(&ed_verifying);
        wrong_mldsa_pk.extend_from_slice(&other_mldsa_verifying);
        assert_eq!(
            verify_hybrid_ed25519_ml_dsa_87(message, &wrong_mldsa_pk, &hybrid_sig),
            Err(PqcPolicyError::SignatureVerificationFailed {
                algorithm: "ml-dsa-87"
            })
        );

        // Tamper message -> MUST fail closed.
        assert!(
            verify_hybrid_ed25519_ml_dsa_87(b"tampered-message", &hybrid_pk, &hybrid_sig).is_err()
        );
        Ok(())
    }
}
