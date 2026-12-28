## Context

`kiln-domain` is `kiln2`'s foundational `#![no_std]` + `alloc` pure-core crate (one of 4/7 pure-core crates within the `<= 8` crate and `<= 12_000` shipped prod LOC ceilings) and already provides `bao_cas.rs` (16 KiB Bao chunk geometry via `artifact-transfer-core`), `capabilities.rs::PinnedTrustRoot` (intentionally non-deserializable Ed25519 trust root enforcing Anti-Theater Ban 2), `authority.rs::RevocationPolicyGuard` (backed by `revocation-view-core`), `preserves.rs` (canonical packed Preserves framing via `molten-preserves-core`), and `ouroboros.rs` (Constitutional TCB freeze covering `verification/vermilion/` and core `kiln-domain` modules). Adoption of cryptographic Ed25519 verification is blocked on legacy `ed25519-dalek` 2.x by `RUSTSEC-2026-0620` under `deny.toml`'s zero-CVE (`ignore = []`, `yanked = "deny"`) invariant.

## Decisions

### Decision: Gate cryptographic Ed25519 adoption strictly on CVE-free `ed25519-dalek >= 3.0.0` in `#![no_std]` with `PinnedTrustRoot`

**Choice:** Adopt `ed25519-dalek >= 3.0.0` (`default-features = false`, pure `#![no_std]` compatible, zero `unsafe` in `kiln-domain`, `deny.toml` `ignore = []`) once `RUSTSEC-2026-0620` is cleared cleanly by `cargo deny check advisories`. Verify every `BaoAttestationEnvelope` over domain-separated Kamacite packed canonical Preserves v2 signing bytes binding `(bao_root, chunk_bytes = 16_384, total_bytes, plan_digest, mantle_store_path, aspen_lease_ttl_secs, signer_key_id)` strictly against an operator-supplied `PinnedTrustRoot` and a current verified `RevocationPolicyGuard` snapshot.

**Rationale:** Never relaxes `deny.toml` (`ignore = []`), eliminates Ban 2 self-referential public-key theater by forbidding deserialized payload public keys from entering signature verification, keeps `kiln-domain` strictly `#![no_std]` + `alloc`, and replaces ad-hoc JSON signing with canonical Preserves framing shared with Aspen.

### Decision: Machine-check Bao chunk geometry and attestation admission in `verification/vermilion/BaoAttestation.lean` under Constitutional TCB law

**Choice:** Formalize `BaoCasObjectSpec` / `BaoRangeRequest` geometry invariants (`BAO_CHUNK_BYTES = 16_384`, `MAX_BAO_ARTIFACT_BYTES`, `MAX_BAO_PLAN_CHUNKS`, overflow-safe inclusive `(start_chunk, end_chunk)` bounds) and fail-closed pinned-trust-root + revocation-currentness attestation admission in `verification/vermilion/BaoAttestation.lean` using exact field names matching `crates/kiln-domain/src/bao_cas.rs`, with `0` `sorry`, `0` `admit`, `0` custom `axiom`, and strictly `STRICT_LEAN_AXIOMS` (`propext`, `Classical.choice`, `Quot.sound`). Require `TcbApprovalAttestation::HumanWithBan5NegativeDeny` and Ban 5 production-entrypoint negative-DENY tests before landing.

**Rationale:** Extends Vermilion's existing machine-checked proof suite (`ClaimExclusivity.lean`, `FdbAndFinalizers.lean`) to cryptographic Bao/CAS admission, guarantees zero cross-language schema drift under `vein --check-schema-drift --fail-on-schema-drift`, and upholds `kiln-domain::ouroboros` Constitutional TCB freeze rules for `verification/vermilion/` and `kiln-domain`.

## Risks / Trade-offs

- If `ed25519-dalek 3.0.0` is not yet published or introduces transitive advisories/unmaintained crates in `Cargo.lock`, execution MUST remain blocked fail-closed rather than adding any advisory ID to `deny.toml` `ignore = []`.
- Because `verification/vermilion/` is in `CONSTITUTIONAL_TCB_PREFIXES` and core `crates/kiln-domain/src/*.rs` files are in `CONSTITUTIONAL_TCB_FILES`, autonomous Ouroboros merge is forbidden; landing requires explicit human review plus Ban 5 production-entrypoint `NegativeDenyReceipt` verification (`TcbApprovalAttestation::HumanWithBan5NegativeDeny`).
- Every admitted `BaoAttestationEnvelope` must continue carrying explicit non-empty `non_claims` clarifying that valid Ed25519 signature + 16 KiB Bao geometry attestation proves signer commitment to the Bao root and does not prove live network availability of peer chunks.
