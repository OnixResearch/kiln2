//! Deterministic Aspen World Replay & Playback five-domain shadow-parity verification.
//!
//! Models Aspen's `molten-world-replay` and `molten-playback` sealed replay fixtures,
//! effect-log BLAKE3 digest chaining, freshness validation, exact divergence localization
//! (`MismatchPath` + event index + journal digest), mandatory non-empty `non_claims`, and
//! strict Rising-Tide non-substitution tagging (`EvidenceProvenanceClass::CassetteReplay`).

use std::collections::{BTreeMap, BTreeSet};

use differential_execution_core::{
    ComparisonVerdict, MismatchPath, admit_independent_backends, compare_pairwise,
};
use kiln_domain::Blake3Hex64;
use kiln_projections::{
    EvidenceProvenanceClass, HostEndpointObservation, RisingTideGateVerdict,
    RisingTidePromotionGate, StageEvidenceObservation, StageExecutionStatus,
    evaluate_rising_tide_promotion_gate,
};
use serde::{Deserialize, Serialize};

use crate::qualification::{
    DigestBuf, ShadowDomainParityOutcome, ShadowDomainParityRecord, ShadowParityDomain,
    has_non_empty_non_claims, is_valid_shadow_namespace,
};

/// Canonical schema for sealed Aspen World Replay & Playback journals.
pub const WORLD_REPLAY_JOURNAL_SCHEMA: &str = "molten.world-replay-journal.v1";

/// Canonical schema for deterministic five-domain World Replay & Playback parity receipts.
pub const FIVE_DOMAIN_REPLAY_REPORT_SCHEMA: &str = "kiln2.five-domain-world-replay.v1";

/// Single chained effect-log entry matching `molten-playback` sealed effect replay.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybackEffectEntry {
    pub sequence: u64,
    pub domain: ShadowParityDomain,
    pub effect_kind: String,
    pub boundary_ref: String,
    pub request_digest: Blake3Hex64,
    pub response_digest: Blake3Hex64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_entry_digest: Option<Blake3Hex64>,
    pub entry_digest: Blake3Hex64,
    pub used_live_fallback: bool,
}

/// Replay freshness and identity binding window matching `molten-playback::freshness`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayFreshnessWindow {
    pub captured_at_ms: u64,
    pub replayed_at_ms: u64,
    pub max_age_ms: u64,
    pub expected_identity_digest: Blake3Hex64,
    pub evidence_identity_digest: Blake3Hex64,
}

/// Captured Multi-Raft and shadow journal replayed deterministically across all five domains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorldReplayJournal {
    pub schema: String,
    pub journal_id: String,
    pub shadow_namespace: String,
    pub freshness: ReplayFreshnessWindow,
    pub external_write_count: u64,
    pub sealed_observation_boundary: bool,
    pub effects: Vec<PlaybackEffectEntry>,
    pub domain_records: Vec<ShadowDomainParityRecord>,
    pub non_claims: Vec<String>,
}

/// Fail-closed divergence diagnostic pinpointing exact domain, mismatch path, event index, and journal digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayDivergenceDiagnostic {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<ShadowParityDomain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatch_path: Option<MismatchPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_index: Option<u64>,
    pub journal_digest: Blake3Hex64,
    pub detail: String,
}

/// Deterministic five-domain World Replay & Playback parity receipt.
///
/// Always carries `provenance_class == EvidenceProvenanceClass::CassetteReplay` so deterministic
/// playback can supplement—never substitute for—live Rising-Tide tracks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FiveDomainReplayReport {
    pub schema: String,
    pub journal_id: String,
    pub shadow_namespace: String,
    pub provenance_class: EvidenceProvenanceClass,
    pub external_write_count: u64,
    pub effect_count: usize,
    pub replayed_domains: Vec<ShadowParityDomain>,
    pub domain_outcomes: Vec<ShadowDomainParityOutcome>,
    pub divergences: Vec<ReplayDivergenceDiagnostic>,
    pub non_claims: Vec<String>,
    pub admitted: bool,
    pub journal_digest: Blake3Hex64,
    pub receipt_digest: Blake3Hex64,
}

impl FiveDomainReplayReport {
    /// Returns `true` only when all five domains replayed with zero divergences and `CassetteReplay` provenance.
    pub fn is_admitted(&self) -> bool {
        self.admitted
            && self.divergences.is_empty()
            && self.provenance_class == EvidenceProvenanceClass::CassetteReplay
    }

    /// Returns `true` when any recorded divergence carries error code `code`.
    pub fn has_code(&self, code: &str) -> bool {
        self.divergences.iter().any(|d| d.code == code)
    }

    /// Return the first recorded divergence targeting `domain`, if any.
    pub fn divergence_for(
        &self,
        domain: ShadowParityDomain,
    ) -> Option<&ReplayDivergenceDiagnostic> {
        self.divergences.iter().find(|d| d.domain == Some(domain))
    }

    /// Project this replay receipt into a Rising-Tide [`StageEvidenceObservation`] strictly tagged
    /// as [`EvidenceProvenanceClass::CassetteReplay`].
    pub fn to_rising_tide_stage_observation(
        &self,
        stage_id: &str,
        host_endpoints: Vec<HostEndpointObservation>,
    ) -> StageEvidenceObservation {
        StageEvidenceObservation {
            stage_id: stage_id.to_owned(),
            status: if self.is_admitted() {
                StageExecutionStatus::Passed
            } else {
                StageExecutionStatus::Failed
            },
            provenance: EvidenceProvenanceClass::CassetteReplay,
            executable: "kiln2-world-playback".to_owned(),
            host_endpoints,
            non_claims: self.non_claims.clone(),
        }
    }

    /// Evaluate this playback receipt against a [`RisingTidePromotionGate`], demonstrating that
    /// `CassetteReplay` evidence NEVER satisfies `fresh_physical_host` or `deterministic_chaoscontrol_vm`.
    pub fn evaluate_against_rising_tide_gate(
        &self,
        stage_id: &str,
        gate: &RisingTidePromotionGate,
        host_endpoints: Vec<HostEndpointObservation>,
    ) -> RisingTideGateVerdict {
        let obs = self.to_rising_tide_stage_observation(stage_id, host_endpoints);
        evaluate_rising_tide_promotion_gate(gate, &[obs])
    }
}

/// Canonical mandatory non-claims for deterministic five-domain World Replay & Playback receipts.
pub fn default_world_replay_non_claims() -> Vec<String> {
    vec![
        "cassette-replay-does-not-substitute-for-fresh-physical-host-execution".to_owned(),
        "cassette-replay-does-not-substitute-for-deterministic-chaoscontrol-vm-exploration"
            .to_owned(),
        "sealed-shadow-replay-does-not-prove-live-production-write-safety".to_owned(),
    ]
}

/// Compute the deterministic BLAKE3 digest for one [`PlaybackEffectEntry`].
pub fn compute_effect_entry_digest(entry: &PlaybackEffectEntry) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"molten.world-playback.effect-entry.v1\0");
    buf.push_u64(entry.sequence);
    buf.push_str(entry.domain.as_str());
    buf.push_str(entry.effect_kind.trim());
    buf.push_str(entry.boundary_ref.trim());
    buf.push_bytes(entry.request_digest.as_bytes());
    buf.push_bytes(entry.response_digest.as_bytes());
    match entry.prev_entry_digest {
        None => buf.push_bool(false),
        Some(prev) => {
            buf.push_bool(true);
            buf.push_bytes(prev.as_bytes());
        }
    }
    buf.push_bool(entry.used_live_fallback);
    buf.finish()
}

/// Construct a properly BLAKE3-chained [`PlaybackEffectEntry`] under a sealed boundary.
pub fn chain_playback_effect(
    prev: Option<&PlaybackEffectEntry>,
    sequence: u64,
    domain: ShadowParityDomain,
    effect_kind: &str,
    boundary_ref: &str,
    request_digest: Blake3Hex64,
    response_digest: Blake3Hex64,
) -> PlaybackEffectEntry {
    let mut entry = PlaybackEffectEntry {
        sequence,
        domain,
        effect_kind: effect_kind.to_owned(),
        boundary_ref: boundary_ref.to_owned(),
        request_digest,
        response_digest,
        prev_entry_digest: prev.map(|p| p.entry_digest),
        entry_digest: request_digest,
        used_live_fallback: false,
    };
    entry.entry_digest = compute_effect_entry_digest(&entry);
    entry
}

/// Compute the deterministic BLAKE3 content digest of a [`WorldReplayJournal`].
pub fn compute_replay_journal_digest(journal: &WorldReplayJournal) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"molten.world-replay-journal.v1\0");
    buf.push_str(journal.schema.trim());
    buf.push_str(journal.journal_id.trim());
    buf.push_str(journal.shadow_namespace.trim());
    buf.push_u64(journal.freshness.captured_at_ms);
    buf.push_u64(journal.freshness.replayed_at_ms);
    buf.push_u64(journal.freshness.max_age_ms);
    buf.push_bytes(journal.freshness.expected_identity_digest.as_bytes());
    buf.push_bytes(journal.freshness.evidence_identity_digest.as_bytes());
    buf.push_u64(journal.external_write_count);
    buf.push_bool(journal.sealed_observation_boundary);
    buf.push_usize(journal.effects.len());
    for effect in &journal.effects {
        buf.push_u64(effect.sequence);
        buf.push_str(effect.domain.as_str());
        buf.push_bytes(effect.entry_digest.as_bytes());
    }
    buf.push_usize(journal.domain_records.len());
    for rec in &journal.domain_records {
        buf.push_str(rec.domain.as_str());
        buf.push_str(&rec.legacy.observation().case.to_hex());
        buf.push_str(&rec.kiln2.observation().case.to_hex());
    }
    buf.push_sorted_trimmed(&journal.non_claims);
    buf.finish()
}

/// Deterministically replay a captured five-domain Multi-Raft & shadow journal fail-closed.
pub fn replay_five_domain_world_journal(journal: &WorldReplayJournal) -> FiveDomainReplayReport {
    let journal_id = journal.journal_id.trim().to_owned();
    let shadow_namespace = journal.shadow_namespace.trim().to_owned();
    let journal_digest = compute_replay_journal_digest(journal);
    let mut divergences = Vec::new();

    validate_journal_header(
        journal,
        &journal_id,
        &shadow_namespace,
        journal_digest,
        &mut divergences,
    );
    let domain_first_seq =
        validate_effect_chain(&journal.effects, journal_digest, &mut divergences);
    let domain_outcomes = evaluate_replay_domains(
        &journal.domain_records,
        &domain_first_seq,
        journal_digest,
        &mut divergences,
    );

    let replayed_domains: Vec<ShadowParityDomain> =
        domain_outcomes.iter().map(|o| o.domain).collect();
    let admitted = divergences.is_empty();
    let receipt_digest = compute_replay_receipt_digest(
        &journal_id,
        &shadow_namespace,
        journal_digest,
        &domain_outcomes,
        &divergences,
        &journal.non_claims,
        admitted,
    );

    FiveDomainReplayReport {
        schema: FIVE_DOMAIN_REPLAY_REPORT_SCHEMA.to_owned(),
        journal_id,
        shadow_namespace,
        provenance_class: EvidenceProvenanceClass::CassetteReplay,
        external_write_count: journal.external_write_count,
        effect_count: journal.effects.len(),
        replayed_domains,
        domain_outcomes,
        divergences,
        non_claims: journal.non_claims.clone(),
        admitted,
        journal_digest,
        receipt_digest,
    }
}

fn push_diag(
    out: &mut Vec<ReplayDivergenceDiagnostic>,
    code: &str,
    domain: Option<ShadowParityDomain>,
    mismatch_path: Option<MismatchPath>,
    event_index: Option<u64>,
    journal_digest: Blake3Hex64,
    detail: String,
) {
    out.push(ReplayDivergenceDiagnostic {
        code: code.to_owned(),
        domain,
        mismatch_path,
        event_index,
        journal_digest,
        detail,
    });
}

fn validate_journal_header(
    journal: &WorldReplayJournal,
    journal_id: &str,
    shadow_namespace: &str,
    journal_digest: Blake3Hex64,
    out: &mut Vec<ReplayDivergenceDiagnostic>,
) {
    if journal.schema.trim() != WORLD_REPLAY_JOURNAL_SCHEMA {
        push_diag(
            out,
            "E_WRP_INVALID_SCHEMA",
            None,
            None,
            None,
            journal_digest,
            format!(
                "expected replay journal schema `{WORLD_REPLAY_JOURNAL_SCHEMA}`, got `{}`",
                journal.schema.trim()
            ),
        );
    }
    if journal_id.is_empty() {
        push_diag(
            out,
            "E_WRP_EMPTY_JOURNAL_ID",
            None,
            None,
            None,
            journal_digest,
            "replay journal_id must not be empty".to_owned(),
        );
    }
    if !is_valid_shadow_namespace(shadow_namespace) {
        push_diag(
            out,
            "E_WRP_INVALID_SHADOW_NAMESPACE",
            None,
            None,
            None,
            journal_digest,
            format!("shadow_namespace `{shadow_namespace}` must be isolated under `shadow/<name>`"),
        );
    }
    if journal.external_write_count != 0 {
        push_diag(
            out,
            "E_WRP_EXTERNAL_WRITE",
            None,
            None,
            None,
            journal_digest,
            format!(
                "sealed replay recorded {} external write(s); expected 0",
                journal.external_write_count
            ),
        );
    }
    if !journal.sealed_observation_boundary {
        push_diag(
            out,
            "E_WRP_UNSEALED_BOUNDARY",
            None,
            None,
            None,
            journal_digest,
            "replay requires sealed_observation_boundary = true (zero live clock/network reads)"
                .to_owned(),
        );
    }
    if !has_non_empty_non_claims(&journal.non_claims) {
        push_diag(
            out,
            "E_RTM_MISSING_NON_CLAIMS",
            None,
            None,
            None,
            journal_digest,
            "deterministic replay requires at least one non-empty non_claim".to_owned(),
        );
    }
    validate_freshness(&journal.freshness, journal_digest, out);
}

fn validate_freshness(
    f: &ReplayFreshnessWindow,
    journal_digest: Blake3Hex64,
    out: &mut Vec<ReplayDivergenceDiagnostic>,
) {
    let age = f.replayed_at_ms.checked_sub(f.captured_at_ms);
    if f.max_age_ms == 0 || age.is_none_or(|elapsed| elapsed > f.max_age_ms) {
        push_diag(
            out,
            "E_WRP_FRESHNESS_EXPIRED",
            None,
            None,
            None,
            journal_digest,
            format!(
                "replay freshness window violated: captured={} replayed={} max_age_ms={}",
                f.captured_at_ms, f.replayed_at_ms, f.max_age_ms
            ),
        );
    }
    if f.expected_identity_digest != f.evidence_identity_digest {
        push_diag(
            out,
            "E_WRP_IDENTITY_MISMATCH",
            None,
            None,
            None,
            journal_digest,
            "replay expected_identity_digest does not match evidence_identity_digest".to_owned(),
        );
    }
}

fn validate_effect_chain(
    effects: &[PlaybackEffectEntry],
    journal_digest: Blake3Hex64,
    out: &mut Vec<ReplayDivergenceDiagnostic>,
) -> BTreeMap<ShadowParityDomain, u64> {
    let mut first_seq_by_domain = BTreeMap::new();
    if effects.is_empty() {
        push_diag(
            out,
            "E_WRP_EMPTY_EFFECT_LOG",
            None,
            None,
            None,
            journal_digest,
            "replay journal must contain at least one chained effect entry".to_owned(),
        );
        return first_seq_by_domain;
    }

    let mut prev: Option<&PlaybackEffectEntry> = None;
    for (idx, entry) in effects.iter().enumerate() {
        let ev_idx = u64::try_from(idx).unwrap_or(u64::MAX);
        first_seq_by_domain
            .entry(entry.domain)
            .or_insert(entry.sequence);
        validate_single_effect(prev, entry, ev_idx, journal_digest, out);
        prev = Some(entry);
    }

    for domain in ShadowParityDomain::ALL {
        if !first_seq_by_domain.contains_key(&domain) {
            push_diag(
                out,
                "E_WRP_MISSING_EFFECT_DOMAIN",
                Some(domain),
                None,
                None,
                journal_digest,
                format!("effect log missing captured events for domain `{domain}`"),
            );
        }
    }
    first_seq_by_domain
}

fn validate_single_effect(
    prev: Option<&PlaybackEffectEntry>,
    entry: &PlaybackEffectEntry,
    ev_idx: u64,
    journal_digest: Blake3Hex64,
    out: &mut Vec<ReplayDivergenceDiagnostic>,
) {
    if let Some(p) = prev {
        if entry.sequence <= p.sequence {
            push_diag(
                out,
                "E_WRP_NON_MONOTONIC_SEQUENCE",
                Some(entry.domain),
                None,
                Some(ev_idx),
                journal_digest,
                format!(
                    "effect sequence regressed or repeated: prev={}, current={}",
                    p.sequence, entry.sequence
                ),
            );
        }
        if entry.prev_entry_digest != Some(p.entry_digest) {
            push_diag(
                out,
                "E_WRP_EFFECT_CHAIN_BROKEN",
                Some(entry.domain),
                None,
                Some(ev_idx),
                journal_digest,
                "effect prev_entry_digest does not match prior entry_digest".to_owned(),
            );
        }
    } else if entry.prev_entry_digest.is_some() {
        push_diag(
            out,
            "E_WRP_EFFECT_CHAIN_BROKEN",
            Some(entry.domain),
            None,
            Some(ev_idx),
            journal_digest,
            "genesis effect entry must have prev_entry_digest = None".to_owned(),
        );
    }

    if entry.effect_kind.trim().is_empty() || entry.boundary_ref.trim().is_empty() {
        push_diag(
            out,
            "E_WRP_INVALID_EFFECT_BOUNDARY",
            Some(entry.domain),
            None,
            Some(ev_idx),
            journal_digest,
            "effect_kind and boundary_ref must be non-empty".to_owned(),
        );
    }
    if entry.used_live_fallback {
        push_diag(
            out,
            "E_WRP_LIVE_EFFECT_FALLBACK",
            Some(entry.domain),
            None,
            Some(ev_idx),
            journal_digest,
            "sealed replay attempted live effect fallback".to_owned(),
        );
    }
    if entry.entry_digest != compute_effect_entry_digest(entry) {
        push_diag(
            out,
            "E_WRP_EFFECT_CHAIN_BROKEN",
            Some(entry.domain),
            None,
            Some(ev_idx),
            journal_digest,
            "effect entry_digest failed BLAKE3 recomputation".to_owned(),
        );
    }
}

fn evaluate_replay_domains(
    records: &[ShadowDomainParityRecord],
    domain_first_seq: &BTreeMap<ShadowParityDomain, u64>,
    journal_digest: Blake3Hex64,
    out: &mut Vec<ReplayDivergenceDiagnostic>,
) -> Vec<ShadowDomainParityOutcome> {
    let mut by_domain: BTreeMap<ShadowParityDomain, ShadowDomainParityOutcome> = BTreeMap::new();
    let mut seen: BTreeSet<ShadowParityDomain> = BTreeSet::new();

    for record in records {
        let base_event_idx = domain_first_seq.get(&record.domain).copied();
        let independence = admit_independent_backends(Some(&record.legacy), Some(&record.kiln2));
        let independent_backends = independence.is_ok();
        if let Err(err) = independence {
            push_diag(
                out,
                "E_WRP_NON_INDEPENDENT_BACKENDS",
                Some(record.domain),
                None,
                base_event_idx,
                journal_digest,
                format!(
                    "domain `{}` failed backend independence gate: {err:?}",
                    record.domain
                ),
            );
        }

        let legacy_case = record.legacy.observation().case;
        let kiln2_case = record.kiln2.observation().case;
        if legacy_case != kiln2_case {
            push_diag(
                out,
                "E_WRP_CASE_MISMATCH",
                Some(record.domain),
                None,
                base_event_idx,
                journal_digest,
                format!(
                    "domain `{}` compared observations from distinct cases",
                    record.domain
                ),
            );
        }

        let report = compare_pairwise(&record.legacy, &record.kiln2);
        if report.verdict != ComparisonVerdict::Agreement || report.mismatch.is_some() {
            let localized_index = report
                .mismatch
                .and_then(|m| m.index)
                .map(u64::from)
                .or(base_event_idx);
            push_diag(
                out,
                "E_WRP_DOMAIN_DIVERGENCE",
                Some(record.domain),
                report.mismatch,
                localized_index,
                journal_digest,
                format!(
                    "domain `{}` diverged ({:?}) at {:?}",
                    record.domain, report.verdict, report.mismatch
                ),
            );
        }

        let outcome = ShadowDomainParityOutcome {
            domain: record.domain,
            independent_backends,
            verdict: report.verdict,
            mismatch: report.mismatch,
            legacy_case_hex: legacy_case.to_hex(),
            kiln2_case_hex: kiln2_case.to_hex(),
        };
        if !seen.insert(record.domain) {
            push_diag(
                out,
                "E_WRP_DUPLICATE_DOMAIN",
                Some(record.domain),
                None,
                base_event_idx,
                journal_digest,
                format!("duplicate replay domain record for `{}`", record.domain),
            );
        }
        by_domain.insert(record.domain, outcome);
    }

    for required in ShadowParityDomain::ALL {
        if !by_domain.contains_key(&required) {
            push_diag(
                out,
                "E_WRP_MISSING_DOMAIN",
                Some(required),
                None,
                None,
                journal_digest,
                format!("replay missing required shadow parity domain `{required}`"),
            );
        }
    }
    by_domain.into_values().collect()
}

fn compute_replay_receipt_digest(
    journal_id: &str,
    shadow_namespace: &str,
    journal_digest: Blake3Hex64,
    outcomes: &[ShadowDomainParityOutcome],
    divergences: &[ReplayDivergenceDiagnostic],
    non_claims: &[String],
    admitted: bool,
) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"kiln2.five-domain-world-replay.v1\0");
    buf.push_str(FIVE_DOMAIN_REPLAY_REPORT_SCHEMA);
    buf.push_str(journal_id);
    buf.push_str(shadow_namespace);
    buf.push_str(EvidenceProvenanceClass::CassetteReplay.as_str());
    buf.push_bytes(journal_digest.as_bytes());
    buf.push_bool(admitted);
    buf.push_usize(outcomes.len());
    for o in outcomes {
        buf.push_str(o.domain.as_str());
        buf.push_bool(o.independent_backends);
        buf.push_mismatch(o.mismatch);
        buf.push_str(&o.legacy_case_hex);
        buf.push_str(&o.kiln2_case_hex);
    }
    buf.push_usize(divergences.len());
    for d in divergences {
        buf.push_str(&d.code);
        buf.push_str(d.domain.map_or("", ShadowParityDomain::as_str));
        buf.push_mismatch(d.mismatch_path);
        match d.event_index {
            None => buf.push_bool(false),
            Some(idx) => {
                buf.push_bool(true);
                buf.push_u64(idx);
            }
        }
        buf.push_str(&d.detail);
    }
    buf.push_sorted_trimmed(non_claims);
    buf.finish()
}
