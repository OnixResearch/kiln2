//! Pure `#![no_std]` claim-lease FSM backed by `molten-coordination-core` (`chronology`, `checks`,
//! `tokens`) with monotonic fencing, whole-repo caps, atomic `holder.host` transfer, and
//! `secret-screen-core` hygiene.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use molten_coordination_core::checks;
use molten_coordination_core::chronology::{self, CoordinationTimeSample};
use molten_coordination_core::committed::CoordinationState;
use molten_coordination_core::denial::CoordinationError;
use molten_coordination_core::tokens::{self, FencingToken};
use serde::{Deserialize, Serialize};

use crate::capabilities::Blake3Hex64;
use crate::{dto, err_enum, mk};

pub const MAX_CLAIMS_PER_HOLDER: usize = 6;
pub const MAX_WHOLE_REPO_LEASE_MS: u64 = 20 * 60 * 1_000;
pub const MAX_WHOLE_REPO_RENEWALS: u32 = 1;
pub const MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL: usize = 3;
pub const MAX_NARROW_LEASE_MS: u64 = 4 * 60 * 60 * 1_000;
const COORD_TIME_BASIS: &str = "kiln2.claims.logical-ms.v1";

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ClaimId(pub String);
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimScope {
    pub target: String,
    pub unit: String,
}

dto! {
    #[derive(Hash, Ord, PartialOrd)]
    pub struct HolderId { pub session_id: String, pub host: String }
    pub struct ClaimRequest {
        pub holder: HolderId, pub scopes: BTreeSet<ClaimScope>, pub purpose: String,
        pub lease_ms: u64, pub now_ms: u64, pub force_whole: bool, pub whole_reason: Option<String>,
    }
    pub struct ClaimLease {
        pub id: ClaimId, pub holder: HolderId, pub scopes: BTreeSet<ClaimScope>,
        pub touched_units: BTreeSet<ClaimScope>, pub purpose: String, pub fence: u64,
        pub renewals: u32, pub created_at_ms: u64, pub expires_at_ms: u64,
    }
    pub struct ClaimTransferOutcome {
        pub claim_id: ClaimId, pub previous_host: String, pub destination_host: String,
        pub previous_fence: u64, pub new_fence: u64,
    }
}
impl ClaimScope {
    pub fn is_whole_target(&self) -> bool {
        self.unit == "."
    }
    pub fn is_whole_machine(&self) -> bool {
        self.unit == "system" && !self.target.contains('/')
    }
    pub fn overlaps(&self, other: &Self) -> bool {
        self.target == other.target
            && (self.is_whole_target()
                || other.is_whole_target()
                || self.is_whole_machine()
                || other.is_whole_machine()
                || self.unit == other.unit
                || is_path_prefix(&self.unit, &other.unit)
                || is_path_prefix(&other.unit, &self.unit))
    }
}
fn is_path_prefix(prefix: &str, candidate: &str) -> bool {
    candidate
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}
impl ClaimLease {
    pub fn coordination_fencing_token(&self) -> Result<FencingToken, ClaimError> {
        let commit_ref = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(self.id.0.as_bytes()).to_hex()
        );
        let packed = tokens::fencing_token_value(
            &self.id.0,
            &self.holder.session_id,
            self.fence,
            u64::from(self.renewals).saturating_add(1),
            &commit_ref,
        )
        .map_err(|e| ClaimError::InvalidField(e.to_string()))?;
        tokens::parse_fencing_token(&packed).map_err(|e| ClaimError::InvalidField(e.to_string()))
    }
}
err_enum! {
    pub enum ClaimError {
        #[error("claim request must name at least one scope")] EmptyScopes,
        #[error("purpose or reason tripped secret-screen hygiene policy")] SecretScreenViolation,
        #[error("whole-repo '.' claim requires force_whole=true and non-empty reason")] WholeRepoRequiresForceAndReason,
        #[error("requested lease {requested_ms}ms exceeds cap {max_ms}ms")] LeaseExceedsCap { requested_ms: u64, max_ms: u64 },
        #[error("holder already holds {active} claims (cap {MAX_CLAIMS_PER_HOLDER})")] HolderClaimCapExceeded { active: usize },
        #[error("scope conflict with claim {holder_claim} owned by {holder_session}")] ScopeConflict { holder_claim: String, holder_session: String },
        #[error("claim not found: {0}")] NotFound(String),
        #[error("stale fence token: expected {expected}, got {got}")] StaleFence { expected: u64, got: u64 },
        #[error("whole-repo renewal denied: {0}")] WholeRepoRenewalDenied(&'static str),
        #[error("destination host must be non-empty and distinct from current host")] InvalidHostTransfer,
        #[error("coordination field validation failed: {0}")] InvalidField(String),
        #[error("logical clock regressed: sample {sample_ms}ms < committed {committed_ms}ms")] TimeRegression { sample_ms: u64, committed_ms: u64 },
    }
}
fn has_secret_word(text: &str) -> bool {
    text.split_whitespace()
        .any(secret_screen_core::is_secret_value)
}
const fn lease_cap_ms(is_whole: bool) -> u64 {
    if is_whole {
        MAX_WHOLE_REPO_LEASE_MS
    } else {
        MAX_NARROW_LEASE_MS
    }
}
fn compute_lease_expiry(lease_ms: u64, now_ms: u64, is_whole: bool) -> Result<u64, ClaimError> {
    let max_ms = lease_cap_ms(is_whole);
    if lease_ms == 0 || lease_ms > max_ms {
        return Err(ClaimError::LeaseExceedsCap {
            requested_ms: lease_ms,
            max_ms,
        });
    }
    chronology::lease_expiry(Some(lease_ms), now_ms).map_err(|_| ClaimError::LeaseExceedsCap {
        requested_ms: lease_ms,
        max_ms,
    })
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRegistry {
    next_seq: u64,
    global_fence: u64,
    #[serde(default)]
    last_time_ms: u64,
    claims: BTreeMap<ClaimId, ClaimLease>,
}
impl ClaimRegistry {
    pub const fn new() -> Self {
        mk! { Self { next_seq: 0, global_fence: 0, last_time_ms: 0, claims: BTreeMap::new() } }
    }
    fn admit_logical_time(&self, now_ms: u64) -> Result<u64, ClaimError> {
        let state = CoordinationState {
            time_basis_ref: COORD_TIME_BASIS.into(),
            time_ticks: self.last_time_ms,
            ..CoordinationState::default()
        };
        let sample = mk! { CoordinationTimeSample { time_basis_ref: COORD_TIME_BASIS.into(), ticks: now_ms } };
        chronology::admit_time_sample(&state, &sample).map_err(|err| match err {
            CoordinationError::TimeRegression {
                sample_ticks,
                committed_ticks,
            } => ClaimError::TimeRegression {
                sample_ms: sample_ticks,
                committed_ms: committed_ticks,
            },
            other => ClaimError::InvalidField(other.to_string()),
        })
    }
    fn next_monotonic_fence(&self) -> Result<u64, ClaimError> {
        self.global_fence
            .checked_add(1)
            .ok_or_else(|| ClaimError::InvalidField("fencing token counter exhausted".into()))
    }
    pub fn expire_stale(&mut self, now_ms: u64) -> Vec<ClaimId> {
        let mut expired = Vec::new();
        self.claims.retain(|id, l| {
            if l.expires_at_ms <= now_ms {
                expired.push(id.clone());
                false
            } else {
                true
            }
        });
        expired
    }
    fn validate_claim_request(&self, req: &ClaimRequest) -> Result<u64, ClaimError> {
        if req.scopes.is_empty() {
            return Err(ClaimError::EmptyScopes);
        }
        checks::validate_session(req.holder.session_id.trim())
            .and_then(|()| checks::validate_key(req.holder.host.trim()))
            .map_err(|e| ClaimError::InvalidField(e.to_string()))?;
        for s in &req.scopes {
            checks::validate_key(s.target.trim())
                .and_then(|()| checks::validate_key(s.unit.trim()))
                .map_err(|e| ClaimError::InvalidField(e.to_string()))?;
        }
        if has_secret_word(&req.purpose) || req.whole_reason.as_deref().is_some_and(has_secret_word)
        {
            return Err(ClaimError::SecretScreenViolation);
        }
        let is_whole = req.scopes.iter().any(ClaimScope::is_whole_target);
        if is_whole
            && (!req.force_whole
                || req
                    .whole_reason
                    .as_deref()
                    .is_none_or(|r| r.trim().is_empty()))
        {
            return Err(ClaimError::WholeRepoRequiresForceAndReason);
        }
        let expires_at_ms = compute_lease_expiry(req.lease_ms, req.now_ms, is_whole)?;
        let active = self
            .claims
            .values()
            .filter(|c| c.holder.session_id == req.holder.session_id)
            .count();
        if active >= MAX_CLAIMS_PER_HOLDER {
            return Err(ClaimError::HolderClaimCapExceeded { active });
        }
        for ex in self
            .claims
            .values()
            .filter(|c| c.holder.session_id != req.holder.session_id)
        {
            if req
                .scopes
                .iter()
                .any(|w| ex.scopes.iter().any(|h| h.overlaps(w)))
            {
                return Err(ClaimError::ScopeConflict {
                    holder_claim: ex.id.0.clone(),
                    holder_session: ex.holder.session_id.clone(),
                });
            }
        }
        Ok(expires_at_ms)
    }
    // r[impl kiln2.domain_authority.aspen_retention_and_coordination_delegation]
    pub fn claim(&mut self, req: ClaimRequest) -> Result<ClaimLease, ClaimError> {
        let now_ms = self.admit_logical_time(req.now_ms)?;
        self.expire_stale(now_ms);
        let expires_at_ms = self.validate_claim_request(&req)?;
        let next_fence = self.next_monotonic_fence()?;
        self.next_seq = self.next_seq.saturating_add(1);
        (self.global_fence, self.last_time_ms) = (next_fence, now_ms);
        let id = ClaimId(format!("claim-{:06}", self.next_seq));
        let lease = mk! { ClaimLease {
            id: id.clone(), holder: req.holder, scopes: req.scopes, touched_units: BTreeSet::new(),
            purpose: req.purpose, fence: next_fence, renewals: 0, created_at_ms: now_ms, expires_at_ms,
        } };
        self.claims.insert(id, lease.clone());
        Ok(lease)
    }
    fn require_fenced_claim_mut(
        &mut self,
        id: &ClaimId,
        expected_fence: u64,
    ) -> Result<&mut ClaimLease, ClaimError> {
        let lease = self
            .claims
            .get_mut(id)
            .ok_or_else(|| ClaimError::NotFound(id.0.clone()))?;
        if lease.fence != expected_fence {
            return Err(ClaimError::StaleFence {
                expected: lease.fence,
                got: expected_fence,
            });
        }
        Ok(lease)
    }
    pub fn record_touched(
        &mut self,
        id: &ClaimId,
        expected_fence: u64,
        units: impl IntoIterator<Item = ClaimScope>,
    ) -> Result<&ClaimLease, ClaimError> {
        let lease = self.require_fenced_claim_mut(id, expected_fence)?;
        lease.touched_units.extend(units);
        Ok(lease)
    }
    pub fn renew(
        &mut self,
        id: &ClaimId,
        expected_fence: u64,
        extend_ms: u64,
        now_ms: u64,
    ) -> Result<ClaimLease, ClaimError> {
        let now_ms = self.admit_logical_time(now_ms)?;
        self.expire_stale(now_ms);
        let next_fence = self.next_monotonic_fence()?;
        let lease = self.require_fenced_claim_mut(id, expected_fence)?;
        let is_whole = lease.scopes.iter().any(ClaimScope::is_whole_target);
        if is_whole && lease.renewals >= MAX_WHOLE_REPO_RENEWALS {
            return Err(ClaimError::WholeRepoRenewalDenied(
                "whole-repo claim exceeded maximum 1 renewal",
            ));
        }
        if is_whole && lease.touched_units.len() < MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL {
            return Err(ClaimError::WholeRepoRenewalDenied(
                "whole-repo renewal requires >= 3 touched units",
            ));
        }
        lease.expires_at_ms = compute_lease_expiry(extend_ms, now_ms, is_whole)?;
        lease.fence = next_fence;
        lease.renewals = lease.renewals.saturating_add(1);
        let updated = lease.clone();
        (self.global_fence, self.last_time_ms) = (next_fence, now_ms);
        Ok(updated)
    }
    pub fn transfer_host(
        &mut self,
        id: &ClaimId,
        expected_fence: u64,
        destination_host: &str,
    ) -> Result<ClaimTransferOutcome, ClaimError> {
        let dest = destination_host.trim();
        if checks::validate_key(dest).is_err() {
            return Err(ClaimError::InvalidHostTransfer);
        }
        let next_fence = self.next_monotonic_fence()?;
        let lease = self.require_fenced_claim_mut(id, expected_fence)?;
        if lease.holder.host == dest {
            return Err(ClaimError::InvalidHostTransfer);
        }
        let previous_host = core::mem::replace(&mut lease.holder.host, dest.to_string());
        let previous_fence = lease.fence;
        lease.fence = next_fence;
        self.global_fence = next_fence;
        Ok(mk! { ClaimTransferOutcome {
            claim_id: id.clone(), previous_host, destination_host: dest.to_string(),
            previous_fence, new_fence: next_fence,
        } })
    }
    pub fn release(&mut self, id: &ClaimId, expected_fence: u64) -> Result<ClaimLease, ClaimError> {
        self.require_fenced_claim_mut(id, expected_fence)?;
        self.claims
            .remove(id)
            .ok_or_else(|| ClaimError::NotFound(id.0.clone()))
    }
    pub fn claims_on_host(&self, host: &str) -> Vec<&ClaimLease> {
        self.claims
            .values()
            .filter(|l| l.holder.host == host)
            .collect()
    }
    pub fn active_claims(&self) -> impl Iterator<Item = &ClaimLease> {
        self.claims.values()
    }
    pub fn active_count(&self) -> usize {
        self.claims.len()
    }
    pub const fn current_fence(&self) -> u64 {
        self.global_fence
    }
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }
    pub fn from_snapshot(
        active_claims: Vec<ClaimLease>,
        current_fence: u64,
        min_next_seq: u64,
    ) -> Result<Self, ClaimError> {
        let (mut claims, mut per_holder, mut next_seq, mut global_fence, mut last_time_ms) = (
            BTreeMap::<ClaimId, ClaimLease>::new(),
            BTreeMap::<String, usize>::new(),
            min_next_seq,
            current_fence,
            0u64,
        );
        for lease in active_claims {
            if lease.id.0.trim().is_empty()
                || lease.holder.session_id.trim().is_empty()
                || lease.holder.host.trim().is_empty()
                || lease.expires_at_ms < lease.created_at_ms
            {
                return Err(ClaimError::InvalidField(
                    "invalid claim id, holder, or expiry".to_string(),
                ));
            }
            if lease.scopes.is_empty() {
                return Err(ClaimError::EmptyScopes);
            }
            if has_secret_word(&lease.purpose) {
                return Err(ClaimError::SecretScreenViolation);
            }
            let cnt = per_holder
                .entry(lease.holder.session_id.clone())
                .or_insert(0);
            if *cnt >= MAX_CLAIMS_PER_HOLDER {
                return Err(ClaimError::HolderClaimCapExceeded { active: *cnt });
            }
            *cnt = cnt.saturating_add(1);
            for other in claims.values() {
                if other.holder.session_id != lease.holder.session_id
                    && other
                        .scopes
                        .iter()
                        .any(|h| lease.scopes.iter().any(|w| h.overlaps(w)))
                {
                    return Err(ClaimError::ScopeConflict {
                        holder_claim: other.id.0.clone(),
                        holder_session: other.holder.session_id.clone(),
                    });
                }
            }
            if let Some(n) = lease
                .id
                .0
                .strip_prefix("claim-")
                .and_then(|s| s.parse::<u64>().ok())
            {
                next_seq = next_seq.max(n);
            }
            global_fence = global_fence.max(lease.fence);
            last_time_ms = last_time_ms.max(lease.created_at_ms);
            claims.insert(lease.id.clone(), lease);
        }
        Ok(mk! { Self { next_seq, global_fence, last_time_ms, claims } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn req(session: &str, host: &str, unit: &str, now_ms: u64, lease_ms: u64) -> ClaimRequest {
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: unit.to_string(),
        });
        ClaimRequest {
            holder: HolderId {
                session_id: session.to_string(),
                host: host.to_string(),
            },
            scopes,
            purpose: "coordinate wave 6".to_string(),
            lease_ms,
            now_ms,
            force_whole: false,
            whole_reason: None,
        }
    }

    #[test]
    fn negative_deny_claims_reject_stale_fences_expired_leases_time_regression_and_bad_fields()
    -> Result<(), ClaimError> {
        let mut reg = ClaimRegistry::new();
        let lease = reg.claim(req("sess-1", "aspen1", "crates/kiln-domain", 10_000, 5_000))?;
        let token = lease.coordination_fencing_token()?;
        assert_eq!(token.token, lease.fence);
        assert!(token.token_ref.starts_with("blake3:"));

        assert_eq!(
            reg.claim(req("sess-2", "aspen2", "crates/kiln-cli", 9_999, 5_000)),
            Err(ClaimError::TimeRegression {
                sample_ms: 9_999,
                committed_ms: 10_000,
            })
        );
        assert_eq!(reg.current_fence(), 1);
        assert_eq!(reg.active_count(), 1);

        assert_eq!(
            reg.renew(&lease.id, 99, 5_000, 12_000),
            Err(ClaimError::StaleFence {
                expected: 1,
                got: 99,
            })
        );
        assert_eq!(
            reg.transfer_host(&lease.id, 99, "aspen2"),
            Err(ClaimError::StaleFence {
                expected: 1,
                got: 99,
            })
        );
        assert_eq!(
            reg.release(&lease.id, 99),
            Err(ClaimError::StaleFence {
                expected: 1,
                got: 99,
            })
        );

        assert!(matches!(
            reg.claim(req("   ", "aspen1", "crates/kiln-cli", 12_000, 5_000)),
            Err(ClaimError::InvalidField(_))
        ));

        assert!(matches!(
            reg.renew(&lease.id, lease.fence, 5_000, 15_000),
            Err(ClaimError::NotFound(_))
        ));
        assert_eq!(reg.active_count(), 0);
        Ok(())
    }

    #[test]
    fn from_snapshot_enforces_holder_cap_expiry_and_non_empty_fields() -> Result<(), ClaimError> {
        let mut reg = ClaimRegistry::new();
        for i in 0..MAX_CLAIMS_PER_HOLDER {
            reg.claim(req("sess-cap", "aspen1", &format!("u-{i}"), 1_000, 60_000))?;
        }
        let valid: Vec<ClaimLease> = reg.active_claims().cloned().collect();
        let restored = ClaimRegistry::from_snapshot(valid.clone(), reg.current_fence(), 10)?;
        assert_eq!(restored.active_count(), MAX_CLAIMS_PER_HOLDER);
        assert_eq!(restored.next_seq(), 10);

        // Exceeding MAX_CLAIMS_PER_HOLDER fails closed.
        let mut over = valid.clone();
        let mut extra = over.first().cloned().ok_or(ClaimError::EmptyScopes)?;
        extra.id = ClaimId("claim-000099".to_string());
        extra.scopes.clear();
        extra.scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "u-extra".to_string(),
        });
        over.push(extra);
        assert_eq!(
            ClaimRegistry::from_snapshot(over, 10, 10),
            Err(ClaimError::HolderClaimCapExceeded {
                active: MAX_CLAIMS_PER_HOLDER
            })
        );

        // Inverted expiry or empty holder fails closed.
        let mut bad_exp = valid.first().cloned().ok_or(ClaimError::EmptyScopes)?;
        bad_exp.expires_at_ms = bad_exp.created_at_ms.saturating_sub(1);
        assert!(matches!(
            ClaimRegistry::from_snapshot(vec![bad_exp], 10, 10),
            Err(ClaimError::InvalidField(_))
        ));
        let mut empty_holder = valid.first().cloned().ok_or(ClaimError::EmptyScopes)?;
        empty_holder.holder.session_id = "   ".to_string();
        assert!(matches!(
            ClaimRegistry::from_snapshot(vec![empty_holder], 10, 10),
            Err(ClaimError::InvalidField(_))
        ));
        Ok(())
    }

    #[test]
    fn machine_system_scope_overlaps_units_but_repo_system_does_not() -> Result<(), ClaimError> {
        let mk_req = |session: &str, host: &str, target: &str, unit: &str, now_ms: u64| {
            let mut scopes = BTreeSet::new();
            scopes.insert(ClaimScope {
                target: target.to_string(),
                unit: unit.to_string(),
            });
            ClaimRequest {
                holder: HolderId {
                    session_id: session.to_string(),
                    host: host.to_string(),
                },
                scopes,
                purpose: "machine system overlap check".to_string(),
                lease_ms: 60_000,
                now_ms,
                force_whole: false,
                whole_reason: None,
            }
        };

        let sys = ClaimScope {
            target: "aspen3".to_string(),
            unit: "system".to_string(),
        };
        let svc = ClaimScope {
            target: "aspen3".to_string(),
            unit: "kiln2.service".to_string(),
        };
        assert!(sys.is_whole_machine());
        assert!(!sys.is_whole_target());
        assert!(sys.overlaps(&svc));
        assert!(svc.overlaps(&sys));

        let mut reg = ClaimRegistry::new();
        let sys_lease = reg.claim(mk_req("sess-a", "aspen3", "aspen3", "system", 1_000))?;
        assert!(matches!(
            reg.claim(mk_req("sess-b", "aspen3", "aspen3", "kiln2.service", 1_001)),
            Err(ClaimError::ScopeConflict { .. })
        ));
        reg.release(&sys_lease.id, sys_lease.fence)?;

        let svc_lease = reg.claim(mk_req("sess-b", "aspen3", "aspen3", "kiln2.service", 1_002))?;
        assert!(matches!(
            reg.claim(mk_req("sess-a", "aspen3", "aspen3", "system", 1_003)),
            Err(ClaimError::ScopeConflict { .. })
        ));
        reg.release(&svc_lease.id, svc_lease.fence)?;

        let repo_sys = ClaimScope {
            target: "OnixResearch/repo".to_string(),
            unit: "system".to_string(),
        };
        let repo_crates = ClaimScope {
            target: "OnixResearch/repo".to_string(),
            unit: "crates".to_string(),
        };
        assert!(!repo_sys.is_whole_machine());
        assert!(!repo_sys.overlaps(&repo_crates));
        assert!(!repo_crates.overlaps(&repo_sys));
        reg.claim(mk_req(
            "sess-a",
            "aspen3",
            "OnixResearch/repo",
            "system",
            1_004,
        ))?;
        reg.claim(mk_req(
            "sess-b",
            "aspen3",
            "OnixResearch/repo",
            "crates",
            1_005,
        ))?;
        Ok(())
    }
}
