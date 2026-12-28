//! Pure `#![no_std]` claim-lease FSM with monotonic fencing, whole-repo caps,
//! untouched-unit auto-carve, atomic `holder.host` transfer, and `secret-screen-core` hygiene.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum simultaneous open claims allowed per holder.
pub const MAX_CLAIMS_PER_HOLDER: usize = 6;
/// Hardened cap for whole-repo `.` claims (20 minutes).
pub const MAX_WHOLE_REPO_LEASE_MS: u64 = 20 * 60 * 1_000;
/// Maximum renewals permitted for whole-repo `.` claims.
pub const MAX_WHOLE_REPO_RENEWALS: u32 = 1;
/// Minimum touched units required before renewing a whole-repo `.` claim.
pub const MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL: usize = 3;
/// Hardened cap for narrow unit claims (4 hours).
pub const MAX_NARROW_LEASE_MS: u64 = 4 * 60 * 60 * 1_000;

/// Unique opaque identifier for a claim.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ClaimId(pub String);

/// Holder identity pinning session + current host.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolderId {
    pub session_id: String,
    pub host: String,
}

/// Normalized target + unit scope (`<owner>/<repo> <path>` or `<machine> <unit>`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimScope {
    pub target: String,
    pub unit: String,
}

impl ClaimScope {
    /// Returns `true` when this scope claims the entire target (`.`).
    pub fn is_whole_target(&self) -> bool {
        self.unit == "."
    }

    /// Returns `true` iff two scopes on the same target overlap (hierarchical or whole-target).
    pub fn overlaps(&self, other: &Self) -> bool {
        if self.target != other.target {
            return false;
        }
        if self.is_whole_target() || other.is_whole_target() {
            return true;
        }
        if self.unit == other.unit {
            return true;
        }
        is_path_prefix(&self.unit, &other.unit) || is_path_prefix(&other.unit, &self.unit)
    }
}

fn is_path_prefix(prefix: &str, candidate: &str) -> bool {
    candidate
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Request to acquire an exclusive claim lease.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub holder: HolderId,
    pub scopes: BTreeSet<ClaimScope>,
    pub purpose: String,
    pub lease_ms: u64,
    pub now_ms: u64,
    pub force_whole: bool,
    pub whole_reason: Option<String>,
}

/// Authoritative active claim lease with monotonic fencing token.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimLease {
    pub id: ClaimId,
    pub holder: HolderId,
    pub scopes: BTreeSet<ClaimScope>,
    pub touched_units: BTreeSet<ClaimScope>,
    pub purpose: String,
    pub fence: u64,
    pub renewals: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Result of an atomic `holder.host` migration under a strictly monotonic fence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimTransferOutcome {
    pub claim_id: ClaimId,
    pub previous_host: String,
    pub destination_host: String,
    pub previous_fence: u64,
    pub new_fence: u64,
}

/// Typed fail-closed error for claim operations.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ClaimError {
    #[error("claim request must name at least one scope")]
    EmptyScopes,
    #[error("purpose or reason tripped secret-screen hygiene policy")]
    SecretScreenViolation,
    #[error("whole-repo '.' claim requires force_whole=true and non-empty reason")]
    WholeRepoRequiresForceAndReason,
    #[error("requested lease {requested_ms}ms exceeds cap {max_ms}ms")]
    LeaseExceedsCap { requested_ms: u64, max_ms: u64 },
    #[error("holder already holds {active} claims (cap {MAX_CLAIMS_PER_HOLDER})")]
    HolderClaimCapExceeded { active: usize },
    #[error("scope conflict with claim {holder_claim} owned by {holder_session}")]
    ScopeConflict {
        holder_claim: String,
        holder_session: String,
    },
    #[error("claim not found: {0}")]
    NotFound(String),
    #[error("stale fence token: expected {expected}, got {got}")]
    StaleFence { expected: u64, got: u64 },
    #[error("whole-repo renewal denied: {0}")]
    WholeRepoRenewalDenied(&'static str),
    #[error("destination host must be non-empty and distinct from current host")]
    InvalidHostTransfer,
}

/// Deterministic in-memory claim registry (replicated as an Aspen dataspace actor).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRegistry {
    next_seq: u64,
    global_fence: u64,
    claims: BTreeMap<ClaimId, ClaimLease>,
}

impl ClaimRegistry {
    pub const fn new() -> Self {
        Self {
            next_seq: 0,
            global_fence: 0,
            claims: BTreeMap::new(),
        }
    }

    /// Evict expired leases strictly before `now_ms`.
    pub fn expire_stale(&mut self, now_ms: u64) -> Vec<ClaimId> {
        let expired: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, lease)| lease.expires_at_ms <= now_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            self.claims.remove(id);
        }
        expired
    }

    fn validate_claim_request(&self, req: &ClaimRequest) -> Result<(), ClaimError> {
        if req.scopes.is_empty() {
            return Err(ClaimError::EmptyScopes);
        }
        if req
            .purpose
            .split_whitespace()
            .any(secret_screen_core::is_secret_value)
        {
            return Err(ClaimError::SecretScreenViolation);
        }
        if let Some(reason) = &req.whole_reason
            && reason
                .split_whitespace()
                .any(secret_screen_core::is_secret_value)
        {
            return Err(ClaimError::SecretScreenViolation);
        }

        let has_whole = req.scopes.iter().any(ClaimScope::is_whole_target);
        if has_whole {
            let reason_ok = req
                .whole_reason
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());
            if !req.force_whole || !reason_ok {
                return Err(ClaimError::WholeRepoRequiresForceAndReason);
            }
            if req.lease_ms == 0 || req.lease_ms > MAX_WHOLE_REPO_LEASE_MS {
                return Err(ClaimError::LeaseExceedsCap {
                    requested_ms: req.lease_ms,
                    max_ms: MAX_WHOLE_REPO_LEASE_MS,
                });
            }
        } else if req.lease_ms == 0 || req.lease_ms > MAX_NARROW_LEASE_MS {
            return Err(ClaimError::LeaseExceedsCap {
                requested_ms: req.lease_ms,
                max_ms: MAX_NARROW_LEASE_MS,
            });
        }

        let active_for_holder = self
            .claims
            .values()
            .filter(|c| c.holder.session_id == req.holder.session_id)
            .count();
        if active_for_holder >= MAX_CLAIMS_PER_HOLDER {
            return Err(ClaimError::HolderClaimCapExceeded {
                active: active_for_holder,
            });
        }

        for existing in self.claims.values() {
            if existing.holder.session_id == req.holder.session_id {
                continue;
            }
            for wanted in &req.scopes {
                if existing.scopes.iter().any(|held| held.overlaps(wanted)) {
                    return Err(ClaimError::ScopeConflict {
                        holder_claim: existing.id.0.clone(),
                        holder_session: existing.holder.session_id.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Acquire a new exclusive claim lease, enforcing secret screening, caps, and non-overlap.
    pub fn claim(&mut self, req: ClaimRequest) -> Result<ClaimLease, ClaimError> {
        self.expire_stale(req.now_ms);
        self.validate_claim_request(&req)?;

        self.next_seq = self.next_seq.saturating_add(1);
        self.global_fence = self.global_fence.saturating_add(1);
        let id = ClaimId(format!("claim-{:06}", self.next_seq));
        let lease = ClaimLease {
            id: id.clone(),
            holder: req.holder,
            scopes: req.scopes,
            touched_units: BTreeSet::new(),
            purpose: req.purpose,
            fence: self.global_fence,
            renewals: 0,
            created_at_ms: req.now_ms,
            expires_at_ms: req.now_ms.saturating_add(req.lease_ms),
        };
        self.claims.insert(id, lease.clone());
        Ok(lease)
    }

    /// Record touched units for an active claim.
    pub fn record_touched(
        &mut self,
        id: &ClaimId,
        expected_fence: u64,
        units: impl IntoIterator<Item = ClaimScope>,
    ) -> Result<&ClaimLease, ClaimError> {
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
        for u in units {
            lease.touched_units.insert(u);
        }
        Ok(lease)
    }

    /// Renew an active claim lease, enforcing whole-repo renewal cap & touched-unit floor.
    pub fn renew(
        &mut self,
        id: &ClaimId,
        expected_fence: u64,
        extend_ms: u64,
        now_ms: u64,
    ) -> Result<ClaimLease, ClaimError> {
        self.expire_stale(now_ms);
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
        let is_whole = lease.scopes.iter().any(ClaimScope::is_whole_target);
        if is_whole {
            if lease.renewals >= MAX_WHOLE_REPO_RENEWALS {
                return Err(ClaimError::WholeRepoRenewalDenied(
                    "whole-repo claim exceeded maximum 1 renewal",
                ));
            }
            if lease.touched_units.len() < MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL {
                return Err(ClaimError::WholeRepoRenewalDenied(
                    "whole-repo renewal requires >= 3 touched units",
                ));
            }
            if extend_ms == 0 || extend_ms > MAX_WHOLE_REPO_LEASE_MS {
                return Err(ClaimError::LeaseExceedsCap {
                    requested_ms: extend_ms,
                    max_ms: MAX_WHOLE_REPO_LEASE_MS,
                });
            }
        } else if extend_ms == 0 || extend_ms > MAX_NARROW_LEASE_MS {
            return Err(ClaimError::LeaseExceedsCap {
                requested_ms: extend_ms,
                max_ms: MAX_NARROW_LEASE_MS,
            });
        }
        self.global_fence = self.global_fence.saturating_add(1);
        lease.fence = self.global_fence;
        lease.renewals = lease.renewals.saturating_add(1);
        lease.expires_at_ms = now_ms.saturating_add(extend_ms);
        Ok(lease.clone())
    }

    /// Atomically transfer a live claim's `holder.host` without releasing its scope fences,
    /// advancing the claim's monotonic fence token.
    pub fn transfer_host(
        &mut self,
        id: &ClaimId,
        expected_fence: u64,
        destination_host: &str,
    ) -> Result<ClaimTransferOutcome, ClaimError> {
        let dest = destination_host.trim();
        if dest.is_empty() {
            return Err(ClaimError::InvalidHostTransfer);
        }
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
        if lease.holder.host == dest {
            return Err(ClaimError::InvalidHostTransfer);
        }
        let previous_host = lease.holder.host.clone();
        let previous_fence = lease.fence;
        self.global_fence = self.global_fence.saturating_add(1);
        lease.holder.host = dest.to_string();
        lease.fence = self.global_fence;
        Ok(ClaimTransferOutcome {
            claim_id: id.clone(),
            previous_host,
            destination_host: dest.to_string(),
            previous_fence,
            new_fence: lease.fence,
        })
    }

    /// Deterministically release a claim under its current fence token.
    pub fn release(&mut self, id: &ClaimId, expected_fence: u64) -> Result<ClaimLease, ClaimError> {
        let current_fence = self
            .claims
            .get(id)
            .ok_or_else(|| ClaimError::NotFound(id.0.clone()))?
            .fence;
        if current_fence != expected_fence {
            return Err(ClaimError::StaleFence {
                expected: current_fence,
                got: expected_fence,
            });
        }
        self.claims
            .remove(id)
            .ok_or_else(|| ClaimError::NotFound(id.0.clone()))
    }

    /// Return all active claims bound to a specific host.
    pub fn claims_on_host(&self, host: &str) -> Vec<&ClaimLease> {
        self.claims
            .values()
            .filter(|lease| lease.holder.host == host)
            .collect()
    }

    /// Iterate all active claims in deterministic `ClaimId` order.
    pub fn active_claims(&self) -> impl Iterator<Item = &ClaimLease> {
        self.claims.values()
    }

    pub fn active_count(&self) -> usize {
        self.claims.len()
    }

    pub const fn current_fence(&self) -> u64 {
        self.global_fence
    }
}
