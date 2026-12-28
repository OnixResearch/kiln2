//! Cockpit GUI DTO contract projection pinned to `contracts/cockpit-gui-dto/schema.json`.

use kiln_aspen_actors::SdlcDataspaceSnapshot;
use kiln_domain::Blake3Hex64;
use kiln_lattice_compiler::{CompiledWorkflow, MnemeIncidentSignal};
use serde::{Deserialize, Serialize};

use crate::views::{FleetStatusView, project_fleet_status};

/// Canonical Cockpit GUI DTO schema identifier (mirrored in `contracts/cockpit-gui-dto/index.d.ts`).
pub const COCKPIT_DTO_CONTRACT_SCHEMA: &str = "kamacite.cockpit-gui-dto-contract.v1";
/// Canonical Cockpit GUI DTO identity scheme.
pub const COCKPIT_DTO_IDENTITY_SCHEME: &str = "kamacite-preserves-packed-canonical-v2";
/// Pinned BLAKE3 digest of `contracts/cockpit-gui-dto/schema.json`.
pub const COCKPIT_DTO_SCHEMA_BLAKE3: &str =
    "d9be856e779e574092b4d610464f10381e4b4be93838b34119eb46d898a3611d";

/// Verification provenance class matching `contracts/cockpit-gui-dto/index.d.ts`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationClass {
    LoopbackUnit,
    CassetteReplay,
    #[serde(rename = "deterministic_chaoscontrol_vm")]
    DeterministicChaosControlVm,
    FreshPhysicalHost,
    CrossHostLive,
}

/// Receipt verdict matching `contracts/cockpit-gui-dto/index.d.ts`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReceiptVerdict {
    #[serde(rename = "pass")]
    Pass,
    #[serde(rename = "fail")]
    Fail,
    #[serde(rename = "not-applicable")]
    NotApplicable,
}

/// Summary of one Rising-Tide receipt matching `RisingTideReceiptSummary` in `index.d.ts`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RisingTideReceiptSummary {
    pub receipt_blake3: String,
    pub generation_blake3: String,
    pub verification_class: VerificationClass,
    pub verdict: ReceiptVerdict,
    pub non_claims: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspen_uri: Option<String>,
}

/// Stateless Cockpit GUI envelope combining Aspen fleet status + Lattice workflows + receipts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CockpitSnapshotEnvelope {
    pub contract_schema: String,
    pub identity_scheme: String,
    pub schema_blake3: String,
    pub envelope_digest: Blake3Hex64,
    pub fleet: FleetStatusView,
    pub workflow_identities: Vec<String>,
    pub incident_fingerprints: Vec<String>,
    pub rising_tide_receipts: Vec<RisingTideReceiptSummary>,
}

/// Project an authoritative Aspen snapshot and Lattice stream into a deterministic Cockpit envelope.
pub fn project_cockpit_envelope(
    snapshot: &SdlcDataspaceSnapshot,
    workflows: &[CompiledWorkflow],
    incidents: &[MnemeIncidentSignal],
    receipts: &[RisingTideReceiptSummary],
) -> CockpitSnapshotEnvelope {
    let fleet = project_fleet_status(snapshot, workflows, incidents);
    let mut workflow_identities: Vec<String> = workflows
        .iter()
        .map(|wf| wf.request_identity.as_str().to_owned())
        .collect();
    workflow_identities.sort();

    let mut incident_fingerprints: Vec<String> = incidents
        .iter()
        .map(|inc| inc.fingerprint.to_wire())
        .collect();
    incident_fingerprints.sort();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.cockpit-envelope.v1\0");
    hasher.update(COCKPIT_DTO_SCHEMA_BLAKE3.as_bytes());
    hasher.update(b"\0");
    hasher.update(snapshot.state_digest.as_bytes());
    for wf_id in &workflow_identities {
        hasher.update(b"\0");
        hasher.update(wf_id.as_bytes());
    }
    for fp in &incident_fingerprints {
        hasher.update(b"\0");
        hasher.update(fp.as_bytes());
    }
    let envelope_digest = Blake3Hex64::hash_bytes(hasher.finalize().as_bytes());

    CockpitSnapshotEnvelope {
        contract_schema: COCKPIT_DTO_CONTRACT_SCHEMA.to_owned(),
        identity_scheme: COCKPIT_DTO_IDENTITY_SCHEME.to_owned(),
        schema_blake3: COCKPIT_DTO_SCHEMA_BLAKE3.to_owned(),
        envelope_digest,
        fleet,
        workflow_identities,
        incident_fingerprints,
        rising_tide_receipts: receipts.to_vec(),
    }
}
