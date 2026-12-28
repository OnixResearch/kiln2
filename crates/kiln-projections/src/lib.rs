#![forbid(unsafe_code)]

//! Stateless read-only projections over Aspen dataspace snapshots and Lattice workflow streams.
//!
//! Performs zero persistence, zero network I/O, and zero clock access. Every projection is a pure
//! function of an authoritative [`kiln_aspen_actors::SdlcDataspaceSnapshot`] and optional
//! [`kiln_lattice_compiler::CompiledWorkflow`] / [`kiln_lattice_compiler::MnemeIncidentSignal`]
//! slices.

pub mod cockpit;
pub mod views;

pub use cockpit::{
    COCKPIT_DTO_CONTRACT_SCHEMA, COCKPIT_DTO_IDENTITY_SCHEME, COCKPIT_DTO_SCHEMA_BLAKE3,
    CockpitSnapshotEnvelope, ReceiptVerdict, RisingTideReceiptSummary, VerificationClass,
    project_cockpit_envelope,
};
pub use views::{
    ClaimProjectionRow, ClaimsSummaryView, DrainProjectionRow, DrainStatusView, FleetStatusView,
    MergeTrainRow, MergeTrainStatusView, ProjectionError, project_claims, project_drains,
    project_fleet_status, project_merge_train,
};
