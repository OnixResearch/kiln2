# Declarative Mantle-native build, test, CA store, and Rising-Tide qualification manifest
# for OnixResearch/kiln2.
#
# Zero flake.nix, zero flake.lock, zero `nix` binary invocations.
# Validated in-process by `lattice pre-commit nickel-check --eval mantle.ncl`.
let NonEmptyString =
  std.contract.from_predicate (fun s => std.is_string s && std.string.length s > 0)
in

let ProvenanceClass =
  [|
    'loopback_unit,
    'cassette_replay,
    'hermetic_local_vm,
    'deterministic_chaoscontrol_vm,
    'fresh_physical_host,
  |]
in

let CheckTarget = {
  id | NonEmptyString,
  description | NonEmptyString,
  command | Array NonEmptyString,
  provenance_class | ProvenanceClass,
  non_claims | Array NonEmptyString,
  forbid_shell_glue | std.contract.Equal true | default = true,
}
in

let MantleNativeProject = {
  schema | std.contract.Equal "mantle.native-project.v1",
  repo | std.contract.Equal "OnixResearch/kiln2",
  store_prefix | std.contract.Equal "/mantle/store",
  nix_invocations_allowed | std.contract.Equal 0,
  flake_nix_forbidden | std.contract.Equal true,
  ca_store | {
    cas_url | NonEmptyString,
    rustc_wrapper | NonEmptyString,
    incremental | std.contract.Equal "0",
    bao_chunk_bytes | std.contract.Equal 16384,
    bao_verified_streaming | std.contract.Equal true,
    ca_store_required | std.contract.Equal true,
    aspen_lease_pin_required | std.contract.Equal true,
  },
  cairn_governance | {
    cairn_native | std.contract.Equal true,
    specs_dir | std.contract.Equal ".cairn/specs",
    changes_dir | std.contract.Equal ".cairn/changes",
    require_zero_validate_findings | std.contract.Equal true,
  },
  cairn_only_self_build | {
    enforce_no_cairn_no_land | std.contract.Equal true,
    channel_prefix | std.contract.Equal "ouroboros/cairn-",
    orchestrator | std.contract.Equal "scripts/cairn_self_build.nu",
    workflow | std.contract.Equal "workflows/cairn-self-build.ncl",
    footprint_authority | std.contract.Equal "cairn footprints kiln-claims",
  },
  kamacite_interchange | {
    kamacite_native | std.contract.Equal true,
    cockpit_dto_schema | std.contract.Equal "kamacite.cockpit-gui-dto-contract.v1",
    preserves_identity_scheme | std.contract.Equal "kamacite-preserves-packed-canonical-v2",
  },
  mneme_memory | {
    mneme_native | std.contract.Equal true,
    architecture_mneme | std.contract.Equal "docs/architecture.mneme",
    strict_check_required | std.contract.Equal true,
  },
  rsi_anti_goodhart | {
    schema | std.contract.Equal "kiln2.rsi-anti-goodhart.v1",
    forbid_single_scalar_optimization | std.contract.Equal true,
    min_paired_seeds | std.contract.Equal 3,
    required_mutant_kill_bps | std.contract.Equal 10000,
    require_double_bootstrap_bao_equality | std.contract.Equal true,
    require_sealed_holdout_bao_root | std.contract.Equal true,
  },
  rising_tide_mandate | {
    schema | std.contract.Equal "kiln2.rising-tide-mandate.v1",
    forbid_cross_class_substitution | std.contract.Equal true,
    require_explicit_non_claims | std.contract.Equal true,
    forbid_shell_glue_executables | std.contract.Equal true,
    fail_closed_on_stage_error | std.contract.Equal true,
    min_distinct_physical_hosts_for_fleet_promotion | Number,
    forbidden_executables | Array NonEmptyString,
  },
  packages | {
    kiln2 | {
      crate | NonEmptyString,
      binary | NonEmptyString,
      locked | std.contract.Equal true,
    },
  },
  checks | Array CheckTarget,
}
in

{
  schema = "mantle.native-project.v1",
  repo = "OnixResearch/kiln2",
  store_prefix = "/mantle/store",
  nix_invocations_allowed = 0,
  flake_nix_forbidden = true,
  ca_store = {
    cas_url = "http://127.0.0.1:7780",
    rustc_wrapper = "mantle-rustc-wrapper",
    incremental = "0",
    bao_chunk_bytes = 16384,
    bao_verified_streaming = true,
    ca_store_required = true,
    aspen_lease_pin_required = true,
  },
  cairn_governance = {
    cairn_native = true,
    specs_dir = ".cairn/specs",
    changes_dir = ".cairn/changes",
    require_zero_validate_findings = true,
  },
  cairn_only_self_build = {
    enforce_no_cairn_no_land = true,
    channel_prefix = "ouroboros/cairn-",
    orchestrator = "scripts/cairn_self_build.nu",
    workflow = "workflows/cairn-self-build.ncl",
    footprint_authority = "cairn footprints kiln-claims",
  },
  kamacite_interchange = {
    kamacite_native = true,
    cockpit_dto_schema = "kamacite.cockpit-gui-dto-contract.v1",
    preserves_identity_scheme = "kamacite-preserves-packed-canonical-v2",
  },
  mneme_memory = {
    mneme_native = true,
    architecture_mneme = "docs/architecture.mneme",
    strict_check_required = true,
  },
  rsi_anti_goodhart = {
    schema = "kiln2.rsi-anti-goodhart.v1",
    forbid_single_scalar_optimization = true,
    min_paired_seeds = 3,
    required_mutant_kill_bps = 10000,
    require_double_bootstrap_bao_equality = true,
    require_sealed_holdout_bao_root = true,
  },
  rising_tide_mandate = {
    schema = "kiln2.rising-tide-mandate.v1",
    forbid_cross_class_substitution = true,
    require_explicit_non_claims = true,
    forbid_shell_glue_executables = true,
    fail_closed_on_stage_error = true,
    min_distinct_physical_hosts_for_fleet_promotion = 2,
    forbidden_executables = ["sh", "bash", "zsh", "dash", "python", "python3"],
  },
  packages = {
    kiln2 = {
      crate = "kiln-cli",
      binary = "kiln2",
      locked = true,
    },
  },
  checks = [
    {
      id = "no-std-cores",
      description = "Verify kiln-domain and kiln-aspen-actors compile purely as no_std + alloc",
      command = ["cargo", "check", "-p", "kiln-domain", "-p", "kiln-aspen-actors", "--no-default-features", "--locked"],
      provenance_class = 'loopback_unit,
      non_claims = [
        "no_std typecheck does not prove multi-host physical deployment readiness",
        "no_std typecheck does not substitute for ChaosControl VM fault injection",
      ],
    },
    {
      id = "workspace-tests-and-conformance",
      description = "Run all 8 workspace crates including Day-0 invariants and differential shadow parity",
      command = ["cargo", "test", "--workspace", "--locked"],
      provenance_class = 'loopback_unit,
      non_claims = [
        "in-process unit and conformance tests do not substitute for fresh_physical_host qualification",
        "differential core parity does not prove live network partition safety",
      ],
    },
    {
      id = "strict-clippy",
      description = "Enforce pedantic, panic-free, determinism-ratcheted Clippy across all targets",
      command = ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"],
      provenance_class = 'loopback_unit,
      non_claims = [
        "static lint pass does not prove runtime functional correctness",
      ],
    },
    {
      id = "supply-chain-zero-ignore",
      description = "Enforce zero vulnerabilities and zero cargo-deny ignores",
      command = ["cargo", "deny", "check", "advisories"],
      provenance_class = 'loopback_unit,
      non_claims = [
        "advisory database check does not prove absence of undisclosed upstream bugs",
      ],
    },
    {
      id = "octet-anti-theater",
      description = "Enforce Octet anti-theater Bans 1-4 and zero-ceiling quality ratchet",
      command = ["nu", "checks/octet-anti-theater/test.nu"],
      provenance_class = 'loopback_unit,
      non_claims = [
        "static anti-theater scan does not replace runtime verification receipts",
      ],
    },
    {
      id = "cockpit-dto-drift",
      description = "Enforce zero drift between kiln-projections Rust types and Kamacite TypeScript DTOs",
      command = ["nu", "contracts/cockpit-gui-dto/test_drift.nu"],
      provenance_class = 'loopback_unit,
      non_claims = [
        "schema contract check does not verify iced GUI visual rendering",
      ],
    },
    {
      id = "vermilion-lean-proofs",
      description = "Typecheck formal Lean 4 ClaimExclusivity and FdbAndFinalizers proofs",
      command = ["lean", "verification/vermilion/ClaimExclusivity.lean"],
      provenance_class = 'loopback_unit,
      non_claims = [
        "model proof does not verify host kernel or hardware fault behavior",
      ],
    },
  ],
} | MantleNativeProject
