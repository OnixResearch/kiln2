# Declarative Mantle-native zero-Nix HIL canary deployment contract for OnixResearch/kiln2
# Wave 10b (`factory-rising-tide-hil-and-chaoscontrol-stage`).
#
# Extends `deploy/kiln2-shadow.ncl` and `contracts/ouroboros-contracts.ncl` to bind:
# - Static `x86_64-unknown-linux-musl` binaries exclusively from `/mantle/store` (`nix_invocations_allowed = 0`),
# - Read-only shadow isolation (`shadow_readonly = true`, `write_credentials_attached = false`, zero local SQLite),
# - Non-substitutable Track A (`deterministic_chaoscontrol_vm`) and Track B (`fresh_physical_host >= 2`),
# - Mandatory Merkle generation retention and automatic `onix activate --rollback` on any canary fault,
# - Mandatory non-empty `non_claims`, zero hardcoded host paths, and zero Python/POSIX shell glue.
#
# Validated in-process via:
#   mantle eval --no-cache deploy/factory-hil-canary.ncl
#   lattice pre-commit nickel-check --eval deploy/factory-hil-canary.ncl
let shadow = import "./kiln2-shadow.ncl" in
let contracts = import "../contracts/ouroboros-contracts.ncl" in

let AtLeastInt = fun min =>
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= min
  )
in

let AtMostInt = fun max =>
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= 0 && n <= max
  )
in

let PhysicalCanaryHost = {
  host_id | contracts.NonEmptyCleanString,
  routable_address | contracts.NonEmptyCleanString,
  arch | std.contract.Equal "x86_64",
  provenance_class | std.contract.Equal "fresh_physical_host",
  store_prefix | std.contract.Equal "/mantle/store",
  binary_target | std.contract.Equal "x86_64-unknown-linux-musl",
  service_unit | contracts.NonEmptyCleanString,
  bind_addr | contracts.NonEmptyCleanString,
  shadow_readonly | contracts.RequireTrue,
  write_credentials_attached | std.contract.Equal false,
  rollback_generation_retained | contracts.RequireTrue,
}
in

let has_unique_values = fun values =>
  let total = std.array.length values in
  let unique_count =
    std.array.length (
      std.array.fold_left
        (fun acc item =>
          if std.array.any (fun seen => seen == item) acc then
            acc
          else
            acc @ [item]
        )
        []
        values
    )
  in
  unique_count == total
in

let AtLeastTwoDistinctPhysicalHosts =
  std.contract.custom (fun label value =>
    if !(std.is_array value) || std.array.length value < 2 then
      'Error { message = "canary_hosts must declare at least 2 distinct physical hosts" }
    else
      let checked = std.contract.apply (Array PhysicalCanaryHost) label value in
      let ids = std.array.map (fun h => h.host_id) checked in
      let addrs = std.array.map (fun h => h.routable_address) checked in
      if !(has_unique_values ids) then
        'Error { message = "canary_hosts must have distinct host_id entries (single-host collapse forbidden)" }
      else if !(has_unique_values addrs) then
        'Error { message = "canary_hosts must have distinct routable_address entries (loopback/host aliasing forbidden)" }
      else
        'Ok checked
  )
in

let FactoryHilCanaryContract = {
  schema | std.contract.Equal "kiln2.factory-hil-canary.v1",
  change_id | contracts.CairnChangeSlug,
  repository | std.contract.Equal "OnixResearch/kiln2",
  extends_manifest | std.contract.Equal "deploy/kiln2-shadow.ncl",
  deploy_backend | std.contract.Equal "mantle",
  nix_invocations_allowed | std.contract.Equal 0,
  store_prefix | std.contract.Equal "/mantle/store",
  onixos_module | std.contract.Equal "onix/kiln2-shadow",
  service_id | std.contract.Equal "kiln2-shadow",
  package | std.contract.Equal "kiln2",
  binary_target | std.contract.Equal "x86_64-unknown-linux-musl",
  static_musl_required | contracts.RequireTrue,
  nix_store_elf_refs_allowed | std.contract.Equal 0,
  local_sqlite_forbidden | contracts.RequireTrue,
  adopt_script | std.contract.Equal "scripts/mantle_adopt_kiln2.nu",
  deploy_command | contracts.NonEmptyCleanCommand,
  rollback_command | std.contract.Equal "onix activate --rollback",
  shadow_cluster_id | contracts.NonEmptyCleanString,
  shadow_namespace | contracts.NonEmptyCleanString,
  shadow_readonly | contracts.RequireTrue,
  read_only_shadow | contracts.RequireTrue,
  max_requests | std.contract.Equal 0,
  write_credentials_attached | std.contract.Equal false,
  required_soak_hours | AtLeastInt 72,
  required_physical_hosts | AtLeastInt 2,
  rollback_generation_retention | contracts.RequireTrue,
  canary_hosts | AtLeastTwoDistinctPhysicalHosts,
  retry | contracts.CircuitBreakerRetry,
  track_a_chaoscontrol | {
    provenance_class | std.contract.Equal "deterministic_chaoscontrol_vm",
    substitutable_with_track_b | std.contract.Equal false,
    forbid_mock_loopback_or_cassette_replay | contracts.RequireTrue,
    runner | std.contract.Equal "chaoscontrol-explore",
    require_kvm_device | contracts.RequireTrue,
    candidate_identity_schema | std.contract.Equal "chaoscontrol.candidate_identity.v1",
    run_summary_schema | std.contract.Equal "chaoscontrol.run-summary.v1",
    require_non_placeholder_blake3 | contracts.RequireTrue,
    max_bugs_found | std.contract.Equal 0,
    max_failing_assertions | std.contract.Equal 0,
    max_liveness_gaps | std.contract.Equal 0,
    required_assertion_catalog_status | std.contract.Equal "accepted",
  },
  track_b_physical_hil_canary | {
    provenance_class | std.contract.Equal "fresh_physical_host",
    substitutable_with_track_a | std.contract.Equal false,
    forbid_mock_loopback_or_cassette_replay | contracts.RequireTrue,
    min_distinct_physical_hosts | AtLeastInt 2,
    probe_command | contracts.NonEmptyCleanCommand,
    required_parity_domains | contracts.NonEmptyCleanStringArray,
    required_matched_domains | std.contract.Equal 5,
    max_restarts_allowed | std.contract.Equal 0,
    max_external_writes_allowed | std.contract.Equal 0,
    rising_tide_check_command | contracts.NonEmptyCleanCommand,
    cutover_gate_command | contracts.NonEmptyCleanCommand,
  },
  merkle_rollback_policy | {
    rollback_command | std.contract.Equal "onix activate --rollback",
    rollback_generation_retention | contracts.RequireTrue,
    verify_post_rollback_generation_equality | contracts.RequireTrue,
    trigger_on_activation_fault | contracts.RequireTrue,
    trigger_on_nonzero_restarts | contracts.RequireTrue,
    trigger_on_external_write | contracts.RequireTrue,
    trigger_on_parity_divergence | contracts.RequireTrue,
    ordered_staging_rollback_steps | contracts.NonEmptyCleanStringArray,
  },
  shadow_base | {
    service_defaults | {
      bind_addr | contracts.NonEmptyCleanString,
      aspen_endpoint | contracts.NonEmptyCleanString,
      lattice_endpoint | contracts.NonEmptyCleanString,
      generation | AtLeastInt 1,
      shadow_readonly | contracts.RequireTrue,
      max_requests | std.contract.Equal 0,
      mode | std.contract.Equal "longrun",
      restart | std.contract.Equal "always",
    },
    compute_capacity_binding | {
      capacity_manifest | std.contract.Equal "deploy/aspen-compute-capacity.ncl",
      agent_service | std.contract.Equal "aspen-compute-agent.service",
      offer_schema | std.contract.Equal "molten.compute.offer.v1",
      placement_script | std.contract.Equal "scripts/aspen_compute_placement.nu",
      static_host_fallback_allowed | std.contract.Equal false,
      cgroup_v2_delegation_required | contracts.RequireTrue,
      min_free_cpu_cores | AtLeastInt 2,
      min_free_memory_mib | AtLeastInt 1024,
      min_free_storage_mib | AtLeastInt 2048,
      reservation_ttl_secs | AtLeastInt 1,
    },
    dag_sync_binding | {
      transport | std.contract.Equal "iroh-quic",
      vcs_gateway_service | std.contract.Equal "aspen-vcs-gateway.service",
      sync_script | std.contract.Equal "scripts/aspen_dag_sync.nu",
      bao_chunk_bytes | std.contract.Equal 16384,
      require_ed25519_signature | contracts.RequireTrue,
      aspen_lease_ttl_secs | AtLeastInt 1,
      ad_hoc_scp_forbidden | contracts.RequireTrue,
    },
  },
  workspace_invariants | {
    max_workspace_crates | AtMostInt 8,
    max_shipped_prod_loc | AtMostInt 12000,
    pure_core_crate | std.contract.Equal "kiln-projections",
    deny_toml_zero_ignores | contracts.RequireTrue,
    banned_crypto_crates | contracts.NonEmptyCleanStringArray,
    max_cves | std.contract.Equal 0,
    max_octet_vein_schema_findings | std.contract.Equal 0,
    mneme_check_command | contracts.NonEmptyCleanCommand,
    vein_octet_command | contracts.NonEmptyCleanCommand,
    forbid_python_and_posix_glue | contracts.RequireTrue,
  },
  receipt_targets | {
    hil_canary_receipt | std.contract.Equal "evidence/factory-hil-canary-receipt.json",
    rising_tide_chain | std.contract.Equal "evidence/factory-rising-tide-chain.json",
    require_non_placeholder_blake3 | contracts.RequireTrue,
    require_non_empty_non_claims | contracts.RequireTrue,
  },
  non_claims | contracts.NonEmptyCleanStringArray,
}
in

{
  schema = "kiln2.factory-hil-canary.v1",
  change_id = "factory-rising-tide-hil-and-chaoscontrol-stage",
  repository = "OnixResearch/kiln2",
  extends_manifest = "deploy/kiln2-shadow.ncl",
  deploy_backend = shadow.deploy_backend,
  nix_invocations_allowed = shadow.nix_invocations_allowed,
  store_prefix = shadow.store_prefix,
  onixos_module = shadow.onixos_module,
  service_id = shadow.service_id,
  package = shadow.package,
  binary_target = shadow.binary_target,
  static_musl_required = true,
  nix_store_elf_refs_allowed = 0,
  local_sqlite_forbidden = true,
  adopt_script = shadow.adopt_script,
  deploy_command = shadow.deploy_command,
  rollback_command = shadow.rollback_command,
  shadow_cluster_id = shadow.shadow_cluster_id,
  shadow_namespace = shadow.shadow_namespace,
  shadow_readonly = shadow.shadow_readonly,
  read_only_shadow = shadow.read_only_shadow,
  max_requests = shadow.max_requests,
  write_credentials_attached = shadow.write_credentials_attached,
  required_soak_hours = shadow.required_soak_hours,
  required_physical_hosts = shadow.required_physical_hosts,
  rollback_generation_retention = shadow.rollback_generation_retention,
  canary_hosts = [
    {
      host_id = "britton-desktop",
      routable_address = "100.110.43.11",
      arch = "x86_64",
      provenance_class = "fresh_physical_host",
      store_prefix = "/mantle/store",
      binary_target = "x86_64-unknown-linux-musl",
      service_unit = "kiln2-shadow.service",
      bind_addr = shadow.service_defaults.bind_addr,
      shadow_readonly = true,
      write_credentials_attached = false,
      rollback_generation_retained = true,
    },
    {
      host_id = "aspen3",
      routable_address = "100.108.13.4",
      arch = "x86_64",
      provenance_class = "fresh_physical_host",
      store_prefix = "/mantle/store",
      binary_target = "x86_64-unknown-linux-musl",
      service_unit = "kiln2-shadow.service",
      bind_addr = shadow.service_defaults.bind_addr,
      shadow_readonly = true,
      write_credentials_attached = false,
      rollback_generation_retained = true,
    },
  ],
  retry = {
    max_observed_failure_retries = 2,
  },
  track_a_chaoscontrol = {
    provenance_class = "deterministic_chaoscontrol_vm",
    substitutable_with_track_b = false,
    forbid_mock_loopback_or_cassette_replay = true,
    runner = "chaoscontrol-explore",
    require_kvm_device = true,
    candidate_identity_schema = "chaoscontrol.candidate_identity.v1",
    run_summary_schema = "chaoscontrol.run-summary.v1",
    require_non_placeholder_blake3 = true,
    max_bugs_found = 0,
    max_failing_assertions = 0,
    max_liveness_gaps = 0,
    required_assertion_catalog_status = "accepted",
  },
  track_b_physical_hil_canary = {
    provenance_class = "fresh_physical_host",
    substitutable_with_track_a = false,
    forbid_mock_loopback_or_cassette_replay = true,
    min_distinct_physical_hosts = 2,
    probe_command = "nu scripts/shadow_soak_probe.nu --json",
    required_parity_domains = [
      "claims",
      "host_drains",
      "merge_train",
      "cockpit_gui_dtos",
      "cairn_lifecycle",
    ],
    required_matched_domains = 5,
    max_restarts_allowed = 0,
    max_external_writes_allowed = 0,
    rising_tide_check_command = "kiln2 rising-tide-check --profile fleet-multi-host --min-hosts 2 --stage-provenance fresh-physical-host",
    cutover_gate_command = "kiln2 cutover-gate",
  },
  merkle_rollback_policy = {
    rollback_command = "onix activate --rollback",
    rollback_generation_retention = true,
    verify_post_rollback_generation_equality = true,
    trigger_on_activation_fault = true,
    trigger_on_nonzero_restarts = true,
    trigger_on_external_write = true,
    trigger_on_parity_divergence = true,
    ordered_staging_rollback_steps = [
      "revoke_kiln2_write_credentials",
      "switch_kiln2_read_only_shadow",
      "reconcile_journal",
      "restore_legacy_kiln_single_writer",
    ],
  },
  shadow_base = {
    service_defaults = shadow.service_defaults,
    compute_capacity_binding = shadow.compute_capacity_binding,
    dag_sync_binding = shadow.dag_sync_binding,
  },
  workspace_invariants = {
    max_workspace_crates = 8,
    max_shipped_prod_loc = 12000,
    pure_core_crate = "kiln-projections",
    deny_toml_zero_ignores = true,
    banned_crypto_crates = [
      "ed25519-dalek:<3.0.0",
      "curve25519-dalek:<5.0.0",
    ],
    max_cves = 0,
    max_octet_vein_schema_findings = 0,
    mneme_check_command = "mneme check docs/architecture.mneme --strict --json",
    vein_octet_command = "nu scripts/vein_octet_precommit.nu all",
    forbid_python_and_posix_glue = true,
  },
  receipt_targets = {
    hil_canary_receipt = "evidence/factory-hil-canary-receipt.json",
    rising_tide_chain = "evidence/factory-rising-tide-chain.json",
    require_non_placeholder_blake3 = true,
    require_non_empty_non_claims = true,
  },
  non_claims = [
    "declarative Mantle HIL canary manifest evaluation does not prove live physical-host activation, healthy molten/aspen services, or 5/5 live differential parity across britton-desktop and aspen3",
    "Track A deterministic_chaoscontrol_vm exploration never substitutes for Track B fresh_physical_host >= 2 canary verification, nor vice versa",
    "read-only shadow canary rollout with write_credentials_attached = false and retained Merkle rollback generation does not authorize production single-writer cutover or legacy kiln write-token revocation",
  ],
} | FactoryHilCanaryContract
