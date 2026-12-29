# Lattice pre-commit verification DAG for OnixResearch/kiln2.
#
# Installed via `lattice pre-commit --install` and executed on every Git mirror commit.
# Enforces fail-closed hygiene (secrets, vault policy, host-path leaks, lockfile SSH URLs),
# Nickel contract checks, Rust 2024 formatting, full Octet (pure-core + workspace guards,
# seams/domain-boundary bans, anti-theater Bans 1-4), full Vein (V4 staged pre-commit guard
# + semantic/Nickel/Rust-Nickel drift regression gates), Mneme, Cairn, Cockpit GUI DTO drift,
# and Aspen/Lattice sibling OID binding.
let prelude = import "./pre-commit-prelude.ncl" in

prelude.build_standard_workflow {
  name = "kiln2-pre-commit",
  description = "Diff-routed concurrent Lattice pre-commit verification DAG for OnixResearch/kiln2.",
  created = "2026-12-28T00:00:00Z",
  modified = "2026-12-28T00:00:00Z",
  hygiene_command = prelude.hygiene_cmd {
    ban_lock_ssh = true,
    ban_secrets = true,
    check_vault_policy = true,
    ban_host_paths = true,
    exclude_paths = ["tests/", "checks/octet-anti-theater/fixtures/"],
  },
  gates = [
    {
      id = "nickel",
      label = "nickel-check-staged",
      rule = "*.ncl",
      timeout_secs = 60,
      command = "lattice pre-commit nickel-check --typecheck contracts/ouroboros-contracts.ncl --eval aspen.ncl --eval mantle.ncl --eval mantle.devshell.ncl --eval mantle-project.ncl --eval .cairn/claim-units.ncl --eval deploy/kiln2-shadow.ncl --eval deploy/ouroboros-orchestration.ncl --eval workflows/pre-commit.ncl --eval workflows/ci-verify.ncl --eval workflows/host-drain-evacuate.ncl --eval workflows/ouroboros-bootstrap.ncl --eval workflows/ouroboros-self-heal.ncl --eval workflows/ouroboros-rollout.ncl --eval workflows/mantle-cas-bao.ncl --eval workflows/rsi-campaign.ncl --eval workflows/cairn-self-build.ncl",
    },
    {
      id = "lattice_workflows",
      label = "lattice-strict-workflow-lint",
      rule = "workflows/:.ncl",
      timeout_secs = 60,
      command = "nu -c '^lattice lint workflows/pre-commit.ncl --strict; ^lattice lint workflows/ci-verify.ncl --strict; ^lattice lint workflows/host-drain-evacuate.ncl --strict; ^lattice lint workflows/ouroboros-bootstrap.ncl --strict; ^lattice lint workflows/ouroboros-self-heal.ncl --strict; ^lattice lint workflows/ouroboros-rollout.ncl --strict; ^lattice lint workflows/mantle-cas-bao.ncl --strict; ^lattice lint workflows/rsi-campaign.ncl --strict; ^lattice lint workflows/cairn-self-build.ncl --strict'",
    },
    {
      id = "mneme",
      label = "mneme-strict-check",
      rule = "docs/:.mneme",
      timeout_secs = 60,
      command = prelude.mneme_check_cmd ["docs/*.mneme"],
    },
    {
      id = "cairn",
      label = "cairn-validate-specs",
      rule = ".cairn/,scripts/cairn_self_build.nu,crates/:.rs",
      timeout_secs = 60,
      command = "nu scripts/cairn_self_build.nu check-precommit",
    },
    {
      id = "rustfmt",
      label = "rustfmt-edition-2024",
      rule = "crates/:.rs",
      timeout_secs = 60,
      command = m%"
# lattice:index-only
nu -c '
  let files = (^git diff --cached --name-only --diff-filter=ACMT -- "crates/**/*.rs" | lines | where {|f| not ($f | str trim | is-empty) })
  if ($files | is-not-empty) {
    ^rustfmt --edition 2024 --check ...$files
  }
'
"%,
    },
    {
      id = "octet_pure_core",
      label = "octet-pure-core-guard",
      rule = "crates/kiln-domain/:.rs,crates/kiln-aspen-actors/:.rs,crates/kiln-lattice-compiler/:.rs,crates/kiln-projections/:.rs,scripts/vein_octet_precommit.nu",
      timeout_secs = 90,
      command = "# lattice:index-only\nnu scripts/vein_octet_precommit.nu octet-guard --mode pure-core --staged",
    },
    {
      id = "octet_workspace",
      label = "octet-workspace-guard",
      rule = "crates/:.rs,scripts/vein_octet_precommit.nu",
      timeout_secs = 90,
      command = "# lattice:index-only\nnu scripts/vein_octet_precommit.nu octet-guard --mode workspace --staged",
    },
    {
      id = "octet_seams",
      label = "octet-seams-and-domain-bans",
      rule = "crates/:.rs,*.ncl,workflows/:.ncl,scripts/vein_octet_precommit.nu",
      timeout_secs = 90,
      command = "nu scripts/vein_octet_precommit.nu octet-seams --staged",
    },
    {
      id = "antitheater",
      label = "octet-anti-theater-bans",
      rule = "crates/:.rs,checks/octet-anti-theater/",
      timeout_secs = 90,
      command = "nu checks/octet-anti-theater/test.nu",
    },
    {
      id = "vein_pre_commit",
      label = "vein-v4-staged-guard",
      rule = "crates/:.rs,*.ncl,workflows/:.ncl,scripts/vein_octet_precommit.nu",
      timeout_secs = 90,
      command = "# lattice:index-only\nnu scripts/vein_octet_precommit.nu vein-precommit",
    },
    {
      id = "vein_drift",
      label = "vein-semantic-and-nickel-drift",
      rule = "crates/:.rs,*.ncl,workflows/:.ncl,contracts/cockpit-gui-dto/,verification/vermilion/,scripts/vein_octet_precommit.nu",
      timeout_secs = 90,
      command = "nu scripts/vein_octet_precommit.nu vein-drift",
    },
    {
      id = "cockpit_dto",
      label = "cockpit-dto-drift",
      rule = "contracts/cockpit-gui-dto/,crates/kiln-projections/",
      timeout_secs = 60,
      command = "nu contracts/cockpit-gui-dto/test_drift.nu",
    },
    {
      id = "siblings",
      label = "aspen-lattice-oid-bind",
      rule = "Cargo.toml,cohort-pins.json",
      timeout_secs = 30,
      command = prelude.sibling_oid_bind_cmd [
        { label = "aspen", path = "../aspen" },
        { label = "lattice", path = "../lattice" },
        { label = "durable-authority-state", path = "../durable-authority-state" },
        { label = "choregraph", path = "../choregraph" },
        { label = "host-control", path = "../host-control" },
        { label = "differential-execution-harness", path = "../differential-execution-harness" },
      ],
    },
    {
      id = "deny_bans",
      label = "cargo-deny-bans",
      rule = "Cargo.toml,Cargo.lock,deny.toml",
      timeout_secs = 60,
      command = "cargo deny check bans",
    },
  ],
}
