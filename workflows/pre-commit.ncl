# Lattice pre-commit verification DAG for OnixResearch/kiln2.
#
# Installed via `lattice pre-commit --install` and executed on every Git mirror commit.
# Enforces fail-closed hygiene (secrets, vault policy, host-path leaks, lockfile SSH URLs),
# Nickel contract checks, Rust 2024 formatting, Octet pure-core guards, anti-theater Bans 1-4,
# Cockpit GUI DTO drift, and Aspen/Lattice sibling OID binding.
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
      command = "lattice pre-commit nickel-check --eval aspen.ncl --eval mantle.ncl --eval mantle.devshell.ncl --eval mantle-project.ncl --eval .cairn/claim-units.ncl --eval workflows/pre-commit.ncl --eval workflows/ci-verify.ncl --eval workflows/host-drain-evacuate.ncl --eval workflows/ouroboros-bootstrap.ncl --eval workflows/ouroboros-self-heal.ncl --eval workflows/ouroboros-rollout.ncl --eval workflows/mantle-cas-bao.ncl --eval workflows/rsi-campaign.ncl",
    },
    {
      id = "lattice_workflows",
      label = "lattice-strict-workflow-lint",
      rule = "workflows/:.ncl",
      timeout_secs = 60,
      command = "nu -c '^lattice lint workflows/pre-commit.ncl --strict; ^lattice lint workflows/ci-verify.ncl --strict; ^lattice lint workflows/host-drain-evacuate.ncl --strict; ^lattice lint workflows/ouroboros-bootstrap.ncl --strict; ^lattice lint workflows/ouroboros-self-heal.ncl --strict; ^lattice lint workflows/ouroboros-rollout.ncl --strict; ^lattice lint workflows/mantle-cas-bao.ncl --strict; ^lattice lint workflows/rsi-campaign.ncl --strict'",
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
      rule = ".cairn/",
      timeout_secs = 60,
      command = "cairn validate --root .",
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
      id = "octet",
      label = "octet-pure-core-guard",
      rule = "crates/kiln-domain/:.rs",
      timeout_secs = 90,
      command = prelude.octet_guard_cmd "crates/kiln-domain/*.rs",
    },
    {
      id = "antitheater",
      label = "octet-anti-theater-bans",
      rule = "crates/:.rs,checks/octet-anti-theater/",
      timeout_secs = 90,
      command = "nu checks/octet-anti-theater/test.nu",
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
  ],
}
