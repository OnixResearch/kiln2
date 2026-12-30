# Declarative Wave 14 multi-repo enrollment manifest for the OnixResearch stack.
#
# Validated in-process via `mantle eval deploy/projects.ncl` (zero `nix` invocations,
# zero hardcoded host home paths, zero placeholder digests).
# Output JSON conforms to `kiln2.projects.v1` and can be POSTed directly to
# `POST /v1/projects/enroll`.

let RepoSlug =
  std.contract.from_predicate (fun s =>
    std.is_string s
    && std.string.is_match "^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$" s
    && !(std.string.is_match "\\.\\." s)
  )
in

let VcsKind =
  std.contract.from_predicate (fun s =>
    std.is_string s
    && (s == "git" || s == "pijul" || s == "pijul+git" || s == "jj")
  )
in

let TierKind =
  std.contract.from_predicate (fun s =>
    std.is_string s
    && (s == "core-infra" || s == "factory" || s == "ui")
  )
in

let NonEmptyBranch =
  std.contract.from_predicate (fun s =>
    std.is_string s
    && std.string.length s > 0
    && std.string.is_match "^[A-Za-z0-9._/-]+$" s
    && !(std.string.is_match "\\.\\." s)
  )
in

let SafeClaimUnit =
  std.contract.from_predicate (fun s =>
    std.is_string s
    && std.string.length s > 0
    && !(std.string.is_match "^/" s)
    && !(std.string.is_match "\\.\\." s)
    && !(std.string.is_match "\\s" s)
  )
in

let NonEmptyClaimUnits =
  std.contract.from_predicate (fun arr =>
    std.is_array arr
    && std.array.length arr > 0
    && std.array.all (fun s =>
      std.is_string s
      && std.string.length s > 0
      && !(std.string.is_match "^/" s)
      && !(std.string.is_match "\\.\\." s)
      && !(std.string.is_match "\\s" s)
    ) arr
  )
in

let ProjectRecord = {
  repo | RepoSlug,
  vcs | VcsKind,
  default_branch | NonEmptyBranch,
  claim_units | Array SafeClaimUnit | NonEmptyClaimUnits,
  cairn_enabled | Bool,
  vein_octet_enabled | Bool,
  mneme_enabled | Bool,
  mantle_native | Bool,
  tier | TierKind,
}
in

let UniqueProjects10 =
  std.contract.from_predicate (fun arr =>
    std.is_array arr
    && std.array.length arr == 10
    && (
      let names = std.array.map (fun p => p.repo) arr in
      std.array.length (std.array.fold_left (fun acc r =>
        if std.array.elem r acc then acc else acc @ [r]
      ) [] names) == std.array.length names
    )
  )
in

let ProjectsManifest = {
  schema_version | std.contract.Equal "kiln2.projects.v1",
  projects | Array ProjectRecord | UniqueProjects10,
}
in

{
  schema_version = "kiln2.projects.v1",
  projects = [
    {
      repo = "OnixResearch/kiln2",
      vcs = "pijul+git",
      default_branch = "main",
      claim_units = [
        "crates/kiln-domain",
        "crates/kiln-aspen-actors",
        "crates/kiln-projections",
        "crates/kiln-forge-github",
        "crates/kiln-forge-radicle",
        "crates/kiln-lattice-compiler",
        "crates/kiln-cli",
        "crates/kiln-conformance",
        "checks",
        "contracts",
        "deploy",
        "docs",
        "evidence",
        "scripts",
        "verification",
        "workflows",
      ],
      cairn_enabled = true,
      vein_octet_enabled = true,
      mneme_enabled = true,
      mantle_native = true,
      tier = "core-infra",
    },
    {
      repo = "OnixResearch/aspen",
      vcs = "git",
      default_branch = "molten",
      claim_units = [
        "crates/aspen-core",
        "crates/molten-core",
        "crates/molten-cli",
        "crates/molten-dataspace-core",
        "crates/molten-raft-core",
        "crates/molten-raft-runtime",
        "crates/molten-transport-fabric",
        "crates/molten-compute-capacity",
        "crates/molten-dag-sync",
        "crates/molten-vault-core",
        "crates/molten-vault-shell",
        "crates/molten-vcs-core",
        "crates/molten-world-ops",
        "checks",
        "contracts",
        "docs",
        "scripts",
        "verification",
        "workflows",
      ],
      cairn_enabled = true,
      vein_octet_enabled = true,
      mneme_enabled = false,
      mantle_native = false,
      tier = "core-infra",
    },
    {
      repo = "OnixResearch/lattice",
      vcs = "jj",
      default_branch = "main",
      claim_units = [
        "crates/budget-ledger-core",
        "crates/lattice-compose-binding",
        "crates/lattice-core",
        "crates/lattice-workflow-contract",
        "src/engine",
        "src/orchestration",
        "src/scheduler",
        "src/http",
        "src/mcp_server",
        "src/webhooks",
        "contracts",
        "deploy",
        "docs",
        "policy",
        "scripts",
        "workflows",
      ],
      cairn_enabled = true,
      vein_octet_enabled = true,
      mneme_enabled = true,
      mantle_native = false,
      tier = "factory",
    },
    {
      repo = "OnixResearch/mantle",
      vcs = "git",
      default_branch = "main",
      claim_units = [
        "crates/mantle-client",
        "crates/mantle-dice",
        "crates/mantle-drvcs",
        "crates/mantle-iroh-mesh",
        "crates/mantle-store-contract",
        "crates/mantlepkgs-core",
        "src/cli",
        "src/project_build",
        "src/remote_build",
        "builders",
        "contracts",
        "docs",
        "mantlepkgs",
        "packages",
        "scripts",
        "workflows",
      ],
      cairn_enabled = true,
      vein_octet_enabled = false,
      mneme_enabled = false,
      mantle_native = true,
      tier = "core-infra",
    },
    {
      repo = "OnixResearch/cairn",
      vcs = "git",
      default_branch = "main",
      claim_units = [
        "crates/cairn-advisory",
        "crates/cairn-cli",
        "crates/cairn-core",
        "crates/cairn-gate-contract",
        "crates/cairn-radicle-cob",
        "crates/cairn-tui",
        "cairn-policy",
        "contracts",
        "docs",
        "fixtures",
        "tools",
      ],
      cairn_enabled = true,
      vein_octet_enabled = false,
      mneme_enabled = false,
      mantle_native = false,
      tier = "factory",
    },
    {
      repo = "OnixResearch/vein",
      vcs = "git",
      default_branch = "main",
      claim_units = [
        "crates/vein-cli",
        "crates/vein-core",
        "proofs",
        "verification",
        "workflows",
      ],
      cairn_enabled = true,
      vein_octet_enabled = true,
      mneme_enabled = false,
      mantle_native = false,
      tier = "factory",
    },
    {
      repo = "OnixResearch/octet",
      vcs = "git",
      default_branch = "main",
      claim_units = [
        "crates/octet-architecture-ir",
        "crates/octet-lint-metadata",
        "crates/octet-merge-rail",
        "crates/octet-standards",
        "crates/valence-core",
        "cargo-octet",
        "src",
        "cairn-policy",
        "docs",
        "standards",
        "tests",
        "tools",
      ],
      cairn_enabled = true,
      vein_octet_enabled = true,
      mneme_enabled = false,
      mantle_native = false,
      tier = "factory",
    },
    {
      repo = "OnixResearch/mneme",
      vcs = "git",
      default_branch = "main",
      claim_units = [
        "crates/mneme-cli",
        "crates/mneme-desktop",
        "crates/mneme-eval",
        "crates/mneme-notes",
        "crates/mneme-tablet",
        "crates/mneme-android",
        "sdks",
        "docs",
        "scripts",
        "tools",
        "workflows",
      ],
      cairn_enabled = true,
      vein_octet_enabled = true,
      mneme_enabled = true,
      mantle_native = false,
      tier = "factory",
    },
    {
      repo = "OnixResearch/onixos",
      vcs = "git",
      default_branch = "main",
      claim_units = [
        "cli",
        "modules",
        "lib",
        "schemas",
        "cairn-policy",
        "docs",
        "evidence",
        "scripts",
        "tests",
        "tla",
        "tools",
        "verification",
      ],
      cairn_enabled = true,
      vein_octet_enabled = false,
      mneme_enabled = false,
      mantle_native = false,
      tier = "core-infra",
    },
    {
      repo = "OnixResearch/kiln-cockpit-gui",
      vcs = "jj",
      default_branch = "main",
      claim_units = [
        "src/blueprint",
        "src/client",
        "src/core",
        "src/probe",
        "src/shell",
        "src/theme",
        "src/tty",
        "src/views",
        "web",
        "workflows",
      ],
      cairn_enabled = false,
      vein_octet_enabled = false,
      mneme_enabled = false,
      mantle_native = false,
      tier = "ui",
    },
  ],
} | ProjectsManifest
