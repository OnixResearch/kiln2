# Kiln narrow claim-unit manifest for OnixResearch/kiln2 (schema v1).
# Used by `cairn footprints kiln-claims` and Kiln claim-fence coordination
# to synthesize narrow non-overlapping claim scopes for parallel self-builds.
{
  schema_version = 1,
  units = [
    "crates/*",
    "checks",
    "checks/*",
    "contracts/*",
    "verification/*",
    "workflows",
    "scripts",
    "deploy",
    "evidence",
    "docs",
    ".cairn/changes/*",
    ".cairn/specs/*",
  ],
  generated = [
    "Cargo.lock",
    "mantle.lock",
    "*.generated.json",
  ],
  shared_append = [
    "Cargo.toml",
    "crates/*/src/lib.rs",
  ],
} | {
  schema_version | std.contract.from_predicate (fun value => value == 1),
  units | Array String,
  generated | Array String,
  shared_append | Array String,
}
