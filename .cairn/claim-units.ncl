# Claim units for OnixResearch/kiln2.
# Used by Kiln claim-fence coordination to keep parallel edits disjoint.
{
  schema = "kiln.claim-units.v1",
  repo = "OnixResearch/kiln2",
  units = [
    { id = "kiln-domain", paths = ["crates/kiln-domain/**"] },
    { id = "kiln-aspen-actors", paths = ["crates/kiln-aspen-actors/**"] },
    { id = "kiln-lattice-compiler", paths = ["crates/kiln-lattice-compiler/**"] },
    { id = "kiln-projections", paths = ["crates/kiln-projections/**"] },
    { id = "kiln-forge-github", paths = ["crates/kiln-forge-github/**"] },
    { id = "kiln-forge-radicle", paths = ["crates/kiln-forge-radicle/**"] },
    { id = "kiln-cli", paths = ["crates/kiln-cli/**"] },
    { id = "kiln-conformance", paths = ["crates/kiln-conformance/**"] },
    { id = "contracts-and-checks", paths = ["contracts/**", "checks/**", "verification/**"] },
    { id = "tooling-and-workflows", paths = ["workflows/**", "scripts/**", "mantle*.ncl", "Cargo.toml"] },
  ],
}
