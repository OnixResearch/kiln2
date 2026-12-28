# Lattice-native CI verification DAG for OnixResearch/kiln2.
#
# Replaces legacy GitHub Actions YAML with a typed, content-addressed Lattice workflow.
# Verified with:
#   lattice lint workflows/ci-verify.ncl --strict
#   lattice plan workflows/ci-verify.ncl
#   lattice sim workflows/ci-verify.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-ci-verify",
    description = "Mantle-native, Aspen-backed, Lattice-orchestrated full verification DAG for OnixResearch/kiln2.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "mantle-triad-devshell" 0 180,
    prelude.shell_node 2 "no-std-cores" 260 40,
    prelude.shell_node 3 "workspace-tests-and-parity" 260 140,
    prelude.shell_node 4 "strict-clippy-and-audit" 260 240,
    prelude.shell_node 5 "vein-octet-and-formal" 520 140,
    prelude.shell_node 6 "cairn-validate" 260 340,
    prelude.shell_node 7 "mneme-check" 260 440,
    prelude.merge_node 8 "merge-ci-settled" 780 180 ["no_std", "tests", "clippy_audit", "formal", "cairn", "mneme"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 11, target = 30 },
    { source = 11, target = 40 },
    { source = 11, target = 60 },
    { source = 11, target = 70 },
    { source = 31, target = 50 },
    { source = 21, target = 80 },
    { source = 31, target = 81 },
    { source = 41, target = 82 },
    { source = 51, target = 83 },
    { source = 61, target = 84 },
    { source = 71, target = 85 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "nu scripts/mantle_shell.nu --check",
    prelude.shell_cfg 2 180 "nu scripts/mantle_shell.nu --exec cargo check -p kiln-domain -p kiln-aspen-actors --no-default-features --locked",
    prelude.shell_cfg 3 300 "nu scripts/mantle_shell.nu --exec cargo test --workspace --locked",
    prelude.shell_cfg 4 300 "nu scripts/mantle_shell.nu --exec cargo clippy --workspace --all-targets --locked -- -D warnings",
    prelude.shell_cfg 5 180 "nu scripts/vein_octet_precommit.nu all",
    prelude.shell_cfg 6 60 "cairn validate --root .",
    prelude.shell_cfg 7 60 "mneme check docs/architecture.mneme --strict --json",
    prelude.merge_cfg 8 "settled" ["no_std", "tests", "clippy_audit", "formal", "cairn", "mneme"],
  ],
} | prelude.Workflow
