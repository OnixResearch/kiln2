# Lattice-native Mantle CA Store / 16 KiB Bao-verified streaming & Cairn spec DAG for OnixResearch/kiln2.
#
# Plans a 16 KiB Bao-verified Mantle CA store object with Aspen lease-pin attestation,
# routes on the canonical 16384-byte Bao chunk size, then validates `.cairn/` specs and
# five-pillar triad status in parallel with zero shell glue.
# Verified with:
#   lattice lint workflows/mantle-cas-bao.ncl --strict
#   lattice plan workflows/mantle-cas-bao.ncl
#   lattice sim workflows/mantle-cas-bao.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in

{
  meta = {
    name = "kiln2-mantle-cas-bao",
    description = "Mantle CA store 16 KiB Bao manifest planning, Cairn specification validation, and five-pillar triad attestation DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-28T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "plan-bao-cas" 0 180,
    prelude.route_node 2 "route-bao-valid" 260 180 "bao_valid",
    prelude.shell_node 3 "cairn-validate-specs" 520 100,
    prelude.shell_node 4 "triad-five-pillar-status" 520 260,
    prelude.merge_node 5 "merge-bao-cas-settled" 780 180 ["cairn_specs", "triad_status"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 21, target = 40 },
    { source = 31, target = 50 },
    { source = 41, target = 51 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "kiln2 cas-plan --bao-root b3:1111111111111111111111111111111111111111111111111111111111111111 --total-bytes 49152 --store-path /mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2-cas --pull-source blob-ticket-local",
    prelude.cond_cfg 2 "bao_valid" "json_eq:/chunk_bytes=16384",
    prelude.shell_cfg 3 60 "cairn validate --root .",
    prelude.shell_cfg 4 60 "kiln2 triad-status",
    prelude.merge_cfg 5 "settled" ["cairn_specs", "triad_status"],
  ],
} | prelude.Workflow
