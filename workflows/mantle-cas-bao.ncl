# Lattice-native Mantle CA Store / 16 KiB Bao-verified streaming, Aspen native Iroh QUIC
# DAG & CoW VCS sync, and Cairn spec DAG for OnixResearch/kiln2.
#
# Plans a 16 KiB Bao-verified Mantle CA store object with Aspen lease-pin attestation,
# routes on the canonical 16384-byte Bao chunk size, then validates `.cairn/` specs,
# five-pillar triad status, the live 16 KiB Bao / Mantle CAS envelope, and Aspen native
# Iroh QUIC DAG & CoW VCS replication contracts in parallel with zero shell glue.
# Verified with:
#   lattice lint workflows/mantle-cas-bao.ncl --strict
#   lattice plan workflows/mantle-cas-bao.ncl
#   lattice sim workflows/mantle-cas-bao.ncl --all-branches
let prelude = import "./pre-commit-prelude.ncl" in
let contracts = import "../contracts/ouroboros-contracts.ncl" in

{
  meta = {
    name = "kiln2-mantle-cas-bao",
    description = "Mantle CA store 16 KiB Bao manifest planning, live signed cas-share/cas-pull envelope verification, Aspen native Iroh QUIC DAG & CoW VCS sync contract verification, Cairn specification validation, and five-pillar triad attestation DAG.",
    created = "2026-12-28T00:00:00Z",
    modified = "2026-12-29T00:00:00Z",
  },
  nodes = [
    prelude.root_shell_node 1 "plan-bao-cas" 0 180,
    prelude.route_node 2 "route-bao-valid" 260 180 "bao_valid",
    prelude.shell_node 3 "cairn-validate-specs" 520 40,
    prelude.shell_node 4 "triad-five-pillar-status" 520 140,
    prelude.shell_node 5 "verify-cas-envelope" 520 240,
    prelude.shell_node 6 "verify-aspen-dag-sync" 520 340,
    prelude.merge_node 7 "merge-bao-cas-settled" 780 180 ["cairn_specs", "triad_status", "cas_envelope", "aspen_dag_sync"],
  ],
  edges = [
    { source = 11, target = 20 },
    { source = 21, target = 30 },
    { source = 21, target = 40 },
    { source = 21, target = 50 },
    { source = 21, target = 60 },
    { source = 31, target = 70 },
    { source = 41, target = 71 },
    { source = 51, target = 72 },
    { source = 61, target = 73 },
  ],
  configs = [
    prelude.shell_cfg 1 60 "nu scripts/mantle_cas_bao.nu live-cas-plan",
    prelude.cond_cfg 2 "bao_valid" "json_eq:/chunk_bytes=16384",
    prelude.shell_cfg 3 60 "cairn validate --root . --strict",
    prelude.shell_cfg 4 60 "kiln2 triad-status",
    prelude.shell_cfg 5 60 "nu scripts/mantle_cas_bao.nu verify-cas-envelope",
    prelude.shell_cfg 6 60 "nu scripts/aspen_dag_sync.nu verify-contract",
    prelude.merge_cfg 7 "settled" ["cairn_specs", "triad_status", "cas_envelope", "aspen_dag_sync"],
  ],
} | contracts.OuroborosWorkflow
