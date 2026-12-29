# `kiln2` Single-Writer Production Cutover & Legacy `kiln` Archival Runbook

This runbook governs the fail-closed transition from legacy `OnixResearch/kiln` (`kiln-fleet`, SQLite `.authority` writers, `kiln-adapter-github`, `kiln-adapter-radicle`) to `OnixResearch/kiln2` (`kiln-aspen-actors`, `kiln-forge-github`, `kiln-forge-radicle`, `kiln-projections`, `kiln-cli`) as the sole production SDLC control plane.

- **Governing specs:** `r[kiln2.rising_tide.single_writer_cutover_gate]` and `r[kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill]`
- **Ratified Mneme contract:** `docs/architecture.mneme` (`scope project:kiln2-architecture`, `single-writer-epoch-fence`, `onix-deploy-single-trunk-rollout`, `seven-day-soak-and-16kib-bao-archive`)
- **Mantle-native OnixOS deployment:** `deploy/kiln2-shadow.ncl` binds portable OnixOS module `onix/kiln2-shadow` (`deploy_backend = "mantle"`, `store_prefix = "/mantle/store"`, `nix_invocations_allowed = 0`, `binary_target = "x86_64-unknown-linux-musl"`, `shadow_cluster_id = "shadow-onix-prod"`, `shadow_namespace = "shadow/onix-prod"`, `shadow_readonly = true`, `max_requests = 0`).
- **Command hygiene:** All operator commands below use Nushell (`nu`), `mantle`, `onix`, `kiln2`, `mneme`, and `lattice` only. Zero `nix` invocations, zero POSIX shell wrappers, zero ad-hoc `switch-to-configuration`, zero hardcoded host paths, and zero secrets.

---

## 1. Pre-Cutover Qualification Checklist

Do not start Phase 3 until every precondition below is satisfied and archived as deterministic receipts:

1. **Phase 2 Five-Domain Shadow-Parity Receipt & Live Soak Probing:**
   - Run the read-only live 5-domain shadow-parity soak probe across the active shadow hosts (defaults to writing `evidence/phase2-live-five-domain-parity.json`, supports `--out <path>` and `--json`):
     ```nu
     nu scripts/shadow_soak_probe.nu --json
     ```
   - The probe queries both live physical hosts read-only (`kiln-fleet` vs `kiln2-shadow`), computes real systemd elapsed soak duration (`elapsed_soak_seconds` / `elapsed_soak_hours` against the 72-hour requirement), verifies zero external writes, and records a deterministic BLAKE3 `probe_receipt_digest` across all five domains:
     - `claims`
     - `host_drains`
     - `merge_train`
     - `cockpit_gui_dtos`
     - `cairn_lifecycle`
   - Obtain an admitted Phase 2 differential shadow-parity receipt digest (`Blake3Hex64`, 64 lowercase hex characters) proving zero divergence across all five domains and confirm `shadow_parity_admitted = true`.

2. **Dual-Track Rising-Tide Promotion (No Substitution):**
   - **Track A (`fresh_physical_host >= 2`):** Passing multi-host physical qualification across at least two distinct routable physical hosts:
     ```nu
     (kiln2 rising-tide-check
       --profile fleet-multi-host
       --min-hosts 2
       --stage-provenance fresh-physical-host
       --host aspen1=10.42.0.11
       --host aspen2=10.42.0.12
       --executable kiln2
       --non-claim "two-host physical pass does not prove WAN partition tolerance")
     ```
   - **Track B (`deterministic_chaoscontrol_vm`):** Passing deterministic simulation qualification via `chaoscontrol-explore` (`chaoscontrol_vm_passed = true`).
   - Neither track may substitute for the other; `cassette_replay` and `hermetic_local_vm`-only receipts fail closed.

3. **Explicit Non-Empty `non_claims`:**
   - Every qualification and cutover attestation MUST include at least one non-blank `non_claims` statement explicitly bounding what the evidence does not prove.

4. **Strict Zero-Write Mneme Architecture Verification:**
   - Confirm `docs/architecture.mneme` passes both shadow and certain layers with exit code `0`, `"consistent": true`, and `0` diagnostics:
     ```nu
     mneme check docs/architecture.mneme --strict --json
     mneme check docs/architecture.mneme --layer certain --strict --json
     nu scripts/mantle_shell.nu --exec mneme check docs/architecture.mneme --strict --json
     ```

5. **Day-0 Architectural Ceilings Intact:**
   - `<= 8` workspace crates, `<= 12_000` shipped production Rust LOC, `0` CVEs / `0` `deny.toml` ignores, zero `unsafe` / `.split_at(` / bug-class `#[allow]`, and zero forbidden shell glue.

6. **Mantle-Native Zero-Nix Packaging & Portable Shadow Service Module:**
   - Validate the Mantle-native shadow deployment manifest (`deploy/kiln2-shadow.ncl`, referencing portable OnixOS module `onix/kiln2-shadow`, `deploy_backend = "mantle"`, `nix_invocations_allowed = 0`, `store_prefix = "/mantle/store"`, `binary_target = "x86_64-unknown-linux-musl"`, `shadow_cluster_id = "shadow-onix-prod"`, `shadow_namespace = "shadow/onix-prod"`, `shadow_readonly = true`, `read_only_shadow = true`, `max_requests = 0`, `write_credentials_attached = false`, `required_soak_hours = 72`, `required_physical_hosts = 2`, `rollback_generation_retention = true`):
     ```nu
     mantle eval --no-cache deploy/kiln2-shadow.ncl
     ```
   - Keep the Aspen-safe cluster identifier and logical shadow namespace strictly separated:
     - `shadow_cluster_id = "shadow-onix-prod"` (validated `^shadow-[a-z0-9-]+$`, zero `/`, rejecting production `"onix-prod"` and slash-delimited `"shadow/onix-prod"`): passed to `--cluster` and exported as `KILN2_SHADOW_CLUSTER_ID`.
     - `shadow_namespace = "shadow/onix-prod"` (validated `^shadow/.+`): exported as `KILN2_SHADOW_NAMESPACE`.
   - Confirm the portable shadow service launches with the exact read-only longrun flags (and zero write credentials):
     ```nu
     kiln2 --cluster shadow-onix-prod fleet-serve --shadow-readonly --bind 127.0.0.1:8096 --generation 1 --max-requests 0
     ```
   - Build the static musl `kiln2` binary (`--rust-target x86_64-unknown-linux-musl`, zero dynamic interpreter or legacy store ELF references), adopt into Mantle store, verify offline SLSA-4 binary provenance (`mantle verify`), and emit the deterministic CycloneDX 1.5 SBOM (`mantle sbom`) with zero `nix` invocations:
     ```nu
     nu scripts/mantle_adopt_kiln2.nu adopt --rust-target x86_64-unknown-linux-musl
     ```

---

## 2. Mandatory Staging 4-Step Rollback Drill

Before touching any production host or credential, rehearse rollback on staging and record a verified rollback drill receipt. The four steps MUST execute in the **exact order** below:

| Order | Required Step Token | Operator Action & Verification |
| --- | --- | --- |
| 1 | `revoke_kiln2_write_credentials` | Revoke `kiln2` Aspen claim-writer and GitHub/Radicle forge write tokens first; confirm `kiln2` returns write-denied on probe. |
| 2 | `switch_kiln2_read_only_shadow` | Transition `kiln2` actors and adapters into read-only shadow projection mode so no further state mutations can originate from `kiln2`. |
| 3 | `reconcile_journal` | Reconcile the Aspen dataspace journal checkpoint against the legacy SQLite `.authority` journal and verify zero orphaned claims or pending forge deliveries. |
| 4 | `restore_legacy_kiln_single_writer` | Re-enable legacy `kiln-fleet` and legacy forge write tokens only after steps 1–3 complete cleanly; confirm single-writer health checks pass. |

> **Fail-closed safety invariant:** Never execute `restore_legacy_kiln_single_writer` before `revoke_kiln2_write_credentials` and `switch_kiln2_read_only_shadow`. Any missing, extra, or reordered step produces a split-brain dual-writer window and is rejected fail-closed by `kiln2 cutover-gate`.

---

## 3. Phase 3: Single-Writer Claim & Forge Authority Handoff

Execute Phase 3 only after Sections 1 and 2 succeed with verifiable receipts:

1. **Drain & Checkpoint Legacy `kiln`:**
   - Freeze new legacy mutations, record the final legacy fencing epoch (`legacy_epoch`), and export the final SQLite `.authority` checkpoint.

2. **Revoke All Legacy Write Authority:**
   - Revoke legacy `kiln-fleet` claim write authority (`legacy_writer_revoked = true`).
   - Revoke legacy `kiln-adapter-github` and `kiln-adapter-radicle` forge write tokens (`legacy_forge_tokens_revoked = true`).
   - Verify legacy writers reject test mutations before proceeding.

3. **Advance Monotonic Fencing Generation:**
   - Allocate the `kiln2` fencing generation strictly above legacy:
     `kiln2_epoch > legacy_epoch`
   - Any epoch where `kiln2_epoch <= legacy_epoch` fails closed to prevent stale replay or split-brain writes.

4. **Run Fail-Closed `kiln2 cutover-gate`:**
   - Inspect exact CLI flag help with `kiln2 cutover-gate --help` (and verify read-only MCP registration `kiln2_cutover_gate` via `kiln2 mcp-describe`).
   - Evaluate the Phase 3 cutover attestation; require exit code `0`, `"admitted": true`, empty `"violation_codes"`, and record the deterministic BLAKE3 `"verdict_digest"`:
     ```nu
     (kiln2 cutover-gate
       --shadow-parity-digest $shadow_parity_digest
       --shadow-parity-admitted
       --fresh-physical-hosts 2
       --chaoscontrol-vm-passed
       --legacy-writer-revoked
       --legacy-forge-tokens-revoked
       --legacy-epoch $legacy_epoch
       --kiln2-epoch $kiln2_epoch
       --rollback-step revoke_kiln2_write_credentials
       --rollback-step switch_kiln2_read_only_shadow
       --rollback-step reconcile_journal
       --rollback-step restore_legacy_kiln_single_writer
       --deploy-tool onix-deploy
       --deploy-branch main
       --system-claim-minutes 30
       --prev-gen-rollback-enabled
       --non-claim "phase 3 cutover gate does not substitute for the 7-day production soak")
     ```
   - **Hard stop:** If `kiln2 cutover-gate` exits non-zero (`ExitCode::FAILURE`) or emits `"admitted": false`, do **not** activate `kiln2` write credentials. Resolve every reported violation code and re-run.

5. **Activate `kiln2` Single-Writer Authority:**
   - Once `kiln2 cutover-gate` exits `0`, enable write credentials exclusively for `kiln2` (`kiln-aspen-actors`, `kiln-forge-github`, `kiln-forge-radicle`) at `kiln2_epoch`.

---

## 4. Single-Trunk Mantle-Native OnixOS Host Rollout (`onix deploy` / `onix activate`)

Every OnixOS fleet host cutover MUST deploy strictly through single-trunk Mantle-native `onix deploy` (Mantle backend by default, zero `nix` invocations) from `onix-core` `main`, consuming the portable `onix/kiln2-shadow` service module (`deploy/kiln2-shadow.ncl`) and Mantle-adopted static musl `/mantle/store` binary produced by `nu scripts/mantle_adopt_kiln2.nu adopt --rust-target x86_64-unknown-linux-musl`:

```nu
onix deploy <host>
```

For emergency or failed-activation recovery, roll back atomically to the retained previous Merkle generation via `onix activate`:

```nu
onix activate --rollback
```

**Mandatory rollout invariants (enforced by `kiln2 cutover-gate` and `deploy/kiln2-shadow.ncl`):**
- `deploy_backend = "mantle"` with `nix_invocations_allowed = 0`, `store_prefix = "/mantle/store"`, `binary_target = "x86_64-unknown-linux-musl"`, `shadow_cluster_id = "shadow-onix-prod"`, `shadow_namespace = "shadow/onix-prod"`, `shadow_readonly = true`, and `max_requests = 0` (portable `onix/kiln2-shadow` emits only `output.providers.service_management.system_services."kiln2-shadow"` with zero legacy platform leaves).
- `deploy_tool = "onix-deploy"` (cutover-gate single-trunk admission token; ad-hoc `switch-to-configuration` from feature branches is strictly forbidden and fails closed).
- `deploy_branch = "main"` in `onix-core`.
- `<host> system` claim duration `<= 30m` (`1..=30` minutes) with an unconditional release trap on exit.
- Hermetic Mantle local build and `/mantle/store` materialization, automated post-activation host smoke checks, and automatic Merkle generation rollback via `onix activate` (`rollback_generation_retention = true`, `prev_gen_rollback_enabled = true`, `--prev-gen-rollback-enabled`).
- Roll out hosts one at a time, confirming healthy Aspen Multi-Raft quorum and zero smoke-check regressions before advancing to the next host.

---

## 5. CLI Compatibility Shim & `OnixResearch/kiln-cockpit-gui` Cutover

1. **Operator CLI Compatibility Shim (`kiln-fleet` -> `kiln2`):**
   - Switch operator CLI shims/aliases so `kiln-fleet` delegates to `kiln2` pointed at the live Aspen/Lattice HTTPS endpoints.
   - Verify live read projections and schema digest pinning:
     ```nu
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url status
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url claims
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url triad-status
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url cockpit-contract
     ```

2. **`OnixResearch/kiln-cockpit-gui` Cutover:**
   - Point `OnixResearch/kiln-cockpit-gui` at `kiln2`'s live 17-type Kamacite `CockpitProjectionStream` surface served by `kiln2 fleet-serve`:
     - `/v1/snapshot` (live authority response with `generation`, `schema_blake3`, `snapshot`, and `frame`)
     - `/v1/status` (fleet status projection)
     - `/v1/cockpit/stream` (monotonic `CockpitStreamFrame` stream)
     - `/v1/cockpit/contract` (full 17-type Kamacite `CockpitSnapshotEnvelope`)
     - `/v1/claims` (active claims projection)
   - Confirm `COCKPIT_DTO_SCHEMA_BLAKE3` matches `contracts/cockpit-gui-dto/schema.json` and that `CockpitStreamCursor` advances monotonically without drift.

3. **Live Read-Only MCP Surface (`kiln2 mcp-serve`):**
   - Point agent/operator MCP clients to `kiln2 mcp-serve` (production trust domain by default; verify all 13 read-only tools via `kiln2 mcp-describe`).

---

## 6. Phase 4: 7-Day Clean Soak, Legacy `kiln` Decommission & 16 KiB Bao Archive Bundle Export

Do not decommission legacy `kiln` services or archive `OnixResearch/kiln` until Phase 3 has completed a clean production soak:

1. **Verify 7-Day Clean Soak Criteria:**
   - `soak_days >= 7` consecutive production days under `kiln2` single-writer authority.
   - `rollback_triggers == 0` (zero emergency rollbacks, zero split-brain incidents, zero unacknowledged parity/projection regressions).

2. **Export & Verify 16 KiB Bao Immutable Archive Bundle for `OnixResearch/kiln`:**
   - Assemble the final immutable archive artifact for legacy `OnixResearch/kiln` (final checkpoint metadata, cutover verdict receipt, and soak ledger).
   - Compute exact 16 KiB (`16384`-byte) Bao chunk geometry and BLAKE3 root, and verify the local Mantle CAS / signed `cas-share` / `cas-pull` tamper-rejection envelope:
     ```nu
     nu scripts/mantle_cas_bao.nu plan $archive_bundle_path --json
     nu scripts/mantle_cas_bao.nu verify-cas-envelope --json
     (kiln2 cas-plan
       --bao-root $archive_bao_root
       --total-bytes $archive_total_bytes
       --store-path $mantle_archive_store_path)
     ```
   - Publish and verify the signed CAS bundle with Ed25519 signature and exact `--expected-bao-root`:
     ```nu
     lattice pre-commit cas-share --out $shared_bundle --cas-dir $cas_dir --no-serve --sign --json
     (lattice pre-commit cas-pull $shared_bundle
       --out $pulled_bundle
       --cas-dir $verify_cas_dir
       --require-signed
       --trusted-pubkey $signer_pubkey
       --expected-bao-root $archive_bao_root
       --json)
     ```

3. **Run Fail-Closed Phase 4 Archival Gate (`kiln2 cutover-gate --archival-requested`):**
   - Evaluate Phase 4 admission with `soak_days >= 7`, `rollback_triggers == 0`, and the verified 64-char hex `archive_bao_root`:
     ```nu
     (kiln2 cutover-gate
       --archival-requested
       --soak-days 7
       --rollback-triggers 0
       --archive-bao-root $archive_bao_root
       --shadow-parity-digest $shadow_parity_digest
       --shadow-parity-admitted
       --fresh-physical-hosts 2
       --chaoscontrol-vm-passed
       --legacy-writer-revoked
       --legacy-forge-tokens-revoked
       --legacy-epoch $legacy_epoch
       --kiln2-epoch $kiln2_epoch
       --rollback-step revoke_kiln2_write_credentials
       --rollback-step switch_kiln2_read_only_shadow
       --rollback-step reconcile_journal
       --rollback-step restore_legacy_kiln_single_writer
       --deploy-tool onix-deploy
       --deploy-branch main
       --system-claim-minutes 30
       --prev-gen-rollback-enabled
       --non-claim "local Bao archive verification does not prove external cold-storage replication")
     ```
   - Any invocation with `soak_days < 7`, `rollback_triggers > 0`, or a missing/invalid `archive_bao_root` fails closed with non-zero exit code.

4. **Decommission Legacy `kiln` Services & Archive Repository:**
   - Remove legacy `kiln` service declarations from `onix-core` `main` and roll out each OnixOS host exclusively via Mantle-native `onix deploy <host>` (zero `nix` invocations, `<= 30m` `<host> system` claim, post-activation host smoke checks, `onix activate` Merkle generation rollback / `--prev-gen-rollback-enabled`).
   - Mark `OnixResearch/kiln` read-only archived and retain the signed 16 KiB Bao archive receipt bundle and `kiln2 cutover-gate --archival-requested` JSON verdict digest.
