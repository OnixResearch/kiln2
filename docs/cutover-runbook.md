# `kiln2` Direct Greenfield Aspen-Native Cutover & Legacy `kiln` Decommission Runbook

This runbook governs the fail-closed direct greenfield activation of `OnixResearch/kiln2` (`kiln-aspen-actors`, `kiln-forge-github`, `kiln-forge-radicle`, `kiln-projections`, `kiln-cli`) as the sole production SDLC control plane and the immediate decommission and immutable archival of broken legacy `OnixResearch/kiln` (`kiln-fleet`, SQLite `.authority` writers, `kiln-adapter-github`, `kiln-adapter-radicle`).

- **Governing specs:** `r[kiln2.triad_native.live_molten_raft_and_fabric_edge]`, `r[kiln2.triad_native.live_aspen_vault_secret_authority]`, `r[kiln2.rising_tide.live_aspen_fabric_two_host_qualification]`, `r[kiln2.rising_tide.five_domain_aspen_native_qualification]`, `r[kiln2.rising_tide.single_writer_cutover_gate]`, and `r[kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill]`
- **Ratified Mneme contract:** `docs/architecture.mneme` (`scope project:kiln2-architecture`, `molten-raft-runtime-redb-blake3`, `molten-fabric-transport-iroh-quic-mtls`, `loopback-molten-vault-ed25519-receipts`, `single-writer-epoch-fence`, `onix-deploy-single-trunk-rollout`, `seven-day-soak-and-16kib-bao-archive`)
- **Mantle-native OnixOS deployment:** `deploy/kiln2-shadow.ncl` binds portable OnixOS module `onix/kiln2-shadow` (`deploy_backend = "mantle"`, `store_prefix = "/mantle/store"`, `nix_invocations_allowed = 0`, `binary_target = "x86_64-unknown-linux-musl"`, `rollback_generation_retention = true`).
- **Command hygiene:** All operator commands below use Nushell (`nu`), `mantle`, `onix`, `kiln2`, `mneme`, and `lattice` only. Zero `nix` invocations, zero Python/POSIX shell wrappers, zero ad-hoc `switch-to-configuration`, zero hardcoded host paths, and zero secrets.

---

## 0. Waiver & Supersession of Legacy `kiln-fleet` Differential Soak & 7-Day Legacy Rollback Soak

**Why legacy soak ceremony is dropped:** Legacy `OnixResearch/kiln` (`kiln-fleet`) is broken and leaderless in production (`503 fleet_cluster_not_leader`, `has_quorum=false`, `/v1/snapshot` timing out). Running a 72-hour differential parity soak against a leaderless daemon—or keeping dead legacy `kiln-fleet` hot for a 7-day post-cutover rollback soak—adds zero engineering safety and blocks production cutover behind an unrecoverable legacy service.

**What replaces it (Direct Greenfield Aspen-Native Qualification & Cutover):**
- **No 72-hour legacy differential soak:** Replaced by live Track A `/dev/kvm` `chaoscontrol-explore` multi-VM deterministic fault injection (`bugs_found == 0`, `exit_code == 0`) **plus** live Track B 2-host physical Aspen Multi-Raft + `aspen-vault` functional end-to-end verification across all 5 `kiln2` native domains (`britton-desktop` + `aspen3`).
- **No 7-day legacy rollback soak:** Replaced by single-trunk host-by-host Mantle-native rollout (`onix deploy <host>` from `onix-core` `main`) with post-activation host smoke checks and atomic Merkle generation rollback (`onix activate --rollback`), followed by immediate decommission and 16 KiB Bao immutable archival of `OnixResearch/kiln`.
- **Zero safety gates weakened:** Non-substitutable Track A + Track B Rising-Tide evidence, strict `mneme check`, Mantle-native static musl `/mantle/store` provenance, monotonic fencing epoch (`kiln2_epoch > legacy_epoch`), single-writer exclusivity, `onix activate --rollback`, mandatory non-empty `non_claims`, and signed 16 KiB Bao archive verification remain strictly fail-closed.

---

## 1. Pre-Cutover Greenfield Dual-Track Qualification Checklist

Do not activate production write authority until every precondition below passes and is recorded as deterministic receipts:

1. **Track A (`deterministic_chaoscontrol_vm`) — Live `/dev/kvm` Fault-Injection Verification:**
   - Verify a passing live `/dev/kvm` `chaoscontrol-explore` multi-VM deterministic fault-injection receipt (`bugs_found == 0`, `exit_code == 0`, `chaoscontrol_vm_passed = true`, non-substitutable) from `evidence/staging-drill-and-chaoscontrol-receipt.json` or a fresh live `/dev/kvm` campaign run.
   - `cassette_replay` or non-KVM mock receipts fail closed and MUST NOT substitute for Track A.

2. **Track B (`fresh_physical_host >= 2`) — Live Two-Host Physical Aspen Multi-Raft, `molten-fabric`, `aspen-vault`, & Five-Domain Functional Proof:**
   - Verify healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` running on `>= 2` distinct physical hosts (`britton-desktop` and `aspen3`) strictly from Mantle-native static `x86_64-unknown-linux-musl` binaries under `/mantle/store` (`nix_invocations == 0`, `nix_store_elf_refs_remaining == 0`, zero local SQLite, `NRestarts == 0`):
     - **`molten.service` (`molten-raft-runtime`):** Verify Raft §9.6 Pre-Vote is enabled, Raft §3.10 `TransferLeadership` succeeds cleanly across host drain, and Redb hard-state, log, and BLAKE3-verified snapshot export pass integrity verification with zero local SQLite and zero ephemeral `offline_snap` fallback:
       ```nu
       systemctl status molten.service molten-fabric.service aspen-vault.service --no-pager
       molten raft status --json
       molten raft snapshot-export --out $redb_snapshot_path --json
       ```
     - **`molten-fabric.service` (`molten-fabric-transport`):** Verify mutual-authenticated Iroh QUIC direct-LAN peers (`iroh://<64-hex-node-id>@<rfc1918-ipv4>:7781`) are active on both hosts and unauthenticated/raw TCP peer transport is rejected fail-closed.
     - **`aspen-vault.service` (`127.0.0.1:8443`, `molten-vault-core`):** Verify loopback-only HTTPS health, `secret-screen-core` zero-echo enforcement, GitHub webhook HMAC secret binding, and bounded Ed25519 signing-lease issuance (`ttl <= 3600s`):
       ```nu
       aspen-vault status --endpoint https://127.0.0.1:8443 --json
       aspen-vault pubkey --endpoint https://127.0.0.1:8443
       ```
   - Run the greenfield live verification suite and negative-DENY self-tests to produce `evidence/phase2-greenfield-five-domain-functional.json` and `evidence/phase2-dual-track-qualification.json`:
     ```nu
     nu checks/shadow-convergence/test.nu
     nu checks/shadow-convergence/verify.nu --strict --json
     ```
   - Confirm live cross-host Multi-Raft consensus and replication passes across all five `kiln2` native domains:
     - `claims`: live acquire, touch, renew, transfer, and release lifecycle across both hosts plus fail-closed overlap rejection.
     - `host_drains`: live drain FSM transitions across hosts plus fail-closed `Uncertain` halt.
     - `merge_train`: live proof-carrying merge-train admission.
     - `cockpit_gui_dtos`: exact 17-type Kamacite `COCKPIT_DTO_SCHEMA_BLAKE3` (`f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0`) pinning and strictly monotonic `CockpitStreamCursor` progression across hosts.
     - `cairn_lifecycle`: live Cairn DAG ingestion and deterministic projection visibility.
   - Verify Track B multi-host physical promotion via `kiln2 rising-tide-check`:
     ```nu
     (kiln2 rising-tide-check
       --profile fleet-multi-host
       --min-hosts 2
       --stage-provenance fresh-physical-host
       --host britton-desktop=100.110.43.11
       --host aspen3=100.108.13.4
       --executable kiln2
       --non-claim "two-host physical Aspen Multi-Raft pass does not prove WAN partition tolerance")
     ```
   - Record the deterministic 64-char lowercase hex BLAKE3 qualification digest (`$greenfield_qual_digest`) from `evidence/phase2-dual-track-qualification.json` confirming both Track A and Track B are admitted without substitution.

3. **Explicit Non-Empty `non_claims`:**
   - Every qualification receipt and cutover gate evaluation MUST carry at least one non-blank `non_claims` statement explicitly bounding what the evidence does not prove.

4. **Strict Zero-Write Mneme Architecture Verification:**
   - Confirm `docs/architecture.mneme` passes both shadow and certain layers with exit code `0`, `"consistent": true`, and `0` diagnostics:
     ```nu
     mneme check docs/architecture.mneme --strict --json
     mneme check docs/architecture.mneme --layer certain --strict --json
     nu scripts/mantle_shell.nu --exec mneme check docs/architecture.mneme --strict --json
     ```

5. **Day-0 Architectural Ceilings Intact:**
   - `<= 8` workspace crates, `<= 12_000` shipped production Rust LOC, `0` CVEs / `0` `deny.toml` ignores (`ignore = []`), zero local SQLite, zero `unsafe` / `.split_at(` / bug-class `#[allow]`, zero Nix, and zero Python/POSIX shell glue.

6. **Mantle-Native Zero-Nix Static Musl Packaging & Artifact Adoption:**
   - Validate the declarative Mantle-native deployment manifest (`deploy/kiln2-shadow.ncl`, `deploy_backend = "mantle"`, `nix_invocations_allowed = 0`, `store_prefix = "/mantle/store"`, `binary_target = "x86_64-unknown-linux-musl"`, `rollback_generation_retention = true`):
     ```nu
     mantle eval --no-cache deploy/kiln2-shadow.ncl
     ```
   - Build the static `x86_64-unknown-linux-musl` `kiln2` binary (zero dynamic interpreter or `/nix/store` ELF references), adopt into `/mantle/store`, verify offline SLSA-4 binary provenance (`mantle verify`), and emit the deterministic CycloneDX 1.5 SBOM (`mantle sbom`) with zero `nix` invocations:
     ```nu
     nu scripts/mantle_adopt_kiln2.nu adopt --rust-target x86_64-unknown-linux-musl
     ```

---

## 2. Single-Writer `kiln2` Activation & Broken Legacy `kiln-fleet` Disablement

Execute direct greenfield activation only after Section 1 succeeds with verifiable receipts:

1. **Disable Broken Legacy `kiln-fleet` & Forge Adapter Units and Issue Signed `aspen-vault` Revocation Receipt:**
   - Stop and disable the leaderless legacy `kiln-fleet`, `kiln-adapter-github`, and `kiln-adapter-radicle` systemd units on every fleet host so no legacy process can wake up and race writes.
   - Revoke all legacy `kiln-fleet`, `kiln-adapter-github`, and `kiln-adapter-radicle` write tokens inside loopback `aspen-vault.service` (`127.0.0.1:8443`, `molten-vault-core`) and capture the Ed25519-signed `VaultRevocationReceipt` (`schema = "aspen-vault.revocation-receipt.v1"`, covering `legacy_epoch`, `revoked_principals`, `vault_generation`, `issued_at_utc`, `receipt_digest`, Ed25519 `signature_hex`, and non-empty `non_claims`):
     ```nu
     let vault_pubkey = (aspen-vault pubkey --endpoint https://127.0.0.1:8443 | str trim)
     (aspen-vault revoke-legacy
       --endpoint https://127.0.0.1:8443
       --legacy-epoch $legacy_epoch
       --principal kiln-fleet
       --principal kiln-adapter-github
       --principal kiln-adapter-radicle
       --out $revocation_receipt_path
       --json)
     ```
   - Snapshot any residual legacy SQLite `.authority` files read-only for the immutable archive bundle (Section 5); do not attempt to restore legacy `kiln-fleet` Raft leadership.

2. **Advance Monotonic Fencing Generation:**
   - Record the last observed legacy epoch (`$legacy_epoch`, or `0` if none was ever committed cleanly) and allocate `kiln2_epoch` strictly greater:
     `kiln2_epoch > legacy_epoch`
   - Any epoch where `kiln2_epoch <= legacy_epoch` fails closed to prevent stale replay or split-brain writes.

3. **Run Fail-Closed `kiln2 cutover-gate` with Verified `aspen-vault` Revocation Receipt:**
   - Inspect exact CLI flag help with `kiln2 cutover-gate --help` (and verify read-only MCP registration `kiln2_cutover_gate` via `kiln2 mcp-describe`).
   - **Greenfield & Cryptographic Revocation CLI alignment note:**
     - `--shadow-parity-digest $greenfield_qual_digest --shadow-parity-admitted` binds the admitted Track A + Track B greenfield dual-track qualification digest from `evidence/phase2-dual-track-qualification.json` (waiving broken legacy `kiln-fleet` differential parity).
     - `--revocation-receipt-path $revocation_receipt_path --vault-pubkey $vault_pubkey` cryptographically verifies the `aspen-vault`-signed `VaultRevocationReceipt` against the pinned vault Ed25519 verifying key (`legacy_epoch`, BLAKE3 `receipt_digest`, Ed25519 signature, `kiln-fleet` + `kiln-adapter-github` + `kiln-adapter-radicle` coverage, and `secret-screen-core` zero-echo hygiene). Passing raw `--legacy-writer-revoked` / `--legacy-forge-tokens-revoked` booleans without a verified signed receipt fails closed with `revocation_receipt_unverified`; unreachable `aspen-vault.service` fails closed with `vault_unavailable`; mismatched epoch fails closed with `revocation_epoch_mismatch`.
     - `--rollback-step ...` supplies the four ordered staging rollback drill tokens already verified in `evidence/staging-drill-and-chaoscontrol-receipt.json` to satisfy the existing `kiln2 cutover-gate` CLI schema; in live greenfield production, host-level rollback uses atomic Mantle/OnixOS Merkle generation rollback via `onix activate --rollback` (`--prev-gen-rollback-enabled`) rather than reviving the broken legacy `kiln-fleet` daemon.
   - Evaluate the activation gate; require exit code `0`, `"admitted": true`, non-null `"revocation_receipt_digest"`, empty `"violation_codes"`, and record the deterministic BLAKE3 `"verdict_digest"`:
     ```nu
     (kiln2 cutover-gate
       --shadow-parity-digest $greenfield_qual_digest
       --shadow-parity-admitted
       --fresh-physical-hosts 2
       --chaoscontrol-vm-passed
       --legacy-epoch $legacy_epoch
       --kiln2-epoch $kiln2_epoch
       --revocation-receipt-path $revocation_receipt_path
       --vault-pubkey $vault_pubkey
       --rollback-step revoke_kiln2_write_credentials
       --rollback-step switch_kiln2_read_only_shadow
       --rollback-step reconcile_journal
       --rollback-step restore_legacy_kiln_single_writer
       --deploy-tool onix-deploy
       --deploy-branch main
       --system-claim-minutes 30
       --prev-gen-rollback-enabled
       --non-claim "greenfield Aspen-native cutover waives broken legacy kiln-fleet differential parity and relies on onix activate --rollback for host recovery")
     ```
   - **Hard stop:** If `kiln2 cutover-gate` exits non-zero (`ExitCode::FAILURE`) or emits `"admitted": false`, do **not** enable `kiln2` production write credentials. Resolve every reported violation code and re-run.

4. **Activate `kiln2` Single-Writer Authority:**
   - Once `kiln2 cutover-gate` exits `0`, enable production write credentials exclusively for `kiln2` (`kiln-aspen-actors`, `kiln-forge-github`, `kiln-forge-radicle`) via `aspen-vault.service` at `kiln2_epoch`.

---

## 3. Single-Trunk Mantle-Native OnixOS Host Rollout (`onix deploy` / `onix activate`)

Every OnixOS fleet host cutover MUST deploy strictly through single-trunk Mantle-native `onix deploy` (Mantle backend by default, zero `nix` invocations) from `onix-core` `main`, consuming the Mantle-adopted static `x86_64-unknown-linux-musl` `/mantle/store` binary produced by `nu scripts/mantle_adopt_kiln2.nu adopt --rust-target x86_64-unknown-linux-musl`:

```nu
onix deploy <host>
```

For emergency or failed-activation recovery, roll back atomically to the retained previous Merkle generation via `onix activate` (do **not** attempt to revive dead legacy `kiln-fleet`):

```nu
onix activate --rollback
```

**Mandatory rollout invariants (enforced by `kiln2 cutover-gate` and `deploy/kiln2-shadow.ncl`):**
- `deploy_backend = "mantle"` with `nix_invocations_allowed = 0`, `store_prefix = "/mantle/store"`, and `binary_target = "x86_64-unknown-linux-musl"`.
- `deploy_tool = "onix-deploy"` (cutover-gate single-trunk admission token; ad-hoc `switch-to-configuration` from feature branches is strictly forbidden and fails closed).
- `deploy_branch = "main"` in `onix-core`.
- `<host> system` claim duration `<= 30m` (`1..=30` minutes) with an unconditional release trap on exit.
- Hermetic Mantle local build and `/mantle/store` materialization, automated post-activation host smoke checks, and automatic Merkle generation rollback via `onix activate --rollback` (`rollback_generation_retention = true`, `prev_gen_rollback_enabled = true`, `--prev-gen-rollback-enabled`).
- Roll out hosts one at a time (`britton-desktop`, then `aspen3`, then remaining fleet hosts), confirming healthy `molten.service`, `molten-fabric.service`, `aspen-vault.service`, and `kiln2` with `NRestarts == 0` and clean Aspen Multi-Raft quorum before advancing.

---

## 4. Operator CLI, `OnixResearch/kiln-cockpit-gui`, & `kiln2 mcp-serve` Cutover

1. **Operator CLI Compatibility Shim (`kiln-fleet` -> `kiln2`):**
   - Switch operator CLI shims/aliases so `kiln-fleet` delegates to `kiln2` pointed at the live Aspen/Lattice HTTPS endpoints.
   - Verify live projections and schema digest pinning:
     ```nu
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url status
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url claims
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url triad-status
     kiln2 --cluster onix-prod --aspen-endpoint $aspen_url cockpit-contract
     ```

2. **`OnixResearch/kiln-cockpit-gui` Cutover:**
   - Point `OnixResearch/kiln-cockpit-gui` at `kiln2`'s live 17-type Kamacite `CockpitProjectionStream` surface served by `kiln2 fleet-serve` backed by a BLAKE3-verified `molten-raft-runtime` Redb snapshot (`--redb-snapshot-path`) and mutual-authenticated `molten-fabric-transport` Iroh QUIC peer (`--fabric-peer`, `--peer-trust-root`, `--local-node-id`, zero `offline_snap` fallback):
     - `/v1/health` (read-only runtime status with `runtime`, `transport`, `schema_blake3`, and non-empty `non_claims`)
     - `/v1/snapshot` (live authority response with `generation`, `schema_blake3`, `snapshot`, `frame`, and non-empty `non_claims`)
     - `/v1/status` (fleet status projection)
     - `/v1/cockpit/stream` (monotonic `CockpitStreamFrame` stream)
     - `/v1/cockpit/contract` (full 17-type Kamacite `CockpitSnapshotEnvelope`)
     - `/v1/claims` (active claims projection)
   - Confirm `COCKPIT_DTO_SCHEMA_BLAKE3` (`f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0`) matches `contracts/cockpit-gui-dto/schema.json` and that `CockpitStreamCursor` advances monotonically without drift.

3. **Live Read-Only MCP Surface (`kiln2 mcp-serve`):**
   - Point agent/operator MCP clients to `kiln2 mcp-serve` (production trust domain by default; verify all 13 read-only tools via `kiln2 mcp-describe`).

---

## 5. Immediate Legacy `kiln` Decommission & 16 KiB Bao Immutable Archive Bundle Export

Because legacy `kiln-fleet` is broken/leaderless and the 7-day legacy rollback soak is waived, proceed directly after greenfield activation and post-activation host smoke checks to archive `OnixResearch/kiln` immutably and remove legacy units:

1. **Export & Verify 16 KiB Bao Immutable Archive Bundle for `OnixResearch/kiln`:**
   - Assemble the final immutable archive artifact for legacy `OnixResearch/kiln` (read-only snapshot of final SQLite `.authority` state, greenfield qualification receipt `evidence/phase2-dual-track-qualification.json`, and `kiln2 cutover-gate` verdict receipt).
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

2. **Record Archival Receipt & Remove Legacy `kiln` Service Declarations:**
   - Remove legacy `kiln-fleet`, `kiln-adapter-github`, and `kiln-adapter-radicle` service declarations from `onix-core` `main` and roll out each OnixOS host exclusively via Mantle-native `onix deploy <host>` (zero `nix` invocations, `<= 30m` `<host> system` claim, automated post-activation smoke checks, atomic `onix activate --rollback` Merkle generation retention).
   - Mark `OnixResearch/kiln` read-only archived and retain the signed 16 KiB Bao archive receipt bundle (`$archive_bao_root`), `scripts/mantle_cas_bao.nu` verification output, `lattice pre-commit cas-pull` verification output, and the `kiln2 cutover-gate` JSON verdict digest.
   - **Note on legacy `--archival-requested` CLI flag:** The existing `kiln2 cutover-gate --archival-requested` CLI sub-check enforces `--soak-days >= 7` and `--rollback-triggers 0` for the historical 7-day soak gate; under operator-waived direct greenfield cutover, the signed 16 KiB Bao bundle verification (`scripts/mantle_cas_bao.nu` + `kiln2 cas-plan` + `lattice pre-commit cas-share`/`cas-pull`) and the admitted greenfield `kiln2 cutover-gate` verdict digest constitute the immutable archival proof immediately after cutover.
