#![forbid(unsafe_code)]
//! Thin operator CLI (`kiln2`) over `kiln-projections`, `kiln-aspen-actors`, and `kiln-lattice-compiler`.
mod commands;
mod hotpath_cli;
mod iroh_transport;
mod mcp;
mod ouroboros_daemon;
mod server;
mod telemetry;
mod vault;

use std::io;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use kiln_aspen_actors::{SdlcDataspaceActor, SdlcDataspaceSnapshot};
use kiln_projections as proj;
use serde::Serialize;

use crate::commands::{self as cmd, map_match};

#[derive(Debug, Parser)]
#[command(name = "kiln2", version)]
struct Cli {
    #[arg(long, default_value = "onix-prod", global = true)]
    cluster: String,
    #[command(flatten)]
    live: server::LiveEndpoints,
    #[command(subcommand)]
    command: Command,
}
macro_rules! subcmd { ($name:ident { $($body:tt)* }) => { #[derive(Debug, Subcommand)] enum $name { $($body)* } }; }
subcmd! {
    Command {
        Status, Claims, DrainPlan(cmd::DrainPlanArgs), TrainCompile(cmd::TrainCompileArgs), CockpitContract,
        RisingTideCheck(cmd::RisingTideCheckArgs), OuroborosCheck(cmd::OuroborosCheckArgs), OracleReceipt(cmd::OracleReceiptArgs), CasPlan(cmd::CasPlanArgs),
        RsiGate(cmd::RsiGateArgs), CairnBuildGate(cmd::CairnBuildGateArgs), CairnBudget(cmd::CairnBudgetArgs), OuroborosDaemon(ouroboros_daemon::OuroborosDaemonArgs),
        ReviewInversionGate(ouroboros_daemon::ReviewInversionGateArgs),
        CutoverGate(cmd::CutoverGateArgs), EpistemicCockpit(cmd::EpistemicCockpitArgs), CockpitSteer(cmd::CockpitSteerArgs), TriadStatus, McpDescribe, McpServe { #[arg(long)] dev_domain: bool, #[arg(long)] shadow_readonly: bool }, FleetServe(Box<server::FleetServerConfig>), VaultVerify(vault::VaultVerifyArgs), PqcVerify(vault::PqcVerifyArgs), CapMint(vault::CapMintArgs), DeployCapMint(cmd::DeployCapMintArgs), UdsReq(vault::UdsReqArgs), IrohRpc(iroh_transport::IrohRpcArgs), EventBus(hotpath_cli::EventBusArgs), ProllyGc(hotpath_cli::ProllyGcArgs), SiliconRoute(hotpath_cli::SiliconRouteArgs), AutonomousFsm(hotpath_cli::AutonomousFsmArgs), TrainDispatch { #[arg(long)] input: String }, ComputePlace { #[arg(long)] input: String }, ChangeList { #[arg(long, default_value = "/run/kiln2/kiln2.sock")] socket: String }, ChangeDecide { #[arg(long)] change_id: String, #[arg(long)] decision: String, #[arg(long)] operator_id: String, #[arg(long)] expected_head_digest: String, #[arg(long)] note: Option<String>, #[arg(long, default_value = "/run/kiln2/kiln2.sock")] socket: String },
    }
}
cmd::plain_struct! { DispatchOutput { stdout: String, exit_code: ExitCode } }
cmd::def_fns! {
    fn out<T: Serialize>(v: &T, ok: bool) -> Result<DispatchOutput, cmd::CliError> { Ok(cmd::mk! { DispatchOutput { stdout: serde_json::to_string_pretty(v)?, exit_code: if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE } } }) }
    fn snap(l: &server::LiveEndpoints, c: &str) -> Result<SdlcDataspaceSnapshot, cmd::CliError> { if l.is_live() { return server::FleetTransportClient::new(l.clone(), 1)?.fetch_snapshot(c); } Ok(SdlcDataspaceActor::new(c, "kiln2-cli", 1)?.snapshot()) }
    fn main() -> ExitCode { map_match! { dispatch(Cli::parse()) => { Ok(o) => { if !o.stdout.is_empty() { println!("{}", o.stdout); } o.exit_code }, Err(e) => { eprintln!("kiln2 error: {e}"); ExitCode::FAILURE } } } }
    fn dispatch(cli: Cli) -> Result<DispatchOutput, cmd::CliError> {
        use mcp::McpTrustDomain::{DevEphemeral, Production};
        let (l, c) = (cli.live, cli.cluster);
        map_match! { cli.command => {
            Command::Status => out(&proj::project_fleet_status(&snap(&l, &c)?, &[], &[]), true), Command::Claims => out(&proj::project_claims(&snap(&l, &c)?), true),
            Command::CockpitContract => out(&proj::project_cockpit_envelope(&snap(&l, &c)?, &[], &[], &[]), true), Command::TriadStatus => out(&cmd::triad_status_from_snap(&snap(&l, &c)?), true),
            Command::DrainPlan(a) => out(&cmd::run_drain_plan(a)?, true), Command::TrainCompile(a) => out(&cmd::run_train_compile(a)?, true),
            Command::RisingTideCheck(mut a) => { a.subject_id = c; let p = cmd::run_rising_tide_check(a)?; out(&p, p.promoted) },
            Command::OuroborosCheck(a) => { let v = cmd::run_ouroboros_check(a)?; out(&v, v.decision.is_autonomous_admitted()) },
            Command::OracleReceipt(a) => out(&cmd::run_oracle_receipt(a), true),
            Command::CasPlan(a) => out(&cmd::run_cas_plan(a)?, true), Command::RsiGate(a) => { let v = cmd::run_rsi_gate(a)?; out(&v, v.promoted) },
            Command::CairnBuildGate(a) => { let v = cmd::run_cairn_build_gate(a)?; out(&v, v.admitted) },
            Command::CairnBudget(a) => out(&cmd::run_cairn_budget(&a), true),
            Command::OuroborosDaemon(a) => { let r = ouroboros_daemon::run_ouroboros_daemon_cycle(a)?; out(&r, r.admitted()) },
            Command::ReviewInversionGate(a) => { let r = ouroboros_daemon::run_review_inversion_gate(a)?; out(&r, r.admitted()) },
            Command::CutoverGate(a) => { let v = cmd::run_cutover_gate(a); out(&v, v.admitted) },
            Command::EpistemicCockpit(a) => out(&cmd::run_epistemic_cockpit(&snap(&l, &c)?, &a)?, true),
            Command::CockpitSteer(a) => { let dec = cmd::run_cockpit_steer(&c, &a)?; out(&dec, dec.admitted) },
            Command::McpDescribe => out(&cmd::describe_mcp_surface(), true),
            Command::McpServe { dev_domain, shadow_readonly } => { if l.is_live() { server::FleetTransportClient::new(l, 1)?.fetch_snapshot(&c)?; } let dom = if dev_domain { DevEphemeral } else { Production }; let mut st = if shadow_readonly { mcp::McpServerState::new_with_mode(&c, dom, 1, mcp::McpWriteMode::ShadowReadOnly)? } else { mcp::McpServerState::new(&c, dom, 1)? }; st.live_endpoint = std::env::var("KILN2_ENDPOINT").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()); st.live_uds_socket = std::env::var("KILN2_UDS_SOCKET").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).or_else(|| st.live_endpoint.as_deref().filter(|ep| ep.contains(":8096")).map(|_| "/run/kiln2/kiln2.sock".into())); let handled = mcp::run_mcp_stdio_loop(io::stdin().lock(), &mut io::stdout().lock(), &mut st)?; if st.live_endpoint.is_some() { Ok(cmd::mk! { DispatchOutput { stdout: String::new(), exit_code: ExitCode::SUCCESS } }) } else { out(&serde_json::json!({ "handled": handled }), true) } },
            Command::FleetServe(cfg) => out(&server::serve_fleet_http(&cfg, &l, &c)?, true), Command::VaultVerify(a) => out(&vault::run_vault_verify(&a)?, true), Command::PqcVerify(a) => out(&vault::run_pqc_verify(&a)?, true), Command::CapMint(a) => out(&vault::run_cap_mint(&a, &c)?, true), Command::DeployCapMint(a) => out(&cmd::run_deploy_cap_mint(&a)?, true), Command::UdsReq(a) => out(&vault::run_uds_req(&a)?, true),
            Command::IrohRpc(a) => { let (v, ok) = iroh_transport::run_iroh_rpc_cli(&a)?; out(&v, ok) },
            Command::EventBus(a) => { let (v, ok) = hotpath_cli::run_event_bus(&a)?; out(&v, ok) }, Command::ProllyGc(a) => { let (v, ok) = hotpath_cli::run_prolly_gc(&a)?; out(&v, ok) }, Command::SiliconRoute(a) => { let (v, ok) = hotpath_cli::run_silicon_route(&a)?; out(&v, ok) }, Command::AutonomousFsm(a) => { let (v, ok) = hotpath_cli::run_autonomous_fsm(&a); out(&v, ok) },
            Command::TrainDispatch { input } => { let (c, b) = server::eval_train_dispatch_json(&server::read_json_arg(&input)?); Ok(cmd::mk! { DispatchOutput { stdout: b, exit_code: if c == 200 { ExitCode::SUCCESS } else { ExitCode::FAILURE } } }) },
            Command::ComputePlace { input } => { let (c, b) = server::eval_compute_place_json(&server::read_json_arg(&input)?); Ok(cmd::mk! { DispatchOutput { stdout: b, exit_code: if c == 200 { ExitCode::SUCCESS } else { ExitCode::FAILURE } } }) },
            Command::ChangeList { socket } => { let r = vault::run_uds_req(&cmd::mk! { vault::UdsReqArgs { socket, method: "GET".into(), path: "/v1/changes".into(), body: None } })?; out(r.get("body").unwrap_or(&r), r.get("status").and_then(serde_json::Value::as_u64) == Some(200)) },
            Command::ChangeDecide { change_id, decision, operator_id, expected_head_digest, note, socket } => { let b = serde_json::json!({ "change_id": change_id, "decision": decision, "operator_id": operator_id, "expected_head_digest": expected_head_digest, "note": note }).to_string(); let r = vault::run_uds_req(&cmd::mk! { vault::UdsReqArgs { socket, method: "POST".into(), path: "/v1/changes/decide".into(), body: Some(b) } })?; out(r.get("body").unwrap_or(&r), r.get("status").and_then(serde_json::Value::as_u64) == Some(200)) },
        } }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_domain::{Blake3Hex64, OuroborosDecision, OuroborosVerdict};
    use kiln_projections::RisingTideMandateProjection;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn cli_rising_tide_check_passes_and_exits_zero() -> TestResult {
        let cli = Cli::try_parse_from([
            "kiln2",
            "rising-tide-check",
            "--profile",
            "fleet-multi-host",
            "--min-hosts",
            "2",
            "--stage-provenance",
            "fresh-physical-host",
            "--host",
            "aspen1=10.42.0.11",
            "--host",
            "aspen2=10.42.0.12",
            "--non-claim",
            "two-host check does not prove WAN partition tolerance",
            "--executable",
            "kiln2",
        ])?;
        let output = dispatch(cli)?;
        assert_eq!(output.exit_code, ExitCode::SUCCESS);
        let parsed: RisingTideMandateProjection = serde_json::from_str(&output.stdout)?;
        assert!(parsed.promoted);
        assert_eq!(parsed.violation_count, 0);
        assert!(parsed.mantle_native);
        Ok(())
    }

    #[test]
    fn cli_rising_tide_check_denies_cassette_replay_and_bash() -> TestResult {
        let cli = Cli::try_parse_from([
            "kiln2",
            "rising-tide-check",
            "--profile",
            "fleet-multi-host",
            "--min-hosts",
            "2",
            "--stage-provenance",
            "cassette-replay",
            "--host",
            "aspen1=10.42.0.11",
            "--host",
            "aspen2=10.42.0.12",
            "--non-claim",
            "cassette replay cannot substitute for live physical hosts",
            "--executable",
            "kiln2",
        ])?;
        let output = dispatch(cli)?;
        assert_eq!(output.exit_code, ExitCode::FAILURE);

        let bash_cli = Cli::try_parse_from([
            "kiln2",
            "rising-tide-check",
            "--profile",
            "fleet-multi-host",
            "--min-hosts",
            "2",
            "--stage-provenance",
            "fresh-physical-host",
            "--host",
            "aspen1=10.42.0.11",
            "--host",
            "aspen2=10.42.0.12",
            "--non-claim",
            "shell glue must be denied",
            "--executable",
            "bash",
        ])?;
        let bash_out = dispatch(bash_cli)?;
        assert_eq!(bash_out.exit_code, ExitCode::FAILURE);
        Ok(())
    }

    #[test]
    fn cli_ouroboros_check_admits_clean_and_blocks_tcb_and_circuit() -> TestResult {
        let trusted = Blake3Hex64::hash_bytes(b"kiln2-gen-1").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"kiln2-gen-2").to_wire();
        let ok_cli = Cli::try_parse_from([
            "kiln2",
            "ouroboros-check",
            "--channel",
            "ouroboros/fix-1",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &candidate,
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?;
        let ok_out = dispatch(ok_cli)?;
        assert_eq!(ok_out.exit_code, ExitCode::SUCCESS);
        let parsed: OuroborosVerdict = serde_json::from_str(&ok_out.stdout)?;
        assert_eq!(parsed.decision, OuroborosDecision::AutonomousMergeAdmitted);

        let tcb_cli = Cli::try_parse_from([
            "kiln2",
            "ouroboros-check",
            "--channel",
            "ouroboros/fix-1",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &candidate,
            "--changed",
            "deny.toml",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?;
        assert_eq!(dispatch(tcb_cli)?.exit_code, ExitCode::FAILURE);

        let circuit_cli = Cli::try_parse_from([
            "kiln2",
            "ouroboros-check",
            "--channel",
            "ouroboros/fix-1",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &candidate,
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--prior-attempts",
            "2",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?;
        assert_eq!(dispatch(circuit_cli)?.exit_code, ExitCode::FAILURE);
        Ok(())
    }

    #[test]
    fn cli_cas_plan_triad_status_and_mcp_describe_enforce_pillars() -> TestResult {
        let bao_root = Blake3Hex64::hash_bytes(b"kiln2-cas-bao-root").to_wire();
        let cas_cli = Cli::try_parse_from([
            "kiln2",
            "cas-plan",
            "--bao-root",
            &bao_root,
            "--total-bytes",
            "49152",
            "--store-path",
            "/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2-cas",
            "--pull-source",
            "blob-ticket-local",
        ])?;
        let cas_out = dispatch(cas_cli)?;
        assert_eq!(cas_out.exit_code, ExitCode::SUCCESS);
        let plan: kiln_domain::BaoCasPlan = serde_json::from_str(&cas_out.stdout)?;
        assert_eq!(plan.chunk_bytes, 16_384);
        assert_eq!(plan.chunk_count, 3);

        let triad_out = dispatch(Cli::try_parse_from(["kiln2", "triad-status"])?)?;
        assert_eq!(triad_out.exit_code, ExitCode::SUCCESS);
        let triad: cmd::TriadStatusReport = serde_json::from_str(&triad_out.stdout)?;
        assert_eq!(triad.bao_chunk_bytes, 16_384);
        assert_eq!(triad.lattice_workflows.len(), 9);

        let mcp_out = dispatch(Cli::try_parse_from(["kiln2", "mcp-describe"])?)?;
        assert_eq!(mcp_out.exit_code, ExitCode::SUCCESS);
        let mcp: cmd::McpSurfaceDescriptor = serde_json::from_str(&mcp_out.stdout)?;
        assert_eq!(mcp.tools.len(), 15);
        assert!(mcp.tools.iter().all(|t| t.read_only));
        Ok(())
    }

    #[test]
    fn cli_rsi_cairn_and_ouroboros_daemon_subcommands_preserve_contracts() -> TestResult {
        let trusted = Blake3Hex64::hash_bytes(b"daemon-trusted-gen").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"daemon-candidate-gen").to_wire();
        let receipt = Blake3Hex64::hash_bytes(b"daemon-cairn-receipt").to_wire();
        let holdout = Blake3Hex64::hash_bytes(b"rsi-holdout-root").to_wire();
        let stage = Blake3Hex64::hash_bytes(b"rsi-stage-root").to_wire();

        let rsi = dispatch(Cli::try_parse_from([
            "kiln2",
            "rsi-gate",
            "--campaign-tag",
            "rsi-01",
            "--channel",
            "ouroboros/rsi-01",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &candidate,
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--holdout-bao-root",
            &holdout,
            "--stage1-bao-root",
            &stage,
            "--stage2-bao-root",
            &stage,
            "--mutant-kill-bps",
            "10000",
            "--baseline-loc",
            "11500",
            "--candidate-loc",
            "11400",
            "--baseline-p95",
            "450",
            "--candidate-p95",
            "400",
            "--octet-no-weaker-drift",
            "--sealed-holdout-passed",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?)?;
        assert_eq!(rsi.exit_code, ExitCode::SUCCESS);

        let cairn = dispatch(Cli::try_parse_from([
            "kiln2",
            "cairn-build-gate",
            "--change-id",
            "fix-views",
            "--channel",
            "ouroboros/cairn-fix-views",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &candidate,
            "--cairn-receipt",
            &receipt,
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--footprint",
            "crates/kiln-projections/",
            "--merge-safety-passed",
            "--contracts-verified",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?)?;
        assert_eq!(cairn.exit_code, ExitCode::SUCCESS);

        let daemon = dispatch(Cli::try_parse_from([
            "kiln2",
            "ouroboros-daemon",
            "--change-id",
            "fix-views",
            "--channel",
            "ouroboros/cairn-fix-views",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &candidate,
            "--cairn-receipt",
            &receipt,
            "--footprint",
            "crates/kiln-projections/",
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--merge-safety-passed",
            "--contracts-verified",
            "--bao-attestation-verified",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?)?;
        assert_eq!(daemon.exit_code, ExitCode::SUCCESS);
        Ok(())
    }

    #[test]
    fn cli_live_endpoints_and_fleet_serve_fail_closed_without_empty_fallback() -> TestResult {
        for argv in [
            vec![
                "kiln2",
                "--aspen-endpoint",
                "https://aspen.invalid:8443",
                "status",
            ],
            vec![
                "kiln2",
                "--aspen-endpoint",
                "http://aspen.onix.example:8443",
                "cockpit-contract",
            ],
            vec![
                "kiln2",
                "--lattice-endpoint",
                "https://lattice.onix.example:8443",
                "triad-status",
            ],
            vec!["kiln2", "fleet-serve"],
            vec!["kiln2", "fleet-serve", "--shadow-readonly"],
            vec![
                "kiln2",
                "--aspen-endpoint",
                "https://aspen.invalid:8443",
                "mcp-serve",
            ],
        ] {
            let cli = Cli::try_parse_from(argv)?;
            assert!(matches!(dispatch(cli), Err(cmd::CliError::Transport(_))));
        }
        Ok(())
    }

    #[test]
    fn cli_cutover_gate_requires_signed_vault_receipt_and_rejects_raw_booleans() -> TestResult {
        let shadow = Blake3Hex64::hash_bytes(b"cutover-shadow-parity").to_wire();
        let bao = Blake3Hex64::hash_bytes(b"cutover-archive-bao").to_wire();
        let rcpt_json = serde_json::to_string(&vault::tests::valid_test_revocation_receipt())?;
        let base = |tool: &str, epoch: &str, include_receipt: bool| {
            let mut argv = vec![
                "kiln2".to_owned(),
                "cutover-gate".to_owned(),
                "--shadow-parity-digest".to_owned(),
                shadow.clone(),
                "--shadow-parity-admitted".to_owned(),
                "--fresh-physical-hosts".to_owned(),
                "2".to_owned(),
                "--chaoscontrol-vm-passed".to_owned(),
                "--legacy-epoch".to_owned(),
                "10".to_owned(),
                "--kiln2-epoch".to_owned(),
                epoch.to_owned(),
                "--deploy-tool".to_owned(),
                tool.to_owned(),
                "--deploy-branch".to_owned(),
                "main".to_owned(),
                "--system-claim-minutes".to_owned(),
                "20".to_owned(),
                "--prev-gen-rollback-enabled".to_owned(),
                "--rollback-step".to_owned(),
                "revoke_kiln2_write_credentials".to_owned(),
                "--rollback-step".to_owned(),
                "switch_kiln2_read_only_shadow".to_owned(),
                "--rollback-step".to_owned(),
                "reconcile_journal".to_owned(),
                "--rollback-step".to_owned(),
                "restore_legacy_kiln_single_writer".to_owned(),
                "--non-claim".to_owned(),
                "cutover gate evaluates signed receipts only".to_owned(),
            ];
            if include_receipt {
                argv.extend([
                    "--revocation-receipt-json".to_owned(),
                    rcpt_json.clone(),
                    "--vault-pubkey".to_owned(),
                    vault::tests::TEST_VAULT_PUBKEY_HEX.to_owned(),
                ]);
            } else {
                argv.extend([
                    "--legacy-writer-revoked".to_owned(),
                    "--legacy-forge-tokens-revoked".to_owned(),
                ]);
            }
            argv
        };

        let ok = dispatch(Cli::try_parse_from(base("onix-deploy", "11", true))?)?;
        assert_eq!(ok.exit_code, ExitCode::SUCCESS);
        let verdict: cmd::SingleWriterCutoverVerdict = serde_json::from_str(&ok.stdout)?;
        assert!(verdict.admitted);
        assert!(verdict.revocation_receipt_digest.is_some());

        let mut arch_argv = base("onix-deploy", "11", true);
        arch_argv.extend(
            [
                "--archival-requested",
                "--soak-days",
                "7",
                "--rollback-triggers",
                "0",
                "--archive-bao-root",
                &bao,
            ]
            .into_iter()
            .map(str::to_owned),
        );
        let arch_ok = dispatch(Cli::try_parse_from(arch_argv)?)?;
        assert_eq!(arch_ok.exit_code, ExitCode::SUCCESS);

        // Raw booleans without verified signed receipt MUST fail closed!
        let raw_bools = dispatch(Cli::try_parse_from(base("onix-deploy", "11", false))?)?;
        assert_eq!(raw_bools.exit_code, ExitCode::FAILURE);
        let raw_v: cmd::SingleWriterCutoverVerdict = serde_json::from_str(&raw_bools.stdout)?;
        assert!(
            raw_v
                .violation_codes
                .iter()
                .any(|c| c == "revocation_receipt_unverified")
        );

        let bad_tool = dispatch(Cli::try_parse_from(base(
            "switch-to-configuration",
            "11",
            true,
        ))?)?;
        assert_eq!(bad_tool.exit_code, ExitCode::FAILURE);

        let bad_epoch = dispatch(Cli::try_parse_from(base("onix-deploy", "10", true))?)?;
        assert_eq!(bad_epoch.exit_code, ExitCode::FAILURE);
        Ok(())
    }

    fn review_inversion_base_argv(
        change_id: &str,
        footprint: &str,
        changed: &str,
        digests: (&str, &str, &str, &str),
    ) -> Vec<String> {
        let (trusted, cand, rcpt, wf) = digests;
        [
            "kiln2",
            "review-inversion-gate",
            "--change-id",
            change_id,
            "--channel",
            &format!("ouroboros/cairn-{change_id}"),
            "--trusted-gen",
            trusted,
            "--candidate-gen",
            cand,
            "--cairn-receipt",
            rcpt,
            "--workflow-content-hash",
            wf,
            "--footprint",
            footprint,
            "--changed",
            changed,
            "--merge-safety-passed",
            "--contracts-verified",
            "--bao-attestation-verified",
            "--differential-parity-passed",
            "--rising-tide-promoted",
            "--nickel-contracts-passed",
            "--octet-pure-core-passed",
            "--vein-drift-passed",
            "--deny-bans-passed",
            "--mneme-strict-passed",
            "--non-claim",
            "does not replace multi-host Rising-Tide runs",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn cli_review_inversion_gate_routes_non_tcb_and_hash_bound_tcb_deterministically() -> TestResult
    {
        let trusted = Blake3Hex64::hash_bytes(b"ri-trusted-gen").to_wire();
        let cand_dig = Blake3Hex64::hash_bytes(b"ri-candidate-gen");
        let rcpt_dig = Blake3Hex64::hash_bytes(b"ri-cairn-receipt");
        let wf_dig = Blake3Hex64::hash_bytes(b"ri-workflow-hash");
        let diff_dig = Blake3Hex64::hash_bytes(b"ri-tcb-diff");
        let target = ouroboros_daemon::compute_tcb_approval_target_digest(
            cand_dig,
            rcpt_dig,
            diff_dig,
            wf_dig,
            &["deny.toml".to_owned()],
        );
        let (cand, rcpt, wf, diff, tgt) = (
            cand_dig.to_wire(),
            rcpt_dig.to_wire(),
            wf_dig.to_wire(),
            diff_dig.to_wire(),
            target.to_wire(),
        );
        let digs = (trusted.as_str(), cand.as_str(), rcpt.as_str(), wf.as_str());

        let non_tcb_argv = review_inversion_base_argv(
            "fix-views",
            "crates/kiln-projections/",
            "crates/kiln-projections/src/views.rs",
            digs,
        );
        let non_tcb = dispatch(Cli::try_parse_from(non_tcb_argv)?)?;
        assert_eq!(non_tcb.exit_code, ExitCode::SUCCESS);
        let parsed_non_tcb: ouroboros_daemon::ReviewInversionReceipt =
            serde_json::from_str(&non_tcb.stdout)?;
        assert!(parsed_non_tcb.admitted());
        assert_eq!(
            parsed_non_tcb.route,
            ouroboros_daemon::ReviewInversionRoute::AutonomousNonTcbLand
        );
        assert!(!parsed_non_tcb.land_argv.is_empty());

        let tcb_argv = |att: &str| {
            let mut argv = review_inversion_base_argv("fix-tcb", "deny.toml", "deny.toml", digs);
            argv.extend(
                [
                    "--tcb-approval",
                    att,
                    "--approval-id",
                    "appr-1",
                    "--approver",
                    "brittonr",
                    "--allowed-approver",
                    "brittonr",
                    "--tcb-diff-digest",
                    &diff,
                    "--approval-target-digest",
                    &tgt,
                ]
                .into_iter()
                .map(str::to_owned),
            );
            argv
        };
        let tcb_human_only = dispatch(Cli::try_parse_from(tcb_argv("human-only"))?)?;
        assert_eq!(tcb_human_only.exit_code, ExitCode::FAILURE);
        let parsed_ho: ouroboros_daemon::ReviewInversionReceipt =
            serde_json::from_str(&tcb_human_only.stdout)?;
        assert!(parsed_ho.land_argv.is_empty());

        let tcb_ok = dispatch(Cli::try_parse_from(tcb_argv("human-with-ban5"))?)?;
        assert_eq!(tcb_ok.exit_code, ExitCode::SUCCESS);
        let parsed_tcb: ouroboros_daemon::ReviewInversionReceipt =
            serde_json::from_str(&tcb_ok.stdout)?;
        assert!(parsed_tcb.admitted());
        assert!(parsed_tcb.tcb_approval_binding.is_some());
        Ok(())
    }

    #[test]
    fn cli_epistemic_cockpit_and_cockpit_steer_enforce_capability_and_shadow_gate() -> TestResult {
        let ep_out = dispatch(Cli::try_parse_from(["kiln2", "epistemic-cockpit"])?)?;
        assert_eq!(ep_out.exit_code, ExitCode::SUCCESS);
        let ef: proj::EpistemicCockpitFrame = serde_json::from_str(&ep_out.stdout)?;
        proj::verify_epistemic_cockpit_frame(&ef, None)?;
        assert_eq!(ef.factory.shadow_parity_diffs.len(), 5);

        let dig = Blake3Hex64::hash_bytes(b"cli-orch-head-1").to_wire();
        let n1 = format!("blake3:{}", Blake3Hex64::hash_bytes(b"cli-n1").to_hex());
        let d2 = format!("blake3:{}", Blake3Hex64::hash_bytes(b"cli-d2").to_hex());
        let tok = format!(
            "aspen.trust.production.v1:onix-prod|5000|{n1}|{d2}|{}",
            server::SCOPE_LATTICE_ORCH
        );
        let req_json = serde_json::json!({
            "capability_token": tok,
            "capability_scope": server::SCOPE_LATTICE_ORCH,
            "target_cluster": "onix-prod",
            "action": {
                "action": "lattice_orchestration_approve",
                "instance_id": "orch-wave11",
                "round": 2,
                "event_head_wire": dig,
                "expected_event_head_wire": dig
            },
            "non_claims": ["cli steering receipt verifies capability binding only"]
        })
        .to_string();

        let ok = dispatch(Cli::try_parse_from([
            "kiln2",
            "cockpit-steer",
            "--now-secs",
            "1000",
            "--request-json",
            &req_json,
        ])?)?;
        assert_eq!(ok.exit_code, ExitCode::SUCCESS);
        let dec: server::OperatorSteeringDecision = serde_json::from_str(&ok.stdout)?;
        assert!(dec.admitted);
        assert_eq!(dec.nix_invocations, 0);

        let denied_shadow = dispatch(Cli::try_parse_from([
            "kiln2",
            "cockpit-steer",
            "--shadow-readonly",
            "--now-secs",
            "1000",
            "--request-json",
            &req_json,
        ])?);
        assert!(denied_shadow.is_err());
        Ok(())
    }

    #[test]
    fn cli_pqc_verify_checks_real_ml_dsa_87_and_hybrid_signatures() -> TestResult {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
        use fips204::ml_dsa_87::KG;
        use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};
        use kiln_domain::{PqcSignatureReceipt, SignatureAlgorithm, ml_dsa_87_key_identity};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("kiln2-pqc-cli-test-{nanos}"));
        fs::create_dir_all(&dir)?;
        let run_cli = |alg: &str,
                       pk: &std::path::Path,
                       sig: &std::path::Path,
                       msg: &str|
         -> Result<DispatchOutput, Box<dyn Error>> {
            let pk_s = pk.to_str().ok_or("non-utf8 pk path")?;
            let sig_s = sig.to_str().ok_or("non-utf8 sig path")?;
            Ok(dispatch(Cli::try_parse_from([
                "kiln2",
                "pqc-verify",
                "--algorithm",
                alg,
                "--public-key-file",
                pk_s,
                "--signature-file",
                sig_s,
                "--message",
                msg,
            ])?)?)
        };

        let message = "kiln2.cli.pqc-verify.v1:wave24-release";
        let (mldsa_key, mldsa_secret) = KG::keygen_from_seed(&[21_u8; 32]);
        let mldsa_verifying = mldsa_key.into_bytes();
        let mldsa_sig = mldsa_secret
            .try_sign_with_seed(&[0_u8; 32], message.as_bytes(), &[])
            .map_err(|_| "ml-dsa-87 sign failed")?;
        let (pk_path, sig_path) = (dir.join("mldsa.pk"), dir.join("mldsa.sig"));
        fs::write(&pk_path, mldsa_verifying)?;
        fs::write(&sig_path, mldsa_sig)?;

        let ok = run_cli("ml-dsa-87", &pk_path, &sig_path, message)?;
        assert_eq!(ok.exit_code, ExitCode::SUCCESS);
        let parsed: PqcSignatureReceipt = serde_json::from_str(&ok.stdout)?;
        assert_eq!(parsed.algorithm, SignatureAlgorithm::MlDsa87);
        assert_eq!(
            parsed.key_identity,
            ml_dsa_87_key_identity(&mldsa_verifying)
        );
        assert!(run_cli("ml-dsa-87", &pk_path, &sig_path, "tampered-payload").is_err());

        let ed_signing = EdSigningKey::from_bytes(&[23_u8; 32]);
        let mut hyb_pk = Vec::from(ed_signing.verifying_key().to_bytes());
        hyb_pk.extend_from_slice(&mldsa_verifying);
        let mut hyb_sig = Vec::from(ed_signing.sign(message.as_bytes()).to_bytes());
        hyb_sig.extend_from_slice(&mldsa_sig);
        let (hyb_pk_path, hyb_sig_path) = (dir.join("hybrid.pk"), dir.join("hybrid.sig"));
        fs::write(&hyb_pk_path, &hyb_pk)?;
        fs::write(&hyb_sig_path, &hyb_sig)?;

        let hybrid_pass = run_cli(
            "hybrid-ed25519-ml-dsa-87",
            &hyb_pk_path,
            &hyb_sig_path,
            message,
        )?;
        assert_eq!(hybrid_pass.exit_code, ExitCode::SUCCESS);
        let hyb_parsed: PqcSignatureReceipt = serde_json::from_str(&hybrid_pass.stdout)?;
        assert_eq!(
            hyb_parsed.algorithm,
            SignatureAlgorithm::HybridEd25519MlDsa87
        );

        let mut bad_hyb_sig = hyb_sig;
        if let Some(b) = bad_hyb_sig.get_mut(100) {
            *b ^= 0xff;
        }
        let bad_hyb_sig_path = dir.join("hybrid-bad.sig");
        fs::write(&bad_hyb_sig_path, &bad_hyb_sig)?;
        assert!(
            run_cli(
                "hybrid-ed25519-ml-dsa-87",
                &hyb_pk_path,
                &bad_hyb_sig_path,
                message,
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn cli_hotpath_subcommands_parse_and_execute_verify_and_fail_closed() -> TestResult {
        let gc = dispatch(Cli::try_parse_from([
            "kiln2",
            "prolly-gc",
            "--verify",
            "--json",
        ])?)?;
        assert_eq!(gc.exit_code, ExitCode::SUCCESS);
        let gc_doc: serde_json::Value = serde_json::from_str(&gc.stdout)?;
        assert_eq!(gc_doc["schema"], kiln_domain::PROLLY_GC_VERIFY_SCHEMA);
        assert_eq!(gc_doc["passed"], true);

        let gc_sub = dispatch(Cli::try_parse_from([
            "kiln2",
            "prolly-gc",
            "verify-gc",
            "--json",
        ])?)?;
        assert_eq!(gc_sub.exit_code, ExitCode::SUCCESS);

        // Negative: forbidden host path fails closed on all three subcommands.
        let bad_ep = format!("http://127.0.0.1:8096/{}alice", concat!("/", "home", "/"));
        assert!(
            dispatch(Cli::try_parse_from([
                "kiln2",
                "event-bus",
                "--endpoint",
                &bad_ep,
                "status"
            ])?)
            .is_err()
        );
        assert!(
            dispatch(Cli::try_parse_from([
                "kiln2",
                "prolly-gc",
                "--endpoint",
                &bad_ep,
                "audit"
            ])?)
            .is_err()
        );
        assert!(
            dispatch(Cli::try_parse_from([
                "kiln2",
                "silicon-route",
                "--endpoint",
                &bad_ep,
                "inventory"
            ])?)
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn cli_autonomous_fsm_subcommands_parse_and_dispatch_end_to_end() -> TestResult {
        let cf = dispatch(Cli::try_parse_from([
            "kiln2",
            "autonomous-fsm",
            "classify-failure",
            "--exit-code",
            "-1",
            "--stderr-tail",
            "Connection refused",
        ])?)?;
        assert_eq!(cf.exit_code, ExitCode::SUCCESS);
        let cf_doc: serde_json::Value = serde_json::from_str(&cf.stdout)?;
        assert_eq!(cf_doc["class"], "infra-retryable");
        assert_eq!(cf_doc["should_quarantine"], false);
        assert_eq!(cf_doc["action"], "retry-same-budget");

        let et = dispatch(Cli::try_parse_from([
            "kiln2",
            "autonomous-fsm",
            "extract-tail",
            "--stdout",
            "Compiling foo\nerror[E0308]: mismatched types",
            "--stderr",
            "",
            "--max-bytes",
            "32",
        ])?)?;
        assert_eq!(et.exit_code, ExitCode::SUCCESS);
        let et_doc: serde_json::Value = serde_json::from_str(&et.stdout)?;
        assert!(
            et_doc["tail"]
                .as_str()
                .is_some_and(|s| s.starts_with("error[E0308]") && s.len() <= 32)
        );

        let cg_ok = dispatch(Cli::try_parse_from([
            "kiln2",
            "autonomous-fsm",
            "canary-gate",
            "--before-samples",
            "10",
            "--before-p95",
            "0",
            "--after-samples",
            "10",
            "--after-p95",
            "400",
            "--after-errors",
            "0",
        ])?)?;
        assert_eq!(cg_ok.exit_code, ExitCode::SUCCESS);
        let cg_ok_doc: serde_json::Value = serde_json::from_str(&cg_ok.stdout)?;
        assert_eq!(cg_ok_doc["verdict"], "promote_leader");
        assert_eq!(cg_ok_doc["passed"], true);

        let cg_fail = dispatch(Cli::try_parse_from([
            "kiln2",
            "autonomous-fsm",
            "canary-gate",
            "--before-samples",
            "10",
            "--before-p95",
            "0",
            "--after-samples",
            "10",
            "--after-p95",
            "400",
            "--after-errors",
            "1",
        ])?)?;
        assert_eq!(cg_fail.exit_code, ExitCode::FAILURE);
        let cg_fail_doc: serde_json::Value = serde_json::from_str(&cg_fail.stdout)?;
        assert_eq!(cg_fail_doc["verdict"], "rollback_metric_regression");
        assert_eq!(cg_fail_doc["passed"], false);

        let b5_ok = dispatch(Cli::try_parse_from([
            "kiln2",
            "autonomous-fsm",
            "ban5-card",
            "--prod-loc-delta",
            "-15",
            "--test-count-delta",
            "0",
            "--clippy-warnings",
            "0",
            "--critic-passed",
            "--tpm2-attested",
        ])?)?;
        assert_eq!(b5_ok.exit_code, ExitCode::SUCCESS);
        let b5_ok_doc: serde_json::Value = serde_json::from_str(&b5_ok.stdout)?;
        assert_eq!(b5_ok_doc["ok"], true);
        assert!(b5_ok_doc["error"].is_null());

        let b5_deny = dispatch(Cli::try_parse_from([
            "kiln2",
            "autonomous-fsm",
            "ban5-card",
            "--prod-loc-delta",
            "10",
            "--test-count-delta",
            "0",
            "--clippy-warnings",
            "0",
            "--critic-passed",
            "--tpm2-attested",
        ])?)?;
        assert_eq!(b5_deny.exit_code, ExitCode::FAILURE);
        let b5_deny_doc: serde_json::Value = serde_json::from_str(&b5_deny.stdout)?;
        assert_eq!(b5_deny_doc["ok"], false);
        assert_eq!(b5_deny_doc["error"], "production growth requires new tests");
        Ok(())
    }

    #[test]
    fn cli_deploy_cap_mint_produces_verifiable_promote_and_flip_tokens() -> TestResult {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("kiln2-deploy-cap-mint-{nanos}"));
        fs::create_dir_all(&dir)?;
        let key_path = dir.join("deploy.key");
        fs::write(&key_path, [0x7bu8; 32])?;
        let key_str = key_path.to_str().ok_or("non-utf8 key path")?;
        let target_b3 = Blake3Hex64::hash_bytes(b"kiln2-w58-release-bin").to_hex();
        let store_dir = "/var/lib/kiln2/releases/w58-kiln2";

        let promote_out = dispatch(Cli::try_parse_from([
            "kiln2",
            "deploy-cap-mint",
            "--signing-key-file",
            key_str,
            "--action",
            "promote-store",
            "--store-dir",
            store_dir,
            "--target-blake3",
            &target_b3,
        ])?)?;
        assert_eq!(promote_out.exit_code, ExitCode::SUCCESS);
        let p_tok: iroh_transport::DeployCapabilityToken =
            serde_json::from_str(&promote_out.stdout)?;
        assert_eq!(p_tok.version, iroh_transport::DEPLOY_CAP_VERSION);
        assert_eq!(p_tok.action, "promote-store");
        assert_eq!(p_tok.store_dir, store_dir);
        assert_eq!(p_tok.target_blake3.as_deref(), Some(target_b3.as_str()));
        let now_ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        assert!(
            iroh_transport::verify_deploy_capability(
                &p_tok,
                "promote-store",
                store_dir,
                Some(&target_b3),
                now_ms,
                std::slice::from_ref(&p_tok.issuer_pubkey_hex),
            )
            .is_ok()
        );

        let flip_out = dispatch(Cli::try_parse_from([
            "kiln2",
            "deploy-cap-mint",
            "--signing-key-file",
            key_str,
            "--action",
            "flip-gen",
            "--store-dir",
            store_dir,
        ])?)?;
        assert_eq!(flip_out.exit_code, ExitCode::SUCCESS);
        let f_tok: iroh_transport::DeployCapabilityToken = serde_json::from_str(&flip_out.stdout)?;
        assert_eq!(f_tok.action, "flip-gen");
        assert!(f_tok.target_blake3.is_none());
        assert!(
            iroh_transport::verify_deploy_capability(
                &f_tok,
                "flip-gen",
                store_dir,
                None,
                now_ms,
                std::slice::from_ref(&f_tok.issuer_pubkey_hex),
            )
            .is_ok()
        );

        // Negative: promote-store without --target-blake3 fails closed.
        let missing_b3 = dispatch(Cli::try_parse_from([
            "kiln2",
            "deploy-cap-mint",
            "--signing-key-file",
            key_str,
            "--action",
            "promote-store",
            "--store-dir",
            store_dir,
        ])?);
        assert!(missing_b3.is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
