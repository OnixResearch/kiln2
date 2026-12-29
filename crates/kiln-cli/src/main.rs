#![forbid(unsafe_code)]
//! Thin operator CLI (`kiln2`) over `kiln-projections`, `kiln-aspen-actors`, and `kiln-lattice-compiler`.
mod commands;
mod mcp;
mod ouroboros_daemon;
mod server;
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
        RisingTideCheck(cmd::RisingTideCheckArgs), OuroborosCheck(cmd::OuroborosCheckArgs), CasPlan(cmd::CasPlanArgs),
        RsiGate(cmd::RsiGateArgs), CairnBuildGate(cmd::CairnBuildGateArgs), OuroborosDaemon(ouroboros_daemon::OuroborosDaemonArgs),
        CutoverGate(cmd::CutoverGateArgs), TriadStatus, McpDescribe, McpServe { #[arg(long)] dev_domain: bool }, FleetServe(server::FleetServerConfig), VaultVerify(vault::VaultVerifyArgs),
    }
}
cmd::plain_struct! { DispatchOutput { stdout: String, exit_code: ExitCode } }
cmd::def_fns! {
    fn out<T: Serialize>(v: &T, ok: bool) -> Result<DispatchOutput, cmd::CliError> { let exit_code = map_match! { ok => { true => ExitCode::SUCCESS, false => ExitCode::FAILURE } }; Ok(cmd::mk! { DispatchOutput { stdout: serde_json::to_string_pretty(v)?, exit_code } }) }
    fn snap(l: &server::LiveEndpoints, c: &str) -> Result<SdlcDataspaceSnapshot, cmd::CliError> { if l.is_live() { return server::FleetTransportClient::new(l.clone(), 1)?.fetch_snapshot(c); } Ok(SdlcDataspaceActor::new(c, "kiln2-cli", 1)?.snapshot()) }
    fn main() -> ExitCode { map_match! { dispatch(Cli::parse()) => { Ok(o) => { println!("{}", o.stdout); o.exit_code }, Err(e) => { eprintln!("kiln2 error: {e}"); ExitCode::FAILURE } } } }
}
fn dispatch(cli: Cli) -> Result<DispatchOutput, cmd::CliError> {
    use mcp::McpTrustDomain::{DevEphemeral, Production};
    let (l, c) = (cli.live, cli.cluster);
    map_match! { cli.command => {
        Command::Status => out(&proj::project_fleet_status(&snap(&l, &c)?, &[], &[]), true),
        Command::Claims => out(&proj::project_claims(&snap(&l, &c)?), true),
        Command::CockpitContract => out(&proj::project_cockpit_envelope(&snap(&l, &c)?, &[], &[], &[]), true),
        Command::TriadStatus => out(&cmd::triad_status_from_snap(&snap(&l, &c)?), true),
        Command::DrainPlan(a) => out(&cmd::run_drain_plan(a)?, true), Command::TrainCompile(a) => out(&cmd::run_train_compile(a)?, true),
        Command::RisingTideCheck(mut a) => { a.subject_id = c; let p = cmd::run_rising_tide_check(a)?; out(&p, p.promoted) },
        Command::OuroborosCheck(a) => { let v = cmd::run_ouroboros_check(a)?; out(&v, v.decision.is_autonomous_admitted()) },
        Command::CasPlan(a) => out(&cmd::run_cas_plan(a)?, true),
        Command::RsiGate(a) => { let v = cmd::run_rsi_gate(a)?; out(&v, v.promoted) },
        Command::CairnBuildGate(a) => { let v = cmd::run_cairn_build_gate(a)?; out(&v, v.admitted) },
        Command::OuroborosDaemon(a) => { let r = ouroboros_daemon::run_ouroboros_daemon_cycle(a)?; out(&r, r.admitted()) },
        Command::CutoverGate(a) => { let v = cmd::run_cutover_gate(a); out(&v, v.admitted) },
        Command::McpDescribe => out(&cmd::describe_mcp_surface(), true),
        Command::McpServe { dev_domain } => { if l.is_live() { server::FleetTransportClient::new(l, 1)?.fetch_snapshot(&c)?; } let d = map_match! { dev_domain => { true => DevEphemeral, false => Production } }; let mut st = mcp::McpServerState::new(&c, d, 1)?; let n = mcp::run_mcp_stdio_loop(io::stdin().lock(), &mut io::stdout().lock(), &mut st)?; out(&serde_json::json!({ "handled": n }), true) },
        Command::FleetServe(cfg) => out(&server::serve_fleet_http(&cfg, &l, &c)?, true),
        Command::VaultVerify(a) => out(&vault::run_vault_verify(&a)?, true),
    } }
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
        assert_eq!(mcp.tools.len(), 13);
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
}
