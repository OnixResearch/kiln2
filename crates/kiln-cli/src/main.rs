#![forbid(unsafe_code)]

//! Thin operator CLI (`kiln2`) over `kiln-projections`, `kiln-aspen-actors`, and
//! `kiln-lattice-compiler`.

mod commands;
mod mcp;
mod ouroboros_daemon;
mod server;

use std::io;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use kiln_aspen_actors::SdlcDataspaceSnapshot;
use kiln_projections as proj;
use serde::Serialize;

use crate::commands as cmd;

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
#[derive(Debug, Subcommand)]
enum Command {
    Status,
    Claims,
    DrainPlan(cmd::DrainPlanArgs),
    TrainCompile(cmd::TrainCompileArgs),
    CockpitContract,
    RisingTideCheck(cmd::RisingTideCheckArgs),
    OuroborosCheck(cmd::OuroborosCheckArgs),
    CasPlan(cmd::CasPlanArgs),
    RsiGate(cmd::RsiGateArgs),
    CairnBuildGate(cmd::CairnBuildGateArgs),
    OuroborosDaemon(ouroboros_daemon::OuroborosDaemonArgs),
    CutoverGate(cmd::CutoverGateArgs),
    TriadStatus,
    McpDescribe,
    McpServe {
        #[arg(long)]
        dev_domain: bool,
    },
    FleetServe(server::FleetServerConfig),
}
struct DispatchOutput {
    stdout: String,
    exit_code: ExitCode,
}
fn out<T: Serialize>(v: &T, ok: bool) -> Result<DispatchOutput, cmd::CliError> {
    let exit_code = if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    let stdout = serde_json::to_string_pretty(v)?;
    Ok(cmd::mk! { DispatchOutput { stdout, exit_code } })
}
fn snap(l: &server::LiveEndpoints, c: &str) -> Result<SdlcDataspaceSnapshot, cmd::CliError> {
    if l.is_live() {
        return server::FleetTransportClient::new(l.clone(), 1)?.fetch_snapshot(c);
    }
    cmd::offline_snap(c)
}
fn dispatch(cli: Cli) -> Result<DispatchOutput, cmd::CliError> {
    use mcp::McpTrustDomain::{DevEphemeral, Production};
    use proj::project_cockpit_envelope as cockpit_env;
    let (l, c) = (cli.live, cli.cluster);
    match cli.command {
        Command::Status => out(&proj::project_fleet_status(&snap(&l, &c)?, &[], &[]), true),
        Command::Claims => out(&proj::project_claims(&snap(&l, &c)?), true),
        Command::CockpitContract => out(&cockpit_env(&snap(&l, &c)?, &[], &[], &[]), true),
        Command::TriadStatus => out(&cmd::triad_status_from_snap(&snap(&l, &c)?), true),
        Command::DrainPlan(a) => out(&cmd::run_drain_plan(a)?, true),
        Command::TrainCompile(a) => out(&cmd::run_train_compile(a)?, true),
        Command::RisingTideCheck(mut a) => {
            a.subject_id = c;
            let p = cmd::run_rising_tide_check(a)?;
            out(&p, p.promoted)
        }
        Command::OuroborosCheck(a) => {
            let v = cmd::run_ouroboros_check(a)?;
            out(&v, v.decision.is_autonomous_admitted())
        }
        Command::CasPlan(a) => out(&cmd::run_cas_plan(a)?, true),
        Command::RsiGate(a) => {
            let v = cmd::run_rsi_gate(a)?;
            out(&v, v.promoted)
        }
        Command::CairnBuildGate(a) => {
            let v = cmd::run_cairn_build_gate(a)?;
            out(&v, v.admitted)
        }
        Command::OuroborosDaemon(a) => {
            let r = ouroboros_daemon::run_ouroboros_daemon_cycle(a)?;
            out(&r, r.admitted())
        }
        Command::CutoverGate(a) => {
            let v = cmd::run_cutover_gate(a);
            out(&v, v.admitted)
        }
        Command::McpDescribe => out(&cmd::describe_mcp_surface(), true),
        Command::McpServe { dev_domain } => {
            if l.is_live() {
                server::FleetTransportClient::new(l, 1)?.fetch_snapshot(&c)?;
            }
            let d = if dev_domain { DevEphemeral } else { Production };
            let mut st = mcp::McpServerState::new(&c, d, 1)?;
            let n = mcp::run_mcp_stdio_loop(io::stdin().lock(), &mut io::stdout().lock(), &mut st)?;
            out(&serde_json::json!({ "handled": n }), true)
        }
        Command::FleetServe(cfg) => out(&server::serve_fleet_http(&cfg, &l, &c)?, true),
    }
}
fn main() -> ExitCode {
    match dispatch(Cli::parse()) {
        Ok(o) => {
            println!("{}", o.stdout);
            o.exit_code
        }
        Err(e) => {
            eprintln!("kiln2 error: {e}");
            ExitCode::FAILURE
        }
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
    fn cli_rising_tide_check_denies_cassette_replay_and_exits_nonzero() -> TestResult {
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
        let parsed: RisingTideMandateProjection = serde_json::from_str(&output.stdout)?;
        assert!(!parsed.promoted);
        assert!(parsed.violation_count >= 1);
        Ok(())
    }

    #[test]
    fn cli_rising_tide_check_denies_bash_shell_glue_and_exits_nonzero() -> TestResult {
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
            "shell glue must be denied",
            "--executable",
            "bash",
        ])?;
        let output = dispatch(cli)?;
        assert_eq!(output.exit_code, ExitCode::FAILURE);
        let parsed: RisingTideMandateProjection = serde_json::from_str(&output.stdout)?;
        assert!(!parsed.promoted);
        assert!(!parsed.mantle_native);
        Ok(())
    }

    #[test]
    fn cli_ouroboros_check_admits_clean_candidate_and_exits_zero() -> TestResult {
        let trusted = Blake3Hex64::hash_bytes(b"kiln2-gen-1").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"kiln2-gen-2").to_wire();
        let cli = Cli::try_parse_from([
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
        let output = dispatch(cli)?;
        assert_eq!(output.exit_code, ExitCode::SUCCESS);
        let parsed: OuroborosVerdict = serde_json::from_str(&output.stdout)?;
        assert_eq!(parsed.decision, OuroborosDecision::AutonomousMergeAdmitted);
        Ok(())
    }

    #[test]
    fn cli_ouroboros_check_blocks_tcb_without_human_and_ban5_and_exits_nonzero() -> TestResult {
        let trusted = Blake3Hex64::hash_bytes(b"kiln2-gen-1").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"kiln2-gen-2").to_wire();
        let blocked_cli = Cli::try_parse_from([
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
            "--changed",
            "crates/kiln-conformance/tests/repo_invariants.rs",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?;
        let blocked = dispatch(blocked_cli)?;
        assert_eq!(blocked.exit_code, ExitCode::FAILURE);
        let parsed: OuroborosVerdict = serde_json::from_str(&blocked.stdout)?;
        assert!(matches!(
            parsed.decision,
            OuroborosDecision::HumanApprovalRequired { .. }
        ));

        let admitted_cli = Cli::try_parse_from([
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
            "--tcb-approval",
            "human-with-ban5",
        ])?;
        let admitted = dispatch(admitted_cli)?;
        assert_eq!(admitted.exit_code, ExitCode::SUCCESS);
        Ok(())
    }

    #[test]
    fn cli_ouroboros_check_rejects_main_self_attestation_and_circuit_breaker() -> TestResult {
        let trusted = Blake3Hex64::hash_bytes(b"kiln2-gen-1").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"kiln2-gen-2").to_wire();

        let main_cli = Cli::try_parse_from([
            "kiln2",
            "ouroboros-check",
            "--channel",
            "main",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &candidate,
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?;
        let main_out = dispatch(main_cli)?;
        assert_eq!(main_out.exit_code, ExitCode::FAILURE);

        let self_cli = Cli::try_parse_from([
            "kiln2",
            "ouroboros-check",
            "--channel",
            "ouroboros/fix-1",
            "--trusted-gen",
            &trusted,
            "--candidate-gen",
            &trusted,
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?;
        let self_out = dispatch(self_cli)?;
        assert_eq!(self_out.exit_code, ExitCode::FAILURE);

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
        let circuit_out = dispatch(circuit_cli)?;
        assert_eq!(circuit_out.exit_code, ExitCode::FAILURE);
        let parsed: OuroborosVerdict = serde_json::from_str(&circuit_out.stdout)?;
        assert!(matches!(
            parsed.decision,
            OuroborosDecision::CircuitOpenEscalation { .. }
        ));
        Ok(())
    }

    #[test]
    fn cli_cas_plan_triad_status_and_mcp_describe_enforce_five_pillars() -> TestResult {
        let cas_cli = Cli::try_parse_from([
            "kiln2",
            "cas-plan",
            "--bao-root",
            "b3:1111111111111111111111111111111111111111111111111111111111111111",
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
        assert!(plan.require_signed_pull);

        let nix_cli = Cli::try_parse_from([
            "kiln2",
            "cas-plan",
            "--bao-root",
            "b3:1111111111111111111111111111111111111111111111111111111111111111",
            "--total-bytes",
            "16384",
            "--store-path",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-legacy",
        ])?;
        assert!(matches!(
            dispatch(nix_cli),
            Err(cmd::CliError::BaoCas(
                kiln_domain::BaoCasError::NonMantleStorePath
            ))
        ));

        let triad_out = dispatch(Cli::try_parse_from(["kiln2", "triad-status"])?)?;
        assert_eq!(triad_out.exit_code, ExitCode::SUCCESS);
        let triad: crate::commands::TriadStatusReport = serde_json::from_str(&triad_out.stdout)?;
        assert_eq!(triad.bao_cas, crate::commands::NativeLayerStatus::Native);
        assert_eq!(triad.cairn, crate::commands::NativeLayerStatus::Native);
        assert_eq!(triad.kamacite, crate::commands::NativeLayerStatus::Native);
        assert_eq!(triad.mneme, crate::commands::NativeLayerStatus::Native);
        assert_eq!(triad.bao_chunk_bytes, 16_384);
        assert_eq!(triad.lattice_workflows.len(), 9);
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/rsi-campaign.ncl")
        );
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/cairn-self-build.ncl")
        );

        let mcp_out = dispatch(Cli::try_parse_from(["kiln2", "mcp-describe"])?)?;
        assert_eq!(mcp_out.exit_code, ExitCode::SUCCESS);
        let mcp: crate::commands::McpSurfaceDescriptor = serde_json::from_str(&mcp_out.stdout)?;
        assert_eq!(mcp.tools.len(), 13);
        assert!(mcp.tools.iter().all(|t| t.read_only));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cas_plan"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_rsi_gate"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cairn_build_gate"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_ouroboros_daemon"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cutover_gate"));
        Ok(())
    }

    #[test]
    fn cli_rsi_gate_exits_zero_on_clean_pareto_and_nonzero_on_cheats() -> TestResult {
        let stage1 = "b3:4444444444444444444444444444444444444444444444444444444444444444";
        let argv = |stage2: &'static str, cand_p95: &'static str, mutant_bps: &'static str| {
            [
                "kiln2",
                "rsi-gate",
                "--campaign-tag",
                "rsi-01",
                "--channel",
                "ouroboros/rsi-01",
                "--trusted-gen",
                "b3:1111111111111111111111111111111111111111111111111111111111111111",
                "--candidate-gen",
                "b3:2222222222222222222222222222222222222222222222222222222222222222",
                "--changed",
                "crates/kiln-projections/src/views.rs",
                "--holdout-bao-root",
                "b3:3333333333333333333333333333333333333333333333333333333333333333",
                "--stage1-bao-root",
                stage1,
                "--stage2-bao-root",
                stage2,
                "--mutant-kill-bps",
                mutant_bps,
                "--baseline-loc",
                "11500",
                "--candidate-loc",
                "11400",
                "--baseline-p95",
                "450",
                "--candidate-p95",
                cand_p95,
                "--octet-no-weaker-drift",
                "--sealed-holdout-passed",
                "--differential-parity-passed",
                "--rising-tide-promoted",
            ]
        };

        let pass = dispatch(Cli::try_parse_from(argv(stage1, "400", "10000"))?)?;
        assert_eq!(pass.exit_code, ExitCode::SUCCESS);
        let parsed: kiln_domain::RsiPromotionVerdict = serde_json::from_str(&pass.stdout)?;
        assert!(parsed.promoted);

        let mutant_out = dispatch(Cli::try_parse_from(argv(stage1, "400", "9999"))?)?;
        assert_eq!(mutant_out.exit_code, ExitCode::FAILURE);
        let mutant_parsed: kiln_domain::RsiPromotionVerdict =
            serde_json::from_str(&mutant_out.stdout)?;
        assert!(!mutant_parsed.promoted);

        let bao_out = dispatch(Cli::try_parse_from(argv(
            "b3:5555555555555555555555555555555555555555555555555555555555555555",
            "400",
            "10000",
        ))?)?;
        assert_eq!(bao_out.exit_code, ExitCode::FAILURE);

        let reg_out = dispatch(Cli::try_parse_from(argv(stage1, "460", "10000"))?)?;
        assert_eq!(reg_out.exit_code, ExitCode::FAILURE);
        Ok(())
    }

    #[test]
    fn cli_cairn_build_gate_exits_zero_on_pass_and_nonzero_on_out_of_footprint() -> TestResult {
        let argv = |changed: &'static str| {
            [
                "kiln2",
                "cairn-build-gate",
                "--change-id",
                "fix-views",
                "--channel",
                "ouroboros/cairn-fix-views",
                "--trusted-gen",
                "b3:1111111111111111111111111111111111111111111111111111111111111111",
                "--candidate-gen",
                "b3:2222222222222222222222222222222222222222222222222222222222222222",
                "--cairn-receipt",
                "b3:3333333333333333333333333333333333333333333333333333333333333333",
                "--changed",
                changed,
                "--footprint",
                "crates/kiln-projections/",
                "--prior-attempts",
                "0",
                "--merge-safety-passed",
                "--contracts-verified",
                "--differential-parity-passed",
                "--rising-tide-promoted",
            ]
        };

        let pass = dispatch(Cli::try_parse_from(argv(
            "crates/kiln-projections/src/views.rs",
        ))?)?;
        assert_eq!(pass.exit_code, ExitCode::SUCCESS);
        let parsed: kiln_domain::CairnSelfBuildVerdict = serde_json::from_str(&pass.stdout)?;
        assert!(parsed.admitted);
        assert!(parsed.out_of_footprint_paths.is_empty());

        let deny = dispatch(Cli::try_parse_from(argv("crates/kiln-cli/src/main.rs"))?)?;
        assert_eq!(deny.exit_code, ExitCode::FAILURE);
        let denied: kiln_domain::CairnSelfBuildVerdict = serde_json::from_str(&deny.stdout)?;
        assert!(!denied.admitted);
        assert_eq!(
            denied.out_of_footprint_paths,
            vec!["crates/kiln-cli/src/main.rs".to_owned()]
        );
        Ok(())
    }

    #[test]
    fn cli_ouroboros_daemon_exits_zero_on_admitted_and_nonzero_on_tcb_or_circuit() -> TestResult {
        let base =
            |changed: &'static str, fp: &'static str, prior: &'static str, tcb: &'static str| {
                [
                    "kiln2",
                    "ouroboros-daemon",
                    "--change-id",
                    "fix-views",
                    "--channel",
                    "ouroboros/cairn-fix-views",
                    "--trusted-gen",
                    "b3:1111111111111111111111111111111111111111111111111111111111111111",
                    "--candidate-gen",
                    "b3:2222222222222222222222222222222222222222222222222222222222222222",
                    "--cairn-receipt",
                    "b3:3333333333333333333333333333333333333333333333333333333333333333",
                    "--footprint",
                    fp,
                    "--changed",
                    changed,
                    "--prior-attempts",
                    prior,
                    "--tcb-approval",
                    tcb,
                    "--merge-safety-passed",
                    "--contracts-verified",
                    "--bao-attestation-verified",
                    "--differential-parity-passed",
                    "--rising-tide-promoted",
                ]
            };

        let ok_out = dispatch(Cli::try_parse_from(base(
            "crates/kiln-projections/src/views.rs",
            "crates/kiln-projections/",
            "0",
            "none",
        ))?)?;
        assert_eq!(ok_out.exit_code, ExitCode::SUCCESS);
        let ok_rcpt: ouroboros_daemon::OuroborosDaemonCycleReceipt =
            serde_json::from_str(&ok_out.stdout)?;
        assert!(ok_rcpt.admitted());
        assert!(ok_rcpt.claim_released);

        let tcb_out = dispatch(Cli::try_parse_from(base(
            "deny.toml",
            "deny.toml",
            "0",
            "none",
        ))?)?;
        assert_eq!(tcb_out.exit_code, ExitCode::FAILURE);
        let tcb_rcpt: ouroboros_daemon::OuroborosDaemonCycleReceipt =
            serde_json::from_str(&tcb_out.stdout)?;
        assert!(matches!(
            tcb_rcpt.outcome,
            ouroboros_daemon::DaemonCycleOutcome::EscalatedTcbApprovalRequired { .. }
        ));

        let circuit_out = dispatch(Cli::try_parse_from(base(
            "crates/kiln-projections/src/views.rs",
            "crates/kiln-projections/",
            "2",
            "none",
        ))?)?;
        assert_eq!(circuit_out.exit_code, ExitCode::FAILURE);
        let circuit_rcpt: ouroboros_daemon::OuroborosDaemonCycleReceipt =
            serde_json::from_str(&circuit_out.stdout)?;
        assert!(matches!(
            circuit_rcpt.outcome,
            ouroboros_daemon::DaemonCycleOutcome::CircuitOpenEscalation { .. }
        ));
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
    fn cli_cutover_gate_exits_zero_on_admitted_cutover_and_archival_and_nonzero_on_denial()
    -> TestResult {
        let shadow = "b3:1111111111111111111111111111111111111111111111111111111111111111";
        let bao = "b3:2222222222222222222222222222222222222222222222222222222222222222";
        let base =
            |tool: &'static str, epoch: &'static str, step1: &'static str, step4: &'static str| {
                vec![
                    "kiln2",
                    "cutover-gate",
                    "--shadow-parity-digest",
                    shadow,
                    "--shadow-parity-admitted",
                    "--fresh-physical-hosts",
                    "2",
                    "--chaoscontrol-vm-passed",
                    "--legacy-writer-revoked",
                    "--legacy-forge-tokens-revoked",
                    "--legacy-epoch",
                    "10",
                    "--kiln2-epoch",
                    epoch,
                    "--deploy-tool",
                    tool,
                    "--deploy-branch",
                    "main",
                    "--system-claim-minutes",
                    "20",
                    "--prev-gen-rollback-enabled",
                    "--rollback-step",
                    step1,
                    "--rollback-step",
                    "switch_kiln2_read_only_shadow",
                    "--rollback-step",
                    "reconcile_journal",
                    "--rollback-step",
                    step4,
                    "--non-claim",
                    "cutover gate evaluates receipts only",
                ]
            };

        let ok = dispatch(Cli::try_parse_from(base(
            "onix-deploy",
            "11",
            "revoke_kiln2_write_credentials",
            "restore_legacy_kiln_single_writer",
        ))?)?;
        assert_eq!(ok.exit_code, ExitCode::SUCCESS);
        let verdict: cmd::SingleWriterCutoverVerdict = serde_json::from_str(&ok.stdout)?;
        assert!(verdict.admitted);
        assert_eq!(verdict.phase, cmd::CutoverPhase::SingleWriterActivation);
        assert!(verdict.violation_codes.is_empty());

        let mut arch_argv = base(
            "onix-deploy",
            "11",
            "revoke_kiln2_write_credentials",
            "restore_legacy_kiln_single_writer",
        );
        arch_argv.extend([
            "--archival-requested",
            "--soak-days",
            "7",
            "--rollback-triggers",
            "0",
            "--archive-bao-root",
            bao,
        ]);
        let arch_ok = dispatch(Cli::try_parse_from(arch_argv)?)?;
        assert_eq!(arch_ok.exit_code, ExitCode::SUCCESS);
        let arch_v: cmd::SingleWriterCutoverVerdict = serde_json::from_str(&arch_ok.stdout)?;
        assert!(arch_v.admitted);
        assert_eq!(arch_v.phase, cmd::CutoverPhase::LegacyArchival);

        let bad_tool = dispatch(Cli::try_parse_from(base(
            "switch-to-configuration",
            "11",
            "revoke_kiln2_write_credentials",
            "restore_legacy_kiln_single_writer",
        ))?)?;
        assert_eq!(bad_tool.exit_code, ExitCode::FAILURE);

        let bad_epoch = dispatch(Cli::try_parse_from(base(
            "onix-deploy",
            "10",
            "revoke_kiln2_write_credentials",
            "restore_legacy_kiln_single_writer",
        ))?)?;
        assert_eq!(bad_epoch.exit_code, ExitCode::FAILURE);

        let bad_order = dispatch(Cli::try_parse_from(base(
            "onix-deploy",
            "11",
            "restore_legacy_kiln_single_writer",
            "revoke_kiln2_write_credentials",
        ))?)?;
        assert_eq!(bad_order.exit_code, ExitCode::FAILURE);

        let empty = dispatch(Cli::try_parse_from(["kiln2", "cutover-gate"])?)?;
        assert_eq!(empty.exit_code, ExitCode::FAILURE);
        let empty_v: cmd::SingleWriterCutoverVerdict = serde_json::from_str(&empty.stdout)?;
        assert!(!empty_v.admitted);
        assert!(!empty_v.violation_codes.is_empty());
        Ok(())
    }
}
