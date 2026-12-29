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
        assert!(plan.require_signed_pull);

        let nix_cli = Cli::try_parse_from([
            "kiln2",
            "cas-plan",
            "--bao-root",
            &bao_root,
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
        let trusted = Blake3Hex64::hash_bytes(b"rsi-trusted-gen").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"rsi-candidate-gen").to_wire();
        let holdout = Blake3Hex64::hash_bytes(b"rsi-holdout-root").to_wire();
        let stage1 = Blake3Hex64::hash_bytes(b"rsi-stage1-root").to_wire();
        let drifted_stage2 = Blake3Hex64::hash_bytes(b"rsi-drifted-stage2-root").to_wire();
        let argv = |stage2: &str, cand_p95: &str, mutant_bps: &str| {
            [
                "kiln2".to_owned(),
                "rsi-gate".to_owned(),
                "--campaign-tag".to_owned(),
                "rsi-01".to_owned(),
                "--channel".to_owned(),
                "ouroboros/rsi-01".to_owned(),
                "--trusted-gen".to_owned(),
                trusted.clone(),
                "--candidate-gen".to_owned(),
                candidate.clone(),
                "--changed".to_owned(),
                "crates/kiln-projections/src/views.rs".to_owned(),
                "--holdout-bao-root".to_owned(),
                holdout.clone(),
                "--stage1-bao-root".to_owned(),
                stage1.clone(),
                "--stage2-bao-root".to_owned(),
                stage2.to_owned(),
                "--mutant-kill-bps".to_owned(),
                mutant_bps.to_owned(),
                "--baseline-loc".to_owned(),
                "11500".to_owned(),
                "--candidate-loc".to_owned(),
                "11400".to_owned(),
                "--baseline-p95".to_owned(),
                "450".to_owned(),
                "--candidate-p95".to_owned(),
                cand_p95.to_owned(),
                "--octet-no-weaker-drift".to_owned(),
                "--sealed-holdout-passed".to_owned(),
                "--differential-parity-passed".to_owned(),
                "--rising-tide-promoted".to_owned(),
            ]
        };

        let pass = dispatch(Cli::try_parse_from(argv(&stage1, "400", "10000"))?)?;
        assert_eq!(pass.exit_code, ExitCode::SUCCESS);
        let parsed: kiln_domain::RsiPromotionVerdict = serde_json::from_str(&pass.stdout)?;
        assert!(parsed.promoted);

        let mutant_out = dispatch(Cli::try_parse_from(argv(&stage1, "400", "9999"))?)?;
        assert_eq!(mutant_out.exit_code, ExitCode::FAILURE);
        let mutant_parsed: kiln_domain::RsiPromotionVerdict =
            serde_json::from_str(&mutant_out.stdout)?;
        assert!(!mutant_parsed.promoted);

        let bao_out = dispatch(Cli::try_parse_from(argv(&drifted_stage2, "400", "10000"))?)?;
        assert_eq!(bao_out.exit_code, ExitCode::FAILURE);

        let reg_out = dispatch(Cli::try_parse_from(argv(&stage1, "460", "10000"))?)?;
        assert_eq!(reg_out.exit_code, ExitCode::FAILURE);
        Ok(())
    }

    #[test]
    fn cli_cairn_build_gate_exits_zero_on_pass_and_nonzero_on_out_of_footprint() -> TestResult {
        let trusted = Blake3Hex64::hash_bytes(b"cairn-trusted-gen").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"cairn-candidate-gen").to_wire();
        let receipt = Blake3Hex64::hash_bytes(b"cairn-receipt-digest").to_wire();
        let argv = |changed: &str| {
            [
                "kiln2".to_owned(),
                "cairn-build-gate".to_owned(),
                "--change-id".to_owned(),
                "fix-views".to_owned(),
                "--channel".to_owned(),
                "ouroboros/cairn-fix-views".to_owned(),
                "--trusted-gen".to_owned(),
                trusted.clone(),
                "--candidate-gen".to_owned(),
                candidate.clone(),
                "--cairn-receipt".to_owned(),
                receipt.clone(),
                "--changed".to_owned(),
                changed.to_owned(),
                "--footprint".to_owned(),
                "crates/kiln-projections/".to_owned(),
                "--prior-attempts".to_owned(),
                "0".to_owned(),
                "--merge-safety-passed".to_owned(),
                "--contracts-verified".to_owned(),
                "--differential-parity-passed".to_owned(),
                "--rising-tide-promoted".to_owned(),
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
    fn cli_cairn_build_gate_denies_synthetic_placeholder_digest_fail_closed() -> TestResult {
        let placeholder_trusted = format!("b3:{}", "1".repeat(64));
        let candidate = Blake3Hex64::hash_bytes(b"cairn-candidate-gen").to_wire();
        let receipt = Blake3Hex64::hash_bytes(b"cairn-receipt-digest").to_wire();
        let cli = Cli::try_parse_from([
            "kiln2",
            "cairn-build-gate",
            "--change-id",
            "fix-views",
            "--channel",
            "ouroboros/cairn-fix-views",
            "--trusted-gen",
            &placeholder_trusted,
            "--candidate-gen",
            &candidate,
            "--cairn-receipt",
            &receipt,
            "--changed",
            "crates/kiln-projections/src/views.rs",
            "--footprint",
            "crates/kiln-projections/",
            "--prior-attempts",
            "0",
            "--merge-safety-passed",
            "--contracts-verified",
            "--differential-parity-passed",
            "--rising-tide-promoted",
        ])?;
        assert!(matches!(
            dispatch(cli),
            Err(cmd::CliError::Capability(
                kiln_domain::CapabilityError::PlaceholderDigestForbidden
            ))
        ));
        Ok(())
    }

    #[test]
    fn cli_ouroboros_daemon_exits_zero_on_admitted_and_nonzero_on_tcb_or_circuit() -> TestResult {
        let trusted = Blake3Hex64::hash_bytes(b"daemon-trusted-gen").to_wire();
        let candidate = Blake3Hex64::hash_bytes(b"daemon-candidate-gen").to_wire();
        let receipt = Blake3Hex64::hash_bytes(b"daemon-cairn-receipt").to_wire();
        let base = |changed: &str, fp: &str, prior: &str, tcb: &str| {
            [
                "kiln2".to_owned(),
                "ouroboros-daemon".to_owned(),
                "--change-id".to_owned(),
                "fix-views".to_owned(),
                "--channel".to_owned(),
                "ouroboros/cairn-fix-views".to_owned(),
                "--trusted-gen".to_owned(),
                trusted.clone(),
                "--candidate-gen".to_owned(),
                candidate.clone(),
                "--cairn-receipt".to_owned(),
                receipt.clone(),
                "--footprint".to_owned(),
                fp.to_owned(),
                "--changed".to_owned(),
                changed.to_owned(),
                "--prior-attempts".to_owned(),
                prior.to_owned(),
                "--tcb-approval".to_owned(),
                tcb.to_owned(),
                "--merge-safety-passed".to_owned(),
                "--contracts-verified".to_owned(),
                "--bao-attestation-verified".to_owned(),
                "--differential-parity-passed".to_owned(),
                "--rising-tide-promoted".to_owned(),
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
        let shadow = Blake3Hex64::hash_bytes(b"cutover-shadow-parity").to_wire();
        let bao = Blake3Hex64::hash_bytes(b"cutover-archive-bao").to_wire();
        let base = |tool: &str, epoch: &str, step1: &str, step4: &str| {
            vec![
                "kiln2".to_owned(),
                "cutover-gate".to_owned(),
                "--shadow-parity-digest".to_owned(),
                shadow.clone(),
                "--shadow-parity-admitted".to_owned(),
                "--fresh-physical-hosts".to_owned(),
                "2".to_owned(),
                "--chaoscontrol-vm-passed".to_owned(),
                "--legacy-writer-revoked".to_owned(),
                "--legacy-forge-tokens-revoked".to_owned(),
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
                step1.to_owned(),
                "--rollback-step".to_owned(),
                "switch_kiln2_read_only_shadow".to_owned(),
                "--rollback-step".to_owned(),
                "reconcile_journal".to_owned(),
                "--rollback-step".to_owned(),
                step4.to_owned(),
                "--non-claim".to_owned(),
                "cutover gate evaluates receipts only".to_owned(),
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
