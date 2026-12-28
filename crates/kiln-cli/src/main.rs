#![forbid(unsafe_code)]

//! Thin operator CLI (`kiln2`) over `kiln-projections`, `kiln-aspen-actors`, and
//! `kiln-lattice-compiler`.

mod commands;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;

use crate::commands::{
    CasPlanArgs, CliError, DrainPlanArgs, OuroborosCheckArgs, RisingTideCheckArgs,
    RisingTideProfileArg, StageProvenanceArg, TcbApprovalArg, describe_mcp_surface, run_cas_plan,
    run_claims, run_cockpit_envelope, run_drain_plan, run_ouroboros_check, run_rising_tide_check,
    run_status, run_train_compile, run_triad_status,
};

#[derive(Debug, Parser)]
#[command(
    name = "kiln2",
    version,
    about = "Thin SDLC Domain Authority & Projection CLI over Aspen and Lattice"
)]
struct Cli {
    /// Target Aspen cluster identifier
    #[arg(long, default_value = "onix-prod", global = true)]
    cluster: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Project authoritative Aspen dataspace status
    Status,
    /// Project active exclusive claims grouped by host
    Claims,
    /// Plan a zero-downtime host drain and compile its Lattice workflow
    DrainPlan {
        #[arg(long)]
        host: String,
        #[arg(long)]
        dest: String,
        #[arg(long, default_value = "planned host maintenance")]
        reason: String,
        #[arg(long, default_value_t = 3)]
        total_hosts: u16,
        #[arg(long, default_value_t = 3)]
        raft_voters: u16,
        #[arg(long = "guest")]
        guests: Vec<String>,
        #[arg(long, default_value_t = 1_700_000_000_000)]
        now_ms: u64,
    },
    /// Evaluate a merge-train item and compile its Lattice workflow
    TrainCompile {
        #[arg(long, default_value = "batch-1")]
        batch_id: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        change_id: String,
        #[arg(long)]
        revision: String,
    },
    /// Emit the pinned Cockpit GUI DTO snapshot envelope
    CockpitContract,
    /// Evaluate a fail-closed Rising-Tide promotion mandate and exit non-zero if denied
    RisingTideCheck {
        #[arg(long, value_enum, default_value_t = RisingTideProfileArg::FleetMultiHost)]
        profile: RisingTideProfileArg,
        #[arg(long = "min-hosts", default_value_t = 2)]
        min_hosts: u16,
        #[arg(long = "stage-provenance", value_enum, default_value_t = StageProvenanceArg::FreshPhysicalHost)]
        stage_provenance: StageProvenanceArg,
        #[arg(long = "host", value_name = "ID=ADDR")]
        hosts: Vec<String>,
        #[arg(long = "non-claim", value_name = "TEXT")]
        non_claims: Vec<String>,
        #[arg(long = "executable", value_name = "BIN")]
        executables: Vec<String>,
    },
    /// Evaluate fail-closed Ouroboros constitutional brakes and exit non-zero unless admitted
    OuroborosCheck {
        #[arg(long, value_name = "CHANNEL")]
        channel: String,
        #[arg(long = "trusted-gen", value_name = "B3_HEX")]
        trusted_gen: String,
        #[arg(long = "candidate-gen", value_name = "B3_HEX")]
        candidate_gen: String,
        #[arg(long = "incident-fingerprint", value_name = "B3_HEX")]
        incident_fingerprint: Option<String>,
        #[arg(long = "changed", value_name = "PATH")]
        changed_files: Vec<String>,
        #[arg(long = "prior-attempts", default_value_t = 0)]
        prior_attempts: u32,
        #[arg(long = "differential-parity-passed")]
        differential_parity_passed: bool,
        #[arg(long = "rising-tide-promoted")]
        rising_tide_promoted: bool,
        #[arg(long = "tcb-approval", value_enum, default_value_t = TcbApprovalArg::None)]
        tcb_approval: TcbApprovalArg,
    },
    /// Plan a 16 KiB Bao verified-streaming + Mantle CA Store object with Aspen lease-pin
    CasPlan(CasPlanArgs),
    /// Emit Mantle + Lattice + Aspen (Molten) + Bao/CAS + Cairn native status attestation
    TriadStatus,
    /// Describe the read-only MCP tool surface
    McpDescribe,
}

#[derive(Debug)]
struct DispatchOutput {
    stdout: String,
    exit_code: ExitCode,
}

fn json_output<T: Serialize>(value: &T, exit_code: ExitCode) -> Result<DispatchOutput, CliError> {
    Ok(DispatchOutput {
        stdout: serde_json::to_string_pretty(value)?,
        exit_code,
    })
}

fn dispatch(cli: Cli) -> Result<DispatchOutput, CliError> {
    match cli.command {
        Command::Status => json_output(&run_status(&cli.cluster)?, ExitCode::SUCCESS),
        Command::Claims => json_output(&run_claims(&cli.cluster)?, ExitCode::SUCCESS),
        Command::DrainPlan {
            host,
            dest,
            reason,
            total_hosts,
            raft_voters,
            guests,
            now_ms,
        } => {
            let bundle = run_drain_plan(DrainPlanArgs {
                host,
                destination_host: dest,
                reason,
                total_hosts,
                raft_voters_total: raft_voters,
                movable_guest_ids: guests,
                now_ms,
            })?;
            json_output(&bundle, ExitCode::SUCCESS)
        }
        Command::TrainCompile {
            batch_id,
            repo,
            change_id,
            revision,
        } => {
            let bundle = run_train_compile(batch_id, repo, change_id, revision)?;
            json_output(&bundle, ExitCode::SUCCESS)
        }
        Command::CockpitContract => {
            json_output(&run_cockpit_envelope(&cli.cluster)?, ExitCode::SUCCESS)
        }
        Command::RisingTideCheck {
            profile,
            min_hosts,
            stage_provenance,
            hosts,
            non_claims,
            executables,
        } => {
            let projection = run_rising_tide_check(RisingTideCheckArgs {
                subject_id: cli.cluster,
                profile,
                min_hosts,
                stage_provenance,
                hosts,
                non_claims,
                executables,
            })?;
            let exit_code = if projection.promoted {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
            json_output(&projection, exit_code)
        }
        Command::OuroborosCheck {
            channel,
            trusted_gen,
            candidate_gen,
            incident_fingerprint,
            changed_files,
            prior_attempts,
            differential_parity_passed,
            rising_tide_promoted,
            tcb_approval,
        } => {
            let verdict = run_ouroboros_check(OuroborosCheckArgs {
                incident_fingerprint,
                channel,
                trusted_gen,
                candidate_gen,
                changed_files,
                prior_attempts,
                differential_parity_passed,
                rising_tide_promoted,
                tcb_approval,
            })?;
            let exit_code = if verdict.decision.is_autonomous_admitted() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
            json_output(&verdict, exit_code)
        }
        Command::CasPlan(args) => json_output(&run_cas_plan(args)?, ExitCode::SUCCESS),
        Command::TriadStatus => json_output(&run_triad_status(&cli.cluster)?, ExitCode::SUCCESS),
        Command::McpDescribe => json_output(&describe_mcp_surface(), ExitCode::SUCCESS),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(output) => {
            println!("{}", output.stdout);
            output.exit_code
        }
        Err(err) => {
            eprintln!("kiln2 error: {err}");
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
            Err(CliError::BaoCas(
                kiln_domain::BaoCasError::NonMantleStorePath
            ))
        ));

        let triad_out = dispatch(Cli::try_parse_from(["kiln2", "triad-status"])?)?;
        assert_eq!(triad_out.exit_code, ExitCode::SUCCESS);
        let triad: crate::commands::TriadStatusReport = serde_json::from_str(&triad_out.stdout)?;
        assert_eq!(triad.bao_cas, crate::commands::NativeLayerStatus::Native);
        assert_eq!(triad.cairn, crate::commands::NativeLayerStatus::Native);
        assert_eq!(triad.bao_chunk_bytes, 16_384);
        assert_eq!(triad.lattice_workflows.len(), 7);

        let mcp_out = dispatch(Cli::try_parse_from(["kiln2", "mcp-describe"])?)?;
        assert_eq!(mcp_out.exit_code, ExitCode::SUCCESS);
        let mcp: crate::commands::McpSurfaceDescriptor = serde_json::from_str(&mcp_out.stdout)?;
        assert_eq!(mcp.tools.len(), 9);
        assert!(mcp.tools.iter().all(|t| t.read_only));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cas_plan"));
        Ok(())
    }
}
