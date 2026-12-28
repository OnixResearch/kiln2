#![forbid(unsafe_code)]

//! Thin operator CLI (`kiln2`) over `kiln-projections`, `kiln-aspen-actors`, and
//! `kiln-lattice-compiler`.

mod commands;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::commands::{
    CliError, DrainPlanArgs, RisingTideCheckArgs, RisingTideProfileArg, StageProvenanceArg,
    describe_mcp_surface, run_claims, run_cockpit_envelope, run_drain_plan, run_rising_tide_check,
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
    /// Emit Mantle + Lattice + Aspen (Molten) native triad status attestation
    TriadStatus,
    /// Describe the read-only MCP tool surface
    McpDescribe,
}

#[derive(Debug)]
struct DispatchOutput {
    stdout: String,
    exit_code: ExitCode,
}

fn dispatch(cli: Cli) -> Result<DispatchOutput, CliError> {
    match cli.command {
        Command::Status => Ok(DispatchOutput {
            stdout: serde_json::to_string_pretty(&run_status(&cli.cluster)?)?,
            exit_code: ExitCode::SUCCESS,
        }),
        Command::Claims => Ok(DispatchOutput {
            stdout: serde_json::to_string_pretty(&run_claims(&cli.cluster)?)?,
            exit_code: ExitCode::SUCCESS,
        }),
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
            Ok(DispatchOutput {
                stdout: serde_json::to_string_pretty(&bundle)?,
                exit_code: ExitCode::SUCCESS,
            })
        }
        Command::TrainCompile {
            batch_id,
            repo,
            change_id,
            revision,
        } => {
            let bundle = run_train_compile(batch_id, repo, change_id, revision)?;
            Ok(DispatchOutput {
                stdout: serde_json::to_string_pretty(&bundle)?,
                exit_code: ExitCode::SUCCESS,
            })
        }
        Command::CockpitContract => {
            let env = run_cockpit_envelope(&cli.cluster)?;
            Ok(DispatchOutput {
                stdout: serde_json::to_string_pretty(&env)?,
                exit_code: ExitCode::SUCCESS,
            })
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
            Ok(DispatchOutput {
                stdout: serde_json::to_string_pretty(&projection)?,
                exit_code,
            })
        }
        Command::TriadStatus => Ok(DispatchOutput {
            stdout: serde_json::to_string_pretty(&run_triad_status(&cli.cluster)?)?,
            exit_code: ExitCode::SUCCESS,
        }),
        Command::McpDescribe => Ok(DispatchOutput {
            stdout: serde_json::to_string_pretty(&describe_mcp_surface())?,
            exit_code: ExitCode::SUCCESS,
        }),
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
}
