#![forbid(unsafe_code)]

//! Thin operator CLI (`kiln2`) over `kiln-projections`, `kiln-aspen-actors`, and
//! `kiln-lattice-compiler`.

mod commands;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::commands::{
    CliError, DrainPlanArgs, describe_mcp_surface, run_claims, run_cockpit_envelope,
    run_drain_plan, run_status, run_train_compile,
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
    /// Describe the read-only MCP tool surface
    McpDescribe,
}

fn dispatch(cli: Cli) -> Result<String, CliError> {
    match cli.command {
        Command::Status => Ok(serde_json::to_string_pretty(&run_status(&cli.cluster)?)?),
        Command::Claims => Ok(serde_json::to_string_pretty(&run_claims(&cli.cluster)?)?),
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
            Ok(serde_json::to_string_pretty(&bundle)?)
        }
        Command::TrainCompile {
            batch_id,
            repo,
            change_id,
            revision,
        } => {
            let bundle = run_train_compile(batch_id, repo, change_id, revision)?;
            Ok(serde_json::to_string_pretty(&bundle)?)
        }
        Command::CockpitContract => {
            let env = run_cockpit_envelope(&cli.cluster)?;
            Ok(serde_json::to_string_pretty(&env)?)
        }
        Command::McpDescribe => Ok(serde_json::to_string_pretty(&describe_mcp_surface())?),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kiln2 error: {err}");
            ExitCode::FAILURE
        }
    }
}
