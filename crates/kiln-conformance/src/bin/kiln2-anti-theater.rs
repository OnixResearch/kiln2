#![forbid(unsafe_code)]

//! Fast standalone binary entrypoint for Octet anti-theater Bans 1-4 and quality-ratchet
//! verification, used by `checks/octet-anti-theater/test.nu` for sub-second pre-commit gating.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use kiln_conformance::{discover_workspace_root, verify_anti_theater_fixtures_and_crates};

fn main() -> ExitCode {
    let arg_root = env::args().nth(1).map(PathBuf::from);
    let root = match arg_root {
        Some(p) => p,
        None => match env::current_dir().and_then(|cwd| {
            discover_workspace_root(&cwd).map_err(|err| std::io::Error::other(err.to_string()))
        }) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("kiln2-anti-theater [FAIL]: unable to locate repo root: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    match verify_anti_theater_fixtures_and_crates(&root) {
        Ok(()) => {
            println!(
                "PASS: Octet anti-theater Bans 1-4 fixtures, 7 crate trees, and quality-ratchet verified"
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("kiln2-anti-theater [FAIL]: {err}");
            ExitCode::FAILURE
        }
    }
}
