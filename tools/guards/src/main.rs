// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members]`
//!
//! Exit code 0: every rule of spec §2.2 and ADR 0001 rule 9 holds. 1: violations (listed on
//! stderr). 2: the check could not run.

use pigeon_guards::{Options, check_workspace};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut manifest = PathBuf::from("Cargo.toml");
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest-path" => match args.next() {
                Some(path) => manifest = PathBuf::from(path),
                None => return usage("--manifest-path needs a value"),
            },
            "--require-all-members" => options.require_all_members = true,
            "-h" | "--help" => {
                println!(
                    "usage: pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members]"
                );
                return ExitCode::SUCCESS;
            }
            other => return usage(&format!("unknown argument `{other}`")),
        }
    }
    match check_workspace(&manifest, &options) {
        Err(error) => {
            eprintln!("guards: error: {error}");
            ExitCode::from(2)
        }
        Ok(report) if report.violations.is_empty() => {
            println!(
                "guards: OK — {} members, {} direct dependencies, {} locked packages, {} Rust source files checked (spec §2.2, ADR 0001 rule 9)",
                report.members.len(),
                report.deps_checked,
                report.locked_packages_checked,
                report.files_scanned
            );
            ExitCode::SUCCESS
        }
        Ok(report) => {
            for violation in &report.violations {
                eprintln!("guards: {violation}");
            }
            eprintln!(
                "guards: FAIL — {} violation(s) of spec §2.2 or ADR 0001 rule 9 in {}",
                report.violations.len(),
                manifest.display()
            );
            ExitCode::FAILURE
        }
    }
}

fn usage(message: &str) -> ExitCode {
    eprintln!(
        "guards: {message}\nusage: pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members]"
    );
    ExitCode::from(2)
}
