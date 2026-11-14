// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members] [--dependency-metadata <cargo-metadata.json>]`
//!
//! `--dependency-metadata` is for the guard fixtures only: the file is trusted as given, in place of
//! `cargo metadata`, so CI must never pass it (the real run asks cargo).
//!
//! Exit code 0: every rule of spec §2.2 and ADR 0001 rule 9 holds. 1: violations (listed on
//! stderr). 2: the check could not run.

use pigeon_guards::{DependencyMetadata, Options, check_workspace};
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
            "--dependency-metadata" => match args.next() {
                Some(path) => match DependencyMetadata::from_file(&PathBuf::from(path)) {
                    Ok(given) => options.dependency_metadata = given,
                    Err(error) => {
                        eprintln!("guards: error: {error}");
                        return ExitCode::from(2);
                    }
                },
                None => return usage("--dependency-metadata needs a value"),
            },
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => return usage(&format!("unknown argument `{other}`")),
        }
    }
    let checked = check_workspace(&manifest, &options).map(|mut report| {
        report.finish();
        report
    });
    match checked {
        Err(error) => {
            eprintln!("guards: error: {error}");
            ExitCode::from(2)
        }
        Ok(report) if report.violations.is_empty() => {
            println!(
                "guards: OK — {} members, {} direct dependencies, {} locked packages, {} package visits in dependency closures, {} candidate packages of the macro-rng rule, {} Rust source files checked, {} manifests and build files checked for lint suppression, {} Rust files and manifests checked for the clippy cfg atom (spec §2.2, ADR 0001 rule 9, ADR 0002 section 2.4)",
                report.members.len(),
                report.deps_checked,
                report.locked_packages_checked,
                report.closure_packages_checked,
                report.macro_candidates_checked,
                report.files_scanned,
                report.lint_files_checked,
                report.clippy_cfg_files_checked
            );
            ExitCode::SUCCESS
        }
        Ok(report) => {
            for violation in &report.violations {
                eprintln!("guards: {violation}");
            }
            eprintln!(
                "guards: FAIL — {} violation(s) of spec §2.2, ADR 0001 rule 9, ADR 0002 section 2.4 in {}",
                report.violations.len(),
                manifest.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// The usage text. `--dependency-metadata` is spelled out because a wrong use
/// switches a rule off: the given file replaces `cargo metadata` unchecked.
const USAGE: &str = "usage: pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members] [--dependency-metadata <cargo-metadata.json>]\n\n  --dependency-metadata  FOR GUARD FIXTURES ONLY. The file is trusted as given, in place of\n                         `cargo metadata`: a file that hides a procedural-macro package makes the\n                         macro-rng rule pass. CI must NOT pass it (the real run asks cargo).";

fn usage(message: &str) -> ExitCode {
    eprintln!("guards: {message}\n{USAGE}");
    ExitCode::from(2)
}
