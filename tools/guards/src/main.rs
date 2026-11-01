// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members] [--loc-script <loc.py>] [--no-file-size] [--dependency-metadata <cargo-metadata.json>]`
//!
//! `--dependency-metadata` is for the guard fixtures only: the file is trusted as given, in place of
//! `cargo metadata`, so CI must never pass it (the real run asks cargo).
//!
//! Exit code 0: every rule of spec §2.2 and ADR 0001 rule 9 holds. 1: violations (listed on
//! stderr). 2: the check could not run.

use pigeon_guards::{DependencyMetadata, Options, Report, check_workspace, filesize};
use std::path::PathBuf;
use std::process::ExitCode;

/// `pigeon-guards clippy-sets <check|write> ...` (PS-771): regenerate-and-compare of the
/// generated clippy blocks, run by `tools/guards/clippy-sets.sh` in the nightly image.
fn clippy_sets(arguments: &[String]) -> ExitCode {
    use pigeon_guards::generated::cli::{Outcome, run};
    match run(arguments) {
        Ok(Outcome::Clean) => {
            println!("clippy-sets: OK, every generated block equals its regeneration");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Written) => {
            println!(
                "clippy-sets: the generated blocks were rewritten; review the diff of tools/guards/clippy-bans.toml"
            );
            ExitCode::SUCCESS
        }
        Ok(Outcome::Plan(lines)) => {
            for line in lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Ok(Outcome::Differs(tables)) => {
            for table in &tables {
                eprintln!("clippy-sets: {table} differs from its regeneration");
            }
            eprintln!("clippy-sets: FAIL, run just clippy-sets-regenerate and review the diff");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("clippy-sets: error: {error}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().map(String::as_str) == Some("clippy-sets") {
        // rustdoc JSON of generic-array crates nests thousands of levels deep.
        let rest = arguments[1..].to_vec();
        return std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(move || clippy_sets(&rest))
            .ok()
            .and_then(|thread| thread.join().ok())
            .unwrap_or_else(|| {
                eprintln!("clippy-sets: error: the run panicked");
                ExitCode::from(2)
            });
    }
    let mut manifest = PathBuf::from("Cargo.toml");
    let mut options = Options::default();
    let mut loc_script: Option<PathBuf> = None;
    let mut file_size = true;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest-path" => match args.next() {
                Some(path) => manifest = PathBuf::from(path),
                None => return usage("--manifest-path needs a value"),
            },
            "--require-all-members" => options.require_all_members = true,
            "--loc-script" => match args.next() {
                Some(path) => loc_script = Some(PathBuf::from(path)),
                None => return usage("--loc-script needs a value"),
            },
            "--no-file-size" => file_size = false,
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
    let checked = check_workspace(&manifest, &options).and_then(|mut report| {
        if file_size {
            add_file_sizes(&manifest, loc_script, &mut report)?;
        }
        report.finish();
        Ok(report)
    });
    match checked {
        Err(error) => {
            eprintln!("guards: error: {error}");
            ExitCode::from(2)
        }
        Ok(report) if report.violations.is_empty() => {
            println!(
                "guards: OK — {} members, {} direct dependencies, {} locked packages, {} package visits in dependency closures, {} candidate packages of the macro-rng rule, {} Rust source files checked, {} manifests and build files checked for lint suppression, {} Rust files and manifests checked for the clippy cfg atom, {} files sized, {} generated clippy blocks staged (ban nothing yet, not coverage) and {} applied (spec §2.2, ADR 0001 rule 9, ADR 0002 section 2.4, handbook file size)",
                report.members.len(),
                report.deps_checked,
                report.locked_packages_checked,
                report.closure_packages_checked,
                report.macro_candidates_checked,
                report.files_scanned,
                report.lint_files_checked,
                report.clippy_cfg_files_checked,
                report.files_sized,
                report.generated_blocks_staged,
                report.generated_blocks_applied
            );
            ExitCode::SUCCESS
        }
        Ok(report) => {
            for violation in &report.violations {
                eprintln!("guards: {violation}");
            }
            eprintln!(
                "guards: FAIL — {} violation(s) of spec §2.2, ADR 0001 rule 9, ADR 0002 section 2.4 or the file-size limit in {}",
                report.violations.len(),
                manifest.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// Runs the file-size rule (PS-111) with `tools/refactor/loc.py` next to the
/// manifest, unless `--loc-script` names another copy.
fn add_file_sizes(
    manifest: &std::path::Path,
    loc_script: Option<PathBuf>,
    report: &mut Report,
) -> Result<(), pigeon_guards::Error> {
    let root = manifest
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let script = loc_script.unwrap_or_else(|| root.join("tools/refactor/loc.py"));
    let sized = filesize::check(&script, root, report)?;
    report.files_sized = sized;
    Ok(())
}

/// The usage text. `--dependency-metadata` is spelled out because a wrong use
/// switches a rule off: the given file replaces `cargo metadata` unchecked.
const USAGE: &str = "usage: pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members] [--loc-script <loc.py>] [--no-file-size] [--dependency-metadata <cargo-metadata.json>]\n\n  --dependency-metadata  FOR GUARD FIXTURES ONLY. The file is trusted as given, in place of\n                         `cargo metadata`: a file that hides a procedural-macro package makes the\n                         macro-rng rule pass. CI must NOT pass it (the real run asks cargo).";

fn usage(message: &str) -> ExitCode {
    eprintln!("guards: {message}\n{USAGE}");
    ExitCode::from(2)
}
