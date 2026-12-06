// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members] [--dependency-metadata <cargo-metadata.json>]`
//!
//! `--dependency-metadata` is for the guard fixtures only: the file is trusted as given, in place of
//! `cargo metadata`, so CI must never pass it (the real run asks cargo).
//!
//! Exit code 0: every rule of spec §2.2 and ADR 0001 rule 9 holds. 1: violations (listed on
//! stderr). 2: the check could not run.
//!
//! After the Rust rules the binary runs `metadata_check.py` of this crate (direction, dependency
//! kinds, renames, the closure walk and the manifest lints: ADR 0004 sections 3, 6, 9 and 11) on the
//! same workspace, with the output inherited. The script is always the one beside the crate that was
//! built, never one from the tree under check, and a missing `python3` fails the run.

use pigeon_guards::{DependencyMetadata, Options, check_workspace};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// The metadata check, read from the guard crate that this binary was built from.
const METADATA_CHECK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/metadata_check.py");

/// Runs the metadata check on the workspace of `manifest` (exit code 0, 1 or 2 like this binary;
/// 2 also when the interpreter cannot start).
fn metadata_check(manifest: &Path, require_all_members: bool) -> u8 {
    let root = manifest
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut command = Command::new("python3");
    command
        .args(["-I", "-B", METADATA_CHECK, "--root"])
        .arg(root);
    if require_all_members {
        command.arg("--require-all-members");
    }
    match command.status() {
        Ok(status) => status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(2),
        Err(error) => {
            eprintln!("guards: error: cannot run python3 for the metadata check: {error}");
            2
        }
    }
}

fn main() -> ExitCode {
    let mut manifest = PathBuf::from("Cargo.toml");
    let mut options = Options::default();
    let mut require_all_members = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest-path" => match args.next() {
                Some(path) => manifest = PathBuf::from(path),
                None => return usage("--manifest-path needs a value"),
            },
            "--require-all-members" => require_all_members = true,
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
    let rust_code = match checked {
        Err(error) => {
            eprintln!("guards: error: {error}");
            2
        }
        Ok(report) if report.violations.is_empty() => {
            println!(
                "guards: OK — {} members, {} direct dependencies, {} candidate packages of the macro-rng rule, {} Rust source files checked, {} manifests and build files checked for lint suppression, {} Rust files and manifests checked for the clippy cfg atom (spec §2.2, ADR 0001 rule 9, ADR 0002 section 2.4)",
                report.members.len(),
                report.deps_checked,
                report.macro_candidates_checked,
                report.files_scanned,
                report.lint_files_checked,
                report.clippy_cfg_files_checked
            );
            0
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
            1
        }
    };
    ExitCode::from(rust_code.max(metadata_check(&manifest, require_all_members)))
}

/// The usage text. `--dependency-metadata` is spelled out because a wrong use
/// switches a rule off: the given file replaces `cargo metadata` unchecked.
const USAGE: &str = "usage: pigeon-guards [--manifest-path <Cargo.toml>] [--require-all-members] [--dependency-metadata <cargo-metadata.json>]\n\n  --dependency-metadata  FOR GUARD FIXTURES ONLY. The file is trusted as given, in place of\n                         `cargo metadata`: a file that hides a procedural-macro package makes the\n                         macro-rng rule pass. CI must NOT pass it (the real run asks cargo).";

fn usage(message: &str) -> ExitCode {
    eprintln!("guards: {message}\n{USAGE}");
    ExitCode::from(2)
}
