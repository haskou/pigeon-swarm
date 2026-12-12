// SPDX-License-Identifier: AGPL-3.0-only
//! Fail-closed controls: each condition that would let the driver judge
//! nothing makes the build fail instead. Every test starts from a workspace that passes every rule
//! (`clean`).

mod common;

use common::{Run, Scratch, Setup, cargo_check};
use std::fs;
use std::path::Path;

/// The fixture that passes every rule: the starting point of every control.
const CLEAN: &str = "clean";

fn run_with(
    scratch: &Scratch,
    workspace: &Path,
    environment: Vec<(&'static str, Option<String>)>,
) -> Run {
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    cargo_check(&Setup {
        workspace,
        reports: &reports,
        target: &target,
        all_features: true,
        environment,
    })
}

fn assert_refused(run: &Run, needle: &str) {
    assert!(!run.success, "the build must fail, but it passed");
    let in_a_message = run
        .errors
        .iter()
        .any(|error| error.message.contains(needle));
    assert!(
        run.stderr.contains(needle) || in_a_message,
        "the output should mention `{needle}`:\n{}\n{:?}",
        run.stderr,
        run.errors
    );
}

#[test]
fn the_clean_workspace_passes_so_the_controls_below_start_from_green() {
    let scratch = Scratch::new("fc-green");
    let run = run_with(&scratch, &scratch.workspace(CLEAN), Vec::new());
    assert!(run.success, "{}", run.stderr);
}

#[test]
fn a_missing_report_folder_variable_fails_the_build() {
    let scratch = Scratch::new("fc-reports");
    let run = run_with(
        &scratch,
        &scratch.workspace(CLEAN),
        vec![("KEYLINT_REPORT_DIR", None)],
    );
    assert_refused(&run, "KEYLINT_REPORT_DIR is not set");
}

#[test]
fn a_report_folder_that_does_not_exist_fails_the_build() {
    let scratch = Scratch::new("fc-reportdir");
    let missing = scratch.folder("missing").join("nowhere");
    let run = run_with(
        &scratch,
        &scratch.workspace(CLEAN),
        vec![(
            "KEYLINT_REPORT_DIR",
            Some(missing.to_string_lossy().into_owned()),
        )],
    );
    assert_refused(&run, "is not a folder");
}

#[test]
fn a_missing_suppression_table_variable_fails_the_build() {
    let scratch = Scratch::new("fc-rows-missing");
    let run = run_with(
        &scratch,
        &scratch.workspace(CLEAN),
        vec![("KEYLINT_SUPPRESSION_ROWS", None)],
    );
    assert_refused(&run, "KEYLINT_SUPPRESSION_ROWS is not set");
}

#[test]
fn a_relative_or_unreadable_suppression_table_fails_the_build() {
    let scratch = Scratch::new("fc-rows-path");
    let relative = run_with(
        &scratch,
        &scratch.workspace(CLEAN),
        vec![("KEYLINT_SUPPRESSION_ROWS", Some("table.txt".to_owned()))],
    );
    assert_refused(&relative, "must be an absolute path");
    let missing = scratch.folder("rows").join("nowhere.txt");
    let unreadable = run_with(
        &scratch,
        &scratch.workspace(CLEAN),
        vec![(
            "KEYLINT_SUPPRESSION_ROWS",
            Some(missing.to_string_lossy().into_owned()),
        )],
    );
    assert_refused(&unreadable, "cannot read the suppression table");
}

#[test]
fn a_malformed_suppression_table_fails_the_build() {
    let scratch = Scratch::new("fc-rows-malformed");
    let table = scratch.folder("rows").join("table.txt");
    for (name, text) in [
        ("unknown directive", "rows a b c\n"),
        (
            "directory row",
            "row pigeon-crypto src/kdf disallowed_types\nsite f fn_item 0000000000000000000000000000000000000000000000000000000000000000\n",
        ),
        (
            "zero sites",
            "row pigeon-crypto src/a.rs disallowed_types\n",
        ),
    ] {
        fs::write(&table, text).expect("write");
        let run = run_with(
            &scratch,
            &scratch.workspace(CLEAN),
            vec![(
                "KEYLINT_SUPPRESSION_ROWS",
                Some(table.to_string_lossy().into_owned()),
            )],
        );
        assert!(!run.success, "{name} must fail the build");
        assert!(run.stderr.contains("table.txt"), "{name}: {}", run.stderr);
    }
}

#[test]
fn a_driver_binary_that_does_not_exist_fails_the_build() {
    let scratch = Scratch::new("fc-nodriver");
    let run = run_with(
        &scratch,
        &scratch.workspace(CLEAN),
        vec![(
            "RUSTC_WORKSPACE_WRAPPER",
            Some("/nonexistent/keylint-driver".to_owned()),
        )],
    );
    assert!(!run.success, "cargo must not pass without the driver");
}

#[test]
fn the_driver_started_outside_cargo_fails() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_keylint-driver"))
        .args(["rustc", "--crate-name", "x", "x.rs"])
        .env_remove("CARGO_PKG_NAME")
        .env("KEYLINT_REPORT_DIR", "/")
        .output()
        .expect("start the driver");
    assert!(!output.status.success());
}

#[test]
fn the_driver_reports_the_commit_of_the_compiler_it_was_built_with() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_keylint-driver"))
        .arg("--keylint-pin")
        .output()
        .expect("start the driver");
    let reported = String::from_utf8(output.stdout).expect("UTF-8");
    let rustc = std::process::Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("start rustc");
    let version = String::from_utf8(rustc.stdout).expect("UTF-8");
    let commit = version
        .lines()
        .find_map(|line| line.strip_prefix("commit-hash: "))
        .expect("commit-hash line");
    assert_eq!(reported.trim(), commit);
}
