// SPDX-License-Identifier: AGPL-3.0-only
//! Doctests run through the driver (SL-PS799 holder, doctests): rustdoc compiles each one with the driver
//! as its `--test-builder`, so a doctest that names a key type fails like any other unit.

mod common;

use common::{Scratch, Setup, cargo_doctests};
use pigeon_keylint_support::doctest;

fn setup<'a>(
    workspace: &'a std::path::Path,
    reports: &'a std::path::Path,
    target: &'a std::path::Path,
) -> Setup<'a> {
    Setup {
        workspace,
        reports,
        target,
        all_features: true,
        environment: Vec::new(),
    }
}

#[test]
fn a_doctest_that_holds_a_key_type_outside_the_adapter_is_refused() {
    let scratch = Scratch::new("doc-bad");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace("dependents");
    let run = cargo_doctests(&setup(&workspace, &reports, &target));
    assert!(!run.success, "{}", run.log);
    assert!(
        run.log.contains(
            "libsignal key type `libsignal_core::curve::PublicKey` outside crates/crypto/src/keys"
        ),
        "{}",
        run.log
    );
    assert!(run.log.contains("crates/crypto/src/lib.rs"), "{}", run.log);
}

#[test]
fn a_clean_doctest_passes_and_its_report_is_filed() {
    let scratch = Scratch::new("doc-clean");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace("clean");
    let run = cargo_doctests(&setup(&workspace, &reports, &target));
    assert!(run.success, "{}", run.log);
    let problems = doctest::problems(&run.log, &run.reports);
    assert!(problems.is_empty(), "{problems:?}\n{}", run.log);
    assert_ne!(run.reports.len(), 0);
}

#[test]
fn a_doctest_run_without_the_driver_leaves_the_doctest_check_with_a_missing_report() {
    let scratch = Scratch::new("doc-skipped");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace("clean");
    let mut plain = setup(&workspace, &reports, &target);
    plain
        .environment
        .push(("RUSTDOCFLAGS", Some(String::new())));
    let run = cargo_doctests(&plain);
    assert!(run.success, "{}", run.log);
    let problems = doctest::problems(&run.log, &run.reports);
    assert_eq!(problems.len(), 1, "{problems:?}\n{}", run.log);
    assert!(problems[0].contains("pigeon_crypto"));
}
