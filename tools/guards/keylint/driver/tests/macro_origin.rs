// SPDX-License-Identifier: AGPL-3.0-only
//! The macro-origin rule (PS-855, holder H-MO of SL-HOLD855) against planted workspaces
//! (`fixtures/macro-origin`): every shape that lets a dependency macro emit the clippy cfg atom unseen
//! is refused by origin, and the plain stable clippy of the same body passes (proof that the gap is
//! real and that only this rule closes it). Offline: the planted registry crates are the ones of the
//! repository's lock, already in the cargo home of the image.

mod common;

use common::{Run, Scratch, Setup, cargo_check, cargo_check_args, stable_clippy};
use std::collections::BTreeSet;
use std::path::Path;

/// Every fixture workspace of `fixtures/macro-origin` that a test below runs. The list is compared with
/// the directory in both directions (`the_fixture_tree_and_the_list_of_the_tests_agree`), and every
/// path a test opens goes through [`fixture_workspace`], which refuses a name that is not listed.
const FIXTURES: &[&str] = &[
    "control-banned",
    "f1-probe",
    "f2-reexport",
    "f3-crate-path-chain",
    "f4-glue-glob-path",
    "f5-stripped-output",
    "f6-rustversion",
    "f7-path-named-like-a-row",
    "f8-out-dir-macro",
    "f9-member-proc-macro",
    "f10-feature-off-in-product",
    "j1-product-mode",
    "p1-reviewed-macro-crate",
];

/// The copy of the fixture `name` in `scratch`; `name` must be one of [`FIXTURES`].
fn fixture_workspace(scratch: &Scratch, name: &str) -> std::path::PathBuf {
    assert!(
        FIXTURES.contains(&name),
        "`{name}` is not in FIXTURES: add it to the list and to the directory"
    );
    scratch.workspace(&format!("macro-origin/{name}"))
}

fn judged(scratch: &Scratch, fixture: &str, arguments: Option<&[&str]>) -> Run {
    judged_in_mode(scratch, fixture, arguments, "judge")
}

fn judged_in_mode(scratch: &Scratch, fixture: &str, arguments: Option<&[&str]>, mode: &str) -> Run {
    let workspace = fixture_workspace(scratch, fixture);
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let setup = Setup {
        workspace: &workspace,
        reports: &reports,
        target: &target,
        all_features: true,
        environment: vec![("KEYLINT_MACRO_ORIGIN", Some(mode.to_owned()))],
    };
    match arguments {
        Some(arguments) => cargo_check_args(&setup, arguments),
        None => cargo_check(&setup),
    }
}

fn origin_errors(run: &Run) -> Vec<&str> {
    run.errors
        .iter()
        .map(|error| error.message.as_str())
        .filter(|message| message.contains("macro origin"))
        .collect()
}

fn assert_refused(run: &Run, needle: &str) {
    assert!(!run.success, "the lint must fail:\n{}", run.stderr);
    let errors = origin_errors(run);
    assert!(
        errors.iter().any(|message| message.contains(needle)),
        "an origin error should mention `{needle}`: {errors:?}\n{}",
        run.stderr
    );
}

fn assert_clippy_passes(scratch: &Scratch, fixture: &str) {
    let workspace = fixture_workspace(scratch, fixture);
    let target = scratch.folder("clippy-target");
    let plain_run = stable_clippy(&workspace, &target);
    assert!(
        plain_run.success,
        "plain stable clippy must pass the planted body (the gap is real):\n{}",
        plain_run.stderr
    );
}

#[test]
fn the_planted_banned_call_is_one_that_stable_clippy_really_refuses() {
    let scratch = Scratch::new("mo-control");
    let workspace = fixture_workspace(&scratch, "control-banned");
    let plain_run = stable_clippy(&workspace, &scratch.folder("clippy-target"));
    assert!(!plain_run.success, "the control must fail clippy");
    assert!(
        plain_run.stderr.contains("disallowed"),
        "the failure must be the disallowed-methods row:\n{}",
        plain_run.stderr
    );
}

#[test]
fn f1_a_joined_clippy_atom_in_a_paste_gate_is_refused_while_clippy_passes() {
    let scratch = Scratch::new("mo-f1");
    assert_clippy_passes(&scratch, "f1-probe");
    assert_refused(&judged(&scratch, "f1-probe", None), "paste 1.0.15");
}

#[test]
fn f2_a_reexport_of_paste_by_another_member_is_refused_at_the_definition() {
    let scratch = Scratch::new("mo-f2");
    assert_clippy_passes(&scratch, "f2-reexport");
    assert_refused(&judged(&scratch, "f2-reexport", None), "paste 1.0.15");
}

#[test]
fn f3_a_crate_path_call_inside_a_local_macro_is_refused_at_the_inner_link() {
    let scratch = Scratch::new("mo-f3");
    assert_clippy_passes(&scratch, "f3-crate-path-chain");
    assert_refused(
        &judged(&scratch, "f3-crate-path-chain", None),
        "paste 1.0.15",
    );
}

#[test]
fn f4_a_rename_a_glob_and_an_absolute_path_are_each_refused() {
    let scratch = Scratch::new("mo-f4");
    assert_clippy_passes(&scratch, "f4-glue-glob-path");
    let run = judged(&scratch, "f4-glue-glob-path", None);
    assert_refused(&run, "paste 1.0.15");
    let lines = run
        .errors
        .iter()
        .filter(|error| error.message.contains("paste 1.0.15"))
        .filter_map(|error| error.file.clone().map(|file| (file, error.line)))
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        lines.len() >= 3,
        "each of the three spellings is its own refusal: {lines:?}"
    );
}

#[test]
fn f5_output_that_clippy_strips_completely_is_still_refused() {
    let scratch = Scratch::new("mo-f5");
    assert_clippy_passes(&scratch, "f5-stripped-output");
    assert_refused(
        &judged(&scratch, "f5-stripped-output", None),
        "paste 1.0.15",
    );
}

#[test]
fn f6_the_toolchain_discriminator_is_refused_even_around_removed_code() {
    let scratch = Scratch::new("mo-f6");
    assert_refused(
        &judged(&scratch, "f6-rustversion", None),
        "rustversion 1.0.23",
    );
}

#[test]
fn f7_a_path_package_with_the_name_and_version_of_a_row_is_refused_as_a_path() {
    let scratch = Scratch::new("mo-f7");
    assert_refused(
        &judged(&scratch, "f7-path-named-like-a-row", None),
        "not defined in a locked registry crate",
    );
}

#[test]
fn f8_a_macro_defined_in_a_build_generated_file_is_refused() {
    let scratch = Scratch::new("mo-f8");
    assert_refused(
        &judged(&scratch, "f8-out-dir-macro", None),
        "not defined in a locked registry crate",
    );
}

#[test]
fn f9_a_proc_macro_of_another_member_is_refused() {
    let scratch = Scratch::new("mo-f9");
    assert_refused(
        &judged(&scratch, "f9-member-proc-macro", None),
        "not defined in a locked registry crate",
    );
}

#[test]
fn f10_a_branch_only_the_product_row_compiles_is_seen_by_the_product_row_alone() {
    let scratch = Scratch::new("mo-f10");
    assert_clippy_passes(&scratch, "f10-feature-off-in-product");
    // The workspace run unifies the feature on: the paste call is cfg-removed and nothing expands.
    let workspace_run = judged(&scratch, "f10-feature-off-in-product", None);
    assert!(
        workspace_run.success,
        "the all-features workspace run never compiles the branch:\n{}",
        workspace_run.stderr
    );
    // The product row builds the member alone, feature off.
    let product_row = judged_in_mode(
        &scratch,
        "f10-feature-off-in-product",
        Some(&["check", "-p", "mo-m", "--lib", "--release"]),
        "judge-product",
    );
    assert_refused(&product_row, "paste 1.0.15");
}

#[test]
fn p1_a_reviewed_registry_macro_crate_passes() {
    let scratch = Scratch::new("mo-p1");
    let run = judged(&scratch, "p1-reviewed-macro-crate", None);
    assert!(run.success, "{}\n{:?}", run.stderr, origin_errors(&run));
    let expanded: Vec<&str> = run
        .reports
        .iter()
        .flat_map(|unit| {
            unit.macros
                .expanded
                .iter()
                .map(|found| found.package.as_str())
        })
        .collect();
    assert!(
        expanded.contains(&"async-trait"),
        "the unit report must record the crate that expanded: {expanded:?}"
    );
    assert!(run.reports.iter().all(|unit| unit.macros.judged));
}

#[test]
fn the_product_mode_judges_origins_and_keys_and_runs_no_suppression_rule() {
    let scratch = Scratch::new("mo-product-mode");
    // J1 holds a suppression no pinned site covers and a key type outside the adapter. The full mode
    // refuses both; the product-row mode refuses the key type, judges the macro origins, and does not look
    // at the suppression (an unlisted crate is refused in either mode).
    let full = judged(&scratch, "j1-product-mode", None);
    assert!(
        !full.success
            && full
                .errors
                .iter()
                .any(|error| error.message.contains("suppression site")),
        "the full mode refuses the unpinned suppression:\n{}",
        full.stderr
    );
    let product = judged_in_mode(&scratch, "j1-product-mode", None, "judge-product");
    assert!(
        !product.success
            && product
                .errors
                .iter()
                .any(|error| error.message.contains("libsignal key type")),
        "the product mode runs the key rule:\n{}",
        product.stderr
    );
    assert!(
        product
            .errors
            .iter()
            .all(|error| !error.message.contains("suppression site")),
        "the product mode runs no suppression rule:\n{}",
        product.stderr
    );
    assert!(product.reports.iter().all(|unit| unit.macros.judged));
    assert!(
        product
            .reports
            .iter()
            .all(|unit| unit.suppressions.entries.is_empty())
    );
    let refused = judged_in_mode(&scratch, "f1-probe", None, "judge-product");
    assert_refused(&refused, "paste 1.0.15");
}

#[test]
fn the_collect_mode_records_but_files_a_section_the_helper_refuses() {
    let scratch = Scratch::new("mo-collect");
    let workspace = scratch.workspace("macro-origin/f1-probe");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let run = cargo_check(&Setup {
        workspace: &workspace,
        reports: &reports,
        target: &target,
        all_features: true,
        environment: Vec::new(),
    });
    assert!(run.success, "collect mode emits nothing:\n{}", run.stderr);
    assert!(run.reports.iter().all(|unit| !unit.macros.judged));
    assert!(
        run.reports.iter().any(|unit| unit
            .macros
            .expanded
            .iter()
            .any(|found| found.package == "paste")),
        "collect mode still records the crate"
    );
}

#[test]
fn the_fixture_tree_and_the_list_of_the_tests_agree() {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/macro-origin");
    let on_disk: BTreeSet<String> = std::fs::read_dir(&tree)
        .unwrap_or_else(|error| panic!("read {}: {error}", tree.display()))
        .map(|entry| {
            let entry = entry.expect("a directory entry");
            assert!(
                entry.path().is_dir(),
                "{} is not a directory: the tree holds fixture workspaces only",
                entry.path().display()
            );
            entry.file_name().to_string_lossy().into_owned()
        })
        .collect();
    let listed: BTreeSet<String> = FIXTURES.iter().map(|name| (*name).to_owned()).collect();
    assert_eq!(
        listed.len(),
        FIXTURES.len(),
        "FIXTURES names a fixture twice"
    );
    assert!(
        !on_disk.is_empty(),
        "the tree is empty: the comparison would pass vacuously"
    );
    let unlisted: Vec<&String> = on_disk.difference(&listed).collect();
    let absent: Vec<&String> = listed.difference(&on_disk).collect();
    assert!(
        unlisted.is_empty() && absent.is_empty(),
        "on disk but not in FIXTURES: {unlisted:?}; in FIXTURES but not on disk: {absent:?}"
    );
    for name in &on_disk {
        assert!(
            tree.join(name).join("Cargo.toml").is_file(),
            "{name}: a fixture workspace has a Cargo.toml"
        );
    }
}

#[test]
fn every_listed_fixture_is_run_by_a_test() {
    // The list is one side of the comparison above; the other side is the tests: each name is spelled
    // once in the list and at least once more where a test runs it.
    let source = include_str!("macro_origin.rs");
    for name in FIXTURES {
        let quoted = format!("\"{name}\"");
        assert!(
            source.matches(&quoted).count() >= 2,
            "`{name}` is in FIXTURES but no test runs it"
        );
    }
}
