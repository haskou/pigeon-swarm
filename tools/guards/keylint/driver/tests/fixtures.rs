// SPDX-License-Identifier: AGPL-3.0-only
//! The driver against the fixture workspaces (PS-796 criteria 2, 3 and 5): every planted shape is
//! reported at its marked line and nowhere else, the adapter module stays silent, and a clean
//! workspace passes with every unit reported.

mod common;

use common::{
    Scratch, Setup, cargo_check, cargo_check_libraries, cargo_check_release, marked_lines,
    marked_lines_in, metadata,
};
use pigeon_keylint_support::coverage::{self, FeatureMode};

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
fn every_planted_violation_is_reported_at_its_marked_line_and_nowhere_else() {
    let scratch = Scratch::new("violations");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace("violations");
    let run = cargo_check(&setup(&workspace, &reports, &target));
    assert!(!run.success, "the lint must fail the build");
    let marked = marked_lines(&workspace);
    assert!(
        marked.len() > 50,
        "the fixture carries its markers: {}",
        marked.len()
    );
    let reported = run.error_lines();
    let missing: Vec<_> = marked.difference(&reported).collect();
    let unexpected: Vec<_> = reported.difference(&marked).collect();
    assert!(
        missing.is_empty() && unexpected.is_empty(),
        "missing {missing:?}, unexpected {unexpected:?}\n{}",
        run.stderr
    );
}

#[test]
fn code_that_exists_only_in_the_release_profile_is_linted_by_the_release_run() {
    // `cfg(not(debug_assertions))` code is compiled by no dev-profile run (the dev run must stay silent
    // on it) and by every release run: the release passes of `passes.tsv` exist for it (PS-796 criterion 15).
    // Dropping the release runs, or running them without the lint, makes the second half fail.
    let scratch = Scratch::new("violations-release");
    let workspace = scratch.workspace("violations");
    let release_file = "crates/crypto/src/cases/release_only.rs";
    let (reports, target) = (scratch.folder("dev-reports"), scratch.folder("dev-target"));
    let dev = cargo_check(&setup(&workspace, &reports, &target));
    assert!(
        dev.error_lines()
            .iter()
            .all(|(file, _)| file != release_file),
        "the dev profile compiles no release-only code: {:?}",
        dev.error_lines()
    );
    let (reports, target) = (
        scratch.folder("release-reports"),
        scratch.folder("release-target"),
    );
    let release = cargo_check_release(&setup(&workspace, &reports, &target));
    assert!(!release.success, "the lint must fail the release build");
    let marked = marked_lines_in(&workspace, true);
    assert!(
        marked.iter().any(|(file, _)| file == release_file),
        "the fixture carries release-only markers"
    );
    let reported = release.error_lines();
    let missing: Vec<_> = marked.difference(&reported).collect();
    let unexpected: Vec<_> = reported.difference(&marked).collect();
    assert!(
        missing.is_empty() && unexpected.is_empty(),
        "missing {missing:?}, unexpected {unexpected:?}\n{}",
        release.stderr
    );
}

#[test]
fn each_marked_line_is_reported_exactly_once_by_a_single_compilation() {
    // The normal build of the library: one compilation per crate, so a line named twice is a duplicate
    // (the same file reached through the module tree and through the parser pass is one file).
    let scratch = Scratch::new("violations-once");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace("violations");
    let run = cargo_check_libraries(&setup(&workspace, &reports, &target));
    assert!(!run.success);
    assert!(
        run.repeated_lines().is_empty(),
        "reported twice: {:?}",
        run.repeated_lines()
    );
}

#[test]
fn the_macro_coverage_names_exactly_the_invocations_no_unit_compiles() {
    // `dead.rs` and the `pigeon_keys_audit` module of `audit.rs` hold invocations behind a cfg that no
    // analysed unit sets: the parser lists them, no unit's expansion data does.
    let scratch = Scratch::new("violations-sites");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace("violations");
    let run = cargo_check(&setup(&workspace, &reports, &target));
    let problems = coverage::adapter_site_problems(&run.reports);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems.iter().any(|problem| problem.contains("dead.rs")));
    assert!(problems.iter().any(|problem| problem.contains("audit.rs")));
}

#[test]
fn units_that_depend_on_the_adapter_are_checked_too() {
    let scratch = Scratch::new("dependents");
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace("dependents");
    let run = cargo_check(&setup(&workspace, &reports, &target));
    assert!(!run.success);
    let marked = marked_lines(&workspace);
    assert_eq!(
        run.error_lines(),
        marked,
        "integration test, example, bench and another member are all reported\n{}",
        run.stderr
    );
    let files: Vec<&str> = marked.iter().map(|(file, _)| file.as_str()).collect();
    // `tests/keys/mod.rs` belongs to a test named like the adapter library (probe A of SL-PS796): a unit
    // is the adapter by package, entry and path, never by crate name. Probe B, a package whose library
    // is named like it, is in the violations fixture (`crates/impostor`).
    for expected in [
        "crates/crypto/tests/it.rs",
        "crates/crypto/tests/keys/mod.rs",
        "crates/crypto/examples/leak.rs",
        "crates/crypto/benches/leak.rs",
        "crates/sdk/src/lib.rs",
    ] {
        assert!(files.contains(&expected), "{expected} is planted");
    }
}

#[test]
fn a_workspace_with_keys_only_in_the_adapter_passes_and_every_unit_reports() {
    for (mode, all_features) in [(FeatureMode::All, true), (FeatureMode::Default, false)] {
        let scratch = Scratch::new("clean");
        let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
        let workspace = scratch.workspace("clean");
        let run = cargo_check(&Setup {
            all_features,
            ..setup(&workspace, &reports, &target)
        });
        assert!(run.success, "{}", run.stderr);
        assert!(run.errors.is_empty(), "{:?}", run.errors);
        let expected =
            coverage::expected_units(&metadata(&workspace, all_features), mode).expect("metadata");
        let problems = coverage::problems(&expected, &run.reports);
        assert!(problems.is_empty(), "{problems:?}");
        // Every invocation the parser finds in the adapter is accounted for by the expansion data; the
        // units of one feature set are enough here because the clean adapter has no feature branch.
        let sites = coverage::adapter_site_problems(&run.reports);
        assert!(sites.is_empty(), "{sites:?}");
    }
}

#[test]
fn a_cargo_run_that_skips_fresh_units_leaves_the_coverage_check_with_missing_reports() {
    let scratch = Scratch::new("fresh");
    let target = scratch.folder("target");
    let workspace = scratch.workspace("clean");
    let first = scratch.folder("first");
    assert!(cargo_check(&setup(&workspace, &first, &target)).success);
    let second = scratch.folder("second");
    let rerun = cargo_check(&setup(&workspace, &second, &target));
    assert!(rerun.success);
    let expected =
        coverage::expected_units(&metadata(&workspace, true), FeatureMode::All).expect("metadata");
    let problems = coverage::problems(&expected, &rerun.reports);
    assert_eq!(
        problems.len(),
        expected.len(),
        "cargo never started the driver, so every unit is missing: {problems:?}"
    );
    assert!(
        problems
            .iter()
            .all(|line| line.starts_with("missing report"))
    );
}
