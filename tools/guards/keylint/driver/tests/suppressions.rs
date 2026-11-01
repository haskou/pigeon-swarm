// SPDX-License-Identifier: AGPL-3.0-only
//! The suppression-site rule against the fixture workspace `fixtures/suppressions` (PS-833
//! criterion 6, fixtures E1-E21, A7 and A13).
//!
//! The base workspace is clean: every row file carries exactly its pinned sites. A case under
//! `fixtures/suppression-cases/<id>/` is an overlay of files over that base; its source lines are
//! marked `//~ SUPPRESSION <id>` where the driver must refuse an attribute and the message must name the
//! rule `<id>`. Two optional files of a case:
//!
//! - `REMOVE`: one workspace-relative file per line, deleted from the copy (a renamed file);
//! - `UNION`: one substring per line, each of which must appear in a problem of the deduplicated
//!   judgement over every unit report (`union_problems`: the stale rows, the parser counts).
//!
//! A case without a marker and without a `UNION` file would assert nothing and fails.

mod common;

use common::{Scratch, Setup, cargo_check};
use pigeon_keylint_support::pinned_sites::Table;
use pigeon_keylint_support::suppressions::union_problems;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const BASE: &str = "suppressions";
const MARKER: &str = "//~ SUPPRESSION";
const TABLE: &str = "tables/suppressions.txt";

/// The rustc commit the driver was built against, as the driver itself reports it.
fn pin() -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_keylint-driver"))
        .arg("--keylint-pin")
        .output()
        .expect("start the driver");
    assert!(output.status.success(), "the driver prints its pin");
    String::from_utf8(output.stdout)
        .expect("the pin is UTF-8")
        .trim()
        .to_owned()
}

/// A line of `REMOVE` or `UNION` that carries data: not blank, not a `#` comment (the SPDX header).
fn is_data_line(line: &str) -> bool {
    !line.is_empty() && !line.starts_with('#')
}

/// Copies the files of a case over the workspace and deletes the ones its `REMOVE` file lists.
fn apply_case(case: &Path, workspace: &Path) {
    overlay(case, case, workspace);
    if let Ok(removed) = fs::read_to_string(case.join("REMOVE")) {
        for relative in removed.lines().filter(|line| is_data_line(line)) {
            fs::remove_file(workspace.join(relative)).expect("the removed file exists in the base");
        }
    }
}

fn overlay(root: &Path, folder: &Path, workspace: &Path) {
    for entry in fs::read_dir(folder).expect("read the case folder") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            overlay(root, &path, workspace);
            continue;
        }
        let relative = path.strip_prefix(root).expect("inside the case");
        if relative == Path::new("UNION") || relative == Path::new("REMOVE") {
            continue;
        }
        let target = workspace.join(relative);
        fs::create_dir_all(target.parent().expect("a parent folder")).expect("create folder");
        fs::copy(&path, target).expect("copy the overlay file");
    }
}

/// Every line of the workspace's sources that asks for a refusal, with the rule it names.
fn expected_refusals(workspace: &Path) -> BTreeMap<(String, usize), String> {
    let mut expected = BTreeMap::new();
    collect(workspace, workspace, &mut expected);
    expected
}

fn collect(workspace: &Path, folder: &Path, expected: &mut BTreeMap<(String, usize), String>) {
    for entry in fs::read_dir(folder).expect("read folder") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            collect(workspace, &path, expected);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = fs::read_to_string(&path).expect("read source");
            let relative = path
                .strip_prefix(workspace)
                .expect("inside the workspace")
                .to_string_lossy()
                .into_owned();
            for (index, line) in text.lines().enumerate() {
                if let Some((_, after)) = line.split_once(MARKER) {
                    let rule = after.split_whitespace().next().expect("a rule id");
                    expected.insert((relative.clone(), index + 1), rule.to_owned());
                }
            }
        }
    }
}

fn run_case(name: &str) -> common::Run {
    let scratch = Scratch::new(&format!("sup-{name}"));
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    let workspace = scratch.workspace(BASE);
    let case = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/suppression-cases")
        .join(name);
    if case.is_dir() {
        apply_case(&case, &workspace);
    }
    let rows_path = scratch.workspace(TABLE);
    let run = cargo_check(&Setup {
        workspace: &workspace,
        reports: &reports,
        target: &target,
        all_features: true,
        environment: vec![(
            "KEYLINT_SUPPRESSION_ROWS",
            Some(rows_path.to_string_lossy().into_owned()),
        )],
    });
    let expected = expected_refusals(&workspace);
    let union_file = fs::read_to_string(case.join("UNION")).ok();
    let union_wanted: Vec<&str> = union_file.as_deref().map_or_else(Vec::new, |text| {
        text.lines().filter(|line| is_data_line(line)).collect()
    });
    if name != BASE {
        assert!(
            !expected.is_empty() || !union_wanted.is_empty(),
            "case {name} asserts nothing: add a marker or a UNION file"
        );
    }
    assert_refusals(name, &run, &expected);
    let rows_text = fs::read_to_string(&rows_path).expect("read the table");
    let table = Table::parse(&rows_text).expect("the fixture table parses");
    let problems = union_problems(&table, &rows_text, &pin(), &run.reports);
    if name == BASE {
        assert!(run.success, "the base must compile clean:\n{}", run.stderr);
        assert!(
            problems.is_empty(),
            "the base has union problems: {problems:#?}"
        );
    }
    for wanted in union_wanted {
        assert!(
            problems.iter().any(|problem| problem.contains(wanted)),
            "case {name}: no union problem contains `{wanted}`: {problems:#?}"
        );
    }
    run
}

fn assert_refusals(name: &str, run: &common::Run, expected: &BTreeMap<(String, usize), String>) {
    let reported = run.error_lines();
    let wanted: std::collections::BTreeSet<(String, usize)> = expected.keys().cloned().collect();
    let missing: Vec<_> = wanted.difference(&reported).collect();
    let unexpected: Vec<_> = reported.difference(&wanted).collect();
    assert!(
        missing.is_empty() && unexpected.is_empty(),
        "case {name}: missing {missing:?}, unexpected {unexpected:?}\nwhat the driver said: {:#?}\n{}",
        run.errors
            .iter()
            .map(|error| (&error.file, error.line, &error.message))
            .collect::<Vec<_>>(),
        run.stderr
    );
    for ((file, line), rule) in expected {
        let named = run.errors.iter().any(|error| {
            error.file.as_deref() == Some(file.as_str())
                && error.line == *line
                && error.message.contains(&format!("{rule}:"))
        });
        assert!(
            named,
            "case {name}: the error at {file}:{line} does not name {rule}: {:?}",
            run.errors
                .iter()
                .filter(|error| error.file.as_deref() == Some(file.as_str()) && error.line == *line)
                .map(|error| &error.message)
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(
        run.success,
        expected.is_empty(),
        "case {name}: the build result disagrees with the markers\n{}",
        run.stderr
    );
}

macro_rules! cases {
    ($($test:ident => $dir:literal),+ $(,)?) => {
        $(
            #[test]
            fn $test() {
                let _ = run_case($dir);
            }
        )+

        /// The case folders the tests above run.
        const REGISTERED: &[&str] = &[$($dir),+];
    };
}

cases! {
    e01_a_second_expect_in_a_row_file_is_refused => "E01-second-expect",
    e02_a_pinned_site_moved_to_another_function_is_refused => "E02-moved-to-another-fn",
    e03_a_function_level_expect_for_the_methods_lint_is_refused => "E03-fn-level-expect-for-methods",
    e04_expects_on_containers_are_refused => "E04-containers",
    e05_nested_items_inside_a_pinned_function_are_refused => "E05-nested-items",
    e06_a_second_call_in_a_block_changes_the_digest => "E06-second-call-in-a-block",
    e06_a_second_call_in_a_closure_changes_the_digest => "E06-second-call-in-a-closure",
    e06_a_second_call_as_an_argument_changes_the_digest => "E06-second-call-as-an-argument",
    e06_a_swapped_callee_changes_the_digest => "E06-swapped-callee",
    e07_a_local_macro_inside_the_node_is_refused => "E07-local-macro-inside-the-node",
    e07_an_include_inside_the_node_is_refused => "E07-include-inside-the-node",
    e08_allow_and_warn_instead_of_expect_are_refused => "E08-allow-and-warn-instead-of-expect",
    e09_sites_the_compiler_never_saw_are_counted_by_the_parser => "E09-sites-the-compiler-never-saw",
    e10_a_macro_built_expect_is_refused => "E10-macro-built-expect",
    e11_groups_and_old_names_are_refused => "E11-groups-and-old-names",
    e12_a_lint_named_twice_in_one_attribute_is_refused => "E12-lint-named-twice-in-one-attribute",
    e12_two_attributes_on_one_node_are_refused => "E12-two-attributes-on-one-node",
    e13_a_renamed_file_and_a_moved_module_leave_a_stale_row => "E13-renamed-file-and-moved-module",
    e14_the_same_reason_in_two_functions_is_two_sites => "E14-same-reason-in-two-functions",
    e16_a_file_loaded_twice_is_refused => "E16-same-file-loaded-twice",
    e17_an_expect_in_a_test_module_is_refused => "E17-expect-in-a-test-module",
    e18_a_macro_that_turns_deny_into_allow_is_refused => "E18-quiet-turns-deny-into-allow",
    e19_attributes_built_by_macros_are_refused => "E19-attribute-built-by-macros",
    e20_a_raw_identifier_lint_name_is_counted => "E20-raw-identifier-lint-name",
    e21_a_pinned_call_removed_from_its_statement_is_refused => "E21-pinned-call-removed",
    a13_a_site_in_a_file_without_a_row_is_refused => "A13-site-in-a-file-without-a-row",
    a13_a_bare_group_name_in_a_crate_root_is_refused => "A13-bare-style-in-a-crate-root",
    f2_a_deleted_use_that_makes_the_path_name_an_extern_crate_changes_the_digest => "F2-use-deleted-so-the-path-names-an-extern-crate",
    a7_a_copy_of_the_key_adapter_gate_is_refused => "A7-a-copy-of-the-key-adapter-gate",
    a1_a_desugaring_other_than_the_accepted_ones_is_refused => "A1-a-while-loop-in-the-node",
    q2_a_range_over_a_call_changes_the_digest => "Q2-range-over-a-call-changes-the-digest",
    q2_a_path_module_inside_the_pinned_fn_is_refused => "Q2-path-module-loaded-inside-the-pinned-fn",
    q2_an_include_nested_in_another_sysroot_macro_is_refused => "Q2-include-nested-in-another-sysroot-macro",
}

#[test]
fn the_unmodified_base_is_clean() {
    let _ = run_case(BASE);
}

#[test]
fn e15_a_file_compiled_into_several_units_counts_once() {
    // `tests/support/mod.rs` is a module of both integration tests: two units compile its pinned
    // site, the deduplicated judgement counts it once (the base run has no union problem).
    let run = run_case(BASE);
    let units_with_the_site = run
        .reports
        .iter()
        .filter(|report| {
            report
                .suppressions
                .entries
                .iter()
                .any(|entry| entry.file == "tests/support/mod.rs")
        })
        .count();
    assert!(
        units_with_the_site >= 2,
        "{units_with_the_site} unit(s) compile tests/support/mod.rs"
    );
}

#[test]
fn every_case_folder_has_a_test() {
    let folder: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/suppression-cases");
    let mut found: Vec<String> = fs::read_dir(folder)
        .expect("read the cases")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    found.sort();
    let mut registered: Vec<String> = REGISTERED.iter().map(|name| (*name).to_owned()).collect();
    registered.sort();
    assert_eq!(
        found, registered,
        "a case folder without a test, or a test without a folder"
    );
}
