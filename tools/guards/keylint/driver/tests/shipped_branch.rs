// SPDX-License-Identifier: AGPL-3.0-only
//! The shipped branch (PS-964, SL-HOLD-PS964 F2): the adapter crate has a dev-dependency on itself with the
//! feature `test-support`, so every run that builds a dev unit (the workspace runs) compiles the library with
//! the feature on and removes `cfg(not(feature = "test-support"))`. Only a build of the library alone
//! compiles the shipped branch, and the product rows run the key rule on it.
//!
//! The release builds of the shipped binaries each alone: code behind `cfg(not(debug_assertions))` that
//! also depends on a feature only one binary turns on is compiled by no workspace pass and no artifact build, only by the release
//! build of the other binary alone. The fixture `release-alone` has such code, and the plan rows of `passes.tsv` and
//! `macro-origin-runs.tsv` that build with the driver must refuse it from the one row that compiles it and from no other.

mod common;

use common::{Scratch, Setup, cargo_check, cargo_check_args, marked_lines, marked_lines_in};
use std::fs;
use std::path::Path;

/// The row of the plan (`macro-origin-runs.tsv`) that builds the adapter crate alone, as `tools/dev/product-member-check.sh` does.
const MEMBER_ROW: [&str; 4] = ["check", "-p", "pigeon-crypto", "--lib"];

#[test]
fn a_key_type_held_by_inference_in_the_shipped_branch_passes_the_default_workspace_run_and_is_refused_by_the_product_row()
 {
    let scratch = Scratch::new("shipped-branch");
    let workspace = scratch.workspace("shipped-branch");
    let (workspace_reports, workspace_target) = (
        scratch.folder("workspace-reports"),
        scratch.folder("workspace-target"),
    );
    let (product_reports, product_target) = (
        scratch.folder("product-reports"),
        scratch.folder("product-target"),
    );
    let setup = |reports, target, mode: &str| Setup {
        workspace: &workspace,
        reports,
        target,
        all_features: false,
        environment: vec![("KEYLINT_MACRO_ORIGIN", Some(mode.to_owned()))],
    };
    // The default-feature workspace run: the dev-dependency turns the feature on, the branch is removed.
    let workspace_run = cargo_check(&setup(&workspace_reports, &workspace_target, "judge"));
    assert!(
        workspace_run.success,
        "the unified workspace run never compiles the shipped branch:\n{}",
        workspace_run.stderr
    );
    // The product row builds the library alone, feature off: the branch is compiled and judged.
    let product_row = cargo_check_args(
        &setup(&product_reports, &product_target, "judge-product"),
        &MEMBER_ROW,
    );
    assert!(
        !product_row.success,
        "the product row must refuse the key type:\n{}",
        product_row.stderr
    );
    assert!(
        product_row
            .errors
            .iter()
            .any(|error| error.message.contains("libsignal key type")),
        "{:?}\n{}",
        product_row.errors,
        product_row.stderr
    );
    assert_eq!(product_row.error_lines(), marked_lines(&workspace));
}

/// One build of the plan that runs the driver through `cargo check`: the name of its row, its cargo arguments and the mode the
/// driver runs in (`judge` for the workspace passes, `judge-product` for the product builds, as `lib-passes.sh` starts them).
struct PlanRow {
    name: String,
    arguments: Vec<String>,
    mode: &'static str,
}

/// The rows of a reviewed table of the keylint folder: the lines that are neither comments nor blank.
fn table_rows(table: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(table);
    fs::read_to_string(&path)
        .expect("read the table")
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// The builds of the plan that need no target but the host: the workspace passes and the release builds of the binaries each alone
/// (`passes.tsv`), and the artifact build of the product in both profiles (`macro-origin-runs.tsv`).
fn plan_rows() -> Vec<PlanRow> {
    let mut rows = Vec::new();
    for line in table_rows("passes.tsv") {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, kind, _triple, profile, features, units, _gate] = fields[..] else {
            panic!("a row of passes.tsv has seven fields: {line}");
        };
        let mut arguments = vec!["check".to_owned()];
        arguments.extend(units.split(' ').map(str::to_owned));
        let mode = match kind {
            "workspace" => {
                if features == "all" {
                    arguments.push("--all-features".to_owned());
                }
                "judge"
            }
            "release-alone" => "judge-product",
            _ => continue,
        };
        if profile == "release" {
            arguments.push("--release".to_owned());
        }
        rows.push(PlanRow {
            name: name.to_owned(),
            arguments,
            mode,
        });
    }
    for line in table_rows("macro-origin-runs.tsv") {
        let fields: Vec<&str> = line.split('\t').collect();
        let [kind, name, units] = fields[..] else {
            panic!("a row of macro-origin-runs.tsv has three fields: {line}");
        };
        if kind != "artifact" {
            continue;
        }
        for (suffix, profile) in [("", None), ("-release", Some("--release"))] {
            let mut arguments = vec!["check".to_owned()];
            arguments.extend(units.split(' ').map(str::to_owned));
            arguments.extend(profile.map(str::to_owned));
            rows.push(PlanRow {
                name: format!("{name}{suffix}"),
                arguments,
                mode: "judge-product",
            });
        }
    }
    rows
}

#[test]
fn code_that_only_the_release_build_of_one_binary_alone_compiles_is_refused_by_that_row_and_by_no_other()
 {
    let scratch = Scratch::new("release-alone");
    let workspace = scratch.workspace("release-alone");
    let rows = plan_rows();
    assert!(
        rows.len() >= 8,
        "the plan lists the builds that the fixture is run through"
    );
    let mut refused = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let (reports, target) = (
            scratch.folder(&format!("release-alone-reports-{index}")),
            scratch.folder(&format!("release-alone-target-{index}")),
        );
        let setup = Setup {
            workspace: &workspace,
            reports: &reports,
            target: &target,
            all_features: false,
            environment: vec![("KEYLINT_MACRO_ORIGIN", Some(row.mode.to_owned()))],
        };
        let arguments: Vec<&str> = row.arguments.iter().map(String::as_str).collect();
        let run = cargo_check_args(&setup, &arguments);
        if !run.success {
            assert!(
                run.errors
                    .iter()
                    .any(|error| error.message.contains("libsignal key type")),
                "{}: {:?}\n{}",
                row.name,
                run.errors,
                run.stderr
            );
            assert_eq!(
                run.error_lines(),
                marked_lines_in(&workspace, true),
                "{}",
                row.name
            );
            refused.push(row.name.clone());
        }
    }
    assert_eq!(
        refused,
        ["release-node-alone"],
        "only the release build of the node crate alone compiles the code"
    );
}
