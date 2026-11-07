// SPDX-License-Identifier: AGPL-3.0-only
//! The shipped branch (PS-964, SL-HOLD-PS964 F2): the adapter crate has a dev-dependency on itself with the
//! feature `test-support`, so every run that builds a dev unit (the workspace runs) compiles the library with
//! the feature on and removes `cfg(not(feature = "test-support"))`. Only a build of the library alone
//! compiles the shipped branch, and the product rows run the key rule on it.

mod common;

use common::{Scratch, Setup, cargo_check, cargo_check_args, marked_lines};

/// The row of `run.sh` that builds the adapter crate alone, as `tools/dev/product-member-check.sh` does.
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
