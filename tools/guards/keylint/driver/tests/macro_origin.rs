// SPDX-License-Identifier: AGPL-3.0-only
//! The origin judgement of the macros that members expand, against planted workspaces
//! (`fixtures/macro-origin`): a macro of a registry package with no reviewed row in the `deny.toml` of the
//! workspace is refused (`paste` gates a banned call behind a joined `clippy` atom, which stable clippy
//! cannot see), and a macro of a reviewed package passes. The shapes that would let a macro through are one
//! fixture each: a re-export, a `$crate` chain, a toolchain discriminator, a path package named like a reviewed
//! crate, a build-generated definition, a macro of another member, and a reviewed row at another version than
//! the locked one. Offline: the planted registry crates are the
//! ones of the repository's lock, already in the cargo home of the image.

mod common;

use common::{Run, Scratch, Setup, cargo_check};

fn judged(scratch: &Scratch, fixture: &str, mode: &str) -> Run {
    let workspace = scratch.workspace(&format!("macro-origin/{fixture}"));
    judged_in(scratch, &workspace, mode)
}

fn judged_in(scratch: &Scratch, workspace: &std::path::Path, mode: &str) -> Run {
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    cargo_check(&Setup {
        workspace,
        reports: &reports,
        target: &target,
        all_features: true,
        environment: vec![("KEYLINT_BUILD", Some(mode.to_owned()))],
    })
}

fn origin_errors(run: &Run) -> Vec<&str> {
    run.errors
        .iter()
        .map(|error| error.message.as_str())
        .filter(|message| message.contains("macro origin"))
        .collect()
}

#[test]
fn a_macro_of_a_package_with_no_reviewed_row_is_refused() {
    let scratch = Scratch::new("mo-unreviewed");
    let run = judged(&scratch, "f1-probe", "workspace");
    assert!(!run.success, "the lint must fail:\n{}", run.stderr);
    let errors = origin_errors(&run);
    assert!(
        errors
            .iter()
            .any(|message| message.contains("`paste 1.0.15` has no reviewed row")),
        "{errors:?}\n{}",
        run.stderr
    );
}

#[test]
fn the_product_build_judges_the_origins_too() {
    let scratch = Scratch::new("mo-product");
    let run = judged(&scratch, "f1-probe", "product");
    assert!(!run.success, "{}", run.stderr);
    assert!(!origin_errors(&run).is_empty(), "{}", run.stderr);
}

#[test]
fn the_fixture_mode_judges_no_origin() {
    let scratch = Scratch::new("mo-fixture");
    let run = judged(&scratch, "f1-probe", "fixture");
    assert!(run.success, "{}", run.stderr);
}

#[test]
fn a_macro_of_a_package_with_a_reviewed_row_passes() {
    let scratch = Scratch::new("mo-reviewed");
    let run = judged(&scratch, "p1-reviewed-macro-crate", "workspace");
    assert!(run.success, "{}\n{:?}", run.stderr, origin_errors(&run));
}

/// The fixture under the workspace mode must fail with a message that has `reason`.
fn refused(fixture: &str, reason: &str) {
    let scratch = Scratch::new(&format!("mo-{fixture}"));
    let run = judged(&scratch, fixture, "workspace");
    assert!(
        !run.success,
        "{fixture}: the lint must fail:\n{}",
        run.stderr
    );
    let errors = origin_errors(&run);
    assert!(
        errors.iter().any(|message| message.contains(reason)),
        "{fixture}: {errors:?}\n{}",
        run.stderr
    );
}

#[test]
fn a_macro_re_exported_by_a_member_is_judged_by_its_definition() {
    refused("f2-reexport", "`paste 1.0.15` has no reviewed row");
}

#[test]
fn a_dollar_crate_chain_inside_a_local_macro_is_judged_at_the_inner_link() {
    refused("f3-crate-path-chain", "`paste 1.0.15` has no reviewed row");
}

#[test]
fn a_toolchain_discriminator_is_refused() {
    refused("f6-rustversion", "`rustversion 1.0.23` has no reviewed row");
}

#[test]
fn a_path_package_named_like_a_reviewed_row_is_refused_by_its_place() {
    refused(
        "f7-path-named-like-a-row",
        "not defined in a crates.io release",
    );
}

#[test]
fn a_macro_defined_in_a_build_generated_file_is_refused() {
    refused("f8-out-dir-macro", "not defined in a crates.io release");
}

#[test]
fn a_macro_of_another_member_is_refused() {
    refused("f9-member-proc-macro", "not defined in a crates.io release");
}

#[test]
fn a_reviewed_row_at_another_version_than_the_locked_one_is_refused() {
    let scratch = Scratch::new("mo-version");
    let workspace = scratch.workspace("macro-origin/p1-reviewed-macro-crate");
    let policy = workspace.join("deny.toml");
    let text = std::fs::read_to_string(&policy).expect("read deny.toml");
    assert!(text.contains("=0.1.92"), "the fixture row changed: {text}");
    std::fs::write(&policy, text.replace("=0.1.92", "=0.1.91")).expect("write deny.toml");
    let run = judged_in(&scratch, &workspace, "workspace");
    assert!(!run.success, "{}", run.stderr);
    assert!(
        origin_errors(&run)
            .iter()
            .any(|message| message.contains("`async-trait 0.1.92` has no reviewed row")),
        "{:?}\n{}",
        origin_errors(&run),
        run.stderr
    );
}
