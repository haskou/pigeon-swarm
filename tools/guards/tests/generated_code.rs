// SPDX-License-Identifier: AGPL-3.0-only
//! The build-script rule (PS-376, ADR 0013 section 3.8 rule 8): Rust pulled
//! out of a build script's `OUT_DIR` with `include!` needs a row in
//! `APPROVED_BUILD_SCRIPTS`. Workspaces: `fixtures/pass-generated-code`,
//! `fixtures/bad-generated-code` and
//! `fixtures/adversarial/generated-code-escapes`. The unit tests of the
//! check are in `src/buildcode/tests.rs`; the list is checked against the
//! real workspace in `tests/approved_lists.rs`.

use pigeon_guards::{Options, Report, Rule, check_workspace};
use std::path::{Path, PathBuf};

fn manifest(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
        .join("Cargo.toml")
}

fn run(fixture: &str) -> Report {
    check_workspace(&manifest(fixture), &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on {fixture}: {error}"))
}

/// The details of the violations of `rule`, as `crate: detail`, sorted.
fn of_rule(report: &Report, rule: Rule) -> Vec<String> {
    let mut found: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == rule)
        .map(|violation| format!("{}: {}", violation.crate_name, violation.detail))
        .collect();
    found.sort();
    found
}

#[test]
fn the_listed_script_data_includes_and_test_only_includes_pass() {
    let report = run("pass-generated-code");
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    let used: Vec<&str> = report.approvals_used.iter().map(String::as_str).collect();
    assert_eq!(
        used,
        [
            "generated-code: pigeon-proto build.rs",
            "generated-code: pigeon-proto pigeon.directory.v0.rs",
            "generated-code: pigeon-proto pigeon.identity.v1.rs",
            "generated-code: pigeon-proto pigeon.mailbox.v0.rs",
        ]
    );
}

#[test]
fn unlisted_scripts_and_an_unlisted_file_of_a_listed_script_are_refused() {
    let report = run("bad-generated-code");
    let found = of_rule(&report, Rule::GeneratedCode);
    assert_eq!(found.len(), 4, "{found:#?}");
    // net: the script, and its include; store: the script alone (nothing
    // visible is included: a dependency macro could); proto: the fourth file.
    let expect = [
        "pigeon-net: build script build.rs: the member has no row",
        "pigeon-net: src/lib.rs:3: include! of \"/generated_rng.rs\" from OUT_DIR pulls in Rust written by a build script, which no source scan reads; its build script is not an approved one",
        "pigeon-proto: src/lib.rs:13: include! of \"/gen.rs\" from OUT_DIR pulls in Rust written by a build script, which no source scan reads; `gen.rs` is not among the files the row approves (pigeon.mailbox.v0.rs, pigeon.identity.v1.rs, pigeon.directory.v0.rs, pigeon.mailbox.v1.rs)",
        "pigeon-store: build script build.rs: the member has no row",
    ];
    for (text, needle) in found.iter().zip(expect) {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // The script and the three approved files of pigeon-proto are still used.
    assert_eq!(report.approvals_used.len(), 4);
}

#[test]
fn spellings_and_doors_around_the_out_dir_include() {
    let report = run("adversarial/generated-code-escapes");
    let found = of_rule(&report, Rule::GeneratedCode);
    // net: its script, `std::include!` and the module file twice (two
    // lines); node: its script and `core::include!`; image: the script alone
    // (the include is inside a macro of a dependency, which no scan sees);
    // proto: the row approves build.rs and the script is tools/make.rs, so
    // the script and its three includes are refused. The include inside the
    // `macro_rules!` body of net is a SourceScope violation (below).
    let mut expected = [
        "pigeon-image: build script build.rs: the member has no row",
        "pigeon-net: build script build.rs: the member has no row",
        "pigeon-net: src/lib.rs:10: include! of \"/qualified.rs\"",
        "pigeon-net: src/nested/mod.rs:3: include! of \"/nested.rs\"",
        "pigeon-net: src/nested/mod.rs:4: include! of \"/nested.rs\"",
        "pigeon-node: build script build.rs: the member has no row",
        "pigeon-node: src/lib.rs:3: include! of \"/core_qualified.rs\"",
        "pigeon-proto: build script tools/make.rs: the row approves exactly build.rs",
        "pigeon-proto: src/lib.rs:10: include! of \"/pigeon.directory.v0.rs\"",
        "pigeon-proto: src/lib.rs:4: include! of \"/pigeon.mailbox.v0.rs\"",
        "pigeon-proto: src/lib.rs:7: include! of \"/pigeon.identity.v1.rs\"",
    ];
    expected.sort_unstable();
    assert_eq!(found.len(), expected.len(), "{found:#?}");
    for (text, needle) in found.iter().zip(expected) {
        assert!(
            text.starts_with(needle),
            "expected `{needle}` at the start of:\n{text}"
        );
    }
    assert!(report.approvals_used.is_empty());
}

#[test]
fn includes_the_guard_cannot_place_are_source_scope_violations_not_passes() {
    let report = run("adversarial/generated-code-escapes");
    let scope: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::SourceScope)
        .map(|violation| format!("{}: {}", violation.crate_name, violation.detail))
        .collect();
    // core: the `$file` argument in a macro body, the two-part `concat!`, the
    // `env!` of another variable, and the absolute path (outside the crate
    // directory); net: the `OUT_DIR` include inside a `macro_rules!` body,
    // which the guard does not follow.
    let core = scope
        .iter()
        .filter(|text| text.starts_with("pigeon-core: src/lib.rs:"))
        .count();
    assert_eq!(core, 4, "{scope:#?}");
    let net: Vec<&String> = scope
        .iter()
        .filter(|text| text.starts_with("pigeon-net: "))
        .collect();
    assert_eq!(net.len(), 1, "{scope:#?}");
    assert!(
        net[0].contains("inside a `macro_rules!` body"),
        "{scope:#?}"
    );
    assert_eq!(scope.len(), 5, "{scope:#?}");
}

#[test]
fn data_includes_and_test_only_includes_of_the_escape_workspace_stay_clean() {
    // `include_str!`/`include_bytes!` of an OUT_DIR file and an `include!` in
    // a `#[cfg(test)]` module are not product code; the crate has no build
    // script.
    let report = run("adversarial/generated-code-escapes");
    assert!(
        report
            .violations
            .iter()
            .all(|violation| violation.crate_name != "pigeon-store"),
        "{:?}",
        report.violations
    );
}
