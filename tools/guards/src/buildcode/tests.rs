// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of [`super::check`] on hand-built members. The same rule over
//! whole fixture workspaces is in `tests/generated_code.rs`.

use super::*;
use serde_json::{Value, json};
use std::path::PathBuf;

fn package(build_scripts: &[&str]) -> Value {
    let mut targets = vec![json!({"kind": ["lib"], "src_path": "/crate/src/lib.rs"})];
    for script in build_scripts {
        targets.push(json!({"kind": ["custom-build"], "src_path": format!("/crate/{script}")}));
    }
    json!({ "targets": targets })
}

fn member<'a>(name: &'a str, package: &'a Value) -> Member<'a> {
    Member {
        name,
        version: "0.0.0",
        package,
        directory: PathBuf::from("/crate"),
    }
}

fn out_dir_include(file: &str, line: usize, generated: &str) -> OutDirInclude {
    OutDirInclude {
        file: file.to_owned(),
        line,
        generated: generated.to_owned(),
    }
}

fn run_check(name: &str, scripts: &[&str], includes: &[OutDirInclude]) -> (Report, Vec<String>) {
    let package = package(scripts);
    let member = member(name, &package);
    let mut report = Report::default();
    check(&member, &includes.iter().cloned().collect(), &mut report).unwrap();
    let details = report.violations.iter().map(|v| v.detail.clone()).collect();
    (report, details)
}

fn proto_includes() -> Vec<OutDirInclude> {
    vec![
        out_dir_include("src/mailbox_v1.rs", 61, "/pigeon.mailbox.v1.rs"),
        out_dir_include("src/identity_records.rs", 44, "/pigeon.identity.v1.rs"),
        out_dir_include("src/directory.rs", 43, "/pigeon.directory.v0.rs"),
    ]
}

fn used(report: &Report) -> Vec<&str> {
    report.approvals_used.iter().map(String::as_str).collect()
}

#[test]
fn a_build_script_without_a_row_is_refused_even_when_nothing_is_included() {
    // A dependency macro can include the file where no source line shows it.
    let (report, details) = run_check("pigeon-net", &["build.rs"], &[]);
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(
        details[0].starts_with("build script build.rs: the member has no row"),
        "{details:?}"
    );
    assert!(
        details[0].contains("through a macro of a dependency"),
        "{details:?}"
    );
    assert!(
        report
            .violations
            .iter()
            .all(|v| v.rule == Rule::GeneratedCode)
    );
    assert!(report.approvals_used.is_empty());
}

#[test]
fn a_crate_with_no_build_script_and_no_include_passes() {
    let (report, details) = run_check("pigeon-net", &[], &[]);
    assert!(details.is_empty(), "{details:?}");
    assert!(report.approvals_used.is_empty());
}

#[test]
fn an_include_from_out_dir_in_an_unlisted_crate_is_refused_with_its_script() {
    let (_, details) = run_check(
        "pigeon-net",
        &["build.rs"],
        &[out_dir_include("src/lib.rs", 7, "/gen.rs")],
    );
    assert_eq!(details.len(), 2, "{details:?}");
    assert!(
        details
            .iter()
            .any(|d| d.starts_with("build script build.rs: the member has no row")),
        "{details:?}"
    );
    assert!(
        details.iter().any(
            |d| d.starts_with("src/lib.rs:7: include! of \"/gen.rs\" from OUT_DIR")
                && d.contains("its build script is not an approved one")
        ),
        "{details:?}"
    );
}

#[test]
fn an_include_in_a_crate_with_no_build_script_is_refused() {
    let (_, details) = run_check(
        "pigeon-net",
        &[],
        &[out_dir_include("src/lib.rs", 2, "/gen.rs")],
    );
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(
        details[0].contains("the member has no build script"),
        "{details:?}"
    );
}

#[test]
fn the_listed_script_with_exactly_its_files_passes_and_is_recorded() {
    let (report, details) = run_check("pigeon-proto", &["build.rs"], &proto_includes());
    assert!(details.is_empty(), "{details:?}");
    assert_eq!(
        used(&report),
        [
            "generated-code: pigeon-proto build.rs",
            "generated-code: pigeon-proto pigeon.directory.v0.rs",
            "generated-code: pigeon-proto pigeon.identity.v1.rs",
            "generated-code: pigeon-proto pigeon.mailbox.v1.rs",
        ]
    );
}

#[test]
fn the_same_file_included_twice_is_one_file_for_the_row() {
    let mut includes = proto_includes();
    includes.push(out_dir_include("src/other.rs", 3, "/pigeon.mailbox.v1.rs"));
    let (_, details) = run_check("pigeon-proto", &["build.rs"], &includes);
    assert!(details.is_empty(), "{details:?}");
}

#[test]
fn a_listed_crate_that_includes_another_generated_file_is_refused() {
    let mut includes = proto_includes();
    includes.push(out_dir_include("src/extra.rs", 9, "/gen.rs"));
    let (report, details) = run_check("pigeon-proto", &["build.rs"], &includes);
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(details[0].starts_with("src/extra.rs:9: "), "{details:?}");
    assert!(
        details[0].contains("`gen.rs` is not among the files the row approves"),
        "{details:?}"
    );
    // The script and the three listed files are still used; the unlisted one is not.
    assert_eq!(report.approvals_used.len(), 4);
}

#[test]
fn a_listed_crate_that_includes_less_than_its_row_is_not_a_violation_here() {
    // The other direction is `tests/approved_lists.rs` on the real workspace.
    let mut includes = proto_includes();
    includes.pop();
    let (report, details) = run_check("pigeon-proto", &["build.rs"], &includes);
    assert!(details.is_empty(), "{details:?}");
    assert_eq!(report.approvals_used.len(), 3);
    let (report, details) = run_check("pigeon-proto", &["build.rs"], &[]);
    assert!(details.is_empty(), "{details:?}");
    assert_eq!(used(&report), ["generated-code: pigeon-proto build.rs"]);
}

#[test]
fn another_build_script_path_is_not_the_approved_one() {
    for scripts in [&["generate.rs"][..], &["build.rs", "extra.rs"][..]] {
        let (report, details) = run_check("pigeon-proto", scripts, &proto_includes());
        // The script, and each of the three includes of an unapproved script.
        assert_eq!(details.len(), 4, "{scripts:?}: {details:?}");
        assert!(
            details
                .iter()
                .any(|d| d.contains("the row approves exactly build.rs")),
            "{details:?}"
        );
        assert!(report.approvals_used.is_empty(), "{scripts:?}");
    }
}

#[test]
fn malformed_targets_are_an_error() {
    for package in [
        json!({}),
        json!({"targets": [{"src_path": "/crate/build.rs"}]}),
        json!({"targets": [{"kind": "custom-build", "src_path": "/crate/build.rs"}]}),
        json!({"targets": [{"kind": ["custom-build"]}]}),
    ] {
        let member = member("pigeon-net", &package);
        let includes = BTreeSet::from([out_dir_include("src/lib.rs", 1, "/gen.rs")]);
        assert!(
            check(&member, &includes, &mut Report::default()).is_err(),
            "{package}"
        );
    }
}

#[test]
fn every_approved_row_states_a_reason_and_a_source() {
    let mut seen = BTreeSet::new();
    for row in APPROVED_BUILD_SCRIPTS {
        assert!(row.reason.len() > 40, "{}: reason too short", row.member);
        assert!(row.source.len() > 20, "{}: source too short", row.member);
        assert!(row.generated_files.iter().all(|f| !f.starts_with('/')));
        assert!(seen.insert(row.member), "{} listed twice", row.member);
    }
}
