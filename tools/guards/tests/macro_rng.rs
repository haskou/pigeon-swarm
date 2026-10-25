// SPDX-License-Identifier: AGPL-3.0-only
//! The macro-package rule (PS-376, ADR 0013 section 3.8 rule 8): a
//! procedural-macro package with `rand_core` in its own dependency closure,
//! inside the closure of a workspace member, is refused unless
//! `APPROVED_MACRO_PACKAGES` names it. The workspaces are hand-written
//! (`fixtures/pass-macro-rng`, `fixtures/bad-macro-rng`,
//! `fixtures/adversarial/macro-rng-escapes`); each keeps a trimmed copy of
//! `cargo metadata` as `dependency-metadata.json`, because registry packages
//! cannot be resolved offline here. The unit tests of the walk are in
//! `src/macrorng/tests.rs`; the list is checked against the real workspace in
//! `tests/approved_lists.rs`.

use pigeon_guards::{DependencyMetadata, Error, Options, Report, Rule, check_workspace};
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture_directory(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
}

fn run_with(fixture: &str, kinds: DependencyMetadata) -> Result<Report, Error> {
    check_workspace(
        &fixture_directory(fixture).join("Cargo.toml"),
        &Options {
            dependency_metadata: kinds,
            ..Options::default()
        },
    )
}

/// The fixture with the `cargo metadata` copy it keeps.
fn run(fixture: &str) -> Report {
    let kinds =
        DependencyMetadata::from_file(&fixture_directory(fixture).join("dependency-metadata.json"))
            .unwrap_or_else(|error| panic!("{fixture}: {error}"));
    run_with(fixture, kinds)
        .unwrap_or_else(|error| panic!("guard could not run on {fixture}: {error}"))
}

/// `(crate, package)` of every macro-rng violation, and the details.
fn macro_violations(report: &Report) -> (Vec<(String, String)>, String) {
    let mut found = Vec::new();
    for violation in report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::MacroRng)
    {
        let package = violation
            .detail
            .strip_prefix("Cargo.lock: procedural-macro package ")
            .and_then(|rest| rest.split(" has rand_core").next())
            .unwrap_or_else(|| panic!("unexpected detail: {violation}"));
        found.push((violation.crate_name.clone(), package.to_owned()));
    }
    found.sort();
    let text = report
        .violations
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    (found, text)
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(member, package)| ((*member).to_owned(), (*package).to_owned()))
        .collect()
}

#[test]
fn the_approved_macro_and_the_lookalikes_pass() {
    let report = run("pass-macro-rng");
    let (found, text) = macro_violations(&report);
    assert_eq!(found, pairs(&[]), "{text}");
    assert!(report.violations.is_empty(), "{text}");
    // hax-lib-macros, hax-lib-macros-types, uuid, getrandom, rand, rules-gen:
    // the six packages below `pigeon-net` that reach `rand_core`.
    assert_eq!(report.macro_candidates_checked, 6);
    let used: Vec<&str> = report.approvals_used.iter().map(String::as_str).collect();
    assert_eq!(used, ["macro-rng: hax-lib-macros 0.3.7"]);
}

#[test]
fn macros_that_reach_rand_core_are_refused_for_each_member_and_libraries_are_not() {
    let report = run("bad-macro-rng");
    let (found, text) = macro_violations(&report);
    assert_eq!(
        found,
        pairs(&[
            ("pigeon-net", "deeper-derive 1.0.0"),
            ("pigeon-net", "derive-gen 1.0.0"),
            ("pigeon-net", "hax-lib-macros 0.3.8"),
            ("pigeon-node", "derive-gen 1.0.0"),
        ]),
        "{text}"
    );
    for needle in [
        "derive-gen 1.0.0 has rand_core in its dependency closure (derive-gen -> rand_core) and is reached from here (pigeon-net -> derive-gen)",
        "deeper-derive 1.0.0 has rand_core in its dependency closure (deeper-derive -> rand -> rand_core) and is reached from here (pigeon-net -> wrapper -> deeper-derive)",
        "ADR 0013 section 3.8 rule 8",
        "APPROVED_MACRO_PACKAGES",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // The libraries on the same paths (`wrapper`, `rand`, `rules-gen`) are
    // not macros, and another version of the approved macro is not approved.
    for library in [
        "wrapper 1.0.0 has",
        "rand 0.10.3 has",
        "rules-gen 1.0.0 has",
    ] {
        assert!(!text.contains(library), "{library} reported:\n{text}");
    }
    assert!(report.approvals_used.is_empty());
}

#[test]
fn every_way_to_bring_a_macro_into_a_member_ends_in_the_same_lock_walk() {
    // dev, build and target-specific dependencies, an optional one, a rename
    // in the manifest, a git source, a chain of four packages, a
    // `rand-core` lookalike of the dependency, and two macros named like
    // `rand_core` themselves: all refused. `plain-derive`
    // has no `rand_core` below it and is the one that passes.
    let report = run("adversarial/macro-rng-escapes");
    let (found, text) = macro_violations(&report);
    let refused = [
        "build-derive 1.0.0",
        "chain-derive 1.0.0",
        "dev-derive 1.0.0",
        "git-derive 1.0.0",
        "hyphen-derive 1.0.0",
        "optional-derive 1.0.0",
        "rand-core-macros 1.0.0",
        "rand_core_derive 1.0.0",
        "renamed-derive 1.0.0",
        "unix-derive 1.0.0",
    ];
    let expected: Vec<(&str, &str)> = refused.iter().map(|p| ("pigeon-net", *p)).collect();
    assert_eq!(found, pairs(&expected), "{text}");
    assert!(
        text.contains("chain-derive 1.0.0 has rand_core in its dependency closure (chain-derive -> link-a -> link-b -> link-c -> rand_core)"),
        "{text}"
    );
    assert!(text.contains("hyphen-derive -> rand-core"), "{text}");
    // Macros whose own name looks like `rand_core` are checked like any other
    // (the PS-376 rework escape): the path ends at the real `rand_core`.
    for lookalike in ["rand_core_derive", "rand-core-macros"] {
        let needle = format!(
            "{lookalike} 1.0.0 has rand_core in its dependency closure ({lookalike} -> rand_core)"
        );
        assert!(text.contains(&needle), "missing `{needle}` in:\n{text}");
    }
    assert!(!text.contains("plain-derive"), "{text}");
}

#[test]
fn a_locked_package_the_metadata_lacks_is_an_error_not_a_pass() {
    let empty = DependencyMetadata::Given(serde_json::json!({"packages": []}));
    let error = run_with("bad-macro-rng", empty).expect_err("must be rejected");
    assert!(
        matches!(&error, Error::PackageNotInMetadata { .. }),
        "{error}"
    );
}

#[test]
fn metadata_without_the_expected_shape_is_an_error_not_a_pass() {
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"packages": {}}),
        serde_json::json!({"packages": [{"name": "derive-gen", "version": "1.0.0"}]}),
        serde_json::json!([]),
        serde_json::json!(null),
    ] {
        let result = run_with("bad-macro-rng", DependencyMetadata::Given(bad.clone()));
        assert!(result.is_err(), "{bad} was accepted");
    }
}

#[test]
fn a_workspace_with_nothing_that_reaches_rand_core_needs_no_metadata() {
    // `pass` has no registry packages: an empty `packages` array is enough,
    // and the default source (cargo) is never started.
    let report = run_with(
        "pass",
        DependencyMetadata::Given(serde_json::json!({"packages": []})),
    )
    .unwrap();
    assert_eq!(report.macro_candidates_checked, 0);
    assert!(
        report
            .approvals_used
            .contains("generated-code: pigeon-proto pigeon.mailbox.v1.rs")
    );
}

#[test]
fn the_binary_reads_the_metadata_file_and_exits_with_the_rule_result() {
    let bin = env!("CARGO_BIN_EXE_pigeon-guards");
    for (fixture, exit_code) in [("pass-macro-rng", 0), ("bad-macro-rng", 1)] {
        let output = Command::new(bin)
            .arg("--manifest-path")
            .arg(fixture_directory(fixture).join("Cargo.toml"))
            .arg("--dependency-metadata")
            .arg(fixture_directory(fixture).join("dependency-metadata.json"))
            .arg("--no-file-size")
            .output()
            .expect("run pigeon-guards");
        assert_eq!(
            output.status.code(),
            Some(exit_code),
            "{fixture}:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn the_binary_exits_with_two_when_the_metadata_cannot_be_had() {
    let bin = env!("CARGO_BIN_EXE_pigeon-guards");
    let missing = Command::new(bin)
        .arg("--manifest-path")
        .arg(fixture_directory("bad-macro-rng").join("Cargo.toml"))
        .arg("--dependency-metadata")
        .arg(fixture_directory("bad-macro-rng").join("no-such-file.json"))
        .arg("--no-file-size")
        .output()
        .expect("run pigeon-guards");
    assert_eq!(missing.status.code(), Some(2));
    // Without the flag cargo is asked, and the hand-written fixture lock is
    // not one cargo accepts with `--locked`: an error, never a pass.
    let cargo = Command::new(bin)
        .arg("--manifest-path")
        .arg(fixture_directory("bad-macro-rng").join("Cargo.toml"))
        .arg("--no-file-size")
        .output()
        .expect("run pigeon-guards");
    assert_eq!(cargo.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&cargo.stderr).contains("cargo fetch --locked"),
        "{}",
        String::from_utf8_lossy(&cargo.stderr)
    );
    let flag_without_value = Command::new(bin)
        .arg("--dependency-metadata")
        .output()
        .expect("run pigeon-guards");
    assert_eq!(flag_without_value.status.code(), Some(2));
}

#[test]
fn the_usage_text_says_the_metadata_flag_is_for_fixtures_and_trusted_as_given() {
    let bin = env!("CARGO_BIN_EXE_pigeon-guards");
    let output = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run pigeon-guards");
    let text = String::from_utf8_lossy(&output.stdout);
    for needle in [
        "--dependency-metadata",
        "FOR GUARD FIXTURES ONLY",
        "trusted as given",
        "CI must NOT pass it",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
}
