// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of [`super::check_packages`] on hand-built locks. The same
//! rule over whole fixture workspaces is in `tests/macro_rng.rs`.

use super::*;
use crate::error::Error;
use crate::rules;
use serde_json::{Value, json};
use std::path::PathBuf;

fn package(name: &str, version: &str, local: bool, dependencies: &[&str]) -> LockedPackage {
    LockedPackage {
        name: name.into(),
        version: version.into(),
        source: (!local).then(|| rules::CRATES_IO_SOURCE.to_owned()),
        dependencies: dependencies.iter().map(|d| (*d).to_owned()).collect(),
        line: 1,
    }
}

fn member<'a>(name: &'a str, package: &'a Value) -> Member<'a> {
    Member {
        name,
        version: "0.0.0",
        package,
        directory: PathBuf::new(),
    }
}

/// `cargo metadata` stand-in: `(name, version, is a proc-macro)`.
fn metadata(packages: &[(&str, &str, bool)]) -> DependencyMetadata {
    let packages: Vec<Value> = packages
        .iter()
        .map(|(name, version, is_macro)| {
            let kind = if *is_macro { "proc-macro" } else { "lib" };
            json!({"name": name, "version": version, "targets": [{"kind": [kind]}]})
        })
        .collect();
    DependencyMetadata::Given(json!({ "packages": packages }))
}

/// Runs the rule for `pigeon-node` over `locked`.
fn run(
    locked: &[LockedPackage],
    source: &DependencyMetadata,
) -> Result<(Report, Vec<String>), Error> {
    let json = json!({});
    let node = member("pigeon-node", &json);
    let mut report = Report::default();
    check_packages(
        Path::new("."),
        locked,
        std::slice::from_ref(&node),
        source,
        &mut report,
    )?;
    let details = report.violations.iter().map(|v| v.detail.clone()).collect();
    Ok((report, details))
}

#[test]
fn a_macro_that_depends_on_rand_core_directly_is_refused() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["derive-gen"]),
        package("derive-gen", "1.0.0", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let source = metadata(&[
        ("derive-gen", "1.0.0", true),
        ("rand_core", "0.10.1", false),
    ]);
    let (report, details) = run(&locked, &source).unwrap();
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(
        details[0].contains(
            "derive-gen 1.0.0 has rand_core in its dependency closure (derive-gen -> rand_core)"
        ),
        "{details:?}"
    );
    assert!(
        details[0].contains("(pigeon-node -> derive-gen)"),
        "{details:?}"
    );
    assert!(report.violations.iter().all(|v| v.rule == Rule::MacroRng));
    assert_eq!(report.macro_candidates_checked, 1);
}

#[test]
fn a_macro_that_reaches_rand_core_through_other_packages_is_refused() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["wrapper"]),
        package("wrapper", "1.0.0", false, &["derive-gen"]),
        package("derive-gen", "1.0.0", false, &["rand"]),
        package("rand", "0.10.3", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let source = metadata(&[
        ("wrapper", "1.0.0", false),
        ("derive-gen", "1.0.0", true),
        ("rand", "0.10.3", false),
        ("rand_core", "0.10.1", false),
    ]);
    let (_, details) = run(&locked, &source).unwrap();
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(
        details[0].contains("(derive-gen -> rand -> rand_core)"),
        "{details:?}"
    );
    assert!(
        details[0].contains("(pigeon-node -> wrapper -> derive-gen)"),
        "{details:?}"
    );
}

#[test]
fn a_library_that_depends_on_rand_core_is_not_a_macro_and_passes() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["rand"]),
        package("rand", "0.10.3", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let source = metadata(&[("rand", "0.10.3", false), ("rand_core", "0.10.1", false)]);
    let (report, details) = run(&locked, &source).unwrap();
    assert!(details.is_empty(), "{details:?}");
    assert_eq!(report.macro_candidates_checked, 1);
}

#[test]
fn a_macro_without_rand_core_in_its_closure_passes() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["derive-plain"]),
        package("derive-plain", "1.0.0", false, &["syn"]),
        package("syn", "2.0.0", false, &[]),
    ];
    // No candidate, so no metadata is asked for: an empty one is enough.
    let (report, details) = run(&locked, &metadata(&[])).unwrap();
    assert!(details.is_empty(), "{details:?}");
    assert_eq!(report.macro_candidates_checked, 0);
}

#[test]
fn a_macro_outside_every_member_closure_is_not_reported() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &[]),
        package("orphan-derive", "1.0.0", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let (_, details) = run(&locked, &metadata(&[])).unwrap();
    assert!(details.is_empty(), "{details:?}");
}

#[test]
fn an_approved_macro_passes_and_is_recorded_as_used() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["hax-lib-macros"]),
        package("hax-lib-macros", "0.3.7", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let source = metadata(&[
        ("hax-lib-macros", "0.3.7", true),
        ("rand_core", "0.10.1", false),
    ]);
    let (report, details) = run(&locked, &source).unwrap();
    assert!(details.is_empty(), "{details:?}");
    assert!(
        report
            .approvals_used
            .contains("macro-rng: hax-lib-macros 0.3.7")
    );
}

#[test]
fn another_version_of_an_approved_macro_is_refused() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["hax-lib-macros"]),
        package("hax-lib-macros", "0.3.8", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let source = metadata(&[
        ("hax-lib-macros", "0.3.8", true),
        ("rand_core", "0.10.1", false),
    ]);
    let (report, details) = run(&locked, &source).unwrap();
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(report.approvals_used.is_empty());
}

#[test]
fn every_rand_core_series_and_lookalike_counts() {
    for name in ["rand_core", "rand-core", "rand_core-compat", "rand_core_06"] {
        let locked = [
            package("pigeon-node", "0.0.0", true, &["derive-gen"]),
            package("derive-gen", "1.0.0", false, &[name]),
            package(name, "0.6.4", false, &[]),
        ];
        let source = metadata(&[("derive-gen", "1.0.0", true), (name, "0.6.4", false)]);
        let (_, details) = run(&locked, &source).unwrap();
        assert_eq!(details.len(), 1, "{name}: {details:?}");
    }
    for other in ["rand", "rand_chacha", "rand_corex", "getrandom"] {
        assert!(!is_rand_core(other), "{other}");
    }
}

#[test]
fn a_macro_named_like_rand_core_is_checked_like_any_other() {
    // PS-376 rework: candidates once skipped every package whose name is a
    // `rand_core` lookalike, so these two were never looked at. This test
    // fails if that exclusion comes back.
    for name in [
        "rand_core_derive",
        "rand-core-macros",
        "rand_core_06_derive",
    ] {
        let locked = [
            package("pigeon-node", "0.0.0", true, &[name]),
            package(name, "1.0.0", false, &["rand_core"]),
            package("rand_core", "0.10.1", false, &[]),
        ];
        let source = metadata(&[(name, "1.0.0", true), ("rand_core", "0.10.1", false)]);
        let (report, details) = run(&locked, &source).unwrap();
        assert_eq!(details.len(), 1, "{name}: {details:?}");
        assert!(
            details[0].contains(&format!(
                "{name} 1.0.0 has rand_core in its dependency closure ({name} -> rand_core)"
            )),
            "{name}: {details:?}"
        );
        assert_eq!(report.macro_candidates_checked, 1, "{name}");
    }
}

#[test]
fn a_macro_named_like_rand_core_with_no_dependency_below_it_passes() {
    // Nothing to name the trait with: the name alone is not a finding.
    let locked = [
        package("pigeon-node", "0.0.0", true, &["rand_core_derive"]),
        package("rand_core_derive", "1.0.0", false, &[]),
    ];
    let source = metadata(&[("rand_core_derive", "1.0.0", true)]);
    let (report, details) = run(&locked, &source).unwrap();
    assert!(details.is_empty(), "{details:?}");
    assert_eq!(report.macro_candidates_checked, 0);
}

#[test]
fn two_versions_of_rand_core_are_both_found() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["derive-gen"]),
        package("derive-gen", "1.0.0", false, &["rand_core 0.6.4"]),
        package("rand_core", "0.6.4", false, &[]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let source = metadata(&[
        ("derive-gen", "1.0.0", true),
        ("rand_core", "0.6.4", false),
        ("rand_core", "0.10.1", false),
    ]);
    let (_, details) = run(&locked, &source).unwrap();
    assert_eq!(details.len(), 1, "{details:?}");
}

#[test]
fn a_cycle_in_the_lock_ends_the_walk() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["a"]),
        package("a", "1.0.0", false, &["b"]),
        package("b", "1.0.0", false, &["a", "rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let source = metadata(&[
        ("a", "1.0.0", true),
        ("b", "1.0.0", true),
        ("rand_core", "0.10.1", false),
    ]);
    let (_, details) = run(&locked, &source).unwrap();
    assert_eq!(details.len(), 2, "{details:?}");
}

#[test]
fn a_macro_in_the_closure_of_two_members_is_reported_for_each() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["derive-gen"]),
        package("pigeon-store", "0.0.0", true, &["derive-gen"]),
        package("derive-gen", "1.0.0", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let json = json!({});
    let members = [member("pigeon-node", &json), member("pigeon-store", &json)];
    let source = metadata(&[
        ("derive-gen", "1.0.0", true),
        ("rand_core", "0.10.1", false),
    ]);
    let mut report = Report::default();
    check_packages(Path::new("."), &locked, &members, &source, &mut report).unwrap();
    let crates: Vec<&str> = report
        .violations
        .iter()
        .map(|v| v.crate_name.as_str())
        .collect();
    assert_eq!(crates, ["pigeon-node", "pigeon-store"]);
    assert_eq!(report.macro_candidates_checked, 1);
}

#[test]
fn the_walk_does_not_enter_another_member() {
    // The macro is below pigeon-crypto: it is pigeon-crypto's closure, and
    // the node (which reaches the macro only through that member) is not
    // blamed for it.
    let locked = [
        package("pigeon-node", "0.0.0", true, &["pigeon-crypto"]),
        package("pigeon-crypto", "0.0.0", true, &["derive-gen"]),
        package("derive-gen", "1.0.0", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let json = json!({});
    let members = [member("pigeon-node", &json), member("pigeon-crypto", &json)];
    let source = metadata(&[
        ("derive-gen", "1.0.0", true),
        ("rand_core", "0.10.1", false),
    ]);
    let mut report = Report::default();
    check_packages(Path::new("."), &locked, &members, &source, &mut report).unwrap();
    let crates: Vec<&str> = report
        .violations
        .iter()
        .map(|v| v.crate_name.as_str())
        .collect();
    assert_eq!(crates, ["pigeon-crypto"]);
}

#[test]
fn a_candidate_missing_from_the_metadata_is_an_error_not_a_pass() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["derive-gen"]),
        package("derive-gen", "1.0.0", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    let error = run(&locked, &metadata(&[])).expect_err("must be rejected");
    assert!(
        matches!(&error, Error::PackageNotInMetadata { name, .. } if name == "derive-gen"),
        "{error}"
    );
}

#[test]
fn malformed_metadata_is_an_error() {
    let locked = [
        package("pigeon-node", "0.0.0", true, &["derive-gen"]),
        package("derive-gen", "1.0.0", false, &["rand_core"]),
        package("rand_core", "0.10.1", false, &[]),
    ];
    for bad in [json!({}), json!({"packages": [{"name": "derive-gen"}]})] {
        assert!(run(&locked, &DependencyMetadata::Given(bad)).is_err());
    }
}

#[test]
fn every_approved_entry_states_a_reason_and_a_source() {
    let mut seen = BTreeSet::new();
    for entry in APPROVED_MACRO_PACKAGES {
        assert!(
            entry.reason.len() > 40,
            "{}: reason too short",
            entry.package
        );
        assert!(
            entry.source.len() > 20,
            "{}: source too short",
            entry.package
        );
        assert!(entry.version.len() >= 3, "{}: version", entry.package);
        assert!(
            seen.insert((entry.package, entry.version)),
            "{} {} listed twice",
            entry.package,
            entry.version
        );
    }
}
